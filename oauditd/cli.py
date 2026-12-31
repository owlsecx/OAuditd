"""Command-line entry point for OAuditd."""

from __future__ import annotations

from .recognise import why_unknown
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .ui import _strip_ansi
import io
import contextlib
from .interrupt import single_interrupt
import argparse
import json
import sys
import traceback
from pathlib import Path
from typing import List, Optional

from .identity import __version__, __website__
from .audit import audit
from .checks import check_arch, check_parse, check_quality
from .config import CONFIG
from .constants import CHECKS, SEVERITIES, sev_at_least
from .demo import run_demo
from .export import EXPORTERS, export
from .interactive import module_catalogue
from .menu import main_menu
from .model import RuleSet, load_ruleset, parse_rule_line
from .remediation import build_remediation
from .report import render_findings, render_report, render_ruleset
from .ui import C, color, err, ok, set_no_color

_EPILOG = """examples:
  OAuditd --scan                              audit this host (CIS baseline)
  OAuditd --scan --baseline stig -q           STIG expectations, hide passes
  OAuditd --root /mnt/image --scan            offline audit of a mounted image
  OAuditd --conf ./auditd.conf --rules ./rules.d --scan
  OAuditd --scan --format sarif -o oauditd.sarif --fail-on high
  OAuditd --scan --json out.json --md out.md --csv out.csv
  OAuditd --scan --fix 50-oauditd.rules       write a remediation rules file
  OAuditd --scan -o report.html --accept accepted.json
  OAuditd --scan --since old.json             what is new, what was resolved
  OAuditd --compare old.json new.json
  OAuditd --lint "-a always,exit -S chmod -k perm"
  OAuditd --list-rules                        list the check catalogue
  OAuditd --demo                              built-in self-test (exit 3 on miss)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo detection missed
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OAuditd", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OAuditd — offline Linux auditd rules & configuration auditor (read-only)")
    g = parser.add_argument_group("targets")
    g.add_argument("--root", metavar="DIR", help="audit a filesystem tree (image/rootfs) instead of /")
    g.add_argument("--conf", metavar="FILE", help="auditd.conf path (default <root>/etc/audit/auditd.conf)")
    g.add_argument("--rules", metavar="FILE|DIR", help="rules file or rules.d directory")
    a = parser.add_argument_group("actions")
    a.add_argument("--scan", action="store_true", help="run the full audit")
    a.add_argument("--list-rules", action="store_true", help="list the check catalogue and exit")
    a.add_argument("--show-rules", action="store_true", help="print the parsed effective ruleset")
    a.add_argument("--lint", metavar="LINE", help="lint a single auditctl rule line")
    a.add_argument("--fix", metavar="FILE", nargs="?", const="-",
                   help="emit remediation rules (to FILE or stdout)")
    a.add_argument("--demo", action="store_true", help="run the built-in self-test")
    o = parser.add_argument_group("options")
    o.add_argument("--baseline", choices=["cis", "stig", "all"], help="coverage baseline (default cis)")
    o.add_argument("--min-severity", choices=SEVERITIES[:-1], help="hide findings below this level")
    o.add_argument("--fail-on", choices=SEVERITIES[:-1], help="exit 2 if any finding ≥ this level")
    o.add_argument("--no-setuid", action="store_true", help="skip setuid/setgid binary discovery")
    o.add_argument("--no-b32", action="store_true", help="do not require 32-bit (b32) rules")
    o.add_argument("-q", "--quiet", action="store_true", help="hide passed checks / details")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    e = parser.add_argument_group("exports")
    e.add_argument("--format", choices=list(EXPORTERS), help="report format for stdout / -o")
    e.add_argument("-o", "--output", metavar="FILE", help="write report (--format) to FILE")
    e.add_argument("--txt", metavar="FILE", help="also write TXT report")
    e.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    e.add_argument("--since", dest="baseline_report", metavar="OLD.json",
                   help="audit, then show what is new and what was resolved since a saved report")
    e.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    e.add_argument("--md", metavar="FILE", help="also write Markdown report")
    e.add_argument("--json", metavar="FILE", help="also write JSON report")
    e.add_argument("--csv", metavar="FILE", help="also write CSV report")
    e.add_argument("--sarif", metavar="FILE", help="also write SARIF 2.1.0 report")
    e.add_argument("--html", metavar="FILE", help="also write HTML report")
    parser.add_argument("--version", action="version",
                        version=f"OAuditd {__version__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    baseline = args.baseline or CONFIG.get("baseline", "cis")

    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = args.format or (by_name if by_name in EXPORTERS else "txt")
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or "none", _emit)
    if args.list_rules:
        if args.format == "json":
            return _emit(json.dumps({k: dict(zip(["title", "category", "severity", "cis", "nist", "cwe"], v))
                                     for k, v in CHECKS.items()}, indent=2), args.output)
        module_catalogue()
        return 0
    if args.demo:
        if not args.output:
            return run_demo(True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(True)
        return _emit(_strip_ansi(buf.getvalue()), args.output) or rc
    if args.lint:
        r = parse_rule_line(args.lint, "<cli>", 1)
        if r is None:
            print("comment/blank line"); return 0
        rs = RuleSet(); rs.rules = [r]
        fs = check_parse(rs) + check_arch(rs, not args.no_b32) + check_quality(rs, "/", False)
        bad = [f for f in fs if f["severity"] != "pass"]
        if args.format == "json":
            return _emit(json.dumps({"rule": r.to_dict(), "findings": bad}, indent=2), args.output)
        render_findings({"findings": fs}, min_sev, False)
        if not bad:
            ok("No issues found.")
        return 2 if args.fail_on and any(sev_at_least(f["severity"], args.fail_on) for f in bad) else 0

    root = str(Path(args.root).expanduser()) if args.root else CONFIG.get("root", "/")
    if args.root and not Path(root).is_dir():
        print(f"[ERROR] --root is not a directory: {root}", file=sys.stderr)
        return 1
    if args.show_rules and not args.scan:
        rs = load_ruleset(root, args.rules)
        if args.format == "json":
            return _emit(json.dumps([x.to_dict() for x in rs.rules], indent=2), args.output)
        render_ruleset(rs)
        for p, er in rs.read_errors:
            err(p + ": " + er)
        return 0
    want_scan = args.scan or args.root or args.conf or args.rules or args.fix or any(
        (args.txt, args.md, args.json, args.csv, args.sarif, args.html, args.output, args.format,
         args.accept, args.baseline_report))
    if not want_scan:
        parser.print_help()
        return 0

    for path in filter(None, (args.conf, args.rules)):
        why = why_unknown(Path(path).expanduser())
        if why:
            print(f"[ERROR] not graded: {path} ({why})", file=sys.stderr)
            return 1
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    interactive = sys.stdout.isatty() and not args.format and not args.output
    rep = audit(root, args.conf, args.rules, baseline,
                scan_setuid=False if args.no_setuid else None,
                want_b32=not args.no_b32, progress=interactive)
    if accepted:
        rep = apply_accepted(rep, accepted)
    if args.baseline_report:
        try:
            diff = compare_reports(read_report(args.baseline_report), rep)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or "none", _emit)
    rc = 0
    for kind, path in (("txt", args.txt), ("md", args.md), ("json", args.json),
                      ("csv", args.csv), ("sarif", args.sarif), ("html", args.html)):
        if path:
            rc |= _emit(export(rep, kind, min_sev), path)
    if args.fix:
        rc |= _emit(build_remediation(rep, True), None if args.fix == "-" else args.fix)
    if args.format or args.output:
        rc |= _emit(export(rep, fmt, min_sev), args.output)
    elif args.fix != "-":
        if args.show_rules:
            render_ruleset(rep["_ruleset"])
        render_report(rep, min_sev, not args.quiet, verbose=not args.quiet)
    if rc:
        return 1
    if args.fail_on:
        hit = [f for f in rep["findings"] if f["severity"] != "pass" and sev_at_least(f["severity"], args.fail_on)]
        if hit:
            print(f"[FAIL] {len(hit)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            return 2
    return 0


def main() -> None:
    single_interrupt()
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
    else:
        try:
            main_menu()
        except (KeyboardInterrupt, EOFError):
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)


if __name__ == "__main__":
    main()
