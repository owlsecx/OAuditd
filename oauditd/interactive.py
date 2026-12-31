"""Menu actions — one function per interactive module."""

from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .recognise import why_unknown
from .accepted import load_accepted
from .accepted import apply_accepted
import os
from pathlib import Path
from typing import Any, Dict, Optional

from .identity import __author__, __license__, __version__, __website__
from .audit import audit, load_conf
from .checks import (check_arch, check_conf, check_conflicts, check_parse,
                     check_quality)
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .confspec import CONF_SPEC
from .constants import CATEGORIES, CHECKS, SEVERITIES, sev_label
from .model import RuleSet, load_ruleset, parse_rule_line
from .remediation import build_remediation
from .report import (render_coverage, render_findings, render_report,
                     render_ruleset, render_summary, top_actions)
from .requirements import REQUIREMENTS
from .save import offer_clipboard, offer_export, offer_save
from .ui import (ask, color, confirm, err, hint, info, ok, print_header,
                 section, table, warn, C)
from .util import under_root

_LAST: Dict[str, Any] = {"report": None}


def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _run_audit_ui(root: str, conf: Optional[str] = None, rules: Optional[str] = None,
                  baseline: Optional[str] = None) -> Dict[str, Any]:
    bl = baseline or CONFIG.get("baseline", "cis")
    info("Auditing root=" + root + "  baseline=" + bl.upper() + " (read-only)")
    rep = _without_accepted(audit(root, conf, rules, bl, progress=True))
    _LAST["report"] = rep
    ok("Audit finished in " + str(rep["stats"]["elapsed"]) + "s — " + str(len(rep["findings"]))
       + " checks evaluated")
    return rep


def _ask_baseline() -> str:
    b = ask("Baseline (cis / stig / all)", CONFIG.get("baseline", "cis")).lower()
    if b not in ("cis", "stig", "all"):
        warn("Unknown baseline — using cis")
        b = "cis"
    return b


def module_full_audit() -> None:
    print_header("Full Audit — Local System")
    if os.geteuid() != 0 if hasattr(os, "geteuid") else False:
        hint("Not running as root — some files (auditd.conf, rules.d) may be unreadable.")
    rep = _run_audit_ui(CONFIG.get("root", "/"), baseline=_ask_baseline())
    render_report(rep, CONFIG.get("min_severity", "info"), CONFIG.get("show_pass", True))
    offer_export(rep)
    if confirm("Generate remediation rules file now?"):
        _show_remediation(rep)


def module_tree_audit() -> None:
    print_header("Audit a Root Tree / Custom Paths")
    hint("Point at a mounted image, container rootfs, or backup copy of /etc/audit.")
    root = ask("Root directory", CONFIG.get("root", "/"))
    if not Path(root).expanduser().is_dir():
        err("Not a directory: " + root); return
    conf = ask("auditd.conf override (blank = <root>/etc/audit/auditd.conf)", "") or None
    rules = ask("Rules file/dir override (blank = <root>/etc/audit/rules.d)", "") or None
    for path in filter(None, (conf, rules)):
        why = why_unknown(Path(path).expanduser())
        if why:
            err(f"Not graded: {path} ({why})")
            return
    rep = _run_audit_ui(str(Path(root).expanduser()), conf, rules, _ask_baseline())
    render_report(rep, CONFIG.get("min_severity", "info"), CONFIG.get("show_pass", True))
    offer_export(rep)


def module_quick() -> None:
    print_header("Quick Score")
    rep = _run_audit_ui(CONFIG.get("root", "/"))
    render_summary(rep)
    top = top_actions(rep, 7)
    if top:
        section("Top Priority Fixes")
        for i, x in enumerate(top, 1):
            print("  │ " + color(str(i) + ".", C.BOLD) + " " + sev_label(x["severity"]) + " " + x["title"])


def module_coverage() -> None:
    print_header("CIS / STIG Coverage Matrix")
    rep = _run_audit_ui(CONFIG.get("root", "/"), baseline=_ask_baseline())
    render_coverage(rep)
    gaps = [c for c in rep["coverage"] if c["status"] != "ok"]
    if gaps and confirm("Show gap details?", True):
        for c in gaps:
            section(c["id"] + " — " + CHECKS[c["id"]][0])
            for g in c["gaps"][:12]:
                print("  │ " + color("✘ ", C.RED) + g)
            from .ui import wrap_print
            wrap_print(c["why"], 6)
    offer_export(rep, "coverage")


def module_conf() -> None:
    print_header("auditd.conf Review")
    path = ask("auditd.conf path", str(under_root(CONFIG.get("root", "/"), CONFIG.get("conf_path"))))
    parsed, cp = load_conf("/", path)
    if parsed.get("missing"):
        err("Cannot read " + str(cp) + ": " + parsed.get("error", "")); return
    section("Effective values")
    rows = []
    for k in sorted(set(CONF_SPEC) | set(parsed["values"])):
        if k in parsed["values"]:
            rows.append([k, parsed["values"][k], str(parsed["lines"].get(k, ""))])
    table(["DIRECTIVE", "VALUE", "LINE"], rows)
    fs = check_conf(parsed, CONFIG.get("baseline", "cis"))
    rep = {"findings": fs}
    render_findings(rep, "info", CONFIG.get("show_pass", True), ["conf"])


def module_ruleset() -> None:
    print_header("Ruleset Viewer")
    root = CONFIG.get("root", "/")
    src = ask("Rules file/dir (blank = auto from root)", "") or None
    rs = load_ruleset(root, src)
    if not rs.rules:
        warn("No rules found in " + (rs.origin or "?"))
        for p, e in rs.read_errors:
            err(p + ": " + e)
        return
    render_ruleset(rs, confirm("Show malformed lines only?"))
    keys = rs.keys()
    if keys:
        section("Keys")
        for k, n in sorted(keys.items(), key=lambda kv: -kv[1]):
            print("  │ " + color(format(k, "<28"), C.CYAN) + " " + str(n))


def module_lint() -> None:
    print_header("Lint a Single Rule Line")
    hint("Example: -a always,exit -S chmod -k perm_mod")
    while True:
        line = ask("Rule (blank to stop)")
        if not line:
            return
        r = parse_rule_line(line, "<input>", 1)
        if r is None:
            info("Comment / blank line."); continue
        rs = RuleSet()
        rs.rules = [r]
        fs = check_parse(rs) + check_arch(rs) + check_quality(rs, "/", False) + check_conflicts(rs)
        print("  │ kind=" + color(r.kind, C.CYAN) + " list=" + (r.list or "-") + " action="
              + (r.action or "-") + " arch=" + (r.arch or "-") + " syscalls="
              + (",".join(r.syscalls) or "-") + " path=" + (r.watched_path() or "-")
              + " perms=" + (r.watch_perms() or "-") + " key=" + (r.key or "-"))
        if not [f for f in fs if f["severity"] != "pass"]:
            ok("No issues found in this rule.")
        render_findings({"findings": fs}, "info", False)


def _show_remediation(rep: Dict[str, Any]) -> None:
    pack = build_remediation(rep, not confirm("Include controls that already pass (full baseline)?"))
    print()
    for ln in pack.splitlines():
        print("  " + (color(ln, C.DIM) if ln.startswith("#") else color(ln, C.GREEN)))
    offer_save(pack, "50-oauditd.rules")
    offer_clipboard(pack)


def module_remediation() -> None:
    print_header("Remediation Generator")
    rep = _LAST.get("report")
    if not (rep and confirm("Use last audit (" + rep["root"] + ")?", True)):
        rep = _run_audit_ui(CONFIG.get("root", "/"), baseline=_ask_baseline())
    _show_remediation(rep)


def module_catalogue() -> None:
    print_header("Check Catalogue")
    rows = [[cid, m[0][:44], m[1], sev_label(m[2]), m[3], m[4], m[5]] for cid, m in CHECKS.items()]
    table(["ID", "TITLE", "CAT", "SEVERITY", "CIS", "NIST", "CWE"], rows, max_col=46)
    info(str(len(CHECKS)) + " checks · " + str(len(REQUIREMENTS)) + " coverage requirements")


def module_demo() -> None:
    from .demo import run_demo
    rc = run_demo(True)
    (ok if rc == 0 else err)("Self-test exit code " + str(rc))


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OAuditd; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "oauditd-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<14} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if nv < 0:
                        raise ValueError("must be ≥ 0")
                elif k == "baseline" and v.lower() not in ("cis", "stig", "all"):
                    raise ValueError("cis, stig or all")
                elif k == "min_severity" and v.lower() not in SEVERITIES:
                    raise ValueError("one of " + ", ".join(SEVERITIES))
                else:
                    nv = v.lower() if k in ("baseline", "min_severity") else v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OAuditd")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("What it audits")
    for cat, name in CATEGORIES.items():
        n = sum(1 for m in CHECKS.values() if m[1] == cat)
        print(f"  │ {name:<42} {color('■' * n, C.CYAN)} {n}")
    print()
    hint("Strictly read-only: OAuditd never runs auditctl or modifies files.")
    hint("Score = 100 − Σ penalties (critical 20, high 9, medium 4, low 1); any critical caps at 39.")
    hint("Mappings: CIS Linux Benchmark §6.3 (auditd), NIST SP 800-53 AU family, MITRE CWE.")
