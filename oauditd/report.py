"""Terminal rendering of an audit report and the parsed ruleset."""

from __future__ import annotations

from .accepted import accepted_text
from typing import Any, Dict, List, Optional

from .audit import filter_findings
from .constants import (CATEGORIES, CHECKS, SEVERITIES, _SEV_COLOR, _SEV_RANK,
                        sev_label)
from .model import RuleSet
from .ui import C, color, print_header, section, table, wrap_print

_GRADE_COLOR = {"A": C.GREEN + C.BOLD, "B": C.GREEN, "C": C.YELLOW, "D": C.ORANGE, "F": C.RED + C.BOLD}


def score_bar(score: float, width: int = 24) -> str:
    n = int(round(width * score / 100))
    clr = C.GREEN if score >= 75 else C.YELLOW if score >= 60 else C.ORANGE if score >= 40 else C.RED
    return color("█" * n, clr) + color("░" * (width - n), C.DIM)


def render_summary(rep: Dict[str, Any]) -> None:
    section("Summary")
    st = rep["stats"]
    print("  │ " + color("Root        ", C.DIM) + rep["root"])
    print("  │ " + color("auditd.conf ", C.DIM) + rep["conf_path"]
          + (color("  (missing)", C.RED) if rep["conf_missing"] else ""))
    print("  │ " + color("Rules from  ", C.DIM) + (rep["rules_origin"] or "-")
          + color("  (" + str(len(rep["rules_files"])) + " file(s))", C.DIM))
    print("  │ " + color("Baseline    ", C.DIM) + rep["baseline"].upper())
    print("  │ " + color("Rules       ", C.DIM) + str(st["rules"]) + " total · " + str(st["watches"])
          + " watches · " + str(st["syscall_rules"]) + " syscall · " + str(st["keys"]) + " keys · "
          + str(st["parse_errors"]) + " malformed")
    if st["setuid_found"]:
        print("  │ " + color("Setuid bins ", C.DIM) + str(st["setuid_found"]) + " discovered")
    g = rep["grade"]
    print("  │ " + color("Score       ", C.DIM) + score_bar(rep["score"]) + "  "
          + color(str(rep["score"]) + "/100", C.BOLD) + "  grade " + color(g, _GRADE_COLOR.get(g, C.WHITE)))
    cnt = rep["counts"]
    print("  │ " + "  ".join(color(s.upper() + " " + str(cnt.get(s, 0)), _SEV_COLOR[s]) for s in SEVERITIES))


def render_coverage(rep: Dict[str, Any]) -> None:
    cov = rep.get("coverage") or []
    if not cov:
        return
    section("Coverage Matrix — " + rep["baseline"].upper())
    rows = []
    for c in cov:
        st = c["status"]
        mark = color("✔ covered", C.GREEN) if st == "ok" else color("◐ partial", C.ORANGE) \
            if st == "partial" else color("✘ missing", C.RED)
        meta = CHECKS.get(c["id"], ("?", "", "", "-", "-", "-"))
        rows.append([c["id"], meta[0][:40], mark, str(c["covered"]) + "/" + str(c["total"]),
                     meta[3], meta[4]])
    table(["ID", "AREA", "STATUS", "MET", "CIS", "NIST"], rows)


def render_findings(rep: Dict[str, Any], min_sev: str = "info", show_pass: bool = True,
                    categories: Optional[List[str]] = None, verbose: bool = True) -> None:
    fs = filter_findings(rep["findings"], min_sev, show_pass)
    if categories:
        fs = [f for f in fs if f["category"] in categories]
    for cat, cname in CATEGORIES.items():
        sub = [f for f in fs if f["category"] == cat]
        if not sub:
            continue
        section(cname)
        for f in sub:
            loc = ""
            if f.get("source") and f.get("line"):
                loc = color("  " + f["source"].split("/")[-1] + ":" + str(f["line"]), C.DIM)
            print("  │ " + sev_label(f["severity"]) + " " + color(f["id"], C.DIM) + "  "
                  + color(f["title"], C.WHITE) + loc)
            if f["severity"] == "pass" or not verbose:
                continue
            if f.get("detail"):
                wrap_print(f["detail"], 8)
            if f.get("evidence"):
                wrap_print("evidence: " + f["evidence"], 8, C.CYAN)
            if f.get("fix"):
                wrap_print("fix: " + f["fix"], 8, C.GREEN)
            for s in (f.get("suggest") or [])[:6]:
                print("        " + color(s, C.GREEN))
            if len(f.get("suggest") or []) > 6:
                print("        " + color("… " + str(len(f["suggest"]) - 6) + " more (see --fix)", C.DIM))
            print("        " + color("CIS " + f["cis"] + " · NIST " + f["nist"] + " · " + f["cwe"], C.DIM))


def render_report(rep: Dict[str, Any], min_sev: str = "info", show_pass: bool = True,
                  verbose: bool = True) -> None:
    print_header("OAuditd Report — " + rep["root"])
    render_summary(rep)
    render_coverage(rep)
    render_findings(rep, min_sev, show_pass, verbose=verbose)
    top = top_actions(rep, 5)
    if top:
        section("Top Priority Fixes")
        for i, x in enumerate(top, 1):
            print("  │ " + color(str(i) + ".", C.BOLD) + " " + sev_label(x["severity"]) + " " + x["title"])
    print()
    print(accepted_text(rep), end="")


def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    fs = [f for f in rep["findings"] if f["severity"] not in ("pass", "info")]
    fs.sort(key=lambda f: -_SEV_RANK.get(f["severity"], 0))
    seen, out = set(), []
    for f in fs:
        if f["id"] in seen:
            continue
        seen.add(f["id"])
        out.append(f)
        if len(out) >= n:
            break
    return out


def render_ruleset(rs: RuleSet, show_errors_only: bool = False) -> None:
    section("Effective ruleset (" + str(len(rs.rules)) + " lines from " + (rs.origin or "?") + ")")
    rows = []
    for r in rs.rules:
        if show_errors_only and not r.errors:
            continue
        kind = color(r.kind, C.RED) if r.errors else r.kind
        what = r.path if r.kind == "watch" else (",".join(r.syscalls)[:30] if r.syscalls else
                                                ", ".join(k + "=" + v for k, v in r.controls.items()))
        rows.append([r.source.split("/")[-1] + ":" + str(r.line), kind,
                     (r.list + "," + r.action) if r.list else "", r.arch or "-", what, r.key or "-"])
    table(["LOCATION", "KIND", "LIST", "ARCH", "TARGET", "KEY"], rows, max_col=40)
