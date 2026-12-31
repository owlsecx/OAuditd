"""The audit orchestrator: load inputs, run every check, score the result."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .identity import __version__
from .checks import (check_arch, check_conf, check_conflicts, check_controls,
                     check_drift, check_parse, check_permissions, check_quality)
from .config import CONFIG
from .confspec import parse_auditd_conf
from .constants import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .coverage import coverage_findings
from .findings import finding
from .model import load_ruleset
from .requirements import find_setuid
from .ui import progress_bar, stamp
from .util import safe_read, under_root


def load_conf(root: str = "/", conf: Optional[str] = None) -> Tuple[Dict[str, Any], Path]:
    cp = Path(conf).expanduser() if conf else under_root(root, CONFIG.get("conf_path", "/etc/audit/auditd.conf"))
    text, e = safe_read(cp)
    parsed = parse_auditd_conf(text or "", str(cp))
    if text is None:
        parsed["missing"] = True
        parsed["error"] = e
    return parsed, cp


def audit(root: str = "/", conf: Optional[str] = None, rules: Optional[str] = None,
          baseline: str = "cis", scan_setuid: Optional[bool] = None,
          want_b32: bool = True, progress: bool = False) -> Dict[str, Any]:
    """Run every check. Pure read-only; never raises for bad input."""
    t0 = time.time()
    root = root or "/"
    root_given = str(Path(root)) != "/"
    steps = ["auditd.conf", "rules", "permissions", "controls", "setuid scan", "coverage",
             "arch", "quality", "conflicts", "drift"]
    findings: List[Dict[str, Any]] = []

    def tick(i: int) -> None:
        if progress and sys.stdout.isatty():
            sys.stdout.write("\r" + progress_bar(i, len(steps), label=steps[min(i, len(steps) - 1)] + "      "))
            sys.stdout.flush()

    tick(0)
    cparsed, cpath = load_conf(root, conf)
    findings += _safe_check(check_conf, cparsed, baseline)
    tick(1)
    rs = load_ruleset(root, rules)
    findings += _safe_check(check_parse, rs)
    tick(2)
    findings += _safe_check(check_permissions, root, cparsed, cpath, rs)
    tick(3)
    findings += _safe_check(check_controls, rs, baseline)
    tick(4)
    do_scan = CONFIG.get("scan_setuid", True) if scan_setuid is None else scan_setuid
    setuid: List[str] = []
    if do_scan:
        try:
            setuid = find_setuid(root, int(CONFIG.get("setuid_limit", 4000)))
        except Exception:
            setuid = []
    ctx = {"root": root, "setuid": setuid, "want_b32": want_b32}
    tick(5)
    cov: List[Dict[str, Any]] = []
    try:
        cf_, cov = coverage_findings(rs, baseline, ctx)
        findings += cf_
    except Exception as e:
        findings.append(finding("PARSE-002", "info", title="Coverage engine error", detail=repr(e)))
    tick(6)
    findings += _safe_check(check_arch, rs, want_b32)
    tick(7)
    findings += _safe_check(check_quality, rs, root, root_given)
    tick(8)
    findings += _safe_check(check_conflicts, rs)
    tick(9)
    findings += _safe_check(check_drift, rs)
    tick(10)
    if progress and sys.stdout.isatty():
        sys.stdout.write("\r" + " " * 70 + "\r")
    findings.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["category"], f["id"]))
    score, grade = compute_score(findings)
    rep: Dict[str, Any] = {
        "tool": "OAuditd", "version": __version__, "generated": stamp(),
        "host": os.uname().nodename if hasattr(os, "uname") else "",
        "root": root, "conf_path": str(cpath), "rules_origin": rs.origin,
        "rules_files": rs.files, "baseline": baseline,
        "stats": {"rules": len(rs.rules), "watches": len(rs.watch_rules),
                  "syscall_rules": len(rs.syscall_rules), "controls": len(rs.controls),
                  "keys": len(rs.keys()), "setuid_found": len(setuid),
                  "parse_errors": sum(1 for r in rs.rules if r.errors),
                  "elapsed": round(time.time() - t0, 3)},
        "conf_values": cparsed.get("values", {}),
        "conf_missing": bool(cparsed.get("missing")),
        "coverage": cov, "findings": findings, "score": score, "grade": grade,
        "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES},
    }
    rep["_ruleset"] = rs
    return rep


def _safe_check(fn: Callable[..., List[Dict[str, Any]]], *a: Any) -> List[Dict[str, Any]]:
    try:
        return fn(*a)
    except Exception as e:  # a buggy check must never abort the audit
        return [finding("PARSE-002", "info", title="Internal check error in " + fn.__name__,
                        detail=type(e).__name__ + ": " + str(e))]


def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    pen = 0
    for f in findings:
        pen += _SEV_PENALTY.get(f["severity"], 0)
    score = max(0, 100 - pen)
    if any(f["severity"] == "critical" for f in findings):
        score = min(score, 39)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else \
            "D" if score >= 40 else "F"
    return score, grade


def filter_findings(fs: List[Dict[str, Any]], min_sev: str = "info",
                    show_pass: bool = True) -> List[Dict[str, Any]]:
    out = []
    for f in fs:
        if f["severity"] == "pass":
            if show_pass:
                out.append(f)
            continue
        if sev_at_least(f["severity"], min_sev):
            out.append(f)
    return out
