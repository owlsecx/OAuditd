"""Checks over kernel audit control options (-e / -f / -b / -r / -D ...)."""

from __future__ import annotations

from typing import Any, Dict, List

from ..config import CONFIG
from ..confspec import _int
from ..findings import finding, passed
from ..model import RuleSet


def check_controls(rs: RuleSet, baseline: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    real = [r for r in rs.rules if r.kind in ("watch", "syscall")]
    if not real:
        out.append(finding("CTRL-001", detail="No watch or syscall rules found in " + (rs.origin or "?")
                           + ". The kernel records only default events (logins via PAM, AVCs).",
                           fix="Deploy a baseline ruleset (see --fix output) to /etc/audit/rules.d/.",
                           source=rs.origin))
    ctrls = rs.controls
    e_rules = [r for r in ctrls if "e" in r.controls]
    last_e = e_rules[-1] if e_rules else None
    if last_e is None or last_e.controls["e"] != "2":
        if last_e is not None and last_e.controls["e"] == "0":
            out.append(finding("CTRL-004", detail="-e 0 disables kernel auditing.", fix="-e 2 (last line)",
                               source=last_e.source, line=last_e.line, evidence=last_e.raw))
        out.append(finding("CTRL-002", detail="Without '-e 2' any root process (or attacker with root) "
                           "can run 'auditctl -D' or 'auditctl -e 0' to blind auditing without a reboot.",
                           fix="Append '-e 2' as the very last rule, e.g. /etc/audit/rules.d/99-finalize.rules",
                           suggest=["-e 2"], source=last_e.source if last_e else rs.origin,
                           line=last_e.line if last_e else 0))
    else:
        out.append(passed("CTRL-002", "Ruleset made immutable (-e 2)",
                          last_e.source.split("/")[-1] + ":" + str(last_e.line)))
        after = [r for r in rs.rules if r.order > last_e.order and r.kind in ("watch", "syscall", "control")
                 and r is not last_e]
        if after:
            out.append(finding("CTRL-003", detail=str(len(after)) + " rule(s) appear after -e 2; once the "
                               "configuration is locked the kernel rejects them (EPERM), so they are "
                               "silently not loaded.",
                               fix="Move -e 2 to the last file (99-finalize.rules) and the end of it.",
                               evidence=after[0].short(80), source=after[0].source, line=after[0].line))
            for r in after[:20]:
                out.append(finding("CONF-AFT", detail="Rule after -e 2 is never loaded.",
                                   evidence=r.short(90), source=r.source, line=r.line))
    f = rs.control_value("f")
    if f is None or f == "0":
        out.append(finding("CTRL-005", "low" if f is None else "medium",
                           title="Failure flag -f not set" if f is None else "",
                           detail=("-f not set (kernel default 1 = printk)" if f is None
                                   else "-f 0: kernel audit failures (lost records, backlog overflow) are silent."),
                           fix="-f 1  (or -f 2 = panic for high-assurance/STIG systems)",
                           suggest=["-f 1"]))
    elif f == "2":
        out.append(finding("CTRL-005", "info", title="Failure mode panic (-f 2)",
                           detail="Kernel panics when audit records cannot be delivered — appropriate "
                                  "only for high-assurance systems; verify availability trade-off."))
    else:
        out.append(passed("CTRL-005", "Failure mode -f " + str(f)))
    b = _int(rs.control_value("b") or "")
    minb = int(CONFIG.get("min_backlog", 8192))
    nrules = len(real)
    if b is None:
        out.append(finding("CTRL-006", detail="No -b backlog set — kernel default is 64 buffers; bursts "
                           "overflow and records are lost (audit: backlog limit exceeded).",
                           fix="-b " + str(minb), suggest=["-b " + str(minb)]))
    elif b < 320:
        out.append(finding("CTRL-006", "high", detail="-b " + str(b) + " is far too small for "
                           + str(nrules) + " rules.", fix="-b " + str(minb), suggest=["-b " + str(minb)]))
    elif b < minb:
        out.append(finding("CTRL-006", "low" if b >= 4096 else "medium",
                           detail="-b " + str(b) + " (recommended ≥ " + str(minb) + "; CIS 6.3.1.4 also "
                           "wants audit_backlog_limit on the kernel cmdline).",
                           fix="-b " + str(minb), suggest=["-b " + str(minb)]))
    else:
        out.append(passed("CTRL-006", "Backlog -b " + str(b)))
    r = _int(rs.control_value("r") or "0")
    if r:
        out.append(finding("CTRL-007", detail="-r " + str(r) + " caps messages/second; excess records "
                           "are discarded (an attacker can flood to hide activity).",
                           fix="-r 0 (unlimited) and size -b instead", suggest=["-r 0"]))
    bw = rs.control_value("backlog_wait_time")
    if bw is not None and _int(bw) == 0:
        out.append(finding("CTRL-008", detail="--backlog_wait_time 0: when the backlog is full, records "
                           "are dropped immediately instead of briefly blocking the caller.",
                           fix="--backlog_wait_time 60000 (default)", suggest=["--backlog_wait_time 60000"]))
    first_real = next((x for x in rs.rules if x.kind in ("watch", "syscall", "control")), None)
    if rs.control_value("D") is None:
        out.append(finding("CTRL-009", detail="Ruleset does not begin with -D; reloading appends to "
                           "the existing kernel rules and creates duplicates.",
                           fix="Start the first rules file (e.g. 10-base-config.rules) with -D",
                           suggest=["-D"]))
    elif first_real is not None and "D" not in first_real.controls:
        d_rule = next(x for x in rs.rules if "D" in x.controls)
        out.append(finding("CTRL-009", "medium", title="-D appears after other rules",
                           detail="-D deletes every rule loaded before it.",
                           evidence=d_rule.short(60), source=d_rule.source, line=d_rule.line,
                           fix="Keep -D only at the very top of the first rules file."))
    if rs.control_value("loginuid-immutable") is None:
        out.append(finding("CTRL-010", "medium" if baseline == "stig" else "low",
                           detail="--loginuid-immutable not set; a root process can change its "
                           "loginuid and break user attribution (auid).",
                           fix="Add --loginuid-immutable before -e 2",
                           suggest=["--loginuid-immutable"]))
    else:
        out.append(passed("CTRL-010", "loginuid immutable"))
    for c in ctrls:
        if "i" in c.controls or "c" in c.controls:
            out.append(finding("CTRL-011", detail="-i/-c makes auditctl continue past bad rules — "
                               "failures go unnoticed.", fix="Remove -i/-c and fix the failing rules.",
                               source=c.source, line=c.line, evidence=c.raw))
    return out
