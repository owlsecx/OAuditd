"""Generate a hardened rules file plus an auditd.conf value patch."""

from __future__ import annotations

from typing import Any, Dict, List, Set

from .identity import __version__
from .config import CONFIG
from .confspec import _int
from .constants import CHECKS
from .model import RuleSet
from .requirements import REQUIREMENTS

_HARDENED_CONF = [
    ("log_format", "ENRICHED"), ("log_group", "root"), ("write_logs", "yes"),
    ("flush", "INCREMENTAL_ASYNC"), ("freq", "50"), ("max_log_file", "32"), ("num_logs", "10"),
    ("max_log_file_action", "keep_logs"), ("space_left", "25%"), ("space_left_action", "email"),
    ("action_mail_acct", "root"), ("admin_space_left", "10%"), ("admin_space_left_action", "single"),
    ("disk_full_action", "halt"), ("disk_error_action", "halt"), ("local_events", "yes"),
    ("name_format", "hostname"), ("q_depth", "2000"), ("overflow_action", "single"),
]


def build_remediation(rep: Dict[str, Any], gaps_only: bool = True) -> str:
    lines: List[str] = []
    lines.append("## OAuditd " + __version__ + " remediation — generated " + rep["generated"])
    lines.append("## Baseline: " + rep["baseline"].upper() + " · review before deploying!")
    lines.append("## Install as /etc/audit/rules.d/50-oauditd.rules then: augenrules --load")
    lines.append("## If -e 2 is already active a reboot is required.")
    lines.append("")
    cv = rep.get("conf_values", {})
    conf_patch = []
    for k, want in _HARDENED_CONF:
        have = cv.get(k)
        if not gaps_only or have is None or have.lower() != want.lower():
            conf_patch.append("#   " + k + " = " + want + ("   (currently: " + have + ")" if have else ""))
    if conf_patch:
        lines.append("## ---- auditd.conf recommended values (apply manually) ----")
        lines.extend(conf_patch)
        lines.append("")
    rs: RuleSet = rep.get("_ruleset") or RuleSet()
    lines.append("## ---- control ----")
    if not gaps_only or rs.control_value("D") is None:
        lines.append("-D")
    b = _int(rs.control_value("b") or "") or 0
    if not gaps_only or b < int(CONFIG.get("min_backlog", 8192)):
        lines.append("-b " + str(CONFIG.get("min_backlog", 8192)))
    if not gaps_only or rs.control_value("f") in (None, "0"):
        lines.append("-f 1")
    if not gaps_only or rs.control_value("backlog_wait_time") == "0":
        lines.append("--backlog_wait_time 60000")
    seen: Set[str] = set()
    for c in rep.get("coverage", []):
        if gaps_only and c["status"] == "ok":
            continue
        meta = CHECKS.get(c["id"], ("?",))
        block = [s for s in c["suggest"] if s not in seen]
        if not block:
            continue
        lines.append("")
        lines.append("## ---- " + c["id"] + ": " + meta[0] + " ----")
        for s in block:
            seen.add(s)
            lines.append(s)
    extra = [s for f in rep["findings"] if f["category"] == "arch" for s in f.get("suggest", [])]
    if extra:
        lines.append("")
        lines.append("## ---- missing 32-bit counterparts ----")
        for s in extra:
            if s not in seen:
                seen.add(s)
                lines.append(s)
    lines.append("")
    lines.append("## ---- finalize (must be the very last rule loaded) ----")
    if not gaps_only or rs.control_value("loginuid-immutable") is None:
        lines.append("--loginuid-immutable")
    lines.append("-e 2")
    return "\n".join(lines) + "\n"
