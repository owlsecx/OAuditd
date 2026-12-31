"""Severity model, categories and the full check catalogue (CIS/NIST/CWE)."""

from __future__ import annotations

from typing import Dict, List, Tuple

from .ui import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 20, "high": 9, "medium": 4, "low": 1, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

# pass=0 … critical=5
_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}

CATEGORIES: Dict[str, str] = {
    "conf":      "auditd.conf — storage & failure modes",
    "perm":      "File & directory permissions",
    "control":   "Kernel audit control (-e/-f/-b/-r)",
    "coverage":  "CIS / STIG coverage",
    "arch":      "Syscall architecture coverage",
    "quality":   "Rule quality (keys, filters, noise)",
    "conflict":  "Duplicates, conflicts & ordering",
    "parse":     "Parser / syntax",
    "drift":     "rules.d ↔ audit.rules drift",
}


def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))


# Check catalogue: id → (title, category, default severity, CIS, NIST, CWE)
CHECKS: Dict[str, Tuple[str, str, str, str, str, str]] = {
    # ── auditd.conf ──
    "CONF-001": ("auditd.conf missing or unreadable", "conf", "high", "6.3.2", "AU-12", "CWE-778"),
    "CONF-002": ("Unknown / misspelled directive", "conf", "low", "-", "CM-6", "CWE-1188"),
    "CONF-003": ("Duplicate directive (last one wins)", "conf", "low", "-", "CM-6", "CWE-1188"),
    "CONF-004": ("Invalid directive value", "conf", "medium", "-", "CM-6", "CWE-20"),
    "CONF-010": ("write_logs disabled", "conf", "critical", "6.3.2", "AU-9", "CWE-778"),
    "CONF-011": ("Unsafe flush mode", "conf", "medium", "-", "AU-9", "CWE-778"),
    "CONF-012": ("freq inconsistent with flush", "conf", "low", "-", "AU-9", "CWE-778"),
    "CONF-013": ("log_format not ENRICHED", "conf", "info", "-", "AU-3", "CWE-223"),
    "CONF-014": ("log_group grants read to non-root group", "conf", "low", "6.3.4.x", "AU-9", "CWE-732"),
    "CONF-020": ("max_log_file too small", "conf", "low", "6.3.2.1", "AU-4", "CWE-400"),
    "CONF-021": ("max_log_file_action discards evidence", "conf", "high", "6.3.2.2", "AU-4/AU-11", "CWE-779"),
    "CONF-022": ("num_logs too low for ROTATE", "conf", "medium", "6.3.2.2", "AU-11", "CWE-779"),
    "CONF-030": ("space_left not configured", "conf", "medium", "6.3.2.4", "AU-5(1)", "CWE-400"),
    "CONF-031": ("space_left_action too weak", "conf", "medium", "6.3.2.4", "AU-5(1)", "CWE-778"),
    "CONF-032": ("admin_space_left inconsistent", "conf", "medium", "6.3.2.4", "AU-5(1)", "CWE-400"),
    "CONF-033": ("admin_space_left_action too weak", "conf", "high", "6.3.2.4", "AU-5", "CWE-778"),
    "CONF-034": ("disk_full_action ignores audit failure", "conf", "high", "6.3.2.3", "AU-5", "CWE-778"),
    "CONF-035": ("disk_error_action ignores audit failure", "conf", "high", "6.3.2.3", "AU-5", "CWE-778"),
    "CONF-036": ("Mail action without action_mail_acct", "conf", "low", "6.3.2.4", "AU-5(2)", "CWE-778"),
    "CONF-040": ("Remote log listener exposed", "conf", "medium", "-", "AU-9(2)/SC-8", "CWE-319"),
    "CONF-041": ("Dispatcher overflow drops events", "conf", "medium", "-", "AU-5", "CWE-778"),
    "CONF-042": ("local_events disabled", "conf", "high", "-", "AU-12", "CWE-778"),
    "CONF-043": ("Dispatcher q_depth small", "conf", "low", "-", "AU-5", "CWE-400"),
    "CONF-044": ("Node name not recorded", "conf", "info", "-", "AU-3", "CWE-223"),
    # ── permissions ──
    "PERM-001": ("Audit log file permissions too open", "perm", "high", "6.3.4.1", "AU-9", "CWE-732"),
    "PERM-002": ("Audit log directory permissions too open", "perm", "medium", "6.3.4.4", "AU-9", "CWE-732"),
    "PERM-003": ("Audit config file permissions too open", "perm", "medium", "6.3.4.5", "AU-9", "CWE-732"),
    "PERM-004": ("Audit config not owned by root", "perm", "high", "6.3.4.6", "AU-9", "CWE-732"),
    "PERM-005": ("Audit tools permissions too open", "perm", "medium", "6.3.4.8", "AU-9(3)", "CWE-732"),
    # ── control ──
    "CTRL-001": ("No audit rules loaded/configured", "control", "critical", "6.3.3", "AU-12", "CWE-778"),
    "CTRL-002": ("Rules not made immutable (-e 2)", "control", "high", "6.3.3.20", "AU-9", "CWE-284"),
    "CTRL-003": ("-e 2 is not the final rule", "control", "medium", "6.3.3.20", "AU-9", "CWE-284"),
    "CTRL-004": ("Auditing disabled (-e 0)", "control", "critical", "6.3.1.x", "AU-12", "CWE-778"),
    "CTRL-005": ("Failure mode silent (-f 0)", "control", "medium", "-", "AU-5", "CWE-778"),
    "CTRL-006": ("Backlog limit too small (-b)", "control", "medium", "6.3.1.4", "AU-4", "CWE-400"),
    "CTRL-007": ("Rate limit drops events (-r)", "control", "medium", "-", "AU-5", "CWE-778"),
    "CTRL-008": ("backlog_wait_time zero", "control", "low", "-", "AU-5", "CWE-778"),
    "CTRL-009": ("No -D (delete-all) at start of ruleset", "control", "low", "-", "CM-6", "CWE-1188"),
    "CTRL-010": ("loginuid not immutable", "control", "medium", "6.3.3.x", "AU-9", "CWE-284"),
    "CTRL-011": ("-i / -c ignore-errors set", "control", "low", "-", "CM-6", "CWE-754"),
    # ── coverage ──
    "COV-TIME":   ("Time-change events", "coverage", "medium", "6.3.3.4", "AU-8", "CWE-778"),
    "COV-IDENT":  ("Identity files (passwd/shadow/group…)", "coverage", "high", "6.3.3.8", "AU-2/AC-2(4)", "CWE-778"),
    "COV-NETENV": ("Network environment", "coverage", "medium", "6.3.3.5", "AU-2/CM-6", "CWE-778"),
    "COV-MAC":    ("MAC policy (SELinux/AppArmor)", "coverage", "medium", "6.3.3.14", "AU-2/AC-3", "CWE-778"),
    "COV-LOGIN":  ("Login / logout events", "coverage", "medium", "6.3.3.12", "AU-2/AC-7", "CWE-778"),
    "COV-SESS":   ("Session initiation", "coverage", "medium", "6.3.3.11", "AU-14", "CWE-778"),
    "COV-PERM":   ("DAC permission modification", "coverage", "medium", "6.3.3.9", "AU-2/AC-3", "CWE-778"),
    "COV-ACCESS": ("Unsuccessful file access attempts", "coverage", "medium", "6.3.3.7", "AU-2/AC-6(9)", "CWE-778"),
    "COV-PRIV":   ("Privileged command execution", "coverage", "high", "6.3.3.6", "AU-2/AC-6(9)", "CWE-778"),
    "COV-MOUNT":  ("Filesystem mounts", "coverage", "medium", "6.3.3.10", "AU-2", "CWE-778"),
    "COV-DELETE": ("File deletion / rename by users", "coverage", "medium", "6.3.3.13", "AU-2", "CWE-778"),
    "COV-SCOPE":  ("sudoers scope changes", "coverage", "high", "6.3.3.1", "AU-2/AC-6", "CWE-778"),
    "COV-ACTION": ("Actions as another user (user_emulation)", "coverage", "medium", "6.3.3.2", "AU-2/AC-6(9)", "CWE-778"),
    "COV-SUDOLOG": ("sudo log file modification", "coverage", "low", "6.3.3.3", "AU-9", "CWE-778"),
    "COV-MODULE": ("Kernel module load/unload", "coverage", "high", "6.3.3.19", "AU-2/CM-7", "CWE-778"),
    "COV-AUDITCFG": ("Audit configuration tampering", "coverage", "medium", "-", "AU-9", "CWE-778"),
    "COV-AUDITLOG": ("Audit log access", "coverage", "low", "-", "AU-9", "CWE-778"),
    "COV-CMDS":   ("Sensitive admin commands (chcon/setfacl/usermod…)", "coverage", "medium", "6.3.3.15-18", "AU-2/AC-2(4)", "CWE-778"),
    "COV-CRON":   ("Scheduled task (cron) changes", "coverage", "low", "-", "AU-2/CM-6", "CWE-778"),
    "COV-SSHD":   ("sshd configuration changes", "coverage", "low", "-", "AU-2/CM-6", "CWE-778"),
    "COV-PAM":    ("PAM / nsswitch configuration", "coverage", "medium", "6.3.3.8", "AU-2/IA-2", "CWE-778"),
    "COV-HANDLE": ("open_by_handle_at abuse", "coverage", "low", "-", "AU-2", "CWE-778"),
    # ── arch ──
    "ARCH-001": ("Syscall rule without -F arch=", "arch", "medium", "6.3.3.x", "AU-12", "CWE-778"),
    "ARCH-002": ("b64 rule without b32 counterpart", "arch", "medium", "6.3.3.x", "AU-12", "CWE-778"),
    "ARCH-003": ("Unknown syscall for architecture", "arch", "medium", "-", "CM-6", "CWE-20"),
    # ── quality ──
    "QUAL-001": ("Rule without key (-k)", "quality", "low", "6.3.3.x", "AU-3", "CWE-223"),
    "QUAL-002": ("Watch without -p permissions (rwxa noise)", "quality", "low", "-", "AU-12", "CWE-400"),
    "QUAL-003": ("Overly broad rule / noisy watch", "quality", "medium", "-", "AU-4", "CWE-400"),
    "QUAL-004": ("Deprecated 'entry' list", "quality", "medium", "-", "CM-6", "CWE-477"),
    "QUAL-005": ("Very large ruleset (performance)", "quality", "info", "-", "AU-12", "CWE-400"),
    "QUAL-006": ("Watched path not found under root", "quality", "info", "-", "AU-12", "CWE-778"),
    "QUAL-007": ("Syscall rule without auid filter", "quality", "info", "-", "AU-3", "CWE-223"),
    "QUAL-008": ("Exclude list hides critical record types", "quality", "high", "-", "AU-2", "CWE-778"),
    "QUAL-009": ("Legacy auid!=4294967295 instead of unset", "quality", "info", "-", "CM-6", "CWE-1188"),
    # ── conflict ──
    "CONF-DUP": ("Duplicate rule", "conflict", "low", "-", "CM-6", "CWE-1041"),
    "CONF-NEV": ("Blanket never rule suppresses auditing", "conflict", "critical", "-", "AU-2", "CWE-778"),
    "CONF-SHD": ("never rule shadows later always rule", "conflict", "high", "-", "AU-2", "CWE-778"),
    "CONF-WPM": ("Same path watched with different perms", "conflict", "low", "-", "CM-6", "CWE-1041"),
    "CONF-AFT": ("Rules after -e 2 (rejected at load)", "conflict", "medium", "-", "CM-6", "CWE-754"),
    "CONF-KEY": ("One key reused for unrelated rules", "conflict", "info", "-", "AU-3", "CWE-223"),
    # ── parse / drift ──
    "PARSE-001": ("Malformed rule line", "parse", "medium", "-", "CM-6", "CWE-20"),
    "PARSE-002": ("Unreadable rules file", "parse", "medium", "-", "CM-6", "CWE-20"),
    "PARSE-003": ("Rules file not matching *.rules (ignored by augenrules)", "parse", "low", "-", "CM-6", "CWE-1188"),
    "DRIFT-001": ("rules.d and audit.rules differ", "drift", "medium", "-", "CM-3", "CWE-1188"),
}
