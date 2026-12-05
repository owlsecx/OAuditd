"""Checks over rule quality: keys, permissions, noisy watches, exclude lists."""

from __future__ import annotations

from typing import Any, Dict, List

from ..findings import finding, passed
from ..model import RuleSet
from ..util import under_root

_CRITICAL_MSGTYPES = {"SYSCALL", "EXECVE", "PATH", "USER_LOGIN", "USER_AUTH", "USER_CMD",
                      "CONFIG_CHANGE", "DAEMON_START", "ANOM_ABEND", "AVC", "USER_ACCT",
                      "ADD_USER", "DEL_USER", "CRED_ACQ", "LOGIN", "USER_START"}


def check_quality(rs: RuleSet, root: str, root_given: bool) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    real = [r for r in rs.rules if r.kind in ("watch", "syscall") and not r.errors and not r.removal]
    nokey = [r for r in real if not r.keys and not (r.kind == "syscall" and r.action == "never")
             and r.list != "exclude"]
    if nokey:
        for r in nokey[:25]:
            out.append(finding("QUAL-001", detail="Events from this rule cannot be searched with "
                               "ausearch -k / aureport -k and are hard to route in a SIEM.",
                               fix="Append -k <meaningful_key>", evidence=r.short(90),
                               source=r.source, line=r.line))
        if len(nokey) > 25:
            out.append(finding("QUAL-001", title=str(len(nokey) - 25) + " more rules without key"))
    elif real:
        out.append(passed("QUAL-001", "Every rule carries a key"))
    for r in real:
        if r.kind == "watch" and not r.perms:
            out.append(finding("QUAL-002", detail="-w without -p records reads too (rwxa) — high volume "
                               "and backlog pressure.", fix="Add -p wa (or -p x for binaries)",
                               evidence=r.short(90), source=r.source, line=r.line))
        wp = r.watched_path().rstrip("/") or "/"
        perms = r.watch_perms()
        if r.kind == "watch" and wp in ("/", "/usr", "/var", "/home", "/proc", "/sys", "/tmp",
                                        "/dev", "/run") and r.action != "never":
            out.append(finding("QUAL-003", detail="Recursive watch on " + wp + " generates a flood of "
                               "events and can exhaust the backlog.", fix="Watch specific files instead.",
                               evidence=r.short(90), source=r.source, line=r.line))
        elif "r" in perms and wp.startswith(("/var/log", "/tmp", "/proc", "/usr/lib")):
            out.append(finding("QUAL-003", "low", detail="Read auditing on " + wp + " is very noisy.",
                               fix="Use -p wa unless read access is a requirement.",
                               evidence=r.short(90), source=r.source, line=r.line))
        if r.kind == "syscall" and r.action == "always" and "all" in r.syscalls \
                and not r.fields_excl_arch():
            out.append(finding("QUAL-003", "high", detail="-S all without filters audits every syscall "
                               "of every process — severe performance hit and guaranteed record loss.",
                               fix="Restrict with -F auid>=1000, -F exe=, -F path= etc.",
                               evidence=r.short(90), source=r.source, line=r.line))
        if r.kind == "syscall" and r.list == "entry":
            out.append(finding("QUAL-004", detail="The 'entry' filter list was removed in kernel "
                               "2.6.31; auditctl converts or rejects it.", fix="Use -a always,exit",
                               evidence=r.short(90), source=r.source, line=r.line))
        if r.kind == "syscall" and r.action == "always":
            for op, val in r.field("auid"):
                if val in ("4294967295", "-1"):
                    out.append(finding("QUAL-009", detail="Use the symbolic 'unset' (auditctl ≥ 2.6).",
                                       fix="-F auid!=unset", evidence=r.short(90),
                                       source=r.source, line=r.line))
                    break
        if root_given and wp and r.action != "never":
            target = under_root(root, wp)
            if not target.exists() and not wp.startswith(("/var/run", "/run", "/var/log", "/proc")):
                out.append(finding("QUAL-006", detail=wp + " does not exist in the audited tree — "
                                   "watches on missing files are rejected or attach to nothing.",
                                   fix="Remove the rule or verify the path for this distro.",
                                   evidence=r.short(90), source=r.source, line=r.line))
    for r in rs.rules:
        if r.kind == "syscall" and r.list == "exclude" and r.action in ("always", "never") and not r.errors:
            types = {v.upper() for op, v in r.field("msgtype") if op == "="}
            hit = types & _CRITICAL_MSGTYPES
            if hit or (not r.fields and r.action == "always"):
                out.append(finding("QUAL-008", detail="Exclude filter drops " + (",".join(sorted(hit))
                                   if hit else "ALL") + " records before they are logged.",
                                   fix="Remove the exclude rule or narrow it to noisy, non-security "
                                       "types (e.g. CWD, PROCTITLE on very busy hosts).",
                                   evidence=r.short(90), source=r.source, line=r.line))
    n = len(real)
    if n > 1000:
        out.append(finding("QUAL-005", detail=str(n) + " rules are evaluated for every syscall exit; "
                           "consider consolidating with -F dir= and multi-syscall rules."))
    return out
