"""Checks over syscall architecture coverage (b64 vs b32, unknown names)."""

from __future__ import annotations

import re
from typing import Any, Dict, List

from ..findings import finding
from ..model import Rule, RuleSet
from ..syscalls import SYSCALLS_B32, SYSCALLS_B64


def check_arch(rs: RuleSet, want_b32: bool = True) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    sys_rules = [r for r in rs.syscall_rules if r.list in ("exit", "entry") and r.syscalls]
    noarch = [r for r in sys_rules if not r.arch]
    for r in noarch[:40]:
        out.append(finding("ARCH-001", detail="Syscall numbers differ between ABIs; without -F arch= the "
                           "rule binds to the native table only, so 32-bit binaries (int 0x80/compat) "
                           "evade it, and some names resolve to the wrong number.",
                           fix="Duplicate the rule with -F arch=b64 and -F arch=b32.",
                           evidence=r.short(90), source=r.source, line=r.line))
    if want_b32:
        b32sigs = set()
        for r in sys_rules:
            if r.arch == "b32":
                b32sigs.add(_arch_free_sig(r))
        for r in sys_rules:
            if r.arch == "b64" and _arch_free_sig(r) not in b32sigs:
                b64only = [s for s in r.syscalls if s in SYSCALLS_B32 or s == "all"]
                if not b64only:
                    continue
                if any(_covers_sig_loose(r, o) for o in sys_rules if o.arch == "b32"):
                    continue
                out.append(finding("ARCH-002", detail="32-bit compat syscalls bypass this rule — classic "
                                   "evasion is to run a static i386 binary.",
                                   fix="Add the same rule with -F arch=b32.",
                                   evidence=r.short(90), source=r.source, line=r.line,
                                   suggest=[_to_b32(r)]))
    for r in sys_rules:
        table = SYSCALLS_B32 if r.arch == "b32" else SYSCALLS_B64
        bad = [s for s in r.syscalls if s not in table and not s.isdigit()]
        if bad:
            out.append(finding("ARCH-003", detail="auditctl rejects unknown syscall names for arch "
                               + (r.arch or "native") + ": " + ",".join(bad) + ". Without -c the whole "
                               "load stops at this line, leaving later rules unloaded.",
                               fix="Remove these names for this arch (e.g. 'stime' exists only on b32).",
                               evidence=r.short(90), source=r.source, line=r.line))
    return out


def _arch_free_sig(r: Rule) -> str:
    f = sorted(n + op + v for n, op, v in r.fields if n != "arch")
    return "|".join([r.list, r.action, ",".join(sorted(set(r.syscalls))), ";".join(f)])


def _covers_sig_loose(r64: Rule, r32: Rule) -> bool:
    if r32.action != r64.action:
        return False
    need = {s for s in r64.syscalls if s in SYSCALLS_B32}
    return need <= set(r32.syscalls) or "all" in r32.syscalls


def _to_b32(r: Rule) -> str:
    return re.sub(r"arch=(b64|x86_64)", "arch=b32", r.raw)
