"""Checks over duplicate / shadowing / conflicting rules and key reuse."""

from __future__ import annotations

from typing import Any, Dict, List, Set

from ..findings import finding
from ..model import Rule, RuleSet


def check_conflicts(rs: RuleSet) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen: Dict[str, Rule] = {}
    for r in rs.rules:
        if r.kind not in ("watch", "syscall") or r.errors or r.removal:
            continue
        sig = r.signature()
        if sig in seen:
            o = seen[sig]
            out.append(finding("CONF-DUP", detail="Same rule already defined at "
                               + o.source.split("/")[-1] + ":" + str(o.line)
                               + ". auditctl reports 'Rule exists' and stops loading unless -c is set.",
                               fix="Delete one copy.", evidence=r.short(90), source=r.source, line=r.line))
        else:
            seen[sig] = r
    watches: Dict[str, List[Rule]] = {}
    for r in rs.watch_rules:
        watches.setdefault(r.path.rstrip("/"), []).append(r)
    for p, lst in watches.items():
        ps = {"".join(sorted(x.perms or "rwxa")) for x in lst}
        if len(ps) > 1:
            out.append(finding("CONF-WPM", detail=p + " watched with perms " + " / ".join(sorted(ps))
                               + "; kernel merges them but intent is unclear.",
                               fix="Keep one watch with the union of permissions.",
                               evidence="; ".join(x.short(50) for x in lst[:3]),
                               source=lst[-1].source, line=lst[-1].line))
    nevers = [r for r in rs.syscall_rules if r.action == "never" and r.list in ("exit", "entry")]
    for nv in nevers:
        sc = set(nv.syscalls)
        if not nv.fields_excl_arch() and (not sc or "all" in sc):
            out.append(finding("CONF-NEV", detail="A never rule with no filters on the exit list matches "
                               "every syscall; because the first matching rule wins, every later "
                               "always rule for that arch is dead.",
                               fix="Delete the rule or add precise filters (e.g. -F exe=/usr/bin/noisy).",
                               evidence=nv.short(90), source=nv.source, line=nv.line))
            continue
        for al in rs.syscall_rules:
            if al.action != "always" or al.order <= nv.order or al.list != nv.list:
                continue
            if (nv.arch or "b64") != (al.arch or "b64"):
                continue
            if not (sc & set(al.syscalls) or "all" in sc):
                continue
            nf = {f for f in nv.fields_excl_arch()}
            af = {f for f in al.fields_excl_arch()}
            if nf <= af or not nf:
                out.append(finding("CONF-SHD", detail="never rule at " + nv.source.split("/")[-1] + ":"
                                   + str(nv.line) + " matches first for "
                                   + ",".join(sorted(sc & set(al.syscalls) or sc)) + " — this always "
                                   "rule can never fire for the overlapping events.",
                                   fix="Narrow the never rule or move it after the always rule "
                                       "(only if exclusion is intended to be partial).",
                                   evidence=al.short(90), source=al.source, line=al.line))
    keymap: Dict[str, Set[str]] = {}
    for r in rs.rules:
        if r.kind not in ("watch", "syscall"):
            continue
        for k in r.keys:
            fam = (r.watched_path().split("/")[1] if r.watched_path().count("/") else "") or \
                  (",".join(sorted(r.syscalls))[:12])
            keymap.setdefault(k, set()).add(fam)
    for k, fams in keymap.items():
        if len(fams) > 6 and k.lower() in ("audit", "rule", "key", "x", "test", "default", "all"):
            out.append(finding("CONF-KEY", detail="Key '" + k + "' used for " + str(len(fams))
                               + " unrelated rule families; key-based alerting becomes meaningless.",
                               fix="Use specific keys (identity, perm_mod, time-change …)", evidence=k))
    return out
