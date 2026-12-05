"""Coverage engine: match the ruleset against CIS/STIG expectations."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .constants import CHECKS
from .findings import finding, passed
from .model import Rule, RuleSet
from .requirements import _AUID, REQUIREMENTS
from .syscalls import SYSCALLS_B32, SYSCALLS_B64

_ERRNO = {"EPERM": 1, "EACCES": 13}


def _path_covers(watched: str, target: str) -> bool:
    w = watched.rstrip("/") or "/"
    t = target.rstrip("/") or "/"
    return t == w or t.startswith(w + "/")


def match_watch(rs: RuleSet, path: str, perms: str) -> Tuple[str, List[Rule]]:
    """'ok' | 'weak' (watched but missing perms) | 'missing'."""
    hits: List[Rule] = []
    weak: List[Rule] = []
    for r in rs.rules:
        if r.errors or r.kind not in ("watch", "syscall"):
            continue
        if r.kind == "syscall" and (r.action != "always" or r.list != "exit"):
            continue
        wp = r.watched_path()
        if not wp or not _path_covers(wp, path):
            continue
        if r.kind == "syscall" and r.field("path") and wp.rstrip("/") != path.rstrip("/"):
            continue  # -F path= is exact, -F dir= is recursive
        have = r.watch_perms() or ("rwxa" if r.kind == "watch" else "")
        if all(p in have for p in perms):
            hits.append(r)
        else:
            weak.append(r)
    if hits:
        return "ok", hits
    if weak:
        return "weak", weak
    return "missing", []


def _rule_has_exit(r: Rule, want: Optional[str]) -> bool:
    ex = [v for op, v in r.field("exit") if op == "="]
    if want is None:
        return not ex and not r.field("success")
    if not ex:
        return not r.field("success")  # unfiltered rule also captures failures
    norm = {v.upper().lstrip("-") for v in ex}
    return want.upper().lstrip("-") in norm or str(_ERRNO.get(want.upper().lstrip("-"), "x")) in norm


def syscall_coverage(rs: RuleSet, names: List[str], arch: str,
                     exit_val: Optional[str] = None) -> Tuple[Set[str], List[Rule]]:
    """Return (missing syscalls, matching rules) for one arch."""
    valid = SYSCALLS_B64 if arch == "b64" else SYSCALLS_B32
    need = {n for n in names if n in valid}
    hits: List[Rule] = []
    covered: Set[str] = set()
    for r in rs.syscall_rules:
        if r.action != "always" or r.list not in ("exit", "entry"):
            continue
        ra = r.arch or "b64"   # arch-less rules bind to the native (64-bit) table
        if ra != arch:
            continue
        if r.field("path") or r.field("dir") or r.field("perm"):
            continue
        if not _rule_has_exit(r, exit_val):
            continue
        s = set(r.syscalls)
        if "all" in s:
            covered |= need
            hits.append(r)
            continue
        inter = need & s
        if inter:
            covered |= inter
            hits.append(r)
    return need - covered, hits


def match_exec(rs: RuleSet, path: str) -> List[Rule]:
    out = []
    for r in rs.rules:
        if r.errors:
            continue
        if r.kind == "watch" and r.path.rstrip("/") == path and "x" in (r.perms or "rwxa"):
            out.append(r)
        elif r.kind == "syscall" and r.action == "always" and r.field_val("path") == path \
                and "x" in (r.field_val("perm") or ""):
            out.append(r)
    return out


def match_cmp(rs: RuleSet, names: List[str]) -> Dict[str, List[Rule]]:
    res: Dict[str, List[Rule]] = {"b64": [], "b32": []}
    for r in rs.syscall_rules:
        if r.action != "always" or not set(names) & set(r.syscalls):
            continue
        cmp_ok = any(re.sub(r"\s", "", c) in ("uid!=euid", "euid!=uid") for c in r.comparisons)
        if cmp_ok or (r.field_val("euid") == "0" and r.comparisons):
            res.setdefault(r.arch or "b64", []).append(r)
    return res


def evaluate_requirement(req: Dict[str, Any], rs: RuleSet, ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate one coverage requirement → status ok|partial|missing with gaps & suggestions."""
    gaps: List[str] = []
    evidence: List[str] = []
    suggest: List[str] = []
    total = 0
    good = 0
    for item in req["items"]:
        kind = item[0]
        if kind == "sys":
            names, opts = item[1], item[2]
            for arch in ("b64", "b32"):
                if arch == "b32" and not ctx.get("want_b32", True):
                    continue
                total += 1
                nm = list(names) + (list(opts.get("b32_extra", [])) if arch == "b32" else [])
                miss, hits = syscall_coverage(rs, nm, arch, opts.get("exit"))
                tag = (" exit=" + opts["exit"]) if opts.get("exit") else ""
                if miss:
                    gaps.append(arch + " syscalls not audited" + tag + ": " + ",".join(sorted(miss)))
                else:
                    good += 1
                for h in hits[:2]:
                    evidence.append(h.source.split("/")[-1] + ":" + str(h.line))
        elif kind == "watch":
            total += 1
            st, hits = match_watch(rs, item[1], item[2])
            if st == "ok":
                good += 1
                evidence.append(item[1])
            elif st == "weak":
                gaps.append(item[1] + " watched without '" + item[2] + "' permission(s)")
            else:
                gaps.append(item[1] + " not watched")
        elif kind == "any":
            total += 1
            st_all = [match_watch(rs, p, item[2])[0] for p in item[1]]
            if "ok" in st_all:
                good += 1
                evidence.append(item[1][st_all.index("ok")])
            else:
                gaps.append("none of " + ", ".join(item[1]) + " audited")
        elif kind == "exec":
            total += 1
            if match_exec(rs, item[1]):
                good += 1
                evidence.append(item[1])
            else:
                gaps.append("execution of " + item[1] + " not audited")
        elif kind == "cmp":
            res = match_cmp(rs, item[2])
            for arch in ("b64", "b32"):
                if arch == "b32" and not ctx.get("want_b32", True):
                    continue
                total += 1
                if res.get(arch):
                    good += 1
                    evidence.append(arch + " " + item[1])
                else:
                    gaps.append(arch + " execve with " + item[1] + " comparison not audited")
        elif kind == "priv":
            bins = list(ctx.get("setuid") or [])
            src = "setuid scan of " + str(ctx.get("root", "/"))
            if not bins:
                # fall back: any perm=x rule keyed 'privileged' counts
                total += 1
                pr = [r for r in rs.rules if r.kind == "syscall" and "x" in (r.field_val("perm") or "")]
                if pr:
                    good += 1
                    evidence.append(str(len(pr)) + " perm=x rule(s)")
                else:
                    gaps.append("no privileged-command (perm=x) rules at all")
                    suggest.append("# generate with: find / -xdev -perm /6000 -type f | "
                                   "awk '{print \"-a always,exit -F path=\" $1 \" -F perm=x "
                                   + _AUID + " -k privileged\"}'")
            else:
                for b in bins:
                    total += 1
                    if match_exec(rs, b):
                        good += 1
                    else:
                        gaps.append("setuid/setgid " + b + " not audited (" + src + ")")
                        suggest.append("-a always,exit -F path=" + b + " -F perm=x " + _AUID
                                       + " -k privileged")
                evidence.append(str(good) + "/" + str(len(bins)) + " privileged binaries audited")
        elif kind == "ctrl":
            total += 1
            if rs.control_value(item[1]) is not None:
                good += 1
            else:
                gaps.append("control " + item[1] + " missing")
    if not suggest:
        suggest = list(req.get("suggest", []))
    status = "ok" if good == total else ("missing" if good == 0 else "partial")
    return {"id": req["id"], "status": status, "covered": good, "total": total,
            "gaps": gaps, "evidence": evidence, "suggest": suggest, "why": req.get("why", "")}


def coverage_findings(rs: RuleSet, baseline: str, ctx: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    out: List[Dict[str, Any]] = []
    matrix: List[Dict[str, Any]] = []
    for req in REQUIREMENTS:
        if baseline not in req["baselines"] and baseline != "all":
            continue
        ev = evaluate_requirement(req, rs, ctx)
        matrix.append(ev)
        meta = CHECKS[req["id"]]
        if ev["status"] == "ok":
            out.append(passed(req["id"], meta[0] + " — covered", "; ".join(ev["evidence"][:4])))
            continue
        sev = meta[2]
        if ev["status"] == "partial":
            sev = {"critical": "high", "high": "medium", "medium": "low"}.get(sev, sev)
        title = meta[0] + (" — partially covered" if ev["status"] == "partial" else " — NOT audited")
        out.append(finding(req["id"], sev, title=title,
                           detail=ev["why"] + " " + str(ev["covered"]) + "/" + str(ev["total"])
                           + " expectations met.",
                           fix="Add the suggested rules to /etc/audit/rules.d/50-oauditd.rules "
                               "and run augenrules --load (reboot if -e 2 is active).",
                           evidence="; ".join(ev["gaps"][:6]) + (" …" if len(ev["gaps"]) > 6 else ""),
                           suggest=ev["suggest"]))
    return out, matrix
