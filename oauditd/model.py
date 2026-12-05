"""Audit-rule model: tolerant auditctl-line parser and the effective RuleSet."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .confspec import _int
from .syscalls import ARCH_ALIASES, VALID_ACTIONS, VALID_LISTS
from .util import mode_str, safe_read, safe_stat, under_root

_FIELD_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(!=|>=|<=|&=|=|>|<|&)\s*(.*)$")


class Rule:
    """One parsed auditctl line. kind ∈ watch|syscall|control|delete|unwatch|other|error."""

    __slots__ = ("source", "line", "raw", "kind", "list", "action", "syscalls", "fields",
                 "path", "perms", "keys", "controls", "errors", "notes", "order",
                 "comparisons", "removal")

    def __init__(self, source: str, line: int, raw: str) -> None:
        self.source = source
        self.line = line
        self.raw = raw.strip()
        self.kind = "other"
        self.list = ""
        self.action = ""
        self.syscalls: List[str] = []
        self.fields: List[Tuple[str, str, str]] = []
        self.comparisons: List[str] = []
        self.path = ""
        self.perms = ""
        self.keys: List[str] = []
        self.controls: Dict[str, str] = {}
        self.errors: List[str] = []
        self.notes: List[str] = []
        self.order = 0
        self.removal = False

    # ── convenience accessors ──
    def field(self, name: str) -> List[Tuple[str, str]]:
        return [(op, v) for n, op, v in self.fields if n == name]

    def field_val(self, name: str) -> Optional[str]:
        f = self.field(name)
        return f[0][1] if f else None

    def fields_excl_arch(self) -> List[Tuple[str, str, str]]:
        return [f for f in self.fields if f[0] != "arch"]

    @property
    def arch(self) -> str:
        v = self.field_val("arch")
        if v is None:
            return ""
        return ARCH_ALIASES.get(v.lower(), v.lower())

    @property
    def key(self) -> str:
        return ",".join(self.keys)

    def watched_path(self) -> str:
        """Path monitored by -w or by -F path=/-F dir= in a syscall rule."""
        if self.kind == "watch":
            return self.path
        return self.field_val("path") or self.field_val("dir") or ""

    def watch_perms(self) -> str:
        if self.kind == "watch":
            return self.perms or "rwxa"
        return self.field_val("perm") or ""

    def signature(self) -> str:
        """Normalized identity of the rule, ignoring key and option ordering."""
        if self.kind == "watch":
            return "w|" + self.path.rstrip("/") + "|" + "".join(sorted(self.perms or "rwxa"))
        if self.kind == "syscall":
            f = sorted(n + op + v for n, op, v in self.fields)
            return "|".join(["a", self.list, self.action, ",".join(sorted(set(self.syscalls))),
                             ";".join(f), ";".join(sorted(self.comparisons))])
        if self.kind == "control":
            return "c|" + ";".join(k + "=" + v for k, v in sorted(self.controls.items()))
        return self.kind + "|" + self.raw

    def short(self, width: int = 110) -> str:
        r = re.sub(r"\s+", " ", self.raw)
        return r if len(r) <= width else r[:width - 1] + "…"

    def to_dict(self) -> Dict[str, Any]:
        return {"source": self.source, "line": self.line, "raw": self.raw, "kind": self.kind,
                "list": self.list, "action": self.action, "arch": self.arch,
                "syscalls": self.syscalls, "fields": [list(f) for f in self.fields],
                "path": self.watched_path(), "perms": self.watch_perms(), "keys": self.keys,
                "controls": self.controls, "errors": self.errors}


def _split_args(text: str) -> Tuple[List[str], str]:
    import shlex
    try:
        return shlex.split(text, comments=False, posix=True), ""
    except ValueError as e:
        return text.split(), "quoting error: " + str(e)


def _parse_list_action(val: str, rule: Rule) -> None:
    parts = [p.strip().lower() for p in val.split(",") if p.strip()]
    if len(parts) != 2:
        rule.errors.append("-a expects list,action — got '" + val + "'")
        return
    a, b = parts
    if a in VALID_ACTIONS and b in VALID_LISTS:
        rule.action, rule.list = a, b
        rule.notes.append("action,list order reversed (accepted)")
    elif a in VALID_LISTS and b in VALID_ACTIONS:
        rule.list, rule.action = a, b
    else:
        rule.errors.append("unknown list/action '" + val + "'")
        rule.list, rule.action = a, b


def parse_rule_line(raw: str, source: str = "", line: int = 0) -> Optional[Rule]:
    """Parse a single auditctl line. Returns None for blanks/comments. Never raises."""
    text = raw.strip()
    if not text or text.startswith("#"):
        return None
    if " #" in text:
        text = text.split(" #", 1)[0].rstrip()
    rule = Rule(source, line, text)
    try:
        toks, qerr = _split_args(text)
        if qerr:
            rule.errors.append(qerr)
        i = 0
        while i < len(toks):
            t = toks[i]
            nxt = toks[i + 1] if i + 1 < len(toks) else None

            def need() -> Optional[str]:
                if nxt is None or (nxt.startswith("-") and len(nxt) <= 3 and not nxt.lstrip("-").isdigit()):
                    rule.errors.append("option " + t + " is missing its argument")
                    return None
                return nxt

            if t in ("-w", "-W"):
                v = need()
                if v is not None:
                    rule.kind = "watch" if t == "-w" else "unwatch"
                    rule.path = v
                    rule.removal = t == "-W"
                    i += 1
            elif t == "-p":
                v = need()
                if v is not None:
                    rule.perms = v
                    if not re.fullmatch(r"[rwxa]+", v):
                        rule.errors.append("invalid -p permissions '" + v + "' (allowed r w x a)")
                    i += 1
            elif t in ("-k", "--key"):
                v = need()
                if v is not None:
                    rule.keys.append(v)
                    i += 1
            elif t in ("-a", "-A", "-d"):
                v = need()
                if v is not None:
                    _parse_list_action(v, rule)
                    rule.kind = "syscall" if t != "-d" else "delete"
                    if t == "-d":
                        rule.removal = True
                    i += 1
            elif t == "-S":
                v = need()
                if v is not None:
                    rule.syscalls.extend(s.strip() for s in v.split(",") if s.strip())
                    i += 1
            elif t == "-F":
                v = need()
                if v is not None:
                    m = _FIELD_RE.match(v)
                    if not m:
                        rule.errors.append("malformed field '" + v + "'")
                    else:
                        name = m.group(1).lower()
                        if name == "key":
                            rule.keys.append(m.group(3))
                        else:
                            rule.fields.append((name, m.group(2), m.group(3)))
                    i += 1
            elif t == "-C":
                v = need()
                if v is not None:
                    rule.comparisons.append(v)
                    i += 1
            elif t in ("-e", "-f", "-b", "-r", "--backlog_wait_time"):
                v = need()
                if v is not None:
                    rule.kind = "control"
                    rule.controls[t.lstrip("-")] = v
                    if _int(v) is None:
                        rule.errors.append(t + " expects an integer, got '" + v + "'")
                    i += 1
            elif t == "-D":
                rule.kind = "control"
                rule.controls["D"] = "1"
            elif t in ("-i", "-c"):
                rule.kind = "control"
                rule.controls[t.lstrip("-")] = "1"
            elif t in ("--loginuid-immutable", "--reset-lost", "--reset_backlog_wait_time_actual"):
                rule.kind = "control"
                rule.controls[t.lstrip("-")] = "1"
            elif t in ("-l", "-s", "-v", "-h", "-m", "-t", "--signal"):
                rule.kind = "control"
                rule.controls[t.lstrip("-")] = "1"
                rule.notes.append("runtime-only command " + t + " in rules file")
            else:
                rule.errors.append("unexpected token '" + t + "'")
            i += 1
    except Exception as e:  # defensive: tolerate absolutely anything
        rule.errors.append("parser exception: " + type(e).__name__ + ": " + str(e))

    # ── semantic validation ──
    if rule.kind == "watch":
        if not rule.path.startswith("/"):
            rule.errors.append("watch path must be absolute")
        if rule.syscalls:
            rule.errors.append("-S not allowed with -w")
    if rule.kind == "syscall":
        if rule.list not in VALID_LISTS and rule.list:
            rule.errors.append("unknown filter list '" + rule.list + "'")
        if rule.list in ("exit", "entry") and not rule.syscalls and not rule.field("path") \
                and not rule.field("dir") and not rule.field("perm"):
            rule.notes.append("no -S and no path: applies to ALL syscalls")
        if rule.list in ("exclude", "user", "task") and rule.syscalls:
            rule.errors.append("-S is only valid on exit/entry lists")
        if rule.perms:
            rule.errors.append("-p is only valid with -w (use -F perm=)")
    if rule.kind == "other" and not rule.errors:
        rule.errors.append("line does not contain a recognised rule")
    return rule


def parse_rules_text(text: str, source: str = "rules") -> List[Rule]:
    """Parse a full rules file, honouring backslash line continuation."""
    out: List[Rule] = []
    if text is None:
        return out
    buf, start = "", 0
    for no, raw in enumerate(text.splitlines(), 1):
        if raw.rstrip().endswith("\\"):
            if not buf:
                start = no
            buf += raw.rstrip()[:-1] + " "
            continue
        if buf:
            raw, no_eff = buf + raw, start
            buf = ""
        else:
            no_eff = no
        r = parse_rule_line(raw, source, no_eff)
        if r is not None:
            out.append(r)
    if buf:
        r = parse_rule_line(buf, source, start)
        if r is not None:
            r.errors.append("dangling line continuation at EOF")
            out.append(r)
    for i, r in enumerate(out):
        r.order = i
    return out


def _natural_key(name: str) -> List[Any]:
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", name)]


class RuleSet:
    """The effective ruleset assembled the way augenrules would."""

    def __init__(self) -> None:
        self.rules: List[Rule] = []
        self.files: List[Dict[str, Any]] = []
        self.origin = ""
        self.alt_rules: List[Rule] = []
        self.alt_origin = ""
        self.ignored_files: List[str] = []
        self.read_errors: List[Tuple[str, str]] = []

    @property
    def syscall_rules(self) -> List[Rule]:
        return [r for r in self.rules if r.kind == "syscall" and not r.errors]

    @property
    def watch_rules(self) -> List[Rule]:
        return [r for r in self.rules if r.kind == "watch" and not r.errors]

    @property
    def controls(self) -> List[Rule]:
        return [r for r in self.rules if r.kind == "control"]

    def control_value(self, opt: str) -> Optional[str]:
        val = None
        for r in self.controls:
            if opt in r.controls:
                val = r.controls[opt]
        return val

    def keys(self) -> Dict[str, int]:
        cnt: Dict[str, int] = {}
        for r in self.rules:
            for k in r.keys:
                cnt[k] = cnt.get(k, 0) + 1
        return cnt


def load_rules_dir(d: Path, rs: RuleSet) -> None:
    try:
        entries = sorted(os.listdir(d), key=_natural_key)
    except OSError as e:
        rs.read_errors.append((str(d), str(e)))
        return
    for name in entries:
        p = d / name
        if p.is_dir():
            continue
        if not name.endswith(".rules"):
            rs.ignored_files.append(str(p))
            continue
        text, e = safe_read(p)
        if text is None:
            rs.read_errors.append((str(p), e))
            continue
        st = safe_stat(p)
        rs.files.append({"path": str(p), "lines": len(text.splitlines()),
                         "mode": mode_str(st.st_mode) if st else "?",
                         "uid": st.st_uid if st else -1})
        rs.rules.extend(parse_rules_text(text, str(p)))


def load_ruleset(root: str = "/", rules: Optional[str] = None,
                 rules_file: Optional[str] = None) -> RuleSet:
    """Assemble the effective ruleset.

    Priority: explicit --rules (file or dir) › <root>/etc/audit/rules.d › audit.rules.
    When rules.d is primary, audit.rules is loaded as the "alt" set for drift checks.
    """
    rs = RuleSet()
    rd = under_root(root, CONFIG.get("rules_dir", "/etc/audit/rules.d"))
    rf = Path(rules_file).expanduser() if rules_file else under_root(root, CONFIG.get("rules_file", "/etc/audit/audit.rules"))
    if rules:
        p = Path(rules).expanduser()
        if p.is_dir():
            load_rules_dir(p, rs)
            rs.origin = str(p)
        else:
            text, e = safe_read(p)
            if text is None:
                rs.read_errors.append((str(p), e))
            else:
                st = safe_stat(p)
                rs.files.append({"path": str(p), "lines": len(text.splitlines()),
                                 "mode": mode_str(st.st_mode) if st else "?",
                                 "uid": st.st_uid if st else -1})
                rs.rules = parse_rules_text(text, str(p))
            rs.origin = str(p)
    elif rd.is_dir() and any(n.endswith(".rules") for n in _listdir(rd)):
        load_rules_dir(rd, rs)
        rs.origin = str(rd)
        text, _e = safe_read(rf)
        if text is not None:
            rs.alt_rules = parse_rules_text(text, str(rf))
            rs.alt_origin = str(rf)
    else:
        text, e = safe_read(rf)
        if text is None:
            rs.read_errors.append((str(rf), e))
        else:
            st = safe_stat(rf)
            rs.files.append({"path": str(rf), "lines": len(text.splitlines()),
                             "mode": mode_str(st.st_mode) if st else "?",
                             "uid": st.st_uid if st else -1})
            rs.rules = parse_rules_text(text, str(rf))
        rs.origin = str(rf)
    for i, r in enumerate(rs.rules):
        r.order = i
    return rs


def _listdir(d: Path) -> List[str]:
    try:
        return os.listdir(d)
    except OSError:
        return []
