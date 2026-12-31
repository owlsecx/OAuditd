"""auditd.conf knowledge base: directive spec, tolerant parser, validators."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

_ACTIONS_ALL = {"IGNORE", "SYSLOG", "ROTATE", "EMAIL", "EXEC", "SUSPEND", "SINGLE", "HALT", "KEEP_LOGS"}

# directive → (type, allowed-values or None, short description)
CONF_SPEC: Dict[str, Tuple[str, Optional[Set[str]], str]] = {
    "local_events":            ("bool", None, "record local kernel events"),
    "log_file":                ("path", None, "audit log path"),
    "write_logs":              ("bool", None, "write events to disk"),
    "log_format":              ("enum", {"RAW", "ENRICHED", "NOLOG"}, "record format"),
    "log_group":               ("str", None, "group owning the log"),
    "priority_boost":          ("int", None, "auditd nice boost"),
    "flush":                   ("enum", {"NONE", "INCREMENTAL", "INCREMENTAL_ASYNC", "DATA", "SYNC"}, "flush mode"),
    "freq":                    ("int", None, "records between explicit flushes"),
    "num_logs":                ("int", None, "rotated log count"),
    "name_format":             ("enum", {"NONE", "HOSTNAME", "FQD", "NUMERIC", "USER"}, "node name in records"),
    "name":                    ("str", None, "user-defined node name"),
    "max_log_file":            ("int", None, "max size MB"),
    "max_log_file_action":     ("enum", {"IGNORE", "SYSLOG", "SUSPEND", "ROTATE", "KEEP_LOGS"}, "when size reached"),
    "verify_email":            ("bool", None, "verify mail domain"),
    "action_mail_acct":        ("str", None, "mail account"),
    "space_left":              ("size", None, "low-space threshold MB or %"),
    "space_left_action":       ("enum", {"IGNORE", "SYSLOG", "ROTATE", "EMAIL", "EXEC", "SUSPEND", "SINGLE", "HALT"}, ""),
    "admin_space_left":        ("size", None, "critical-space threshold MB or %"),
    "admin_space_left_action": ("enum", {"IGNORE", "SYSLOG", "ROTATE", "EMAIL", "EXEC", "SUSPEND", "SINGLE", "HALT"}, ""),
    "disk_full_action":        ("enum", {"IGNORE", "SYSLOG", "ROTATE", "EXEC", "SUSPEND", "SINGLE", "HALT"}, ""),
    "disk_error_action":       ("enum", {"IGNORE", "SYSLOG", "EXEC", "SUSPEND", "SINGLE", "HALT"}, ""),
    "tcp_listen_port":         ("port", None, "remote logging listener"),
    "tcp_listen_queue":        ("int", None, ""),
    "tcp_max_per_addr":        ("int", None, ""),
    "use_libwrap":             ("bool", None, ""),
    "tcp_client_ports":        ("str", None, ""),
    "tcp_client_max_idle":     ("int", None, ""),
    "transport":               ("enum", {"TCP", "KRB5"}, ""),
    "enable_krb5":             ("bool", None, ""),
    "krb5_principal":          ("str", None, ""),
    "krb5_key_file":           ("path", None, ""),
    "distribute_network":      ("bool", None, ""),
    "q_depth":                 ("int", None, "dispatcher queue depth"),
    "overflow_action":         ("enum", {"IGNORE", "SYSLOG", "SUSPEND", "SINGLE", "HALT"}, "dispatcher overflow"),
    "max_restarts":            ("int", None, "plugin restarts"),
    "plugin_dir":              ("path", None, ""),
    "end_of_event_timeout":    ("int", None, ""),
    "dispatcher":              ("path", None, "legacy (<3.0) dispatcher"),
    "disp_qos":                ("enum", {"LOSSY", "LOSSLESS"}, "legacy dispatcher QoS"),
    "report_interval":         ("int", None, ""),
}


def _lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _close_key(k: str, keys: Iterable[str]) -> Optional[str]:
    """Suggest the nearest valid directive for a typo (simple edit distance)."""
    best, bd = None, 99
    for c in keys:
        d = _lev(k, c)
        if d < bd:
            best, bd = c, d
    return best if bd <= 3 else None


def parse_auditd_conf(text: str, source: str = "auditd.conf") -> Dict[str, Any]:
    """Tolerant key = value parser. Never raises."""
    res: Dict[str, Any] = {"source": source, "values": {}, "lines": {}, "dups": [],
                           "unknown": [], "malformed": [], "raw_count": 0}
    if text is None:
        return res
    for no, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        res["raw_count"] += 1
        if "=" not in ln:
            res["malformed"].append((no, raw))
            continue
        k, v = ln.split("=", 1)
        k = k.strip().lower()
        v = v.split("#", 1)[0].strip() if not k.endswith("file") else v.strip()
        if not k or " " in k:
            res["malformed"].append((no, raw))
            continue
        if k in res["values"]:
            res["dups"].append((k, res["lines"][k], no))
        if k not in CONF_SPEC:
            res["unknown"].append((no, k))
        res["values"][k] = v
        res["lines"][k] = no
    return res


def _bool(v: str) -> Optional[bool]:
    s = (v or "").strip().lower()
    if s in ("yes", "true", "1", "on"):
        return True
    if s in ("no", "false", "0", "off"):
        return False
    return None


def _int(v: str) -> Optional[int]:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _size(v: str) -> Tuple[Optional[float], bool]:
    """Returns (value, is_percent). auditd ≥3.0 accepts e.g. 25%."""
    s = (v or "").strip()
    pct = s.endswith("%")
    try:
        return float(s.rstrip("%").strip()), pct
    except ValueError:
        return None, pct


def _action_word(v: str) -> str:
    """'exec /path/script' → EXEC; 'email' → EMAIL."""
    return (v or "").strip().split(" ", 1)[0].upper()


def validate_conf_values(conf: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """Return (key, value, problem) for invalid values."""
    bad: List[Tuple[str, str, str]] = []
    for k, v in conf["values"].items():
        spec = CONF_SPEC.get(k)
        if not spec:
            continue
        typ, allowed, _ = spec
        if typ == "bool" and _bool(v) is None:
            bad.append((k, v, "expected yes/no"))
        elif typ == "int" and _int(v) is None:
            bad.append((k, v, "expected integer"))
        elif typ == "int" and (_int(v) or 0) < 0:
            bad.append((k, v, "negative value"))
        elif typ == "enum" and allowed and _action_word(v) not in allowed:
            bad.append((k, v, "expected one of " + "/".join(sorted(allowed))))
        elif typ == "size" and _size(v)[0] is None:
            bad.append((k, v, "expected MB number or percentage"))
        elif typ == "port":
            p = _int(v)
            if p is None or not 1 <= p <= 65535:
                bad.append((k, v, "expected port 1-65535"))
    nl = _int(conf["values"].get("num_logs", "5"))
    if nl is not None and nl > 999:
        bad.append(("num_logs", str(nl), "maximum is 999"))
    return bad
