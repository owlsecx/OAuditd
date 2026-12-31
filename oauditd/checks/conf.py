"""Checks over auditd.conf: storage, rotation, space/disk actions, network."""

from __future__ import annotations

from typing import Any, Dict, List

from ..confspec import (CONF_SPEC, _action_word, _bool, _close_key, _int, _size,
                        validate_conf_values)
from ..findings import finding, passed

_CONF_FIX_BASE = "Edit /etc/audit/auditd.conf then: service auditd restart (or reboot)."


def check_conf(conf: Dict[str, Any], baseline: str = "cis") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    src = conf.get("source", "auditd.conf")
    v: Dict[str, str] = conf.get("values", {})
    ln: Dict[str, int] = conf.get("lines", {})

    def at(k: str) -> int:
        return ln.get(k, 0)

    if conf.get("missing"):
        out.append(finding("CONF-001", detail="auditd.conf could not be read: " + conf.get("error", ""),
                           fix="Install auditd (apt install auditd / dnf install audit) and keep "
                               "/etc/audit/auditd.conf present.", source=src))
        return out

    for no, k in conf["unknown"]:
        sugg = _close_key(k, CONF_SPEC)
        out.append(finding("CONF-002", detail="'" + k + "' is not an auditd.conf directive; auditd "
                           "refuses to start on unknown keywords in strict builds.",
                           fix=("Did you mean '" + sugg + "'?") if sugg else "Remove the line.",
                           evidence=k, source=src, line=no))
    for k, first, second in conf["dups"]:
        out.append(finding("CONF-003", detail=k + " defined on line " + str(first) + " and "
                           + str(second) + "; only the last value is used.",
                           fix="Keep a single definition.", evidence=k, source=src, line=second))
    for no, raw in conf["malformed"]:
        out.append(finding("CONF-004", detail="Line is not 'key = value'.", evidence=raw.strip()[:80],
                           fix="Fix or remove the line.", source=src, line=no))
    for k, val, why in validate_conf_values(conf):
        out.append(finding("CONF-004", detail=k + " = " + val + " — " + why, evidence=k + "=" + val,
                           fix="Use a valid value. " + _CONF_FIX_BASE, source=src, line=at(k)))

    # ── local events / write_logs ──
    if _bool(v.get("local_events", "yes")) is False:
        out.append(finding("CONF-042", detail="local_events = no — this node only aggregates remote "
                           "events; kernel events of this host are not recorded.",
                           fix="local_events = yes", source=src, line=at("local_events")))
    if _bool(v.get("write_logs", "yes")) is False or v.get("log_format", "").upper() == "NOLOG":
        out.append(finding("CONF-010", detail="Events are not written to disk (write_logs = no / "
                           "log_format = NOLOG). Unless a plugin forwards every event, evidence is lost.",
                           fix="write_logs = yes", source=src, line=at("write_logs") or at("log_format")))
    else:
        out.append(passed("CONF-010", "Events are written to disk"))

    # ── format / group / name ──
    fmt = v.get("log_format", "ENRICHED").upper()
    if fmt == "RAW":
        out.append(finding("CONF-013", detail="RAW format keeps numeric uid/gid/syscall only; ENRICHED "
                           "resolves names at write time, preserving context if accounts are later removed.",
                           fix="log_format = ENRICHED", source=src, line=at("log_format")))
    grp = v.get("log_group", "root")
    if grp not in ("root", "0"):
        out.append(finding("CONF-014", detail="log_group = " + grp + " — members of this group can read "
                           "the audit trail (contains command lines, possibly secrets).",
                           fix="log_group = root (or a dedicated, tightly controlled 'adm'-like group)",
                           evidence=grp, source=src, line=at("log_group")))
    if v.get("name_format", "NONE").upper() == "NONE" and baseline == "stig":
        out.append(finding("CONF-044", detail="name_format = NONE — aggregated logs cannot be "
                           "attributed to this node.", fix="name_format = hostname",
                           source=src, line=at("name_format")))

    # ── flush / freq ──
    fl = v.get("flush", "INCREMENTAL_ASYNC").upper()
    fq = _int(v.get("freq", "50"))
    if fl == "NONE":
        out.append(finding("CONF-011", "high", detail="flush = NONE — records stay in page cache; a "
                           "crash or forced power-off loses recent events (exactly when an intrusion "
                           "is most likely being cleaned up).",
                           fix="flush = INCREMENTAL_ASYNC (freq = 50) or DATA/SYNC for high assurance",
                           source=src, line=at("flush")))
    elif fl in ("INCREMENTAL", "INCREMENTAL_ASYNC"):
        if fq is not None and fq == 0:
            out.append(finding("CONF-012", "medium", detail="flush = " + fl + " with freq = 0 never "
                               "issues an explicit flush.", fix="freq = 50", source=src, line=at("freq")))
        elif fq is not None and fq > 500:
            out.append(finding("CONF-012", detail="freq = " + str(fq) + " — up to that many records "
                               "can be lost on crash.", fix="freq between 20 and 100",
                               source=src, line=at("freq")))
        else:
            out.append(passed("CONF-011", "flush = " + fl + " (freq " + str(fq) + ")"))
    else:
        out.append(passed("CONF-011", "flush = " + fl))

    # ── size / rotation ──
    mlf = _int(v.get("max_log_file", "8"))
    mla = _action_word(v.get("max_log_file_action", "ROTATE"))
    nl = _int(v.get("num_logs", "5"))
    if mlf is not None and mlf < 8:
        out.append(finding("CONF-020", detail="max_log_file = " + str(mlf) + " MB — tiny logs rotate "
                           "away evidence quickly on busy systems.", fix="max_log_file = 32 (or more)",
                           source=src, line=at("max_log_file")))
    if mla in ("IGNORE", "SYSLOG"):
        out.append(finding("CONF-021", detail="max_log_file_action = " + mla + " — the log grows "
                           "without bound until the disk fills (and space actions take over).",
                           fix="max_log_file_action = keep_logs (CIS) or rotate with large num_logs",
                           source=src, line=at("max_log_file_action")))
    elif mla == "SUSPEND":
        out.append(finding("CONF-021", "high", detail="max_log_file_action = SUSPEND — auditd stops "
                           "writing once the file is full; all later events are lost.",
                           fix="max_log_file_action = keep_logs", source=src, line=at("max_log_file_action")))
    elif mla == "ROTATE":
        if nl is not None and nl < 5:
            out.append(finding("CONF-022", detail="ROTATE with num_logs = " + str(nl) + " keeps only "
                               + str(max(nl, 1) * (mlf or 8)) + " MB of history; oldest evidence is deleted.",
                               fix="num_logs = 10 or more, or max_log_file_action = keep_logs",
                               source=src, line=at("num_logs")))
        elif baseline == "cis":
            out.append(finding("CONF-021", "low", title="max_log_file_action = ROTATE (CIS expects keep_logs)",
                               detail="ROTATE silently deletes the oldest log after " + str(nl)
                               + " files. CIS 6.3.2.2 requires keep_logs with an external archive job.",
                               fix="max_log_file_action = keep_logs", source=src,
                               line=at("max_log_file_action")))
        else:
            out.append(passed("CONF-021", "max_log_file_action = ROTATE with num_logs " + str(nl)))
    elif mla == "KEEP_LOGS":
        out.append(passed("CONF-021", "max_log_file_action = keep_logs"))
    if nl is not None and nl < 2 and mla == "ROTATE":
        out.append(finding("CONF-022", "high", detail="num_logs < 2 disables rotation entirely.",
                           fix="num_logs = 10", source=src, line=at("num_logs")))

    # ── space thresholds and actions ──
    sl, slp = _size(v.get("space_left", ""))
    asl, aslp = _size(v.get("admin_space_left", ""))
    if "space_left" not in v or sl is None or sl == 0:
        out.append(finding("CONF-030", detail="space_left is not set (or 0); no early warning before the "
                           "audit partition fills.", fix="space_left = 25%  (auditd ≥ 3.0) or ≥ 100 MB",
                           source=src, line=at("space_left")))
    if "admin_space_left" not in v or asl is None or asl == 0:
        out.append(finding("CONF-032", detail="admin_space_left is not set (or 0).",
                           fix="admin_space_left = 10%  (auditd ≥ 3.0) or ≥ 50 MB",
                           source=src, line=at("admin_space_left")))
    elif sl is not None and slp == aslp and asl >= sl:
        out.append(finding("CONF-032", detail="admin_space_left (" + v.get("admin_space_left", "")
                           + ") ≥ space_left (" + v.get("space_left", "") + "); the warning stage "
                           "is skipped and the admin action fires first.",
                           fix="Make admin_space_left smaller than space_left.",
                           source=src, line=at("admin_space_left")))
    sla = _action_word(v.get("space_left_action", "SYSLOG"))
    asla = _action_word(v.get("admin_space_left_action", "SUSPEND"))
    dfa = _action_word(v.get("disk_full_action", "SUSPEND"))
    dea = _action_word(v.get("disk_error_action", "SUSPEND"))
    if sla in ("IGNORE",):
        out.append(finding("CONF-031", "high", detail="space_left_action = IGNORE — no one is told "
                           "the audit volume is nearly full.", fix="space_left_action = email",
                           source=src, line=at("space_left_action")))
    elif sla == "SYSLOG":
        out.append(finding("CONF-031", detail="space_left_action = SYSLOG — a syslog line is easy to "
                           "miss; CIS expects email, exec, single or halt.",
                           fix="space_left_action = email  (and set action_mail_acct = root)",
                           source=src, line=at("space_left_action")))
    elif sla in ("ROTATE", "SUSPEND"):
        out.append(finding("CONF-031", detail="space_left_action = " + sla + " — evidence is rotated "
                           "away or recording stops instead of alerting.", fix="space_left_action = email",
                           source=src, line=at("space_left_action")))
    else:
        out.append(passed("CONF-031", "space_left_action = " + sla))
    if asla in ("IGNORE", "SYSLOG", "ROTATE"):
        out.append(finding("CONF-033", detail="admin_space_left_action = " + asla + " — the system "
                           "keeps running while audit records are about to be lost.",
                           fix="admin_space_left_action = single  (or halt for high-assurance hosts)",
                           source=src, line=at("admin_space_left_action")))
    elif asla == "SUSPEND":
        out.append(finding("CONF-033", "medium", detail="admin_space_left_action = SUSPEND — auditd "
                           "silently stops recording while the system stays up (unaudited window).",
                           fix="admin_space_left_action = single", source=src,
                           line=at("admin_space_left_action")))
    else:
        out.append(passed("CONF-033", "admin_space_left_action = " + asla))
    if dfa == "IGNORE":
        out.append(finding("CONF-034", "critical", detail="disk_full_action = IGNORE — when the disk is "
                           "full auditing simply stops and the host continues unaudited. An attacker "
                           "can fill the partition first, then act invisibly.",
                           fix="disk_full_action = halt  (or single). CIS 6.3.2.3",
                           source=src, line=at("disk_full_action")))
    elif dfa in ("SYSLOG", "SUSPEND", "ROTATE", "EXEC"):
        sev = "medium" if dfa == "ROTATE" else "high"
        out.append(finding("CONF-034", sev, detail="disk_full_action = " + dfa + " — auditing degrades "
                           "while the system keeps running (CIS expects halt or single).",
                           fix="disk_full_action = halt", source=src, line=at("disk_full_action")))
    else:
        out.append(passed("CONF-034", "disk_full_action = " + dfa))
    if dea in ("IGNORE", "SUSPEND"):
        out.append(finding("CONF-035", "high" if dea == "IGNORE" else "medium",
                           detail="disk_error_action = " + dea + " — write errors silently drop records.",
                           fix="disk_error_action = halt  (or single)", source=src,
                           line=at("disk_error_action")))
    elif dea == "SYSLOG":
        out.append(finding("CONF-035", "low", detail="disk_error_action = SYSLOG — errors only logged.",
                           fix="disk_error_action = single", source=src, line=at("disk_error_action")))
    else:
        out.append(passed("CONF-035", "disk_error_action = " + dea))
    if "EMAIL" in (sla, asla) and not v.get("action_mail_acct"):
        out.append(finding("CONF-036", detail="An email action is configured but action_mail_acct is "
                           "unset (defaults to root; requires a working local MTA).",
                           fix="action_mail_acct = root  and verify /usr/sbin/sendmail exists",
                           source=src, line=at("space_left_action")))

    # ── network / dispatcher ──
    port = _int(v.get("tcp_listen_port", ""))
    if port:
        tr = v.get("transport", "TCP").upper()
        krb = _bool(v.get("enable_krb5", "no"))
        if tr != "KRB5" and not krb:
            out.append(finding("CONF-040", detail="auditd listens on TCP " + str(port) + " with "
                               "plain-text transport — remote events can be sniffed or forged.",
                               fix="transport = KRB5 (enable_krb5 = yes) or tunnel; restrict "
                                   "tcp_client_ports and firewall the port.",
                               source=src, line=at("tcp_listen_port")))
        else:
            out.append(finding("CONF-040", "info", title="Remote log listener on TCP " + str(port)
                               + " (Kerberos protected)", source=src, line=at("tcp_listen_port")))
    oa = _action_word(v.get("overflow_action", "SYSLOG"))
    if oa in ("IGNORE", "SYSLOG") and "overflow_action" in v:
        out.append(finding("CONF-041", detail="overflow_action = " + oa + " — when the dispatcher "
                           "queue fills, events sent to plugins (SIEM forwarders) are dropped.",
                           fix="overflow_action = suspend / single, and raise q_depth",
                           source=src, line=at("overflow_action")))
    if v.get("disp_qos", "").upper() == "LOSSY":
        out.append(finding("CONF-041", "low", detail="disp_qos = lossy (legacy dispatcher).",
                           fix="disp_qos = lossless", source=src, line=at("disp_qos")))
    qd = _int(v.get("q_depth", "2000"))
    if qd is not None and qd < 1200:
        out.append(finding("CONF-043", detail="q_depth = " + str(qd) + " — small dispatcher queue "
                           "overflows during bursts.", fix="q_depth = 2000 (or more for SIEM forwarding)",
                           source=src, line=at("q_depth")))
    return out
