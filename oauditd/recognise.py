from __future__ import annotations

import re
from pathlib import Path

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*(?:log_file|log_format|log_group|write_logs|priority_boost|flush|freq|num_logs|disp_\w+|dispatcher|name_format|name|max_log_file(?:_action)?|space_left(?:_action)?|admin_space_left(?:_action)?|action_mail_acct|verify_email|disk_full_action|disk_error_action|tcp_\w+|enable_krb5|krb5_\w+|local_events|distribute_network|q_depth|overflow_action|max_restarts|plugin_dir|end_of_event_timeout|use_libwrap|transport)\s*=
 | ^\s*-(?:[waADdWbferisctC]\b|-(?:loginuid-immutable|backlog_wait_time|reset-lost)) """, re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    path = Path(path)
    try:
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "not found"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no auditd setting in it"
