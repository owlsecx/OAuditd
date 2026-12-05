"""Checks over audit log / config / tool file permissions and ownership."""

from __future__ import annotations

import stat
from pathlib import Path
from typing import Any, Dict, List

from ..findings import finding, passed
from ..model import RuleSet
from ..util import mode_str, owner_name, safe_stat, under_root


def check_permissions(root: str, conf: Dict[str, Any], conf_path: Path, rs: RuleSet) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    lf = conf.get("values", {}).get("log_file", "/var/log/audit/audit.log")
    lp = under_root(root, lf)
    st = safe_stat(lp)
    if st:
        m = stat.S_IMODE(st.st_mode)
        if m & 0o137:
            out.append(finding("PERM-001", "high" if m & 0o006 else "medium",
                               detail=lf + " mode " + mode_str(st.st_mode) + " — must be 0600 "
                               "(0640 if log_group is used).",
                               fix="chmod 0600 " + lf, evidence=mode_str(st.st_mode), source=str(lp)))
        else:
            out.append(passed("PERM-001", "Audit log mode " + mode_str(st.st_mode)))
        dst = safe_stat(lp.parent)
        if dst and stat.S_IMODE(dst.st_mode) & 0o027:
            out.append(finding("PERM-002", detail=str(Path(lf).parent) + " mode " + mode_str(dst.st_mode)
                               + " — directory should be 0750 or stricter.",
                               fix="chmod 0750 " + str(Path(lf).parent), source=str(lp.parent)))
    else:
        out.append(finding("QUAL-006", "info", title="Audit log file not present under root",
                           detail=lf + " was not found (normal for offline trees / never-started auditd).",
                           source=str(lp)))
    targets: List[Path] = [conf_path] + [Path(f["path"]) for f in rs.files]
    for p in targets:
        cst = safe_stat(p)
        if not cst:
            continue
        m = stat.S_IMODE(cst.st_mode)
        if m & 0o137:
            out.append(finding("PERM-003", "high" if m & 0o002 else "medium",
                               detail=str(p) + " mode " + mode_str(cst.st_mode) + " — audit configuration "
                               "should be 0640 or stricter" + (" (WORLD-WRITABLE!)" if m & 0o002 else "") + ".",
                               fix="chmod 0640 " + str(p), evidence=mode_str(cst.st_mode), source=str(p)))
        if str(root) in ("/", "") and cst.st_uid != 0:
            out.append(finding("PERM-004", detail=str(p) + " owned by " + owner_name(cst.st_uid) + ".",
                               fix="chown root:root " + str(p), source=str(p)))
    for tool in ("/sbin/auditctl", "/sbin/aureport", "/sbin/ausearch", "/sbin/autrace",
                 "/sbin/auditd", "/sbin/augenrules"):
        tp = under_root(root, tool)
        tst = safe_stat(tp)
        if tst and stat.S_IMODE(tst.st_mode) & 0o022:
            out.append(finding("PERM-005", detail=tool + " mode " + mode_str(tst.st_mode)
                               + " is group/world-writable — audit tools can be trojaned.",
                               fix="chmod 0755 " + tool + " ; chown root:root " + tool, source=str(tp)))
    return out
