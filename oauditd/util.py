"""Read-only filesystem helpers used when auditing a root tree."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Optional, Tuple


def under_root(root: str, path: str) -> Path:
    """Map an absolute in-system path onto the audited root tree."""
    r = Path(root or "/").expanduser()
    p = str(path or "")
    if not p.startswith("/"):
        return Path(p).expanduser()
    if str(r) in ("/", ""):
        return Path(p)
    return r / p.lstrip("/")


def safe_read(p: Path, limit: int = 4 * 1024 * 1024) -> Tuple[Optional[str], str]:
    """Read text without ever raising. Returns (text|None, error)."""
    try:
        if not p.exists():
            return None, "not found"
        if p.is_dir():
            return None, "is a directory"
        with open(p, "rb") as fh:
            data = fh.read(limit + 1)
        if len(data) > limit:
            data = data[:limit]
        return data.decode("utf-8", errors="replace"), ""
    except PermissionError:
        return None, "permission denied"
    except OSError as e:
        return None, str(e)


def safe_stat(p: Path) -> Optional[os.stat_result]:
    try:
        return os.stat(p)
    except OSError:
        return None


def mode_str(m: int) -> str:
    return format(stat.S_IMODE(m), "04o")


def owner_name(uid: int) -> str:
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError):
        return str(uid)
