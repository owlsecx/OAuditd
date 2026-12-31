"""Finding records — the common dict shape every check emits."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .constants import CHECKS, _SEV_PENALTY


def finding(check: str, severity: Optional[str] = None, title: str = "", detail: str = "",
            fix: str = "", evidence: str = "", suggest: Optional[List[str]] = None,
            source: str = "", line: int = 0) -> Dict[str, Any]:
    meta = CHECKS.get(check, (title or check, "quality", "info", "-", "-", "-"))
    sev = severity or meta[2]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "id": check, "category": meta[1], "severity": sev,
        "title": title or meta[0], "detail": detail, "fix": fix,
        "evidence": evidence, "suggest": list(suggest or []),
        "cis": meta[3], "nist": meta[4], "cwe": meta[5],
        "source": source, "line": line,
    }


def passed(check: str, title: str = "", evidence: str = "") -> Dict[str, Any]:
    return finding(check, "pass", title=title or CHECKS.get(check, (check,))[0] + " — OK",
                   evidence=evidence)
