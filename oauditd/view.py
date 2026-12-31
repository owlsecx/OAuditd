from __future__ import annotations

from typing import Any, Callable, Dict, List

from .audit import compute_score
from .constants import SEVERITIES

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["id"], "severity": f["severity"], "title": f["title"], "file": f["source"],
            "line": int(f["line"] or 0), "target": f["category"], "evidence": f["evidence"],
            "detail": f["detail"], "fix": "; ".join(x for x in [f["fix"], *f["suggest"]] if x),
            "refs": " / ".join(x for x in ("CIS " + f["cis"], "NIST " + f["nist"], f["cwe"]) if not x.endswith("-"))}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"] if f["severity"] != "pass"]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    kept = [f for f in rep["findings"] if f["severity"] == "pass" or keep(_plain(f))]
    score, grade = compute_score(kept)
    return dict(rep, findings=kept, score=score, grade=grade,
                counts={s: sum(1 for f in kept if f["severity"] == s) for s in SEVERITIES})


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {"generated": rep["generated"], "root": rep["root"] if rep["root"] != "/" else "",
            "score": rep["score"], "grade": rep["grade"],
            "targets": [["Configuration", rep["conf_path"]], ["Rules", str(rep["rules_origin"])]]
                       + [["Baseline " + rep["baseline"].upper(), c["id"] + ": " + c["status"]] for c in rep["coverage"]],
            "notes": []}
