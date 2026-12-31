"""Report exporters: TXT, Markdown, JSON, CSV and SARIF 2.1.0."""

from __future__ import annotations

from .accepted import accepted_text
from .html_report import report_to_html
import csv
import hashlib
import io
import json
import re
import textwrap
from typing import Any, Callable, Dict, Tuple

from .identity import __version__, __website__
from .audit import filter_findings
from .constants import CHECKS, SEVERITIES


def _jsonable(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in rep.items() if not k.startswith("_")}


def report_to_json(rep: Dict[str, Any]) -> str:
    return json.dumps(_jsonable(rep), indent=2, default=str)


def report_to_txt(rep: Dict[str, Any], min_sev: str = "info") -> str:
    o: list = []
    o.append("OAuditd " + __version__ + " — auditd rules & configuration audit")
    o.append("=" * 70)
    o.append("Generated : " + rep["generated"])
    o.append("Root      : " + rep["root"])
    o.append("Conf      : " + rep["conf_path"])
    o.append("Rules     : " + str(rep["rules_origin"]))
    o.append("Baseline  : " + rep["baseline"].upper())
    o.append("Score     : " + str(rep["score"]) + "/100  grade " + rep["grade"])
    o.append("Counts    : " + ", ".join(s + "=" + str(rep["counts"].get(s, 0)) for s in SEVERITIES))
    o.append("")
    o.append("COVERAGE")
    o.append("-" * 70)
    for c in rep.get("coverage", []):
        o.append("  " + format(c["id"], "<14") + format(c["status"], "<9") + str(c["covered"]) + "/"
                 + str(c["total"]) + "  " + CHECKS.get(c["id"], ("?",))[0])
    o.append("")
    o.append("FINDINGS")
    o.append("-" * 70)
    for f in filter_findings(rep["findings"], min_sev, True):
        loc = (" (" + f["source"] + ":" + str(f["line"]) + ")") if f.get("line") else ""
        o.append("[" + f["severity"].upper() + "] " + f["id"] + " " + f["title"] + loc)
        if f["severity"] == "pass":
            continue
        for key in ("detail", "evidence", "fix"):
            if f.get(key):
                for ln in textwrap.wrap(key + ": " + f[key], 92):
                    o.append("    " + ln)
        for s in f.get("suggest", [])[:12]:
            o.append("      " + s)
        o.append("    map: CIS " + f["cis"] + " | NIST " + f["nist"] + " | " + f["cwe"])
    return "\n".join(o) + "\n" + accepted_text(rep)


def _md_esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def report_to_md(rep: Dict[str, Any], min_sev: str = "info") -> str:
    o: list = []
    o.append("# OAuditd report")
    o.append("")
    o.append("| Item | Value |")
    o.append("|---|---|")
    for k, v in (("Generated", rep["generated"]), ("Root", rep["root"]), ("auditd.conf", rep["conf_path"]),
                 ("Rules", rep["rules_origin"]), ("Baseline", rep["baseline"].upper()),
                 ("Score", str(rep["score"]) + "/100 (" + rep["grade"] + ")")):
        o.append("| " + k + " | `" + _md_esc(v) + "` |")
    o.append("")
    o.append("## Coverage")
    o.append("")
    o.append("| ID | Area | Status | Met | CIS | NIST |")
    o.append("|---|---|---|---|---|---|")
    for c in rep.get("coverage", []):
        meta = CHECKS.get(c["id"], ("?", "", "", "-", "-", "-"))
        icon = {"ok": "✅", "partial": "🟠", "missing": "❌"}.get(c["status"], "")
        o.append("| " + c["id"] + " | " + _md_esc(meta[0]) + " | " + icon + " " + c["status"] + " | "
                 + str(c["covered"]) + "/" + str(c["total"]) + " | " + meta[3] + " | " + meta[4] + " |")
    o.append("")
    o.append("## Findings")
    for f in filter_findings(rep["findings"], min_sev, False):
        o.append("")
        o.append("### [" + f["severity"].upper() + "] " + f["id"] + " — " + _md_esc(f["title"]))
        if f.get("source"):
            o.append("*Location:* `" + f["source"] + (":" + str(f["line"]) if f.get("line") else "") + "`  ")
        o.append("*Mapping:* CIS " + f["cis"] + " · NIST " + f["nist"] + " · " + f["cwe"])
        o.append("")
        if f.get("detail"):
            o.append(f["detail"])
            o.append("")
        if f.get("evidence"):
            o.append("**Evidence:** `" + _md_esc(f["evidence"]) + "`")
            o.append("")
        if f.get("fix"):
            o.append("**Fix:** " + f["fix"])
        if f.get("suggest"):
            o.append("")
            o.append("```")
            o.extend(f["suggest"])
            o.append("```")
    return "\n".join(o) + "\n" + accepted_text(rep, "md")


def report_to_csv(rep: Dict[str, Any], min_sev: str = "info") -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "severity", "category", "title", "source", "line", "evidence", "fix",
                "cis", "nist", "cwe", "suggest"])
    for f in filter_findings(rep["findings"], min_sev, True):
        w.writerow([f["id"], f["severity"], f["category"], f["title"], f.get("source", ""),
                    f.get("line", 0), f.get("evidence", ""), f.get("fix", ""), f["cis"], f["nist"],
                    f["cwe"], " || ".join(f.get("suggest", []))])
    return buf.getvalue()


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def report_to_sarif(rep: Dict[str, Any], min_sev: str = "info") -> str:
    fs = filter_findings(rep["findings"], min_sev, False)
    used = sorted({f["id"] for f in fs})
    rules = []
    for rid in used:
        m = CHECKS.get(rid, (rid, "quality", "info", "-", "-", "-"))
        rules.append({"id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", m[0].title())[:60] or rid,
                      "shortDescription": {"text": m[0]},
                      "properties": {"category": m[1], "cis": m[3], "nist": m[4],
                                     "cwe": m[5], "tags": ["auditd", "security", m[5]]}})
    results = []
    for f in fs:
        res: Dict[str, Any] = {
            "ruleId": f["id"], "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f["title"] + (". " + f["detail"] if f.get("detail") else "")
                        + (" Fix: " + f["fix"] if f.get("fix") else "")},
            "properties": {"severity": f["severity"], "evidence": f.get("evidence", ""),
                           "suggestedRules": f.get("suggest", [])},
            "partialFingerprints": {"oauditd/v1": hashlib.sha256(
                (f["id"] + f.get("source", "") + f.get("evidence", "") + f["title"]).encode()).hexdigest()[:32]},
        }
        if f.get("source"):
            loc: Dict[str, Any] = {"artifactLocation": {"uri": "file://" + f["source"]
                                   if f["source"].startswith("/") else f["source"]}}
            if f.get("line"):
                loc["region"] = {"startLine": int(f["line"])}
            res["locations"] = [{"physicalLocation": loc}]
        results.append(res)
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "OAuditd", "version": __version__,
                                         "informationUri": "https://" + __website__, "rules": rules}},
                     "results": results,
                     "properties": {"score": rep["score"], "grade": rep["grade"],
                                    "baseline": rep["baseline"]}}]}
    return json.dumps(doc, indent=2)


EXPORTERS: Dict[str, Tuple[Callable[..., str], str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"), "json": (report_to_json, ".json"),
    "csv": (report_to_csv, ".csv"), "sarif": (report_to_sarif, ".sarif"),
    "html": (report_to_html, ".html"),
}


def export(rep: Dict[str, Any], fmt: str, min_sev: str = "info") -> str:
    fn = EXPORTERS.get(fmt, EXPORTERS["txt"])[0]
    if fn is report_to_json:
        return fn(rep)
    return fn(rep, min_sev)
