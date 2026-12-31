"""Self-test: build a weak and a hardened temp tree, audit both, verify."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Dict, List, Set

from .audit import audit
from .constants import CHECKS
from .export import EXPORTERS, export
from .remediation import _HARDENED_CONF
from .report import score_bar
from .requirements import REQUIREMENTS, _AUID
from .ui import C, Spinner, color, err, info, ok, print_header, section, table, warn

_DEMO_WEAK_CONF = """# deliberately weak auditd.conf (OAuditd demo)
local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = adm
log_format = RAW
flush = NONE
freq = 0
max_log_file = 4
num_logs = 2
max_log_file_action = ROTATE
space_left_action = IGNORE
admin_space_left_action = SYSLOG
disk_full_action = ignore
disk_error_action = IGNORE
disk_ful_action = halt
tcp_listen_port = 60
overflow_action = IGNORE
"""

_DEMO_WEAK_RULES = {
    "10-base.rules": "-b 64\n-f 0\n-r 100\n",
    "30-partial.rules": (
        "# only time and mounts, partially\n"
        "-a always,exit -S adjtimex,settimeofday -k time-change\n"
        "-a always,exit -F arch=b64 -S mount -k mounts\n"
        "-a always,exit -F arch=b64 -S mount -k mounts\n"
        "-a always,exit -F arch=b64 -S stime -k time\n"
        "-w /etc/hosts\n"
        "-w / -p rwa -k everything\n"
        "-a exit,always -F arch=b64 -S unlink -F auid>=1000 -F auid!=4294967295\n"
        "-a never,exit -S all\n"
        "-a always,exit -F arch=b64 -S chmod -k perm_mod\n"
        "-w /etc/sudoers -p zz -k scope\n"
        "-a always,exclude -F msgtype=EXECVE\n"
        "-a always,exit -F arch=b64 -S 'unterminated -k broken\n"
        "this is not a rule\n"
    ),
    "notes.txt": "-w /etc/shadow -p wa -k identity\n",
}

_DEMO_EXPECT_WEAK = ["CONF-034", "CONF-031", "CONF-033", "CONF-011", "CONF-002",
                     "CONF-020", "CONF-022", "CONF-040", "CONF-041", "CONF-013", "CONF-014",
                     "CTRL-002", "CTRL-005", "CTRL-006", "CTRL-007", "CTRL-009",
                     "COV-IDENT", "COV-SCOPE", "COV-PRIV", "ARCH-001", "ARCH-002", "ARCH-003",
                     "CONF-DUP", "CONF-NEV", "PARSE-001", "PARSE-003", "QUAL-001", "QUAL-002",
                     "QUAL-003", "QUAL-008", "QUAL-009", "PERM-003"]


def _demo_hardened_rules(setuid_bins: List[str]) -> Dict[str, str]:
    body: List[str] = []
    seen: Set[str] = set()
    for req in REQUIREMENTS:
        for s in req.get("suggest", []):
            if s.startswith("#") or s in seen:
                continue
            seen.add(s)
            body.append(s)
    for b in setuid_bins:
        body.append("-a always,exit -F path=" + b + " -F perm=x " + _AUID + " -k privileged")
    return {
        "10-base-config.rules": "-D\n-b 8192\n-f 1\n--backlog_wait_time 60000\n",
        "50-oauditd.rules": "\n".join(body) + "\n",
        "99-finalize.rules": "--loginuid-immutable\n-e 2\n",
    }


def _write_tree(base: Path, conf: str, rules: Dict[str, str], conf_mode: int,
                setuid_bins: List[str]) -> None:
    (base / "etc/audit/rules.d").mkdir(parents=True, exist_ok=True)
    cp = base / "etc/audit/auditd.conf"
    cp.write_text(conf, encoding="utf-8")
    os.chmod(cp, conf_mode)
    for name, text in rules.items():
        p = base / "etc/audit/rules.d" / name
        p.write_text(text, encoding="utf-8")
        os.chmod(p, 0o640)
    logd = base / "var/log/audit"
    logd.mkdir(parents=True, exist_ok=True)
    os.chmod(logd, 0o700)
    lf = logd / "audit.log"
    lf.write_text("", encoding="utf-8")
    os.chmod(lf, 0o600)
    for b in setuid_bins:
        bp = base / b.lstrip("/")
        bp.parent.mkdir(parents=True, exist_ok=True)
        bp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(bp, 0o4755)
    for f in ("etc/passwd", "etc/shadow", "etc/group", "etc/gshadow", "etc/sudoers",
              "etc/hosts", "etc/hostname", "etc/issue", "etc/issue.net", "etc/localtime"):
        fp = base / f
        fp.parent.mkdir(parents=True, exist_ok=True)
        if not fp.exists():
            fp.write_text("", encoding="utf-8")


def run_demo(verbose: bool = True) -> int:
    """Build weak + hardened temp trees, audit both, verify detections. Returns exit code."""
    tmp = Path(tempfile.mkdtemp(prefix="oauditd-demo-"))
    missed: List[str] = []
    problems: List[str] = []
    try:
        bins = ["/usr/bin/demo-su"]
        weak, hard = tmp / "weak", tmp / "hardened"
        _write_tree(weak, _DEMO_WEAK_CONF, _DEMO_WEAK_RULES, 0o666, bins)
        hconf = "# hardened (OAuditd demo)\nlog_file = /var/log/audit/audit.log\n" + \
                "".join(k + " = " + v + "\n" for k, v in _HARDENED_CONF)
        _write_tree(hard, hconf, _demo_hardened_rules(bins), 0o640, bins)
        if verbose:
            print_header("Demo self-test")
            info("Temp tree: " + str(tmp))
        with Spinner("auditing weak tree"):
            rw = audit(str(weak), baseline="cis", scan_setuid=True)
        with Spinner("auditing hardened tree"):
            rh = audit(str(hard), baseline="cis", scan_setuid=True)
        bad_ids = {f["id"] for f in rw["findings"] if f["severity"] != "pass"}
        rows = []
        for cid in _DEMO_EXPECT_WEAK:
            hit = cid in bad_ids
            if not hit:
                missed.append(cid)
            rows.append([cid, CHECKS[cid][0][:44], color("detected", C.GREEN) if hit else color("MISSED", C.RED)])
        hard_bad = [f for f in rh["findings"] if f["severity"] in ("critical", "high")]
        if hard_bad:
            problems.extend(f["id"] + " " + f["title"] for f in hard_bad)
        for cid in ("CTRL-002", "CONF-034", "COV-IDENT", "COV-PRIV"):
            if cid in {f["id"] for f in rh["findings"] if f["severity"] != "pass"}:
                problems.append("hardened tree still flags " + cid)
        cov_bad = [c["id"] for c in rh["coverage"] if c["status"] != "ok"]
        if cov_bad:
            problems.append("hardened coverage gaps: " + ",".join(cov_bad))
        if rw["score"] >= rh["score"]:
            problems.append("weak tree did not score lower than hardened tree")
        try:
            for fmt in EXPORTERS:
                txt = export(rw, fmt)
                if fmt in ("json", "sarif"):
                    json.loads(txt)
        except Exception as e:
            problems.append("export failure: " + repr(e))
        if verbose:
            section("Weak configuration — expected detections")
            table(["CHECK", "TITLE", "RESULT"], rows)
            section("Scores")
            print("  │ weak     " + score_bar(rw["score"]) + "  " + str(rw["score"]) + "/100 " + rw["grade"]
                  + color("  (" + str(rw["counts"]["critical"]) + " critical, "
                          + str(rw["counts"]["high"]) + " high)", C.DIM))
            print("  │ hardened " + score_bar(rh["score"]) + "  " + str(rh["score"]) + "/100 " + rh["grade"]
                  + color("  (" + str(rh["counts"]["critical"]) + " critical, "
                          + str(rh["counts"]["high"]) + " high)", C.DIM))
            for p in problems:
                warn(p)
            print()
            if missed:
                err("Missed " + str(len(missed)) + " expected detection(s): " + ", ".join(missed))
            elif problems:
                warn("All weak-tree detections present, but hardened-tree sanity checks failed.")
            else:
                ok("All " + str(len(_DEMO_EXPECT_WEAK)) + " expected detections fired; hardened tree "
                   "is clean of critical/high findings.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if verbose:
            info("Temp tree removed.")
    return 3 if (missed or problems) else 0
