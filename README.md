<h1 align="center">🦉 OAuditd</h1>

<p align="center"><b>Offline Linux auditd Rules & Configuration Auditor</b><br/>
auditd.conf · rules.d · CIS/STIG coverage · immutability · syscall arch · grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OAuditd/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only systems you administer. OAuditd reads configuration offline and changes nothing. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OAuditd is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OAuditd reads the Linux audit daemon's configuration **offline** — `auditd.conf`,
the `rules.d/*.rules` files and `audit.rules` — on this host or in a mounted
image, and reports where the audit setup falls short of the CIS Linux Benchmark
and the DISA STIG. It checks storage and failure modes, immutability, syscall
architecture coverage, duplicate/shadowing rules and parse errors, gives an
overall A…F grade, and can generate a hardened rules file to close the gaps.
It never talks to the kernel or runs `auditctl` — it only reads files.

---

---

## 💭 Why I built this

Most auditd "hardening" guides are a wall of rule lines you paste in and hope
for the best. When I inherited hosts that already had rules, I kept asking the
same questions: is `-e 2` actually the last line that loads? Do the 64-bit
rules have 32-bit counterparts? Is `disk_full_action` going to quietly stop
auditing when someone fills the partition? I wanted something I could point at
`/etc/audit` (or a copy of it) that answers those questions and hands me the
exact lines to fix them, without needing the machine to be live. That is
OAuditd.

— Khaled.s.Haddad

---

---

## ✨ Features

- **Strictly offline, read-only** — no `auditctl`, no kernel calls, no network
- **Tolerant parsers** — `auditd.conf` (duplicates, typos, bad values) and
  auditctl rule syntax across `rules.d/*.rules`, `audit.rules` and `--root` trees
- **auditd.conf review** — `write_logs`, `flush`/`freq`, `max_log_file`/rotation,
  `space_left`/`admin_space_left` thresholds and actions, `disk_full_action`,
  remote listener, dispatcher overflow
- **Control options** — immutable mode (`-e 2`) and its position, failure flag
  (`-f`), backlog (`-b`), rate limit (`-r`), `backlog_wait_time`, `-D`, loginuid
- **CIS / STIG coverage engine** — identity, time-change, MAC policy, network
  env, logins, sessions, perm_mod, access, delete, mounts, modules, sudoers,
  privileged commands, audit-config tamper
- **Syscall arch coverage** — missing `-F arch=`, b64 rules without a b32
  counterpart, unknown syscall names per architecture
- **Rule hygiene** — duplicate and `never`-shadows-`always` detection, missing
  keys, noisy/broad watches, deprecated `entry` list, legacy `auid` syntax
- **Drift** — `rules.d` vs the generated `audit.rules`
- **Setuid/setgid discovery** for `--root` trees (so privileged-command rules
  can be checked against what is actually present)
- Weighted **A…F grade** with per-category penalties
- **Remediation generator** — a ready-to-deploy `50-oauditd.rules` plus an
  `auditd.conf` value patch
- Export to **HTML / TXT / Markdown / JSON / CSV / SARIF 2.1.0**
- `--demo` builds a weak and a hardened temp tree and verifies the detections
- Interactive menu when started without arguments
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any auditd setting is refused instead of graded

---

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OAuditd` from the
[v2.0.0 release](https://github.com/owlsecx/OAuditd/releases/tag/v2.0.0):

```bash
chmod +x OAuditd
./OAuditd
```

**From source:**

```bash
git clone https://github.com/owlsecx/OAuditd.git
cd OAuditd
python3 -m oauditd --help
```

---

## 🚀 Usage

```bash
OAuditd                                     # interactive menu
OAuditd --scan                              # audit this host (CIS baseline)
OAuditd --scan --baseline stig -q           # STIG expectations, hide passes
OAuditd --root /mnt/image --scan            # offline audit of a mounted image
OAuditd --conf ./auditd.conf --rules ./rules.d --scan
OAuditd --scan --format sarif -o oauditd.sarif --fail-on high
OAuditd --scan --fix 50-oauditd.rules       # write a remediation rules file
OAuditd --lint "-a always,exit -S chmod -k perm"
OAuditd --list-rules
OAuditd --demo                              # built-in self-test
OAuditd --root ./image -o report.html            # the file name decides the format
OAuditd --root ./image --accept accepted.json    # known exceptions, see below
OAuditd --root ./image --since old.json          # new and resolved findings
OAuditd --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a auditd configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "CONF-004", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

`--fail-on <severity>` exits with code `2` when a finding at or above that
severity is present, which makes it usable in CI. Exit codes: `0` ok, `1` error,
`2` fail-on threshold reached, `3` demo detection missed.

Settings are stored in `~/OAuditd/config.json`.

---

Run `python3 -m oauditd` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
oauditd/
oauditd/__init__.py
oauditd/__main__.py
oauditd/audit.py
oauditd/cli.py
oauditd/config.py
oauditd/confspec.py
oauditd/constants.py
oauditd/coverage.py
oauditd/demo.py
oauditd/export.py
oauditd/findings.py
oauditd/interactive.py
oauditd/menu.py
oauditd/model.py
oauditd/remediation.py
oauditd/report.py
oauditd/requirements.py
oauditd/save.py
oauditd/syscalls.py
oauditd/ui.py
oauditd/accepted.py
oauditd/compare.py
oauditd/html_report.py
oauditd/htmlkit.py
oauditd/identity.py
oauditd/interrupt.py
oauditd/recognise.py
oauditd/view.py
oauditd/util.py
```

---

## 🔍 Transparency

OAuditd is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OAuditd/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
