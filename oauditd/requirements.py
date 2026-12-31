"""CIS / DISA STIG coverage expectations and the setuid-binary scan."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .syscalls import SYSCALLS_B32, SYSCALLS_B64
from .util import under_root

_AUID = "-F auid>=1000 -F auid!=unset"


def _sys_lines(names: List[str], extra: str, key: str, archs: Tuple[str, ...] = ("b64", "b32"),
               b32_extra: Optional[List[str]] = None) -> List[str]:
    out = []
    for a in archs:
        ns = list(names) + (list(b32_extra or []) if a == "b32" else [])
        valid = SYSCALLS_B64 if a == "b64" else SYSCALLS_B32
        ns = [n for n in ns if n in valid]
        if not ns:
            continue
        line = "-a always,exit -F arch=" + a + " -S " + ",".join(ns)
        if extra:
            line += " " + extra
        out.append(line + " -k " + key)
    return out


def _watch_lines(paths: List[str], perms: str, key: str) -> List[str]:
    return ["-w " + p + " -p " + perms + " -k " + key for p in paths]


# Each requirement: id, baselines, items, suggested rule lines, rationale
# item kinds:
#   ("sys",   [syscalls], {"exit": "-EACCES", "b32_extra": [...]})
#   ("watch", path, perms)            any rule watching path (or a parent dir) with perms
#   ("any",   [paths], perms)         at least one of the paths watched
#   ("exec",  path)                   execution of a binary audited
#   ("ctrl",  option)                 control option present
#   ("cmp",   "uid!=euid", [syscalls]) user_emulation style comparison rule
REQUIREMENTS: List[Dict[str, Any]] = [
    {"id": "COV-TIME", "baselines": {"cis", "stig"},
     "why": "Attackers alter the clock to break log correlation and certificate checks.",
     "items": [("sys", ["adjtimex", "settimeofday"], {"b32_extra": ["stime"]}),
               ("sys", ["clock_settime"], {}),
               ("watch", "/etc/localtime", "wa")],
     "suggest": _sys_lines(["adjtimex", "settimeofday"], "", "time-change", b32_extra=["stime"])
     + _sys_lines(["clock_settime"], "-F a0=0x0", "time-change")
     + _watch_lines(["/etc/localtime"], "wa", "time-change")},
    {"id": "COV-IDENT", "baselines": {"cis", "stig"},
     "why": "Changes to account databases are the primary persistence/privilege vector.",
     "items": [("watch", "/etc/passwd", "wa"), ("watch", "/etc/shadow", "wa"),
               ("watch", "/etc/group", "wa"), ("watch", "/etc/gshadow", "wa"),
               ("watch", "/etc/security/opasswd", "wa")],
     "suggest": _watch_lines(["/etc/group", "/etc/passwd", "/etc/gshadow", "/etc/shadow",
                              "/etc/security/opasswd"], "wa", "identity")},
    {"id": "COV-PAM", "baselines": {"cis"},
     "why": "PAM and NSS control authentication; silent edits enable backdoors.",
     "items": [("watch", "/etc/nsswitch.conf", "wa"), ("watch", "/etc/pam.conf", "wa"),
               ("watch", "/etc/pam.d", "wa")],
     "suggest": _watch_lines(["/etc/nsswitch.conf", "/etc/pam.conf", "/etc/pam.d"], "wa", "identity")},
    {"id": "COV-NETENV", "baselines": {"cis", "stig"},
     "why": "Hostname/hosts/issue tampering supports spoofing and phishing of admins.",
     "items": [("sys", ["sethostname", "setdomainname"], {}),
               ("watch", "/etc/issue", "wa"), ("watch", "/etc/issue.net", "wa"),
               ("watch", "/etc/hosts", "wa"), ("watch", "/etc/hostname", "wa"),
               ("any", ["/etc/sysconfig/network", "/etc/network", "/etc/netplan",
                        "/etc/NetworkManager"], "wa")],
     "suggest": _sys_lines(["sethostname", "setdomainname"], "", "system-locale")
     + _watch_lines(["/etc/issue", "/etc/issue.net", "/etc/hosts", "/etc/hostname",
                     "/etc/network/", "/etc/netplan/", "/etc/NetworkManager"], "wa", "system-locale")},
    {"id": "COV-MAC", "baselines": {"cis", "stig"},
     "why": "Disabling SELinux/AppArmor policy is a classic pre-exploitation step.",
     "items": [("any", ["/etc/selinux", "/etc/apparmor", "/etc/apparmor.d"], "wa")],
     "suggest": _watch_lines(["/etc/selinux", "/usr/share/selinux", "/etc/apparmor/",
                              "/etc/apparmor.d/"], "wa", "MAC-policy")},
    {"id": "COV-LOGIN", "baselines": {"cis", "stig"},
     "why": "Login records reveal brute force and unauthorized access.",
     "items": [("watch", "/var/log/lastlog", "wa"),
               ("any", ["/var/run/faillock", "/run/faillock", "/var/log/tallylog"], "wa")],
     "suggest": _watch_lines(["/var/log/lastlog", "/var/run/faillock"], "wa", "logins")},
    {"id": "COV-SESS", "baselines": {"cis", "stig"},
     "why": "utmp/wtmp/btmp edits are used to hide sessions.",
     "items": [("watch", "/var/run/utmp", "wa"), ("watch", "/var/log/wtmp", "wa"),
               ("watch", "/var/log/btmp", "wa")],
     "suggest": _watch_lines(["/var/run/utmp", "/var/log/wtmp", "/var/log/btmp"], "wa", "session")},
    {"id": "COV-PERM", "baselines": {"cis", "stig"},
     "why": "chmod/chown/xattr changes weaken file protections and plant setuid binaries.",
     "items": [("sys", ["chmod", "fchmod", "fchmodat"], {}),
               ("sys", ["chown", "fchown", "fchownat", "lchown"], {}),
               ("sys", ["setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr",
                        "fremovexattr"], {})],
     "suggest": _sys_lines(["chmod", "fchmod", "fchmodat"], _AUID, "perm_mod")
     + _sys_lines(["chown", "fchown", "fchownat", "lchown"], _AUID, "perm_mod")
     + _sys_lines(["setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr",
                   "fremovexattr"], _AUID, "perm_mod")},
    {"id": "COV-ACCESS", "baselines": {"cis", "stig"},
     "why": "Repeated EACCES/EPERM failures indicate probing for sensitive data.",
     "items": [("sys", ["creat", "open", "openat", "truncate", "ftruncate"], {"exit": "-EACCES"}),
               ("sys", ["creat", "open", "openat", "truncate", "ftruncate"], {"exit": "-EPERM"})],
     "suggest": _sys_lines(["creat", "open", "openat", "truncate", "ftruncate"],
                           "-F exit=-EACCES " + _AUID, "access")
     + _sys_lines(["creat", "open", "openat", "truncate", "ftruncate"],
                  "-F exit=-EPERM " + _AUID, "access")},
    {"id": "COV-MOUNT", "baselines": {"cis", "stig"},
     "why": "Mounting removable media is a data-exfiltration path.",
     "items": [("sys", ["mount"], {})],
     "suggest": _sys_lines(["mount"], _AUID, "mounts")},
    {"id": "COV-DELETE", "baselines": {"cis", "stig"},
     "why": "Deletion/rename events show evidence destruction.",
     "items": [("sys", ["unlink", "unlinkat", "rename", "renameat"], {})],
     "suggest": _sys_lines(["unlink", "unlinkat", "rename", "renameat"], _AUID, "delete")},
    {"id": "COV-SCOPE", "baselines": {"cis", "stig"},
     "why": "sudoers edits grant root silently.",
     "items": [("watch", "/etc/sudoers", "wa"), ("watch", "/etc/sudoers.d", "wa")],
     "suggest": _watch_lines(["/etc/sudoers", "/etc/sudoers.d"], "wa", "scope")},
    {"id": "COV-ACTION", "baselines": {"cis", "stig"},
     "why": "Commands run as another user (sudo -u) must be attributable to the real user.",
     "items": [("cmp", "uid!=euid", ["execve"])],
     "suggest": ["-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation",
                 "-a always,exit -F arch=b32 -C euid!=uid -F auid!=unset -S execve -k user_emulation"]},
    {"id": "COV-SUDOLOG", "baselines": {"cis"},
     "why": "Tampering with the sudo log hides privilege use.",
     "items": [("any", ["/var/log/sudo.log", "/var/log/sudo-io"], "wa")],
     "suggest": _watch_lines(["/var/log/sudo.log"], "wa", "sudo_log_file")},
    {"id": "COV-MODULE", "baselines": {"cis", "stig"},
     "why": "Loadable kernel modules are the rootkit insertion point.",
     "items": [("sys", ["init_module", "finit_module", "delete_module"], {}),
               ("any", ["/usr/bin/kmod", "/sbin/insmod", "/sbin/modprobe", "/usr/sbin/insmod",
                        "/usr/sbin/modprobe", "/sbin/rmmod", "/usr/sbin/rmmod"], "x")],
     "suggest": _sys_lines(["init_module", "finit_module", "delete_module"], _AUID, "kernel_modules",
                           b32_extra=["create_module", "query_module"])
     + ["-a always,exit -F path=/usr/bin/kmod -F perm=x " + _AUID + " -k kernel_modules"]},
    {"id": "COV-PRIV", "baselines": {"cis", "stig"},
     "why": "Every setuid/setgid program run by a user must be audited.",
     "items": [("priv",)],
     "suggest": []},
    {"id": "COV-CMDS", "baselines": {"cis", "stig"},
     "why": "Label/ACL/account changers bypass normal file-permission auditing.",
     "items": [("exec", "/usr/bin/chcon"), ("exec", "/usr/bin/setfacl"),
               ("exec", "/usr/bin/chacl"), ("exec", "/usr/sbin/usermod")],
     "suggest": ["-a always,exit -F path=" + p + " -F perm=x " + _AUID + " -k " + k
                 for p, k in (("/usr/bin/chcon", "perm_chng"), ("/usr/bin/setfacl", "perm_chng"),
                              ("/usr/bin/chacl", "perm_chng"), ("/usr/sbin/usermod", "usermod"))]},
    {"id": "COV-AUDITCFG", "baselines": {"stig"},
     "why": "An attacker disables auditing by editing its own configuration.",
     "items": [("watch", "/etc/audit", "wa"), ("any", ["/etc/libaudit.conf", "/etc/audisp",
                                                       "/etc/audit/plugins.d"], "wa")],
     "suggest": _watch_lines(["/etc/audit/", "/etc/libaudit.conf", "/etc/audisp/"], "wa", "auditconfig")},
    {"id": "COV-AUDITLOG", "baselines": {"stig"},
     "why": "Reading or deleting audit logs is anti-forensics.",
     "items": [("watch", "/var/log/audit", "wa")],
     "suggest": _watch_lines(["/var/log/audit/"], "wa", "audit-logs")},
    {"id": "COV-CRON", "baselines": {"stig"},
     "why": "cron is a common persistence mechanism.",
     "items": [("any", ["/etc/crontab", "/etc/cron.d", "/var/spool/cron"], "wa")],
     "suggest": _watch_lines(["/etc/crontab", "/etc/cron.d/", "/etc/cron.daily/",
                              "/var/spool/cron/"], "wa", "cron")},
    {"id": "COV-SSHD", "baselines": {"stig"},
     "why": "sshd_config edits can enable root login or weak auth.",
     "items": [("any", ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d"], "wa")],
     "suggest": _watch_lines(["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/"], "wa", "sshd")},
    {"id": "COV-HANDLE", "baselines": {"stig"},
     "why": "open_by_handle_at enables container breakout (the 'shocker' exploit class).",
     "items": [("sys", ["open_by_handle_at"], {"exit": "-EACCES"}),
               ("sys", ["open_by_handle_at"], {"exit": "-EPERM"})],
     "suggest": _sys_lines(["open_by_handle_at"], "-F exit=-EACCES " + _AUID, "access")
     + _sys_lines(["open_by_handle_at"], "-F exit=-EPERM " + _AUID, "access")},
]

# Expected privileged binaries (used when no --root setuid scan is possible)
STIG_PRIV_CMDS: List[str] = [
    "/usr/bin/su", "/usr/bin/sudo", "/usr/bin/newgrp", "/usr/bin/chsh", "/usr/bin/chfn",
    "/usr/bin/passwd", "/usr/bin/gpasswd", "/usr/bin/chage", "/usr/bin/mount", "/usr/bin/umount",
    "/usr/bin/crontab", "/usr/sbin/unix_chkpwd", "/usr/sbin/pam_timestamp_check",
    "/usr/libexec/openssh/ssh-keysign", "/usr/lib/openssh/ssh-keysign", "/usr/sbin/postdrop",
    "/usr/sbin/postqueue", "/usr/bin/pkexec",
]

_SETUID_DIRS = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/lib",
                "/usr/local/bin", "/usr/local/sbin", "/opt"]


def find_setuid(root: str, limit: int = 4000) -> List[str]:
    """Walk standard binary dirs under root and list setuid/setgid regular files (read-only)."""
    found: List[str] = []
    seen = 0
    rootp = Path(root or "/")
    for d in _SETUID_DIRS:
        base = under_root(root, d)
        if not base.is_dir() or base.is_symlink():
            continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            if dirpath.count(os.sep) - str(base).count(os.sep) > 4:
                dirnames[:] = []
            for fn in filenames:
                seen += 1
                if seen > limit * 50:
                    return sorted(set(found))
                fp = os.path.join(dirpath, fn)
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    rel = "/" + os.path.relpath(fp, str(rootp)) if str(rootp) != "/" else fp
                    found.append(rel)
                    if len(found) >= limit:
                        return sorted(set(found))
    return sorted(set(found))
