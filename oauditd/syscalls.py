"""Syscall name tables (x86_64 / i386) and arch aliases used for coverage."""

from __future__ import annotations

from typing import Dict, Set

_COMMON_SYSCALLS = set("""
read write open close stat fstat lstat poll lseek mmap mprotect munmap brk ioctl access pipe
select dup dup2 pause nanosleep getpid sendfile socket connect accept sendto recvfrom bind
listen clone fork vfork execve exit wait4 kill uname fcntl flock fsync truncate ftruncate
getdents getcwd chdir fchdir rename mkdir rmdir creat link unlink symlink readlink chmod
fchmod chown fchown lchown umask gettimeofday getrlimit getrusage sysinfo times ptrace getuid
syslog getgid setuid setgid geteuid getegid setpgid getppid setsid setreuid setregid
getgroups setgroups setresuid setresgid setfsuid setfsgid capget capset mknod personality
statfs fstatfs sched_setparam mlock munlock mlockall pivot_root prctl adjtimex setrlimit
chroot sync acct settimeofday mount umount2 swapon swapoff reboot sethostname setdomainname
iopl ioperm init_module delete_module quotactl setxattr lsetxattr fsetxattr getxattr
lgetxattr fgetxattr listxattr removexattr lremovexattr fremovexattr tkill time futex
clock_settime clock_gettime clock_adjtime exit_group epoll_wait tgkill utimes mbind
kexec_load kexec_file_load waitid add_key request_key keyctl ioprio_set inotify_init
inotify_add_watch openat mkdirat mknodat fchownat futimesat newfstatat unlinkat renameat
linkat symlinkat readlinkat fchmodat faccessat faccessat2 pselect6 ppoll unshare splice tee
utimensat timerfd_create fallocate accept4 dup3 pipe2 perf_event_open name_to_handle_at
open_by_handle_at syncfs setns process_vm_readv process_vm_writev finit_module
sched_setattr renameat2 seccomp getrandom memfd_create bpf execveat userfaultfd
membarrier mlock2 copy_file_range preadv2 pwritev2 pkey_mprotect statx io_uring_setup
io_uring_enter io_uring_register open_tree move_mount fsopen fsconfig fsmount fspick
pidfd_open clone3 close_range openat2 pidfd_getfd process_madvise mount_setattr
landlock_create_ruleset landlock_add_rule landlock_restrict_self memfd_secret
process_mrelease fchmodat2 umount all
""".split())

SYSCALLS_B64: Set[str] = _COMMON_SYSCALLS - {"umount", "time"} | {"time"}
SYSCALLS_B32: Set[str] = (_COMMON_SYSCALLS - {"umount2"}) | {
    "stime", "chown32", "fchown32", "lchown32", "setuid32", "setgid32", "setreuid32",
    "setregid32", "setresuid32", "setresgid32", "socketcall", "ipc", "umount2", "umount",
    "fstatat64", "truncate64", "ftruncate64", "statfs64", "fcntl64", "create_module",
    "query_module", "clock_settime64", "clock_adjtime64",
}
SYSCALLS_B64 |= {"create_module", "query_module"}  # accepted by auditctl tables (old kernels)

ARCH_ALIASES: Dict[str, str] = {
    "b64": "b64", "x86_64": "b64", "aarch64": "b64", "ppc64": "b64", "ppc64le": "b64",
    "s390x": "b64", "riscv64": "b64",
    "b32": "b32", "i386": "b32", "i686": "b32", "armv7l": "b32", "arm": "b32", "ppc": "b32",
}

VALID_LISTS = {"exit", "task", "user", "exclude", "filesystem", "io_uring", "entry"}
VALID_ACTIONS = {"always", "never", "possible"}
