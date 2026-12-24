//! Linux `x86_64` and `aarch64` syscall tables and Virtax VMM v0.1.19 allowlists.

use serde::{Deserialize, Serialize};

/// Target Linux CPU architecture for `seccomp-bpf` compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetArch {
    X86_64,
    Aarch64,
}

impl TargetArch {
    /// Returns the architecture matching the current build target (defaulting to `X86_64` on non-Linux hosts if needed).
    #[must_use]
    pub const fn host_default() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Self::X86_64
        }
    }

    /// Linux `AUDIT_ARCH_*` constant checked at the start of every BPF program.
    #[must_use]
    pub const fn audit_arch(self) -> u32 {
        match self {
            // EM_X86_64 (62) | __AUDIT_ARCH_64BIT (0x8000_0000) | __AUDIT_ARCH_LE (0x4000_0000)
            Self::X86_64 => 0xC000_003E,
            // EM_AARCH64 (183) | __AUDIT_ARCH_64BIT (0x8000_0000) | __AUDIT_ARCH_LE (0x4000_0000)
            Self::Aarch64 => 0xC000_00B7,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

impl std::fmt::Display for TargetArch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Risk classification for syscalls reported during `audit` drift analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyscallRisk {
    Low,
    Medium,
    High,
    Critical,
}

/// Syscall name -> number table for Linux `x86_64`.
const X86_64_TABLE: &[(&str, u32)] = &[
    ("read", 0),
    ("write", 1),
    ("open", 2),
    ("close", 3),
    ("stat", 4),
    ("fstat", 5),
    ("lstat", 6),
    ("poll", 7),
    ("lseek", 8),
    ("mmap", 9),
    ("mprotect", 10),
    ("munmap", 11),
    ("brk", 12),
    ("rt_sigaction", 13),
    ("rt_sigprocmask", 14),
    ("rt_sigreturn", 15),
    ("ioctl", 16),
    ("pread64", 17),
    ("pwrite64", 18),
    ("readv", 19),
    ("writev", 20),
    ("access", 21),
    ("pipe", 22),
    ("select", 23),
    ("sched_yield", 24),
    ("mremap", 25),
    ("msync", 26),
    ("mincore", 27),
    ("madvise", 28),
    ("dup", 32),
    ("dup2", 33),
    ("nanosleep", 35),
    ("getpid", 39),
    ("socket", 41),
    ("connect", 42),
    ("accept", 43),
    ("sendto", 44),
    ("recvfrom", 45),
    ("sendmsg", 46),
    ("recvmsg", 47),
    ("shutdown", 48),
    ("bind", 49),
    ("listen", 50),
    ("getsockname", 51),
    ("getpeername", 52),
    ("socketpair", 53),
    ("setsockopt", 54),
    ("getsockopt", 55),
    ("clone", 56),
    ("fork", 57),
    ("vfork", 58),
    ("execve", 59),
    ("exit", 60),
    ("wait4", 61),
    ("kill", 62),
    ("uname", 63),
    ("fcntl", 72),
    ("flock", 73),
    ("fsync", 74),
    ("fdatasync", 75),
    ("truncate", 76),
    ("ftruncate", 77),
    ("getdents", 78),
    ("getcwd", 79),
    ("chdir", 80),
    ("rename", 82),
    ("mkdir", 83),
    ("rmdir", 84),
    ("unlink", 87),
    ("readlink", 89),
    ("chmod", 90),
    ("fchmod", 91),
    ("umask", 95),
    ("gettimeofday", 96),
    ("getrlimit", 97),
    ("getrusage", 98),
    ("sysinfo", 99),
    ("times", 100),
    ("ptrace", 101),
    ("getuid", 102),
    ("getgid", 104),
    ("setuid", 105),
    ("setgid", 106),
    ("geteuid", 107),
    ("getegid", 108),
    ("setpgid", 109),
    ("getppid", 110),
    ("setsid", 112),
    ("getresuid", 118),
    ("getresgid", 120),
    ("capget", 125),
    ("capset", 126),
    ("rt_sigtimedwait", 128),
    ("sigaltstack", 131),
    ("statfs", 137),
    ("fstatfs", 138),
    ("setpriority", 141),
    ("sched_setparam", 142),
    ("sched_getparam", 143),
    ("sched_setscheduler", 144),
    ("sched_getscheduler", 145),
    ("mlock", 149),
    ("munlock", 150),
    ("pivot_root", 155),
    ("prctl", 157),
    ("arch_prctl", 158),
    ("mount", 165),
    ("umount2", 166),
    ("init_module", 175),
    ("gettid", 186),
    ("futex", 202),
    ("sched_setaffinity", 203),
    ("sched_getaffinity", 204),
    ("epoll_create", 213),
    ("getdents64", 217),
    ("set_tid_address", 218),
    ("restart_syscall", 219),
    ("clock_gettime", 228),
    ("clock_getres", 229),
    ("clock_nanosleep", 230),
    ("exit_group", 231),
    ("epoll_wait", 232),
    ("epoll_ctl", 233),
    ("tgkill", 234),
    ("kexec_load", 246),
    ("openat", 257),
    ("mkdirat", 258),
    ("newfstatat", 262),
    ("unlinkat", 263),
    ("renameat", 264),
    ("readlinkat", 267),
    ("fchmodat", 268),
    ("faccessat", 269),
    ("pselect6", 270),
    ("ppoll", 271),
    ("unshare", 272),
    ("set_robust_list", 273),
    ("get_robust_list", 274),
    ("splice", 275),
    ("epoll_pwait", 281),
    ("timerfd_create", 283),
    ("fallocate", 285),
    ("timerfd_settime", 286),
    ("timerfd_gettime", 287),
    ("accept4", 288),
    ("signalfd4", 289),
    ("eventfd2", 290),
    ("epoll_create1", 291),
    ("dup3", 292),
    ("pipe2", 293),
    ("preadv", 295),
    ("pwritev", 296),
    ("recvmmsg", 299),
    ("prlimit64", 302),
    ("sendmmsg", 307),
    ("setns", 308),
    ("getcpu", 309),
    ("process_vm_readv", 310),
    ("process_vm_writev", 311),
    ("finit_module", 313),
    ("sched_setattr", 314),
    ("sched_getattr", 315),
    ("renameat2", 316),
    ("seccomp", 317),
    ("getrandom", 318),
    ("memfd_create", 319),
    ("bpf", 321),
    ("execveat", 322),
    ("userfaultfd", 323),
    ("membarrier", 324),
    ("preadv2", 327),
    ("pwritev2", 328),
    ("statx", 332),
    ("rseq", 334),
    ("pidfd_send_signal", 424),
    ("io_uring_setup", 425),
    ("clone3", 435),
    ("close_range", 436),
    ("openat2", 437),
    ("faccessat2", 439),
    ("epoll_pwait2", 441),
    ("landlock_create_ruleset", 444),
    ("landlock_add_rule", 445),
    ("landlock_restrict_self", 446),
    ("futex_waitv", 449),
];

/// Syscall name -> number table for Linux `aarch64`.
const AARCH64_TABLE: &[(&str, u32)] = &[
    ("getcwd", 17),
    ("eventfd2", 19),
    ("epoll_create1", 20),
    ("epoll_ctl", 21),
    ("epoll_pwait", 22),
    ("dup", 23),
    ("dup3", 24),
    ("fcntl", 25),
    ("ioctl", 29),
    ("flock", 32),
    ("mkdirat", 34),
    ("unlinkat", 35),
    ("renameat", 38),
    ("umount2", 39),
    ("mount", 40),
    ("pivot_root", 41),
    ("statfs", 43),
    ("fstatfs", 44),
    ("truncate", 45),
    ("ftruncate", 46),
    ("fallocate", 47),
    ("faccessat", 48),
    ("chdir", 49),
    ("fchmod", 52),
    ("fchmodat", 53),
    ("openat", 56),
    ("close", 57),
    ("pipe2", 59),
    ("getdents64", 61),
    ("lseek", 62),
    ("read", 63),
    ("write", 64),
    ("readv", 65),
    ("writev", 66),
    ("pread64", 67),
    ("pwrite64", 68),
    ("preadv", 69),
    ("pwritev", 70),
    ("pselect6", 72),
    ("ppoll", 73),
    ("signalfd4", 74),
    ("splice", 76),
    ("readlinkat", 78),
    ("newfstatat", 79),
    ("fstat", 80),
    ("fsync", 82),
    ("fdatasync", 83),
    ("timerfd_create", 85),
    ("timerfd_settime", 86),
    ("timerfd_gettime", 87),
    ("capget", 90),
    ("capset", 91),
    ("exit", 93),
    ("exit_group", 94),
    ("set_tid_address", 96),
    ("unshare", 97),
    ("futex", 98),
    ("set_robust_list", 99),
    ("get_robust_list", 100),
    ("nanosleep", 101),
    ("kexec_load", 104),
    ("init_module", 105),
    ("clock_gettime", 113),
    ("clock_getres", 114),
    ("clock_nanosleep", 115),
    ("ptrace", 117),
    ("sched_setparam", 118),
    ("sched_setscheduler", 119),
    ("sched_getscheduler", 120),
    ("sched_getparam", 121),
    ("sched_setaffinity", 122),
    ("sched_getaffinity", 123),
    ("sched_yield", 124),
    ("restart_syscall", 128),
    ("kill", 129),
    ("tgkill", 131),
    ("sigaltstack", 132),
    ("rt_sigaction", 134),
    ("rt_sigprocmask", 135),
    ("rt_sigtimedwait", 137),
    ("rt_sigreturn", 139),
    ("setpriority", 140),
    ("setgid", 144),
    ("setuid", 146),
    ("getresuid", 148),
    ("getresgid", 150),
    ("setpgid", 154),
    ("setsid", 157),
    ("uname", 160),
    ("getrusage", 165),
    ("umask", 166),
    ("prctl", 167),
    ("getcpu", 168),
    ("gettimeofday", 169),
    ("getpid", 172),
    ("getppid", 173),
    ("getuid", 174),
    ("geteuid", 175),
    ("getgid", 176),
    ("getegid", 177),
    ("gettid", 178),
    ("sysinfo", 179),
    ("socket", 198),
    ("socketpair", 199),
    ("bind", 200),
    ("listen", 201),
    ("accept", 202),
    ("connect", 203),
    ("getsockname", 204),
    ("getpeername", 205),
    ("sendto", 206),
    ("recvfrom", 207),
    ("setsockopt", 208),
    ("getsockopt", 209),
    ("shutdown", 210),
    ("sendmsg", 211),
    ("recvmsg", 212),
    ("brk", 214),
    ("munmap", 215),
    ("mremap", 216),
    ("clone", 220),
    ("execve", 221),
    ("mmap", 222),
    ("mprotect", 226),
    ("msync", 227),
    ("mlock", 228),
    ("munlock", 229),
    ("mincore", 232),
    ("madvise", 233),
    ("accept4", 242),
    ("recvmmsg", 243),
    ("wait4", 260),
    ("prlimit64", 261),
    ("setns", 268),
    ("sendmmsg", 269),
    ("process_vm_readv", 270),
    ("process_vm_writev", 271),
    ("finit_module", 273),
    ("sched_setattr", 274),
    ("sched_getattr", 275),
    ("renameat2", 276),
    ("seccomp", 277),
    ("getrandom", 278),
    ("memfd_create", 279),
    ("bpf", 280),
    ("execveat", 281),
    ("userfaultfd", 282),
    ("membarrier", 283),
    ("preadv2", 286),
    ("pwritev2", 287),
    ("statx", 291),
    ("rseq", 293),
    ("pidfd_send_signal", 424),
    ("io_uring_setup", 425),
    ("clone3", 435),
    ("close_range", 436),
    ("openat2", 437),
    ("faccessat2", 439),
    ("epoll_pwait2", 441),
    ("landlock_create_ruleset", 444),
    ("landlock_add_rule", 445),
    ("landlock_restrict_self", 446),
    ("futex_waitv", 449),
];

/// Looks up a syscall number by canonical name for `arch`.
#[must_use]
pub fn syscall_number(arch: TargetArch, name: &str) -> Option<u32> {
    let table = match arch {
        TargetArch::X86_64 => X86_64_TABLE,
        TargetArch::Aarch64 => AARCH64_TABLE,
    };
    table.iter().find(|(n, _)| *n == name).map(|(_, nr)| *nr)
}

/// Looks up a canonical syscall name by number for `arch`.
#[must_use]
pub fn syscall_name(arch: TargetArch, nr: u32) -> Option<&'static str> {
    let table = match arch {
        TargetArch::X86_64 => X86_64_TABLE,
        TargetArch::Aarch64 => AARCH64_TABLE,
    };
    table.iter().find(|(_, num)| *num == nr).map(|(n, _)| *n)
}

/// Classifies the security risk of adding a syscall to a VMM allowlist.
#[must_use]
pub fn classify_risk(name: &str) -> SyscallRisk {
    match name {
        "ptrace" | "mount" | "umount2" | "pivot_root" | "unshare" | "setns" | "bpf"
        | "kexec_load" | "init_module" | "finit_module" | "process_vm_readv"
        | "process_vm_writev" | "io_uring_setup" | "userfaultfd" | "setuid" | "setgid"
        | "capset" => SyscallRisk::Critical,
        "execve" | "execveat" | "fork" | "vfork" | "kill" | "pidfd_send_signal" | "seccomp" => {
            SyscallRisk::High
        }
        "socket" | "connect" | "bind" | "listen" | "accept" | "accept4" | "sendto" | "sendmsg"
        | "ioctl" | "prctl" | "clone" | "clone3" => SyscallRisk::Medium,
        _ => SyscallRisk::Low,
    }
}

/// Core runtime syscalls required by `virtax-vmm` v0.1.19 in steady-state (`strict`) mode.
///
/// Derived from real `boxd-sh/virtax` v0.1.19 crates:
/// - `kvm-ioctls` (`ioctl`, `mmap`, `munmap`, `madvise`)
/// - `virtax-host-module` (`/dev/virtax-memory` `openat`, `ioctl`, `mmap`, `read`)
/// - `tokio` + `tonic` over Unix sockets (`epoll_*`, `eventfd2`, `timerfd_*`, `futex`, `recv*`, `send*`)
/// - `vhost-user` + `virtio-vsock` + `virtio-net` (`readv`, `writev`, `pread*`, `pwrite*`, `ppoll`)
/// - Rust std / glibc allocator & threads (`brk`, `mprotect`, `clone`, `clone3`, `rt_sig*`, `getrandom`, `rseq`)
///
/// NOTE: `socket` is intentionally NOT in the unconditional list — it is compiled with
/// argument-level BPF filtering (`AF_UNIX` always; `AF_INET + SOCK_DGRAM` only when host TAP
/// `SIOCGIFFLAGS` is enabled). `execve` is excluded here and only enabled during launcher transition
/// when configured (`allow_initial_exec = true`).
#[must_use]
pub fn virtax_strict_syscalls(arch: TargetArch) -> Vec<&'static str> {
    let mut list = vec![
        // Core I/O & descriptors
        "read",
        "write",
        "readv",
        "writev",
        "pread64",
        "pwrite64",
        "preadv",
        "pwritev",
        "preadv2",
        "pwritev2",
        "close",
        "lseek",
        "fcntl",
        "dup",
        "dup3",
        "pipe2",
        "ioctl",
        "fsync",
        "fdatasync",
        "fstat",
        "newfstatat",
        "statx",
        "fstatfs",
        "getdents64",
        "readlinkat",
        "openat",
        "faccessat",
        "faccessat2",
        "getcwd",
        // Memory management (KVM guest RAM, virtio-mem, Rust allocator)
        "mmap",
        "munmap",
        "mprotect",
        "mremap",
        "madvise",
        "brk",
        "msync",
        "mincore",
        "membarrier",
        // Event loop & timers (tokio, virtio-vsock, KVM vCPU wakeup)
        "epoll_create1",
        "epoll_ctl",
        "epoll_pwait",
        "epoll_pwait2",
        "eventfd2",
        "timerfd_create",
        "timerfd_settime",
        "timerfd_gettime",
        "signalfd4",
        "ppoll",
        "pselect6",
        "clock_gettime",
        "clock_getres",
        "clock_nanosleep",
        "nanosleep",
        "gettimeofday",
        // IPC over Unix sockets (orders gRPC, storage gRPC, vhost-user)
        "socketpair",
        "connect",
        "bind",
        "listen",
        "accept",
        "accept4",
        "sendto",
        "recvfrom",
        "sendmsg",
        "recvmsg",
        "sendmmsg",
        "recvmmsg",
        "shutdown",
        "getsockname",
        "getpeername",
        "setsockopt",
        "getsockopt",
        // Threads, signals & synchronization (vCPU threads + tokio worker threads)
        "futex",
        "futex_waitv",
        "clone",
        "clone3",
        "set_tid_address",
        "set_robust_list",
        "get_robust_list",
        "rseq",
        "rt_sigaction",
        "rt_sigprocmask",
        "rt_sigreturn",
        "rt_sigtimedwait",
        "sigaltstack",
        "tgkill",
        "restart_syscall",
        "sched_yield",
        "sched_getaffinity",
        "exit",
        "exit_group",
        // Process identity & entropy
        "getpid",
        "getppid",
        "gettid",
        "getuid",
        "geteuid",
        "getgid",
        "getegid",
        "getresuid",
        "getresgid",
        "getrandom",
        "uname",
        "sysinfo",
        "getrusage",
        "prlimit64",
        "getcpu",
    ];
    if arch == TargetArch::X86_64 {
        list.extend_from_slice(&[
            "open",
            "stat",
            "lstat",
            "poll",
            "access",
            "pipe",
            "dup2",
            "select",
            "epoll_create",
            "epoll_wait",
            "readlink",
            "arch_prctl",
            "getrlimit",
        ]);
    }
    list
}

/// Additional syscalls required for full `virtax-vmm` v0.1.19 lifecycle operations
/// (`Start`, `Prepare`, `Restore`, `Save`, `Resize`, `Throttle`, `Plug`/`Unplug`, EROFS assets).
#[must_use]
pub fn virtax_lifecycle_extra_syscalls(arch: TargetArch) -> Vec<&'static str> {
    let mut list = vec![
        // Plain guest memory & virtio-balloon/virtio-mem hole punching
        "memfd_create",
        "fallocate",
        "ftruncate",
        "truncate",
        // Asset cache creation & atomic .seen rename (worker/vmm/src/assets/mod.rs)
        "mkdirat",
        "unlinkat",
        "renameat",
        "renameat2",
        "fchmod",
        "fchmodat",
        "flock",
        "statfs",
        "umask",
        // VMM lifecycle control (Throttle RPC, worker setsid, child reaping)
        "setsid",
        "sched_setaffinity",
        "setpriority",
        "sched_getparam",
        "sched_getscheduler",
        "mlock",
        "munlock",
        "wait4",
        "splice",
        "close_range",
        "openat2",
    ];
    if arch == TargetArch::X86_64 {
        list.extend_from_slice(&["mkdir", "rmdir", "unlink", "rename", "chmod", "getdents"]);
    }
    list
}

/// Syscalls that are explicitly dangerous and ALWAYS flagged/denied unless audit mode logs them.
pub const FORBIDDEN_ESCAPE_SYSCALLS: &[&str] = &[
    "ptrace",
    "mount",
    "umount2",
    "pivot_root",
    "unshare",
    "setns",
    "bpf",
    "kexec_load",
    "init_module",
    "finit_module",
    "process_vm_readv",
    "process_vm_writev",
    "io_uring_setup",
    "userfaultfd",
    "setuid",
    "setgid",
    "capset",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_preset_syscalls_resolve_on_both_arches() {
        for arch in [TargetArch::X86_64, TargetArch::Aarch64] {
            for name in virtax_strict_syscalls(arch) {
                assert!(
                    syscall_number(arch, name).is_some(),
                    "missing strict syscall {name} on {arch}"
                );
            }
            for name in virtax_lifecycle_extra_syscalls(arch) {
                assert!(
                    syscall_number(arch, name).is_some(),
                    "missing lifecycle syscall {name} on {arch}"
                );
            }
            for name in FORBIDDEN_ESCAPE_SYSCALLS {
                assert!(
                    syscall_number(arch, name).is_some(),
                    "missing forbidden syscall {name} on {arch}"
                );
            }
        }
    }

    #[test]
    fn forbidden_syscalls_never_appear_in_presets() {
        for arch in [TargetArch::X86_64, TargetArch::Aarch64] {
            let strict = virtax_strict_syscalls(arch);
            let extra = virtax_lifecycle_extra_syscalls(arch);
            for bad in FORBIDDEN_ESCAPE_SYSCALLS {
                assert!(!strict.contains(bad), "{bad} leaked into strict({arch})");
                assert!(!extra.contains(bad), "{bad} leaked into lifecycle({arch})");
            }
        }
    }
}
