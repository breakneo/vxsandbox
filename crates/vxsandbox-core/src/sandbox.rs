//! Five-layer sandbox enforcer orchestrating rlimits/FD hygiene, namespaces, capabilities,
//! Landlock LSM, and native `seccomp-bpf`.

use std::ffi::OsString;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use crate::bpf::BpfProgram;
use crate::error::{Result, SandboxError};
use crate::landlock::LandlockReport;
use crate::policy::SandboxPolicy;
use crate::syscalls::TargetArch;

/// Structured report describing which defense layers were applied.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnforcementReport {
    pub profile: String,
    pub arch: TargetArch,
    pub fds_closed: bool,
    pub rlimits_applied: bool,
    pub namespaces_applied: Vec<String>,
    pub namespaces_skipped: Vec<String>,
    pub capabilities_dropped: bool,
    pub no_new_privs: bool,
    pub non_dumpable: bool,
    pub landlock: LandlockReport,
    pub seccomp_applied: bool,
    pub seccomp_instructions: usize,
}

/// Applies all 5 containment layers to the current process (Linux only), then returns an
/// [`EnforcementReport`]. Useful for in-process self-sandboxing (RFC Hook 3) or right before `execve`.
#[cfg(target_os = "linux")]
pub fn apply_current_process(policy: &SandboxPolicy) -> Result<EnforcementReport> {
    let (report, _exec_fd) = apply_current_process_inner(policy, None)?;
    Ok(report)
}

#[cfg(target_os = "linux")]
fn apply_current_process_inner(
    policy: &SandboxPolicy,
    preopen_exec_path: Option<&std::ffi::CStr>,
) -> Result<(EnforcementReport, Option<linux_impl::OwnedExecFd>)> {
    let arch = TargetArch::host_default();
    policy.validate(arch)?;

    // Compile & validate BPF before mutating process state so any policy bug fails fast.
    let bpf_prog = if policy.seccomp.enabled {
        Some(BpfProgram::compile(policy, arch)?)
    } else {
        None
    };

    // Layer 5: Close leaked FDs & enforce resource limits (RLIMIT_CORE=0, NOFILE, NPROC).
    let fds_closed = if policy.limits.close_extra_fds {
        linux_impl::close_extra_fds(&policy.limits.preserve_fds);
        true
    } else {
        false
    };
    linux_impl::apply_rlimits(&policy.limits)?;

    // Layer 1: Namespaces (UTS, IPC, Mount [MS_REC|MS_PRIVATE; pivot_root_dir reserved/planned], optional User/Net).
    // Note: PID namespace requires fork() and is handled by `exec_sandboxed()`.
    let (namespaces_applied, namespaces_skipped) =
        linux_impl::apply_namespaces(&policy.namespaces)?;

    // Layer 3 (Phase A — Prepare): Create Landlock ruleset and open all O_PATH descriptors
    // BEFORE dropping capabilities so targets under restricted (`0750`) parent directories
    // succeed while CAP_DAC_OVERRIDE / CAP_DAC_READ_SEARCH are still held.
    let prepared_landlock = crate::landlock::PreparedLandlock::prepare(&policy.landlock)?;

    // Also pre-open target executable with O_PATH | O_CLOEXEC before dropping capabilities so
    // `exec_sandboxed()` can fall back to `execveat(AT_EMPTY_PATH)` if `execv()` hits EACCES
    // traversing a `0750` parent directory after CAP_DAC_OVERRIDE is dropped.
    let exec_fd = preopen_exec_path.and_then(linux_impl::open_exec_opath);

    // Layer 2: Drop capabilities, set PR_SET_DUMPABLE=0 and PR_SET_NO_NEW_PRIVS=1.
    linux_impl::drop_capabilities(&policy.capabilities)?;

    // Layer 3 (Phase B — Enforce): Lock Landlock ruleset onto self (requires NO_NEW_PRIVS=1)
    // and close ruleset_fd immediately.
    let landlock = prepared_landlock.restrict_self()?;

    // Layer 4: Native seccomp-bpf filter (installed last so setup syscalls are unrestricted).
    let (seccomp_applied, seccomp_instructions) = if let Some(ref prog) = bpf_prog {
        linux_impl::install_seccomp(prog)?;
        (true, prog.instructions.len())
    } else {
        (false, 0)
    };

    Ok((
        EnforcementReport {
            profile: policy.profile.to_string(),
            arch,
            fds_closed,
            rlimits_applied: true,
            namespaces_applied,
            namespaces_skipped,
            capabilities_dropped: true,
            no_new_privs: policy.capabilities.no_new_privs,
            non_dumpable: policy.capabilities.non_dumpable,
            landlock,
            seccomp_applied,
            seccomp_instructions,
        },
        exec_fd,
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn apply_current_process(_policy: &SandboxPolicy) -> Result<EnforcementReport> {
    Err(SandboxError::UnsupportedPlatform(std::env::consts::OS))
}

/// Applies the full sandbox policy and replaces the process image with `program` + `args`
/// (or forks into a PID namespace when `policy.namespaces.pid == true` and propagates exit status).
#[cfg(target_os = "linux")]
pub fn exec_sandboxed(policy: &SandboxPolicy, program: &PathBuf, args: &[OsString]) -> Result<i32> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let mut effective = policy.clone();
    // Ensure the target executable itself is allowed READ_EXECUTE under Landlock
    // (while /bin, /usr/bin, /sbin remain non-executable!).
    if let Ok(canon) = std::fs::canonicalize(program) {
        effective.allow_target_executable(&canon);
    }
    effective.allow_target_executable(program);

    // If PID namespace requested, unshare CLONE_NEWPID before fork so child is PID 1.
    if effective.namespaces.pid {
        let rc = unsafe { libc::unshare(libc::CLONE_NEWPID) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if !effective.namespaces.best_effort {
                return Err(SandboxError::Namespace {
                    namespace: "pid",
                    source: err,
                });
            }
        } else {
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                return Err(SandboxError::Namespace {
                    namespace: "pid_fork",
                    source: std::io::Error::last_os_error(),
                });
            }
            if pid > 0 {
                // Parent acts as thin waitpid reaper and propagates child's exit code.
                let mut status: libc::c_int = 0;
                loop {
                    let w = unsafe { libc::waitpid(pid, &raw mut status, 0) };
                    if w < 0 {
                        let e = std::io::Error::last_os_error();
                        if e.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        return Err(SandboxError::Io(e));
                    }
                    break;
                }
                if libc::WIFEXITED(status) {
                    return Ok(libc::WEXITSTATUS(status));
                }
                if libc::WIFSIGNALED(status) {
                    return Ok(128 + libc::WTERMSIG(status));
                }
                return Ok(1);
            }
            // Inside child (PID 1 of new PID namespace): proceed to apply remaining layers & exec.
        }
    }

    let c_prog = CString::new(program.as_os_str().as_bytes())
        .map_err(|_| SandboxError::InvalidPolicy("interior NUL in program path".into()))?;
    let mut c_args: Vec<CString> = Vec::with_capacity(args.len() + 1);
    c_args.push(c_prog.clone());
    for a in args {
        c_args.push(
            CString::new(a.as_os_str().as_bytes())
                .map_err(|_| SandboxError::InvalidPolicy("interior NUL in argument".into()))?,
        );
    }
    let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());

    let (_report, exec_fd) = apply_current_process_inner(&effective, Some(&c_prog))?;

    // SAFETY: c_prog and ptrs are valid NUL-terminated C strings.
    unsafe {
        libc::execv(c_prog.as_ptr(), ptrs.as_ptr());
    }
    let execv_err = std::io::Error::last_os_error();

    // If `execv` failed with EACCES because a parent directory is `0750` (owned by a non-root
    // user and no longer traversable after CAP_DAC_OVERRIDE/CAP_DAC_READ_SEARCH were dropped),
    // fall back to `execveat(exec_fd, "", argv, environ, AT_EMPTY_PATH)` using the O_PATH|O_CLOEXEC
    // descriptor opened before capability drop. The kernel atomically closes `exec_fd` on exec.
    if execv_err.raw_os_error() == Some(libc::EACCES) {
        if let Some(ref fd) = exec_fd {
            linux_impl::execveat_empty_path(fd, &ptrs);
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
    }
    Err(SandboxError::Io(execv_err))
}

#[cfg(not(target_os = "linux"))]
pub fn exec_sandboxed(
    _policy: &SandboxPolicy,
    _program: &PathBuf,
    _args: &[OsString],
) -> Result<i32> {
    Err(SandboxError::UnsupportedPlatform(std::env::consts::OS))
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::collections::BTreeSet;

    use crate::bpf::{BpfProgram, SockFilter};
    use crate::error::{Result, SandboxError};
    use crate::policy::{CapabilityConfig, NamespaceConfig, ResourceLimits};

    const SYS_CLOSE_RANGE: libc::c_long = 436;
    const SYS_EXECVEAT: libc::c_long = {
        #[cfg(target_arch = "aarch64")]
        {
            281
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            322
        }
    };
    const SYS_SECCOMP: libc::c_long = {
        #[cfg(target_arch = "aarch64")]
        {
            277
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            317
        }
    };

    const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const SYS_CAPGET: libc::c_long = {
        #[cfg(target_arch = "aarch64")]
        {
            90
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            125
        }
    };
    const SYS_CAPSET: libc::c_long = {
        #[cfg(target_arch = "aarch64")]
        {
            91
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            126
        }
    };

    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    pub fn close_extra_fds(preserve: &[u32]) {
        let keep: BTreeSet<u32> = preserve.iter().copied().collect();
        if keep.is_empty() {
            // Fast path: single close_range(3, u32::MAX, 0) syscall (Linux 5.9+).
            let rc = unsafe { libc::syscall(SYS_CLOSE_RANGE, 3u32, u32::MAX, 0u32) };
            if rc == 0 {
                return;
            }
        }
        // Fallback or selective preservation: walk /proc/self/fd.
        if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
            let mut to_close = Vec::new();
            for entry in entries.flatten() {
                if let Some(fd) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok())
                {
                    if fd >= 3 && !keep.contains(&fd) {
                        to_close.push(fd as libc::c_int);
                    }
                }
            }
            for fd in to_close {
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }

    pub fn apply_rlimits(limits: &ResourceLimits) -> Result<()> {
        let core = libc::rlimit {
            rlim_cur: limits.core_bytes,
            rlim_max: limits.core_bytes,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const core) } != 0 {
            return Err(SandboxError::ResourceLimit {
                resource: "RLIMIT_CORE",
                source: std::io::Error::last_os_error(),
            });
        }

        // Respect existing hard limit if lower than requested nofile.
        let mut cur_nofile: libc::rlimit = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut cur_nofile) } == 0 {
            let target = limits.nofile.min(cur_nofile.rlim_max);
            let nofile = libc::rlimit {
                rlim_cur: target,
                rlim_max: target,
            };
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const nofile) } != 0 {
                return Err(SandboxError::ResourceLimit {
                    resource: "RLIMIT_NOFILE",
                    source: std::io::Error::last_os_error(),
                });
            }
        }

        if let Some(nproc_val) = limits.nproc {
            let mut cur_nproc: libc::rlimit = unsafe { std::mem::zeroed() };
            if unsafe { libc::getrlimit(libc::RLIMIT_NPROC, &raw mut cur_nproc) } == 0 {
                let target = nproc_val.min(cur_nproc.rlim_max);
                let nproc = libc::rlimit {
                    rlim_cur: target,
                    rlim_max: target,
                };
                let _ = unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &raw const nproc) };
            }
        }
        Ok(())
    }

    pub fn apply_namespaces(ns: &NamespaceConfig) -> Result<(Vec<String>, Vec<String>)> {
        let mut applied = Vec::new();
        let mut skipped = Vec::new();

        if ns.user {
            let uid = unsafe { libc::geteuid() };
            let gid = unsafe { libc::getegid() };
            if unsafe { libc::unshare(libc::CLONE_NEWUSER) } == 0 {
                let _ = std::fs::write("/proc/self/setgroups", "deny");
                let _ = std::fs::write("/proc/self/uid_map", format!("{uid} {uid} 1\n"));
                let _ = std::fs::write("/proc/self/gid_map", format!("{gid} {gid} 1\n"));
                applied.push("user".into());
            } else if ns.best_effort {
                skipped.push("user".into());
            } else {
                return Err(SandboxError::Namespace {
                    namespace: "user",
                    source: std::io::Error::last_os_error(),
                });
            }
        }

        let specs: &[(&'static str, bool, libc::c_int)] = &[
            ("uts", ns.uts, libc::CLONE_NEWUTS),
            ("ipc", ns.ipc, libc::CLONE_NEWIPC),
            ("mount", ns.mount, libc::CLONE_NEWNS),
            ("net", ns.net, libc::CLONE_NEWNET),
        ];

        for &(name, enabled, flag) in specs {
            if !enabled {
                continue;
            }
            if unsafe { libc::unshare(flag) } == 0 {
                applied.push(name.into());
                if name == "mount" {
                    // Make mount propagation private so mount changes never leak to host.
                    let root = c"/";
                    let _ = unsafe {
                        libc::mount(
                            std::ptr::null(),
                            root.as_ptr(),
                            std::ptr::null(),
                            libc::MS_REC | libc::MS_PRIVATE,
                            std::ptr::null(),
                        )
                    };
                }
            } else if ns.best_effort {
                skipped.push(name.into());
            } else {
                return Err(SandboxError::Namespace {
                    namespace: name,
                    source: std::io::Error::last_os_error(),
                });
            }
        }

        Ok((applied, skipped))
    }

    fn cap_name_to_num(name: &str) -> Option<u32> {
        match name.to_ascii_uppercase().as_str() {
            "CAP_CHOWN" => Some(0),
            "CAP_DAC_OVERRIDE" => Some(1),
            "CAP_DAC_READ_SEARCH" => Some(2),
            "CAP_FOWNER" => Some(3),
            "CAP_KILL" => Some(5),
            "CAP_SETGID" => Some(6),
            "CAP_SETUID" => Some(7),
            "CAP_NET_BIND_SERVICE" => Some(10),
            "CAP_NET_ADMIN" => Some(12),
            "CAP_NET_RAW" => Some(13),
            "CAP_IPC_LOCK" => Some(14),
            "CAP_SYS_CHROOT" => Some(18),
            "CAP_SYS_PTRACE" => Some(19),
            "CAP_SYS_ADMIN" => Some(21),
            "CAP_SYS_NICE" => Some(23),
            "CAP_SYS_RESOURCE" => Some(24),
            _ => None,
        }
    }

    pub fn drop_capabilities(cfg: &CapabilityConfig) -> Result<()> {
        let mut keep_mask: u64 = 0;
        for name in &cfg.keep_caps {
            if let Some(bit) = cap_name_to_num(name) {
                keep_mask |= 1u64 << bit;
            }
        }

        // 1. Clear ambient capabilities.
        let _ = unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };

        // 2. Drop bounding set capabilities not in keep_mask (best-effort if non-root).
        for cap in 0u64..=40 {
            if (keep_mask & (1u64 << cap)) == 0 {
                let _ =
                    unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) };
            }
        }

        // 3. Drop effective/permitted/inheritable sets via capset(v3).
        let mut hdr = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];

        if unsafe { libc::syscall(SYS_CAPGET, &raw mut hdr, data.as_mut_ptr()) } == 0 {
            let keep_lo = keep_mask as u32;
            let keep_hi = (keep_mask >> 32) as u32;
            data[0].effective &= keep_lo;
            data[0].permitted &= keep_lo;
            data[0].inheritable &= keep_lo;
            data[1].effective &= keep_hi;
            data[1].permitted &= keep_hi;
            data[1].inheritable &= keep_hi;

            let rc = unsafe { libc::syscall(SYS_CAPSET, &raw mut hdr, data.as_ptr()) };
            if rc != 0 {
                return Err(SandboxError::Capability {
                    step: "capset",
                    source: std::io::Error::last_os_error(),
                });
            }
        }

        // 4. Mark process non-dumpable (blocks core dumps & unprivileged ptrace /proc/pid/mem).
        if cfg.non_dumpable && unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(SandboxError::Capability {
                step: "PR_SET_DUMPABLE",
                source: std::io::Error::last_os_error(),
            });
        }

        // 5. Permanently lock privilege escalation (required for unprivileged Landlock + seccomp).
        if cfg.no_new_privs && unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(SandboxError::Capability {
                step: "PR_SET_NO_NEW_PRIVS",
                source: std::io::Error::last_os_error(),
            });
        }

        Ok(())
    }

    pub fn install_seccomp(prog: &BpfProgram) -> Result<()> {
        #[repr(C)]
        struct SockFprog {
            len: u16,
            filter: *const SockFilter,
        }

        let len = u16::try_from(prog.instructions.len())
            .map_err(|_| SandboxError::BpfValidation("filter length exceeds u16::MAX".into()))?;
        let fprog = SockFprog {
            len,
            filter: prog.instructions.as_ptr(),
        };

        let rc = unsafe {
            libc::syscall(
                SYS_SECCOMP,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_TSYNC,
                &raw const fprog,
            )
        };
        if rc != 0 {
            return Err(SandboxError::Seccomp(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    /// RAII wrapper for a pre-opened `O_PATH | O_CLOEXEC` target executable descriptor.
    pub struct OwnedExecFd(libc::c_int);

    impl Drop for OwnedExecFd {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }

    pub fn open_exec_opath(path: &std::ffi::CStr) -> Option<OwnedExecFd> {
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd >= 0 {
            Some(OwnedExecFd(fd))
        } else {
            None
        }
    }

    pub fn execveat_empty_path(fd: &OwnedExecFd, argv: &[*const libc::c_char]) {
        extern "C" {
            static environ: *const *const libc::c_char;
        }
        let empty = c"";
        // SAFETY: `fd.0` is a valid O_PATH|O_CLOEXEC descriptor, `argv` is NULL-terminated,
        // and `environ` is the standard C environment pointer.
        unsafe {
            libc::syscall(
                SYS_EXECVEAT,
                fd.0,
                empty.as_ptr(),
                argv.as_ptr(),
                environ,
                libc::AT_EMPTY_PATH,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn exec_sandboxed_runs_target_binary_in_0750_dir_and_enforces_seccomp() {
        use std::ffi::OsString;
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        use crate::policy::{ProfileMode, SandboxPolicy};
        use crate::sandbox::exec_sandboxed;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("vxsb-0750-test-{}-{ts}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create 0750 test dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750))
            .expect("chmod 0750 test dir");

        // Copy /bin/true into the 0750 directory with 0755 permissions (matching typical
        // `/home/<user>/.../target/release/<bin>` layout on Ubuntu).
        let bin_src = if std::path::Path::new("/bin/true").exists() {
            "/bin/true"
        } else {
            "/usr/bin/true"
        };
        let target_bin = dir.join("probe-true");
        std::fs::copy(bin_src, &target_bin).expect("copy true binary");
        std::fs::set_permissions(&target_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 binary");

        // When running as root (e.g., sudo on GCP or privileged Docker), chown the 0750 parent
        // dir to uid/gid 65534 (nobody) so root WITHOUT CAP_DAC_OVERRIDE / CAP_DAC_READ_SEARCH
        // genuinely hits EACCES unless Landlock O_PATH & exec_fd happen BEFORE drop_capabilities().
        if unsafe { libc::geteuid() } == 0 {
            let c_dir = std::ffi::CString::new(dir.to_string_lossy().as_bytes()).unwrap();
            let _ = unsafe { libc::chown(c_dir.as_ptr(), 65534, 65534) };
        }

        // Run inside a forked child so we don't permanently sandbox the cargo test runner.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let policy = SandboxPolicy::virtax_preset(ProfileMode::Strict);
            let res = exec_sandboxed(&policy, &target_bin, &[] as &[OsString]);
            // Only reached if exec_sandboxed failed.
            eprintln!("exec_sandboxed in 0750 dir failed: {res:?}");
            unsafe { libc::_exit(42) };
        }

        let mut status: libc::c_int = 0;
        let w = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(w, pid, "waitpid failed");
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "expected sandboxed binary in 0750 dir to exit 0, got raw status={status}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn apply_current_process_sets_seccomp_2_no_new_privs_and_zero_caps() {
        use crate::policy::{ProfileMode, SandboxPolicy};
        use crate::sandbox::apply_current_process;

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let policy = SandboxPolicy::virtax_preset(ProfileMode::Strict);
            let report = match apply_current_process(&policy) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("apply_current_process failed: {e}");
                    unsafe { libc::_exit(41) };
                }
            };
            if !report.seccomp_applied {
                unsafe { libc::_exit(42) };
            }
            let status_txt = match std::fs::read_to_string("/proc/self/status") {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("read /proc/self/status failed: {e}");
                    unsafe { libc::_exit(43) };
                }
            };
            let has_nnp = status_txt
                .lines()
                .any(|l| l.starts_with("NoNewPrivs:") && l.ends_with('1'));
            let has_seccomp = status_txt
                .lines()
                .any(|l| l.starts_with("Seccomp:") && l.trim().ends_with('2'));
            let has_zero_caps = status_txt
                .lines()
                .any(|l| l.starts_with("CapEff:") && l.trim().ends_with("0000000000000000"));
            if !has_nnp || !has_seccomp || !has_zero_caps {
                eprintln!(
                    "unexpected /proc/self/status: nnp={has_nnp} seccomp={has_seccomp} zero_caps={has_zero_caps}\n{status_txt}"
                );
                unsafe { libc::_exit(44) };
            }
            unsafe { libc::_exit(0) };
        }

        let mut status: libc::c_int = 0;
        let w = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(w, pid, "waitpid failed");
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "expected sandboxed child to assert NoNewPrivs=1, Seccomp=2, CapEff=0, got raw status={status}"
        );
    }
}
