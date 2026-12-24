//! Landlock LSM ABI v1–v6 graceful degradation planner & Linux enforcer.
//!
//! Designed specifically for Ubuntu 26.04 LTS (`kernel 7.0.0-1022-gcp`, Landlock ABI v6) while
//! cleanly degrading across Linux 5.13+ (ABI v1–v5) without `EINVAL` failures.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::policy::{LandlockConfig, PathAccess};

// Landlock filesystem access bitflags (Linux UAPI <linux/landlock.h>)
pub const ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const ACCESS_FS_REFER: u64 = 1 << 13; // ABI v2
pub const ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI v3
pub const ACCESS_FS_IOCTL_DEV: u64 = 1 << 15; // ABI v5

// Landlock network access bitflags (ABI v4, Linux 6.7+)
pub const ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

// Landlock IPC scope bitflags (ABI v6, Linux 6.12+)
pub const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
pub const SCOPE_SIGNAL: u64 = 1 << 1;

/// ABI v1..v6 capability masks supported by the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbiCapabilities {
    pub abi_version: u32,
    pub handled_fs: u64,
    pub handled_net: u64,
    pub scoped: u64,
}

impl AbiCapabilities {
    /// Computes exact Landlock masks for a given kernel ABI version (`0` means unsupported).
    #[must_use]
    pub const fn for_abi(abi: u32) -> Self {
        if abi == 0 {
            return Self {
                abi_version: 0,
                handled_fs: 0,
                handled_net: 0,
                scoped: 0,
            };
        }
        let mut fs = ACCESS_FS_EXECUTE
            | ACCESS_FS_WRITE_FILE
            | ACCESS_FS_READ_FILE
            | ACCESS_FS_READ_DIR
            | ACCESS_FS_REMOVE_DIR
            | ACCESS_FS_REMOVE_FILE
            | ACCESS_FS_MAKE_CHAR
            | ACCESS_FS_MAKE_DIR
            | ACCESS_FS_MAKE_REG
            | ACCESS_FS_MAKE_SOCK
            | ACCESS_FS_MAKE_FIFO
            | ACCESS_FS_MAKE_BLOCK
            | ACCESS_FS_MAKE_SYM;
        if abi >= 2 {
            fs |= ACCESS_FS_REFER;
        }
        if abi >= 3 {
            fs |= ACCESS_FS_TRUNCATE;
        }
        if abi >= 5 {
            fs |= ACCESS_FS_IOCTL_DEV;
        }
        let net = if abi >= 4 {
            ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
        } else {
            0
        };
        let scoped = if abi >= 6 {
            SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        } else {
            0
        };
        Self {
            abi_version: abi,
            handled_fs: fs,
            handled_net: net,
            scoped,
        }
    }
}

/// Resolved Landlock filesystem rule masked to the host kernel ABI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPathRule {
    pub path: PathBuf,
    pub access_mask: u64,
    pub optional: bool,
}

/// Concrete Landlock enforcement plan ready for kernel syscall execution or inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandlockPlan {
    pub abi: AbiCapabilities,
    pub handled_fs: u64,
    pub handled_net: u64,
    pub scoped: u64,
    pub path_rules: Vec<ResolvedPathRule>,
    pub allowed_tcp_connect_ports: Vec<u16>,
    pub allowed_tcp_bind_ports: Vec<u16>,
}

impl LandlockPlan {
    /// Builds a kernel-compatible Landlock plan for `kernel_abi` (1..=6; 0 = unsupported).
    #[must_use]
    pub fn build(config: &LandlockConfig, kernel_abi: u32) -> Self {
        let abi = AbiCapabilities::for_abi(kernel_abi);
        let handled_fs = abi.handled_fs;
        let handled_net = if config.deny_all_tcp
            || !config.allowed_tcp_connect_ports.is_empty()
            || !config.allowed_tcp_bind_ports.is_empty()
        {
            abi.handled_net
        } else {
            0
        };
        let scoped = if config.scope_abstract_unix_and_signals {
            abi.scoped
        } else {
            0
        };

        let path_rules = config
            .paths
            .iter()
            .map(|r| {
                let raw = access_mask_for(r.access);
                ResolvedPathRule {
                    path: r.path.clone(),
                    access_mask: raw & handled_fs,
                    optional: r.optional,
                }
            })
            .collect();

        Self {
            abi,
            handled_fs,
            handled_net,
            scoped,
            path_rules,
            allowed_tcp_connect_ports: config.allowed_tcp_connect_ports.clone(),
            allowed_tcp_bind_ports: config.allowed_tcp_bind_ports.clone(),
        }
    }
}

/// Maps high-level [`PathAccess`] to Landlock FS access bits (before ABI masking).
/// Note: file-only bits vs dir-only bits are further filtered per inode type on Linux `add_rule`.
#[must_use]
pub const fn access_mask_for(access: PathAccess) -> u64 {
    match access {
        PathAccess::ReadOnly => ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR,
        PathAccess::ReadExecute => ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR | ACCESS_FS_EXECUTE,
        PathAccess::ReadWrite => {
            ACCESS_FS_READ_FILE
                | ACCESS_FS_READ_DIR
                | ACCESS_FS_WRITE_FILE
                | ACCESS_FS_REMOVE_DIR
                | ACCESS_FS_REMOVE_FILE
                | ACCESS_FS_MAKE_DIR
                | ACCESS_FS_MAKE_REG
                | ACCESS_FS_MAKE_SOCK
                | ACCESS_FS_MAKE_SYM
                | ACCESS_FS_REFER
                | ACCESS_FS_TRUNCATE
        }
        PathAccess::DeviceIoctl => {
            ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE | ACCESS_FS_TRUNCATE | ACCESS_FS_IOCTL_DEV
        }
    }
}

/// File-valid Landlock FS access flags (Linux rejects directory-only bits on regular/device/socket inodes!).
pub const FILE_VALID_FS_MASK: u64 = ACCESS_FS_EXECUTE
    | ACCESS_FS_WRITE_FILE
    | ACCESS_FS_READ_FILE
    | ACCESS_FS_TRUNCATE
    | ACCESS_FS_IOCTL_DEV;

/// Queries the running kernel's Landlock ABI version (returns `0` on non-Linux or unsupported kernels).
#[must_use]
pub fn detect_kernel_abi() -> u32 {
    #[cfg(target_os = "linux")]
    {
        const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
        // SAFETY: passing NULL attr and size 0 with VERSION flag is the documented Linux ABI probe.
        let rc = unsafe {
            libc::syscall(
                linux_sys::SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if rc > 0 {
            rc as u32
        } else {
            0
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Summary of Landlock enforcement applied to the current process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LandlockReport {
    pub applied: bool,
    pub kernel_abi: u32,
    pub rules_added: usize,
    pub rules_skipped_missing: usize,
    pub tcp_blocked: bool,
    pub scope_enforced: bool,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[cfg(target_os = "linux")]
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

#[cfg(target_os = "linux")]
const RULE_PATH_BENEATH: u32 = 1;
#[cfg(target_os = "linux")]
const RULE_NET_PORT: u32 = 2;

/// A prepared Landlock ruleset whose `O_PATH` descriptors have already been opened and attached.
///
/// Splitting preparation (`prepare`) from enforcement (`restrict_self`) allows callers to open
/// `O_PATH` rules while still holding initial filesystem traversal capabilities (e.g., when
/// `sudo vxsandbox` executes a binary under a `0750` non-root home directory), then drop
/// capabilities and set `PR_SET_NO_NEW_PRIVS = 1`, and finally call `restrict_self()`.
#[cfg(target_os = "linux")]
pub struct PreparedLandlock {
    ruleset_fd: Option<libc::c_int>,
    kernel_abi: u32,
    rules_added: usize,
    rules_skipped_missing: usize,
    tcp_blocked: bool,
    scope_enforced: bool,
}

#[cfg(target_os = "linux")]
impl Drop for PreparedLandlock {
    fn drop(&mut self) {
        if let Some(fd) = self.ruleset_fd.take() {
            unsafe {
                libc::close(fd);
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl PreparedLandlock {
    /// Creates the Landlock ruleset and opens all configured `O_PATH` descriptors BEFORE
    /// capability drop. Does NOT restrict the process yet; call [`Self::restrict_self`] after
    /// dropping capabilities and setting `PR_SET_NO_NEW_PRIVS = 1`.
    pub fn prepare(config: &LandlockConfig) -> Result<Self> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        use crate::error::SandboxError;

        if !config.enabled {
            return Ok(Self {
                ruleset_fd: None,
                kernel_abi: detect_kernel_abi(),
                rules_added: 0,
                rules_skipped_missing: 0,
                tcp_blocked: false,
                scope_enforced: false,
            });
        }

        let abi = detect_kernel_abi();
        if abi == 0 {
            if config.require_kernel_support {
                return Err(SandboxError::Landlock(
                    "kernel does not support Landlock LSM (required by policy)".into(),
                ));
            }
            return Ok(Self {
                ruleset_fd: None,
                kernel_abi: 0,
                rules_added: 0,
                rules_skipped_missing: 0,
                tcp_blocked: false,
                scope_enforced: false,
            });
        }

        let plan = LandlockPlan::build(config, abi);

        // Kernel ruleset_attr struct grows with ABI:
        // ABI 1-3: 8 bytes (handled_access_fs)
        // ABI 4-5: 16 bytes (+ handled_access_net)
        // ABI 6+:  24 bytes (+ scoped)
        let attr = RulesetAttr {
            handled_access_fs: plan.handled_fs,
            handled_access_net: plan.handled_net,
            scoped: plan.scoped,
        };
        let attr_size = if abi >= 6 {
            24usize
        } else if abi >= 4 {
            16usize
        } else {
            8usize
        };

        // SAFETY: `attr` is initialized and `attr_size` matches the running kernel's ABI struct size.
        let ruleset_fd = unsafe {
            libc::syscall(
                linux_sys::SYS_LANDLOCK_CREATE_RULESET,
                &raw const attr,
                attr_size,
                0u32,
            )
        };
        if ruleset_fd < 0 {
            return Err(SandboxError::Landlock(format!(
                "landlock_create_ruleset(abi={abi}) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut prepared = Self {
            ruleset_fd: Some(ruleset_fd as libc::c_int),
            kernel_abi: abi,
            rules_added: 0,
            rules_skipped_missing: 0,
            tcp_blocked: plan.handled_net != 0 && plan.allowed_tcp_connect_ports.is_empty(),
            scope_enforced: plan.scoped != 0,
        };
        let fd = ruleset_fd as libc::c_int;

        for rule in &plan.path_rules {
            let Ok(c_path) = CString::new(rule.path.as_os_str().as_bytes()) else {
                return Err(SandboxError::Landlock(format!(
                    "interior NUL in path {}",
                    rule.path.display()
                )));
            };

            // Open with O_PATH | O_CLOEXEC so we don't require read/write permissions on sockets/devices.
            let parent_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if parent_fd < 0 {
                let err = std::io::Error::last_os_error();
                if rule.optional && err.raw_os_error() == Some(libc::ENOENT) {
                    prepared.rules_skipped_missing += 1;
                    continue;
                }
                return Err(SandboxError::Landlock(format!(
                    "open O_PATH `{}` failed: {err}",
                    rule.path.display()
                )));
            }

            // Determine if target inode is a directory; non-directories must drop directory-only bits.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let is_dir = unsafe { libc::fstat(parent_fd, &raw mut st) == 0 }
                && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
            let allowed_access = if is_dir {
                rule.access_mask
            } else {
                rule.access_mask & FILE_VALID_FS_MASK
            };

            if allowed_access == 0 {
                unsafe { libc::close(parent_fd) };
                continue;
            }

            let path_attr = PathBeneathAttr {
                allowed_access,
                parent_fd,
            };
            let rc = unsafe {
                libc::syscall(
                    linux_sys::SYS_LANDLOCK_ADD_RULE,
                    fd,
                    RULE_PATH_BENEATH,
                    &raw const path_attr,
                    0u32,
                )
            };
            unsafe { libc::close(parent_fd) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                return Err(SandboxError::Landlock(format!(
                    "landlock_add_rule(`{}`) failed: {err}",
                    rule.path.display()
                )));
            }
            prepared.rules_added += 1;
        }

        // Add explicit TCP port allow rules on ABI v4+ (if any; default empty -> 100% TCP denied).
        if plan.handled_net != 0 {
            for &port in &plan.allowed_tcp_connect_ports {
                let net_attr = NetPortAttr {
                    allowed_access: ACCESS_NET_CONNECT_TCP,
                    port: u64::from(port),
                };
                let rc = unsafe {
                    libc::syscall(
                        linux_sys::SYS_LANDLOCK_ADD_RULE,
                        fd,
                        RULE_NET_PORT,
                        &raw const net_attr,
                        0u32,
                    )
                };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(SandboxError::Landlock(format!(
                        "landlock_add_rule(tcp connect port {port}) failed: {err}"
                    )));
                }
                prepared.rules_added += 1;
            }
            for &port in &plan.allowed_tcp_bind_ports {
                let net_attr = NetPortAttr {
                    allowed_access: ACCESS_NET_BIND_TCP,
                    port: u64::from(port),
                };
                let rc = unsafe {
                    libc::syscall(
                        linux_sys::SYS_LANDLOCK_ADD_RULE,
                        fd,
                        RULE_NET_PORT,
                        &raw const net_attr,
                        0u32,
                    )
                };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(SandboxError::Landlock(format!(
                        "landlock_add_rule(tcp bind port {port}) failed: {err}"
                    )));
                }
                prepared.rules_added += 1;
            }
        }

        Ok(prepared)
    }

    /// Enforces the prepared Landlock ruleset on the current thread/process and closes its FD.
    /// Caller MUST have already set `PR_SET_NO_NEW_PRIVS = 1`.
    pub fn restrict_self(mut self) -> Result<LandlockReport> {
        use crate::error::SandboxError;

        let Some(fd) = self.ruleset_fd.take() else {
            return Ok(LandlockReport {
                applied: false,
                kernel_abi: self.kernel_abi,
                rules_added: 0,
                rules_skipped_missing: 0,
                tcp_blocked: false,
                scope_enforced: false,
            });
        };

        let rc = unsafe { libc::syscall(linux_sys::SYS_LANDLOCK_RESTRICT_SELF, fd, 0u32) };
        unsafe { libc::close(fd) };
        if rc < 0 {
            return Err(SandboxError::Landlock(format!(
                "landlock_restrict_self failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        Ok(LandlockReport {
            applied: true,
            kernel_abi: self.kernel_abi,
            rules_added: self.rules_added,
            rules_skipped_missing: self.rules_skipped_missing,
            tcp_blocked: self.tcp_blocked,
            scope_enforced: self.scope_enforced,
        })
    }
}

/// Applies Landlock confinement to the current thread/process (Linux only).
/// Caller MUST have already set `PR_SET_NO_NEW_PRIVS = 1`.
#[cfg(target_os = "linux")]
pub fn apply(config: &LandlockConfig) -> Result<LandlockReport> {
    PreparedLandlock::prepare(config)?.restrict_self()
}

#[cfg(not(target_os = "linux"))]
pub fn apply(_config: &LandlockConfig) -> Result<LandlockReport> {
    Err(crate::error::SandboxError::UnsupportedPlatform(
        std::env::consts::OS,
    ))
}

#[cfg(target_os = "linux")]
mod linux_sys {
    // Landlock syscall numbers are identical across x86_64 and aarch64 (generic Linux ABI).
    pub const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    pub const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    pub const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{ProfileMode, SandboxPolicy};

    #[test]
    fn graceful_abi_v1_through_v6_degradation() {
        let policy = SandboxPolicy::virtax_preset(ProfileMode::Lifecycle);

        let v1 = LandlockPlan::build(&policy.landlock, 1);
        assert_eq!(v1.handled_net, 0);
        assert_eq!(v1.scoped, 0);
        assert_eq!(v1.handled_fs & ACCESS_FS_REFER, 0);
        assert_eq!(v1.handled_fs & ACCESS_FS_TRUNCATE, 0);
        assert_eq!(v1.handled_fs & ACCESS_FS_IOCTL_DEV, 0);

        let v3 = LandlockPlan::build(&policy.landlock, 3);
        assert_ne!(v3.handled_fs & ACCESS_FS_TRUNCATE, 0);
        assert_eq!(v3.handled_net, 0);

        let v4 = LandlockPlan::build(&policy.landlock, 4);
        assert_eq!(v4.handled_net, ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP);
        assert_eq!(v4.allowed_tcp_connect_ports, Vec::<u16>::new());

        let v5 = LandlockPlan::build(&policy.landlock, 5);
        assert_ne!(v5.handled_fs & ACCESS_FS_IOCTL_DEV, 0);

        let v6 = LandlockPlan::build(&policy.landlock, 6);
        assert_eq!(v6.scoped, SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL);
        // Only DeviceIoctl paths should receive ACCESS_FS_IOCTL_DEV
        let kvm_rule = v6
            .path_rules
            .iter()
            .find(|r| r.path == std::path::Path::new("/dev/kvm"))
            .unwrap();
        assert_ne!(kvm_rule.access_mask & ACCESS_FS_IOCTL_DEV, 0);
        let guest_rule = v6
            .path_rules
            .iter()
            .find(|r| r.path == std::path::Path::new("/usr/share/virtax/guest"))
            .unwrap();
        assert_eq!(guest_rule.access_mask & ACCESS_FS_IOCTL_DEV, 0);
        assert_eq!(guest_rule.access_mask & ACCESS_FS_EXECUTE, 0);
    }
}
