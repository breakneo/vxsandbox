//! Declarative TOML/JSON sandbox policy schema with real `virtax-vmm` v0.1.19 presets.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, SandboxError};
use crate::syscalls::{
    syscall_number, virtax_lifecycle_extra_syscalls, virtax_strict_syscalls, TargetArch,
};

/// Security enforcement profile for a VMM sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileMode {
    /// Minimal post-boot / hardened runtime allowlist.
    Strict,
    /// Full `virtax-vmm` v0.1.19 boot + capture/hibernate/wake/move/resize/hotplug allowlist.
    Lifecycle,
    /// Uses `SECCOMP_RET_LOG` on unknown syscalls so operators can derive/verify profiles on live hosts.
    Audit,
}

impl std::fmt::Display for ProfileMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Strict => f.write_str("strict"),
            Self::Lifecycle => f.write_str("lifecycle"),
            Self::Audit => f.write_str("audit"),
        }
    }
}

impl std::str::FromStr for ProfileMode {
    type Err = SandboxError;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "lifecycle" => Ok(Self::Lifecycle),
            "audit" => Ok(Self::Audit),
            other => Err(SandboxError::InvalidPolicy(format!(
                "unknown profile mode `{other}`; expected strict, lifecycle, or audit"
            ))),
        }
    }
}

/// Default action taken by `seccomp-bpf` when a syscall is not allowlisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompDefaultAction {
    /// Return `EPERM` to the caller (default; deterministic and easy to test/probe).
    ErrnoEperm,
    /// Immediately terminate the entire VMM process (`SECCOMP_RET_KILL_PROCESS`).
    KillProcess,
    /// Log the syscall to kernel audit/dmesg without blocking (`SECCOMP_RET_LOG`).
    Log,
}

/// Access level for a Landlock filesystem path rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathAccess {
    /// Read-only files and directory traversal.
    ReadOnly,
    /// Read + execute (for target VMM binary and dynamic loader libraries only).
    ReadExecute,
    /// Read + write + create/remove/truncate (for VM sockets, asset cache, temp dirs).
    ReadWrite,
    /// Character/device node read + write + `IOCTL_DEV` (e.g., `/dev/kvm`, `/dev/virtax-memory`, `/dev/net/tun`).
    DeviceIoctl,
}

/// Single filesystem path rule for Landlock LSM confinement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathRule {
    pub path: PathBuf,
    pub access: PathAccess,
    /// If true, missing paths on the host are skipped instead of aborting startup.
    #[serde(default = "default_true")]
    pub optional: bool,
}

const fn default_true() -> bool {
    true
}

/// Layer 1: Linux namespace & mount containment configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NamespaceConfig {
    pub uts: bool,
    pub ipc: bool,
    pub mount: bool,
    /// Isolate process tree (`CLONE_NEWPID` + exit-status `waitpid` reaper; parent signal forwarding planned).
    pub pid: bool,
    /// Unprivileged user namespace (enable for rootless mode; disable when attaching root-owned host TAPs).
    pub user: bool,
    /// Isolate network stack (`CLONE_NEWNET`); disable when VMM attaches directly to host persistent TAPs.
    pub net: bool,
    /// Reserved/planned tmpfs root directory for future `pivot_root` containment (currently unimplemented; filesystem scoping uses `MS_REC | MS_PRIVATE` + Landlock).
    pub pivot_root_dir: Option<PathBuf>,
    /// If true, failure to unshare a namespace (e.g., inside restricted CI container) logs a warning instead of aborting.
    pub best_effort: bool,
}

impl Default for NamespaceConfig {
    fn default() -> Self {
        Self {
            uts: true,
            ipc: true,
            mount: true,
            pid: false,
            user: false,
            net: false,
            pivot_root_dir: None,
            best_effort: false,
        }
    }
}

/// Layer 2: Capability drop & privilege lock configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CapabilityConfig {
    /// Always set `PR_SET_NO_NEW_PRIVS = 1`.
    pub no_new_privs: bool,
    /// Set `PR_SET_DUMPABLE = 0` to prevent core dumps and `/proc/self/mem` ptrace leakage.
    pub non_dumpable: bool,
    /// Capabilities to retain (e.g., `["CAP_NET_ADMIN"]` ONLY when attaching root-owned TAPs without FD passing).
    pub keep_caps: Vec<String>,
}

impl Default for CapabilityConfig {
    fn default() -> Self {
        Self {
            no_new_privs: true,
            non_dumpable: true,
            keep_caps: Vec::new(),
        }
    }
}

/// Layer 3: Landlock LSM configuration (ABI v1–v6 graceful degradation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LandlockConfig {
    pub enabled: bool,
    /// If true, abort if host kernel lacks Landlock support; if false, degrade gracefully with a warning.
    pub require_kernel_support: bool,
    /// On Landlock ABI v4+, block all TCP `connect()` and `bind()` (including `127.0.0.1` loopback) unless ports are listed.
    pub deny_all_tcp: bool,
    /// Explicitly allowed TCP ports (empty by default for `virtax-vmm`, which uses Unix sockets only).
    pub allowed_tcp_connect_ports: Vec<u16>,
    pub allowed_tcp_bind_ports: Vec<u16>,
    /// On Landlock ABI v6+, enable `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` and `LANDLOCK_SCOPE_SIGNAL`.
    pub scope_abstract_unix_and_signals: bool,
    /// Allowed filesystem path rules.
    pub paths: Vec<PathRule>,
}

impl Default for LandlockConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            require_kernel_support: false,
            deny_all_tcp: true,
            allowed_tcp_connect_ports: Vec::new(),
            allowed_tcp_bind_ports: Vec::new(),
            scope_abstract_unix_and_signals: true,
            paths: Vec::new(),
        }
    }
}

/// Layer 4: Native `seccomp-bpf` allowlist configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SeccompConfig {
    pub enabled: bool,
    pub default_action: SeccompDefaultAction,
    /// Allow `execve` during external launcher transition (`vxsandbox run -- <cmd>`).
    /// Set to `false` when installing seccomp inside the target process after startup (RFC Hook 3).
    pub allow_initial_exec: bool,
    /// Allow `socket(AF_UNIX, ...)` for gRPC `--orders`, `--storage`, and `vhost-user`.
    pub allow_unix_sockets: bool,
    /// Allow `socket(AF_INET, SOCK_DGRAM, 0)` ONLY for `virtax-vmm` TAP `SIOCGIFFLAGS` readiness check.
    /// `AF_INET + SOCK_STREAM` (TCP), `AF_INET6`, `AF_PACKET`, and `AF_NETLINK` remain blocked!
    pub allow_inet_dgram_for_tap: bool,
    /// Extra syscalls to allow on top of the selected profile preset.
    pub extra_allow_syscalls: Vec<String>,
    /// Syscalls to explicitly remove from the preset (never allowed).
    pub deny_syscalls: Vec<String>,
}

impl Default for SeccompConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_action: SeccompDefaultAction::ErrnoEperm,
            allow_initial_exec: true,
            allow_unix_sockets: true,
            allow_inet_dgram_for_tap: false,
            extra_allow_syscalls: Vec::new(),
            deny_syscalls: Vec::new(),
        }
    }
}

/// Layer 5: Resource limits & file descriptor containment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResourceLimits {
    /// `RLIMIT_CORE` in bytes (default `0` — zero core dumps to prevent guest secret leakage).
    pub core_bytes: u64,
    /// `RLIMIT_NOFILE` max open file descriptors.
    pub nofile: u64,
    /// `RLIMIT_NPROC` max processes/threads (optional; None leaves kernel default).
    pub nproc: Option<u64>,
    /// Close all inherited file descriptors `>= 3` not in `preserve_fds` via `close_range`.
    pub close_extra_fds: bool,
    /// Inherited file descriptors to preserve (e.g., pre-opened TAP or orders socket FD).
    pub preserve_fds: Vec<u32>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            core_bytes: 0,
            nofile: 4096,
            nproc: Some(256),
            close_extra_fds: true,
            preserve_fds: Vec::new(),
        }
    }
}

/// Top-level sandbox policy document (serialized as TOML or JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub version: u32,
    pub name: String,
    pub profile: ProfileMode,
    #[serde(default)]
    pub namespaces: NamespaceConfig,
    #[serde(default)]
    pub capabilities: CapabilityConfig,
    #[serde(default)]
    pub landlock: LandlockConfig,
    #[serde(default)]
    pub seccomp: SeccompConfig,
    #[serde(default)]
    pub limits: ResourceLimits,
}

impl SandboxPolicy {
    /// Loads a policy from a TOML file and validates it.
    pub fn from_toml_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Parses and validates a policy from a TOML string.
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let policy: Self = toml::from_str(raw)?;
        policy.validate(TargetArch::host_default())?;
        Ok(policy)
    }

    /// Serializes this policy to formatted TOML.
    pub fn to_toml_string(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Builds a preset policy tailored to real `virtax-vmm` v0.1.19 for the requested profile.
    #[must_use]
    pub fn virtax_preset(profile: ProfileMode) -> Self {
        let mut paths = vec![
            // Required VMM device nodes (NEVER /dev/virtax-control or /dev/virtax-storage!)
            PathRule {
                path: PathBuf::from("/dev/kvm"),
                access: PathAccess::DeviceIoctl,
                optional: true,
            },
            PathRule {
                path: PathBuf::from("/dev/virtax-memory"),
                access: PathAccess::DeviceIoctl,
                optional: true,
            },
            PathRule {
                path: PathBuf::from("/dev/null"),
                access: PathAccess::DeviceIoctl,
                optional: false,
            },
            PathRule {
                path: PathBuf::from("/dev/zero"),
                access: PathAccess::ReadOnly,
                optional: false,
            },
            PathRule {
                path: PathBuf::from("/dev/urandom"),
                access: PathAccess::ReadOnly,
                optional: false,
            },
            // Host module ABI parameter (worker/kernel/src/lib.rs)
            PathRule {
                path: PathBuf::from("/sys/module/virtax_host/parameters/abi"),
                access: PathAccess::ReadOnly,
                optional: true,
            },
            // Virtax VMM control/storage/asset runtime paths (NEVER /run/virtax/storage/link.sock!)
            PathRule {
                path: PathBuf::from("/run/virtax/vmm"),
                access: PathAccess::ReadWrite,
                optional: true,
            },
            PathRule {
                path: PathBuf::from("/run/virtax/storage/blocks.sock"),
                access: PathAccess::ReadWrite,
                optional: true,
            },
            PathRule {
                path: PathBuf::from("/run/virtax/storage/vhost"),
                access: PathAccess::ReadWrite,
                optional: true,
            },
            PathRule {
                path: PathBuf::from("/run/virtax/assets"),
                access: PathAccess::ReadWrite,
                optional: true,
            },
            // Guest boot images & asset sources (RO only)
            PathRule {
                path: PathBuf::from("/usr/share/virtax/guest"),
                access: PathAccess::ReadOnly,
                optional: true,
            },
            // Target binary + dynamic loader libraries (NEVER /bin or /usr/bin!)
            PathRule {
                path: PathBuf::from("/usr/local/bin/virtax-vmm"),
                access: PathAccess::ReadExecute,
                optional: true,
            },
            PathRule {
                path: PathBuf::from("/lib"),
                access: PathAccess::ReadExecute,
                optional: true,
            },
            PathRule {
                path: PathBuf::from("/lib64"),
                access: PathAccess::ReadExecute,
                optional: true,
            },
            PathRule {
                path: PathBuf::from("/usr/lib"),
                access: PathAccess::ReadExecute,
                optional: true,
            },
            PathRule {
                path: PathBuf::from("/etc/ld.so.cache"),
                access: PathAccess::ReadOnly,
                optional: true,
            },
            PathRule {
                path: PathBuf::from("/proc/self"),
                access: PathAccess::ReadOnly,
                optional: true,
            },
        ];

        let (name, default_action, allow_inet_dgram_for_tap, keep_caps) = match profile {
            ProfileMode::Strict => (
                "virtax-vmm-strict".to_string(),
                SeccompDefaultAction::ErrnoEperm,
                false,
                Vec::new(),
            ),
            ProfileMode::Lifecycle => {
                // TAP device attachment for virtio-net in live Virtax worker deployments
                paths.push(PathRule {
                    path: PathBuf::from("/dev/net/tun"),
                    access: PathAccess::DeviceIoctl,
                    optional: true,
                });
                (
                    "virtax-vmm-lifecycle".to_string(),
                    SeccompDefaultAction::ErrnoEperm,
                    true,
                    vec!["CAP_NET_ADMIN".to_string()],
                )
            }
            ProfileMode::Audit => {
                paths.push(PathRule {
                    path: PathBuf::from("/dev/net/tun"),
                    access: PathAccess::DeviceIoctl,
                    optional: true,
                });
                (
                    "virtax-vmm-audit".to_string(),
                    SeccompDefaultAction::Log,
                    true,
                    vec!["CAP_NET_ADMIN".to_string()],
                )
            }
        };

        Self {
            version: 1,
            name,
            profile,
            namespaces: NamespaceConfig {
                uts: true,
                ipc: true,
                mount: true,
                pid: false,
                user: false,
                net: false,
                pivot_root_dir: None,
                best_effort: true,
            },
            capabilities: CapabilityConfig {
                no_new_privs: true,
                non_dumpable: true,
                keep_caps,
            },
            landlock: LandlockConfig {
                enabled: true,
                require_kernel_support: false,
                deny_all_tcp: true,
                allowed_tcp_connect_ports: Vec::new(),
                allowed_tcp_bind_ports: Vec::new(),
                scope_abstract_unix_and_signals: true,
                paths,
            },
            seccomp: SeccompConfig {
                enabled: true,
                default_action,
                allow_initial_exec: true,
                allow_unix_sockets: true,
                allow_inet_dgram_for_tap,
                extra_allow_syscalls: Vec::new(),
                deny_syscalls: Vec::new(),
            },
            limits: ResourceLimits::default(),
        }
    }

    /// Resolves the final sorted set of unconditionally allowed syscall names for `arch`.
    pub fn resolved_syscalls(&self, arch: TargetArch) -> Result<BTreeSet<String>> {
        let mut set: BTreeSet<String> = virtax_strict_syscalls(arch)
            .into_iter()
            .map(str::to_string)
            .collect();

        if matches!(self.profile, ProfileMode::Lifecycle | ProfileMode::Audit) {
            for s in virtax_lifecycle_extra_syscalls(arch) {
                set.insert(s.to_string());
            }
        }

        if self.seccomp.allow_initial_exec {
            set.insert("execve".to_string());
            // Also permit `execveat` for O_PATH fallback when target binary lives under a
            // restricted (`0750`) parent directory after CAP_DAC_OVERRIDE/CAP_DAC_READ_SEARCH drop.
            // Landlock still enforces ACCESS_FS_EXECUTE on both execve and execveat.
            set.insert("execveat".to_string());
        }

        for extra in &self.seccomp.extra_allow_syscalls {
            if syscall_number(arch, extra).is_none() {
                return Err(SandboxError::UnknownSyscall {
                    name: extra.clone(),
                    arch: arch.to_string(),
                });
            }
            set.insert(extra.clone());
        }

        for denied in &self.seccomp.deny_syscalls {
            if syscall_number(arch, denied).is_none() {
                return Err(SandboxError::UnknownSyscall {
                    name: denied.clone(),
                    arch: arch.to_string(),
                });
            }
            set.remove(denied);
        }

        // `socket` and `prctl` are compiled with argument-level filters, never unconditionally.
        set.remove("socket");
        set.remove("prctl");

        Ok(set)
    }

    /// Validates internal consistency and catches dangerous misconfigurations.
    pub fn validate(&self, arch: TargetArch) -> Result<()> {
        if self.version != 1 {
            return Err(SandboxError::InvalidPolicy(format!(
                "unsupported policy version {}; expected 1",
                self.version
            )));
        }
        if self.name.trim().is_empty() {
            return Err(SandboxError::InvalidPolicy(
                "policy name must not be empty".to_string(),
            ));
        }
        if (self.seccomp.enabled || self.landlock.enabled) && !self.capabilities.no_new_privs {
            return Err(SandboxError::InvalidPolicy(
                "capabilities.no_new_privs must be true when seccomp or landlock is enabled"
                    .to_string(),
            ));
        }
        if self.namespaces.pivot_root_dir.is_some() && !self.namespaces.mount {
            return Err(SandboxError::InvalidPolicy(
                "namespaces.pivot_root_dir requires namespaces.mount = true".to_string(),
            ));
        }
        if self.limits.nofile < 16 {
            return Err(SandboxError::InvalidPolicy(
                "limits.nofile must be at least 16".to_string(),
            ));
        }
        // Guard against accidental host-control device exposure
        for rule in &self.landlock.paths {
            let p = rule.path.to_string_lossy();
            if p == "/dev/virtax-control" || p == "/dev/virtax-storage" || p == "/etc/shadow" {
                return Err(SandboxError::InvalidPolicy(format!(
                    "refusing dangerous Landlock path `{p}` in VMM policy"
                )));
            }
        }
        // Verify all configured syscalls resolve on the target architecture
        let _ = self.resolved_syscalls(arch)?;
        Ok(())
    }

    /// Appends a Landlock rule for the target executable (so `vxsandbox run` can `execve` it
    /// while still denying `EXECUTE` on `/bin`, `/usr/bin`, `/sbin`).
    pub fn allow_target_executable(&mut self, exe_path: &Path) {
        if !self.landlock.paths.iter().any(|r| r.path == exe_path) {
            self.landlock.paths.push(PathRule {
                path: exe_path.to_path_buf(),
                access: PathAccess::ReadExecute,
                optional: false,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_roundtrip_toml_and_validate() {
        for mode in [
            ProfileMode::Strict,
            ProfileMode::Lifecycle,
            ProfileMode::Audit,
        ] {
            let policy = SandboxPolicy::virtax_preset(mode);
            let toml_text = policy.to_toml_string().expect("serialize toml");
            let parsed = SandboxPolicy::from_toml_str(&toml_text).expect("parse toml");
            assert_eq!(policy, parsed);
            parsed.validate(TargetArch::X86_64).expect("x86_64 valid");
            parsed.validate(TargetArch::Aarch64).expect("aarch64 valid");
        }
    }

    #[test]
    fn rejects_dangerous_virtax_control_path() {
        let mut policy = SandboxPolicy::virtax_preset(ProfileMode::Strict);
        policy.landlock.paths.push(PathRule {
            path: PathBuf::from("/dev/virtax-control"),
            access: PathAccess::DeviceIoctl,
            optional: false,
        });
        let err = policy.validate(TargetArch::X86_64).unwrap_err();
        assert!(err.to_string().contains("/dev/virtax-control"));
    }

    #[test]
    fn rejects_missing_no_new_privs_with_seccomp() {
        let mut policy = SandboxPolicy::virtax_preset(ProfileMode::Strict);
        policy.capabilities.no_new_privs = false;
        assert!(policy.validate(TargetArch::X86_64).is_err());
    }
}
