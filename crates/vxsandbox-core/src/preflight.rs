//! Host kernel & Virtax runtime preflight checker (`vxsandbox check`).

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::bpf::BpfProgram;
use crate::landlock::detect_kernel_abi;
use crate::policy::SandboxPolicy;
use crate::syscalls::TargetArch;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub os: String,
    pub arch: TargetArch,
    pub kernel_release: Option<String>,
    pub seccomp_supported: bool,
    pub landlock_abi: u32,
    pub unprivileged_userns_clone: Option<bool>,
    pub kvm_available: bool,
    pub virtax_memory_device: bool,
    pub virtax_host_abi: Option<u32>,
    pub dev_net_tun: bool,
    pub rp_filter_all: Option<i32>,
    pub policy_valid: Option<bool>,
    pub compiled_bpf_instructions: Option<usize>,
    pub warnings: Vec<String>,
    pub ready_for_linux_enforcement: bool,
}

/// Inspects the host OS/kernel and optionally validates & compiles `policy`.
#[must_use]
pub fn run_preflight(policy: Option<&SandboxPolicy>) -> PreflightReport {
    let arch = TargetArch::host_default();
    let os = std::env::consts::OS.to_string();
    let landlock_abi = detect_kernel_abi();
    let mut warnings = Vec::new();

    let kernel_release = read_trimmed("/proc/sys/kernel/osrelease");
    let seccomp_supported = check_seccomp_support();
    let unprivileged_userns_clone = read_trimmed("/proc/sys/kernel/unprivileged_userns_clone")
        .and_then(|v| v.parse::<i32>().ok())
        .map(|v| v != 0);
    let kvm_available = Path::new("/dev/kvm").exists();
    let virtax_memory_device = Path::new("/dev/virtax-memory").exists();
    let virtax_host_abi =
        read_trimmed("/sys/module/virtax_host/parameters/abi").and_then(|v| v.parse::<u32>().ok());
    let dev_net_tun = Path::new("/dev/net/tun").exists();
    let rp_filter_all =
        read_trimmed("/proc/sys/net/ipv4/conf/all/rp_filter").and_then(|v| v.parse::<i32>().ok());

    if os == "linux" {
        if !seccomp_supported {
            warnings.push("kernel does not report seccomp support".into());
        }
        if landlock_abi == 0 {
            warnings.push(
                "Landlock LSM not enabled on this kernel (enable CONFIG_SECURITY_LANDLOCK / lsm=...,landlock)".into(),
            );
        } else if landlock_abi < 4 {
            warnings.push(format!(
                "Landlock ABI v{landlock_abi} detected: TCP port denial requires ABI >= 4 (Linux 6.7+); seccomp socket filtering still blocks TCP"
            ));
        }
        if rp_filter_all == Some(1) {
            warnings.push(
                "net.ipv4.conf.all.rp_filter=1 detected (GCP gotcha): set net.ipv4.conf.all.rp_filter=2 so Virtax guest traffic is not dropped".into(),
            );
        }
    } else {
        warnings.push(format!(
            "running on `{os}`: policy validation and BPF compilation work offline, but kernel enforcement requires Linux"
        ));
    }

    let (policy_valid, compiled_bpf_instructions) = if let Some(p) = policy {
        match BpfProgram::compile(p, arch) {
            Ok(prog) => (Some(true), Some(prog.instructions.len())),
            Err(err) => {
                warnings.push(format!("policy compile error: {err}"));
                (Some(false), None)
            }
        }
    } else {
        (None, None)
    };

    let ready_for_linux_enforcement =
        os == "linux" && seccomp_supported && policy_valid.unwrap_or(true);

    PreflightReport {
        os,
        arch,
        kernel_release,
        seccomp_supported,
        landlock_abi,
        unprivileged_userns_clone,
        kvm_available,
        virtax_memory_device,
        virtax_host_abi,
        dev_net_tun,
        rp_filter_all,
        policy_valid,
        compiled_bpf_instructions,
        warnings,
        ready_for_linux_enforcement,
    }
}

fn read_trimmed(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

fn check_seccomp_support() -> bool {
    #[cfg(target_os = "linux")]
    {
        // PR_GET_SECCOMP returns 0 (disabled), 2 (filter), or -1 with EINVAL if unsupported
        let rc = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
        rc >= 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::ProfileMode;

    #[test]
    fn preflight_validates_policy_on_any_host() {
        let p = SandboxPolicy::virtax_preset(ProfileMode::Lifecycle);
        let report = run_preflight(Some(&p));
        assert_eq!(report.policy_valid, Some(true));
        assert!(report.compiled_bpf_instructions.unwrap_or(0) > 20);
    }
}
