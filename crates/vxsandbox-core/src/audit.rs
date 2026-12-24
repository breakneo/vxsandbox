//! Seccomp audit log parser and profile drift verifier (`vxsandbox diff-audit`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::policy::SandboxPolicy;
use crate::syscalls::{classify_risk, syscall_name, SyscallRisk, TargetArch};

/// A single syscall event parsed from kernel `auditd` / `dmesg` or JSON trace logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedSyscall {
    pub nr: u32,
    pub name: String,
    pub count: u64,
    pub risk: SyscallRisk,
    pub comm: Option<String>,
}

/// Comparison report between observed audit-mode syscalls and a target [`SandboxPolicy`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditDiffReport {
    pub policy_name: String,
    pub arch: TargetArch,
    pub total_events_parsed: u64,
    pub already_allowed: Vec<ObservedSyscall>,
    pub missing_low_medium_risk: Vec<ObservedSyscall>,
    pub missing_high_critical_risk: Vec<ObservedSyscall>,
    pub suggested_extra_allow: Vec<String>,
}

/// Parses Linux kernel `audit` / `dmesg` `SECCOMP` lines (e.g. `arch=c000003e syscall=41`)
/// as well as newline-delimited JSON objects containing `{"syscall": 41}` or `{"syscall_name": "memfd_create"}`.
#[must_use]
pub fn parse_audit_log(
    contents: &str,
    default_arch: TargetArch,
) -> (u64, BTreeMap<u32, (u64, Option<String>)>) {
    let mut total = 0u64;
    let mut counts: BTreeMap<u32, (u64, Option<String>)> = BTreeMap::new();

    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Case 1: JSON line
        if trimmed.starts_with('{') {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                let nr = val
                    .get("syscall")
                    .and_then(serde_json::Value::as_u64)
                    .map(|n| n as u32)
                    .or_else(|| {
                        val.get("syscall_name")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|name| crate::syscalls::syscall_number(default_arch, name))
                    });
                if let Some(nr) = nr {
                    let comm = val
                        .get("comm")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string);
                    total += 1;
                    let entry = counts.entry(nr).or_insert((0, None));
                    entry.0 += 1;
                    if entry.1.is_none() {
                        entry.1 = comm;
                    }
                    continue;
                }
            }
        }

        // Case 2: Linux kernel audit/dmesg line containing `syscall=<num>`
        let mut found_nr: Option<u32> = None;
        let mut found_comm: Option<String> = None;
        let mut is_seccomp_or_audit =
            trimmed.contains("SECCOMP") || trimmed.contains("seccomp") || trimmed.contains("audit");

        for token in trimmed.split_whitespace() {
            if let Some(rest) = token.strip_prefix("syscall=") {
                if let Ok(nr) = rest
                    .trim_matches(|c: char| !c.is_ascii_digit())
                    .parse::<u32>()
                {
                    found_nr = Some(nr);
                    is_seccomp_or_audit = true;
                }
            } else if let Some(rest) = token.strip_prefix("comm=") {
                found_comm = Some(rest.trim_matches('"').to_string());
            }
        }

        if is_seccomp_or_audit {
            if let Some(nr) = found_nr {
                total += 1;
                let entry = counts.entry(nr).or_insert((0, None));
                entry.0 += 1;
                if entry.1.is_none() {
                    entry.1 = found_comm;
                }
            }
        }
    }

    (total, counts)
}

/// Compares parsed audit log events against `policy` and classifies any missing syscalls by risk.
pub fn diff_audit_against_policy(
    audit_contents: &str,
    policy: &SandboxPolicy,
    arch: TargetArch,
) -> Result<AuditDiffReport> {
    let allowed_names: BTreeSet<String> = policy.resolved_syscalls(arch)?;
    let (total_events_parsed, counts) = parse_audit_log(audit_contents, arch);

    let mut already_allowed = Vec::new();
    let mut missing_low_medium_risk = Vec::new();
    let mut missing_high_critical_risk = Vec::new();
    let mut suggested_extra_allow = Vec::new();

    for (nr, (count, comm)) in counts {
        let name = syscall_name(arch, nr).map_or_else(|| format!("unknown_{nr}"), str::to_string);
        let risk = classify_risk(&name);
        let obs = ObservedSyscall {
            nr,
            name: name.clone(),
            count,
            risk,
            comm,
        };

        // Note: `socket` and `prctl` are argument-filtered, so if logged they were rejected by arg checks.
        if allowed_names.contains(&name) {
            already_allowed.push(obs);
        } else if matches!(risk, SyscallRisk::High | SyscallRisk::Critical) {
            missing_high_critical_risk.push(obs);
        } else {
            if !name.starts_with("unknown_") && name != "socket" && name != "prctl" {
                suggested_extra_allow.push(name);
            }
            missing_low_medium_risk.push(obs);
        }
    }

    Ok(AuditDiffReport {
        policy_name: policy.name.clone(),
        arch,
        total_events_parsed,
        already_allowed,
        missing_low_medium_risk,
        missing_high_critical_risk,
        suggested_extra_allow,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::ProfileMode;

    #[test]
    fn parses_kernel_dmesg_and_flags_drift_and_critical_syscalls() {
        let log = r#"
[ 1042.118] audit: type=1326 audit(1735000000.123:44): auid=0 uid=0 gid=0 ses=1 pid=9912 comm="virtax-vmm" exe="/usr/local/bin/virtax-vmm" sig=0 arch=c000003e syscall=319 compat=0 ip=0x7f1234 code=0x7ffc0000
[ 1042.119] audit: type=1326 audit(1735000000.124:45): auid=0 uid=0 gid=0 ses=1 pid=9912 comm="virtax-vmm" exe="/usr/local/bin/virtax-vmm" sig=0 arch=c000003e syscall=101 compat=0 ip=0x7f1234 code=0x7ffc0000
{"syscall_name": "read", "comm": "virtax-vmm"}
"#;
        let strict = SandboxPolicy::virtax_preset(ProfileMode::Strict);
        let diff = diff_audit_against_policy(log, &strict, TargetArch::X86_64).unwrap();
        assert_eq!(diff.total_events_parsed, 3);
        assert_eq!(diff.already_allowed.len(), 1);
        assert_eq!(diff.already_allowed[0].name, "read");
        assert_eq!(diff.missing_low_medium_risk.len(), 1);
        assert_eq!(diff.missing_low_medium_risk[0].name, "memfd_create");
        assert_eq!(diff.suggested_extra_allow, vec!["memfd_create"]);
        assert_eq!(diff.missing_high_critical_risk.len(), 1);
        assert_eq!(diff.missing_high_critical_risk[0].name, "ptrace");
        assert_eq!(
            diff.missing_high_critical_risk[0].risk,
            SyscallRisk::Critical
        );
    }
}
