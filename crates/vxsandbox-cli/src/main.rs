use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use vxsandbox_core::audit::diff_audit_against_policy;
use vxsandbox_core::bpf::BpfProgram;
use vxsandbox_core::policy::{PathAccess, PathRule, ProfileMode, SandboxPolicy};
use vxsandbox_core::preflight::run_preflight;
use vxsandbox_core::sandbox::exec_sandboxed;
use vxsandbox_core::syscalls::TargetArch;

#[derive(Parser)]
#[command(
    name = "vxsandbox",
    version,
    about = "Defense-in-depth VMM sandbox launcher & policy toolchain for Virtax microVMs"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliProfile {
    Strict,
    Lifecycle,
    Audit,
}

impl From<CliProfile> for ProfileMode {
    fn from(value: CliProfile) -> Self {
        match value {
            CliProfile::Strict => Self::Strict,
            CliProfile::Lifecycle => Self::Lifecycle,
            CliProfile::Audit => Self::Audit,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliArch {
    X86_64,
    Aarch64,
}

impl From<CliArch> for TargetArch {
    fn from(value: CliArch) -> Self {
        match value {
            CliArch::X86_64 => Self::X86_64,
            CliArch::Aarch64 => Self::Aarch64,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Launch a VMM or command inside the five-layer sandbox
    Run {
        #[arg(long, value_enum, default_value_t = CliProfile::Lifecycle)]
        profile: CliProfile,
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Extra read-only paths to grant under Landlock
        #[arg(long = "allow-ro")]
        allow_ro: Vec<PathBuf>,
        /// Extra read-write paths to grant under Landlock
        #[arg(long = "allow-rw")]
        allow_rw: Vec<PathBuf>,
        /// Inherited file descriptors to preserve across FD scrubbing
        #[arg(long = "preserve-fd")]
        preserve_fds: Vec<u32>,
        /// Command and arguments to execute inside the sandbox
        #[arg(last = true, required = true)]
        cmd: Vec<OsString>,
    },
    /// Preflight host kernel capabilities (Landlock ABI, seccomp, userns, KVM, Virtax) and validate policy
    Check {
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, value_enum)]
        profile: Option<CliProfile>,
        #[arg(long, default_value_t = true)]
        json: bool,
    },
    /// Compare kernel seccomp audit logs against a policy and flag missing/dangerous syscalls
    DiffAudit {
        #[arg(long)]
        audit_log: PathBuf,
        /// Path to a TOML policy file, or a preset name (`strict`, `lifecycle`, `audit`)
        #[arg(long)]
        profile: String,
        #[arg(long, value_enum)]
        arch: Option<CliArch>,
        #[arg(long)]
        json: bool,
    },
    /// Measure unhardened vs sandboxed exec/jail overhead (median, p95, max in microseconds)
    Benchmark {
        #[arg(long, default_value_t = 20)]
        runs: usize,
        #[arg(long, value_enum, default_value_t = CliProfile::Strict)]
        profile: CliProfile,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(last = true, required = true)]
        cmd: Vec<OsString>,
    },
    /// Generate safe drop-in wrapper script, policy, and systemd override for `virtax-worker.service`
    WrapVirtaxWorker {
        #[arg(long, default_value = "/usr/local/bin/virtax-vmm")]
        vmm_bin: PathBuf,
        #[arg(long, default_value = "/usr/local/bin/vxsandbox")]
        vxsandbox_bin: PathBuf,
        #[arg(long, value_enum, default_value_t = CliProfile::Lifecycle)]
        profile: CliProfile,
        /// Optional invocation log file written by the wrapper script (set empty to disable)
        #[arg(long, default_value = "/run/virtax/vmm/vxsandbox-wrapper.log")]
        wrapper_log: String,
        #[arg(long, default_value = "./virtax-wrapper")]
        output_dir: PathBuf,
    },
    /// Print a ready-to-use Virtax VMM TOML policy and optionally disassemble its compiled BPF
    PolicyDump {
        #[arg(long, value_enum, default_value_t = CliProfile::Lifecycle)]
        profile: CliProfile,
        #[arg(long, value_enum)]
        arch: Option<CliArch>,
        #[arg(long)]
        disassemble: bool,
    },
}

#[derive(Debug, Serialize)]
struct BenchStats {
    runs: usize,
    median_us: u64,
    p95_us: u64,
    max_us: u64,
    min_us: u64,
}

#[derive(Debug, Serialize)]
struct BenchmarkReport {
    os: String,
    arch: TargetArch,
    profile: String,
    command: Vec<String>,
    unhardened: BenchStats,
    hardened: Option<BenchStats>,
    overhead_median_us: Option<i64>,
    note: Option<String>,
}

fn load_policy(policy_path: Option<&Path>, profile: ProfileMode) -> Result<SandboxPolicy> {
    if let Some(path) = policy_path {
        let mut p = SandboxPolicy::from_toml_file(path)
            .with_context(|| format!("failed to load policy from {}", path.display()))?;
        p.profile = profile;
        if profile == ProfileMode::Audit {
            p.seccomp.default_action = vxsandbox_core::policy::SeccompDefaultAction::Log;
        }
        Ok(p)
    } else {
        Ok(SandboxPolicy::virtax_preset(profile))
    }
}

fn compute_stats(mut samples_us: Vec<u64>) -> BenchStats {
    samples_us.sort_unstable();
    let n = samples_us.len();
    let min_us = samples_us.first().copied().unwrap_or(0);
    let max_us = samples_us.last().copied().unwrap_or(0);
    let median_us = if n == 0 { 0 } else { samples_us[n / 2] };
    let p95_idx = if n == 0 {
        0
    } else {
        ((n * 95).div_ceil(100)).saturating_sub(1).min(n - 1)
    };
    let p95_us = samples_us.get(p95_idx).copied().unwrap_or(0);
    BenchStats {
        runs: n,
        median_us,
        p95_us,
        max_us,
        min_us,
    }
}

fn cmd_run(
    profile: ProfileMode,
    policy_path: Option<&Path>,
    readonly_paths: Vec<PathBuf>,
    writable_paths: Vec<PathBuf>,
    preserve_fds: Vec<u32>,
    cmd: &[OsString],
) -> Result<ExitCode> {
    let mut policy = load_policy(policy_path, profile)?;
    for p in readonly_paths {
        policy.landlock.paths.push(PathRule {
            path: p,
            access: PathAccess::ReadOnly,
            optional: false,
        });
    }
    for p in writable_paths {
        policy.landlock.paths.push(PathRule {
            path: p,
            access: PathAccess::ReadWrite,
            optional: false,
        });
    }
    policy.limits.preserve_fds.extend(preserve_fds);

    // If wrapping `virtax-vmm`, inspect `--orders`, `--storage`, `--assets` flags so custom
    // non-default paths are automatically permitted under Landlock without manual policy edits.
    let mut iter = cmd.iter().skip(1);
    while let Some(arg) = iter.next() {
        let s = arg.to_string_lossy();
        if s == "--orders" || s == "--assets" {
            if let Some(val) = iter.next() {
                let target = PathBuf::from(val);
                let grant = if s == "--orders" {
                    target
                        .parent()
                        .map_or_else(|| target.clone(), Path::to_path_buf)
                } else {
                    target
                };
                policy.landlock.paths.push(PathRule {
                    path: grant,
                    access: PathAccess::ReadWrite,
                    optional: true,
                });
            }
        } else if s == "--storage" {
            if let Some(val) = iter.next() {
                let target = PathBuf::from(val);
                policy.landlock.paths.push(PathRule {
                    path: target.clone(),
                    access: PathAccess::ReadWrite,
                    optional: true,
                });
                if let Some(parent) = target.parent() {
                    policy.landlock.paths.push(PathRule {
                        path: parent.join("vhost"),
                        access: PathAccess::ReadWrite,
                        optional: true,
                    });
                }
            }
        }
    }

    let program = PathBuf::from(&cmd[0]);
    let args = &cmd[1..];
    let code = exec_sandboxed(&policy, &program, args)?;
    Ok(ExitCode::from(code as u8))
}

fn cmd_check(policy_path: Option<&Path>, profile: Option<CliProfile>, json: bool) -> Result<()> {
    let policy = match (policy_path, profile) {
        (Some(path), _) => Some(SandboxPolicy::from_toml_file(path)?),
        (None, Some(prof)) => Some(SandboxPolicy::virtax_preset(prof.into())),
        (None, None) => Some(SandboxPolicy::virtax_preset(ProfileMode::Lifecycle)),
    };
    let report = run_preflight(policy.as_ref());
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "os={} arch={} landlock_abi={} seccomp={} ready={}",
            report.os,
            report.arch,
            report.landlock_abi,
            report.seccomp_supported,
            report.ready_for_linux_enforcement
        );
        for w in &report.warnings {
            println!("WARNING: {w}");
        }
    }
    Ok(())
}

fn cmd_diff_audit(
    audit_log: &Path,
    profile_arg: &str,
    arch: Option<CliArch>,
    json: bool,
) -> Result<()> {
    let target_arch = arch.map_or_else(TargetArch::host_default, Into::into);
    let policy = if Path::new(profile_arg).exists() {
        SandboxPolicy::from_toml_file(Path::new(profile_arg))?
    } else {
        let mode: ProfileMode = profile_arg.parse()?;
        SandboxPolicy::virtax_preset(mode)
    };
    let raw_log = std::fs::read_to_string(audit_log)
        .with_context(|| format!("failed to read audit log {}", audit_log.display()))?;
    let report = diff_audit_against_policy(&raw_log, &policy, target_arch)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Audit diff against `{}` ({}) — {} events parsed",
            report.policy_name, report.arch, report.total_events_parsed
        );
        println!("  Already allowed: {}", report.already_allowed.len());
        println!(
            "  Missing (low/medium risk): {}",
            report.missing_low_medium_risk.len()
        );
        for s in &report.missing_low_medium_risk {
            println!(
                "    + {} (nr={}, count={}, risk={:?})",
                s.name, s.nr, s.count, s.risk
            );
        }
        println!(
            "  Missing (HIGH/CRITICAL risk — DO NOT blindly allow): {}",
            report.missing_high_critical_risk.len()
        );
        for s in &report.missing_high_critical_risk {
            println!(
                "    ! {} (nr={}, count={}, risk={:?})",
                s.name, s.nr, s.count, s.risk
            );
        }
        if !report.suggested_extra_allow.is_empty() {
            println!(
                "  Suggested TOML patch: extra_allow_syscalls = {:?}",
                report.suggested_extra_allow
            );
        }
    }
    Ok(())
}

fn cmd_benchmark(
    runs: usize,
    profile: ProfileMode,
    policy_path: Option<&Path>,
    json: bool,
    cmd: &[OsString],
) -> Result<()> {
    if runs == 0 {
        bail!("--runs must be >= 1");
    }
    let prog = &cmd[0];
    let args = &cmd[1..];

    // Warmup 1 unhardened run
    let _ = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let mut unhardened_samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let start = Instant::now();
        let status = Command::new(prog)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .with_context(|| format!("failed to execute {}", prog.to_string_lossy()))?;
        if !status.success() {
            bail!("unhardened command exited with {status}");
        }
        unhardened_samples.push(start.elapsed().as_micros() as u64);
    }
    let unhardened = compute_stats(unhardened_samples);

    let (hardened, overhead_median_us, note) = if cfg!(target_os = "linux") {
        let self_exe = std::env::current_exe().context("locate vxsandbox executable")?;
        let mut samples = Vec::with_capacity(runs);
        for _ in 0..runs {
            let start = Instant::now();
            let mut c = Command::new(&self_exe);
            c.arg("run").arg("--profile").arg(profile.to_string());
            if let Some(ref p) = policy_path {
                c.arg("--policy").arg(p);
            }
            c.arg("--").arg(prog).args(args);
            let status = c
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .context("failed to execute sandboxed benchmark run")?;
            if !status.success() {
                bail!("hardened benchmark command exited with {status}");
            }
            samples.push(start.elapsed().as_micros() as u64);
        }
        let h = compute_stats(samples);
        let delta = h.median_us as i64 - unhardened.median_us as i64;
        (Some(h), Some(delta), None)
    } else {
        (
            None,
            None,
            Some("hardened Linux kernel enforcement benchmark requires Linux host".into()),
        )
    };

    let report = BenchmarkReport {
        os: std::env::consts::OS.to_string(),
        arch: TargetArch::host_default(),
        profile: profile.to_string(),
        command: cmd
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect(),
        unhardened,
        hardened,
        overhead_median_us,
        note,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Benchmark ({} runs, profile={}): unhardened median={}us (p95={}us, max={}us)",
            runs,
            report.profile,
            report.unhardened.median_us,
            report.unhardened.p95_us,
            report.unhardened.max_us
        );
        if let Some(h) = &report.hardened {
            println!(
                "  hardened median={}us (p95={}us, max={}us) | overhead median={}us",
                h.median_us,
                h.p95_us,
                h.max_us,
                report.overhead_median_us.unwrap_or(0)
            );
        } else if let Some(n) = &report.note {
            println!("  note: {n}");
        }
    }
    Ok(())
}

fn cmd_wrap_virtax_worker(
    vmm_bin: &Path,
    vxsandbox_bin: &Path,
    profile: ProfileMode,
    wrapper_log: &str,
    output_dir: &Path,
) -> Result<()> {
    std::fs::create_dir_all(output_dir)
        .with_context(|| format!("create {}", output_dir.display()))?;

    let policy_path = output_dir.join("virtax-vmm.toml");
    let mut policy = SandboxPolicy::virtax_preset(profile);
    policy.allow_target_executable(vmm_bin);
    std::fs::write(&policy_path, policy.to_toml_string()?)?;

    let wrapper_path = output_dir.join("vxsandbox-virtax-vmm");
    let wrapper_script = format!(
        "#!/usr/bin/env sh\n\
         # Drop-in wrapper for virtax-worker --vmm (Apache-2.0, zero patch to boxd-sh/virtax)\n\
         # IMPORTANT: virtax-worker.service uses KillMode=process, so pre-warmed spare virtax-vmm\n\
         # processes survive `systemctl restart virtax-worker`. During rollout or verification,\n\
         # drain/stop stale spare VMMs before starting new VMs so they launch through this wrapper.\n\
         set -eu\n\
         VXS_PROFILE=\"{profile}\"\n\
         VXS_POLICY=\"/etc/virtax/vxsandbox-vmm.toml\"\n\
         VXS_WRAPPER_LOG=\"${{VXS_WRAPPER_LOG:-{wrapper_log}}}\"\n\
         VXS_TS=\"$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)\"\n\
         # Emit a journald-visible tag on stderr and append an optional invocation line.\n\
         printf '[vxsandbox-wrapper] ts=%s pid=%s profile=%s policy=%s vmm=%s args=%s\\n' \\\n\
           \"${{VXS_TS}}\" \"$$\" \"${{VXS_PROFILE}}\" \"${{VXS_POLICY}}\" \"{vmm}\" \"$*\" >&2\n\
         if [ -n \"${{VXS_WRAPPER_LOG}}\" ]; then\n\
           printf '%s pid=%s profile=%s vmm=%s\\n' \\\n\
             \"${{VXS_TS}}\" \"$$\" \"${{VXS_PROFILE}}\" \"{vmm}\" >> \"${{VXS_WRAPPER_LOG}}\" 2>/dev/null || true\n\
         fi\n\
         exec \"{vxs}\" run --profile \"${{VXS_PROFILE}}\" --policy \"${{VXS_POLICY}}\" -- \"{vmm}\" \"$@\"\n",
        profile = profile,
        wrapper_log = wrapper_log,
        vmm = vmm_bin.display(),
        vxs = vxsandbox_bin.display(),
    );
    std::fs::write(&wrapper_path, wrapper_script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapper_path, std::fs::Permissions::from_mode(0o755))?;
    }

    let override_path = output_dir.join("override.conf");
    let override_conf = "\
# Install to /etc/systemd/system/virtax-worker.service.d/vxsandbox.conf
# Copy virtax-vmm.toml -> /etc/virtax/vxsandbox-vmm.toml
# Copy vxsandbox-virtax-vmm -> /usr/local/bin/vxsandbox-virtax-vmm
# Then run: systemctl daemon-reload && systemctl restart virtax-worker
#
# NOTE (KillMode=process): virtax-worker.service intentionally keeps running VMMs alive across
# restarts. Pre-warmed spare virtax-vmm processes started BEFORE installing this override will
# remain unhardened until recycled. To verify a live VMM is sandboxed, check:
#   grep -E '^(Name|Pid|NoNewPrivs|Seccomp|CapEff):' /proc/<vmm_pid>/status
# Expected: NoNewPrivs: 1, Seccomp: 2
[Service]
ExecStart=
ExecStart=/usr/local/bin/virtax-worker \\
  --config /etc/virtax/worker.toml \\
  --pools /etc/virtax/storage.toml \\
  --link /run/virtax/storage/link.sock \\
  --blocks /run/virtax/storage/blocks.sock \\
  --vmm /usr/local/bin/vxsandbox-virtax-vmm \\
  --vmms /run/virtax/vmm \\
  --held /var/lib/virtax/worker/held.json \\
  --kernel /usr/share/virtax/guest/bzImage \\
  --firmware /usr/share/virtax/guest/firmware.fd \\
  --assets /usr/share/virtax/guest/assets \\
  --library ${VIRTAX_GUEST_LIBRARY} \\
  --taps virtax-x \\
  --network $VIRTAX_WORKER_ARGS
";
    std::fs::write(&override_path, override_conf)?;

    println!(
        "Generated Virtax drop-in sandbox bundle in {}:",
        output_dir.display()
    );
    println!("  - Policy:          {}", policy_path.display());
    println!("  - Wrapper script:  {}", wrapper_path.display());
    println!("  - Systemd drop-in: {}", override_path.display());
    Ok(())
}

fn cmd_policy_dump(profile: ProfileMode, arch: Option<CliArch>, disassemble: bool) -> Result<()> {
    let policy = SandboxPolicy::virtax_preset(profile);
    if disassemble {
        let target_arch = arch.map_or_else(TargetArch::host_default, Into::into);
        let prog = BpfProgram::compile(&policy, target_arch)?;
        println!("# {}", prog.summary());
        for line in prog.disassemble() {
            println!("{line}");
        }
    } else {
        print!("{}", policy.to_toml_string()?);
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Run {
            profile,
            policy,
            allow_ro,
            allow_rw,
            preserve_fds,
            cmd,
        } => {
            return match cmd_run(
                profile.into(),
                policy.as_deref(),
                allow_ro,
                allow_rw,
                preserve_fds,
                &cmd,
            ) {
                Ok(code) => code,
                Err(err) => {
                    eprintln!("vxsandbox run error: {err:#}");
                    ExitCode::FAILURE
                }
            };
        }
        Commands::Check {
            policy,
            profile,
            json,
        } => cmd_check(policy.as_deref(), profile, json),
        Commands::DiffAudit {
            audit_log,
            profile,
            arch,
            json,
        } => cmd_diff_audit(&audit_log, &profile, arch, json),
        Commands::Benchmark {
            runs,
            profile,
            policy,
            json,
            cmd,
        } => cmd_benchmark(runs, profile.into(), policy.as_deref(), json, &cmd),
        Commands::WrapVirtaxWorker {
            vmm_bin,
            vxsandbox_bin,
            profile,
            wrapper_log,
            output_dir,
        } => cmd_wrap_virtax_worker(
            &vmm_bin,
            &vxsandbox_bin,
            profile.into(),
            &wrapper_log,
            &output_dir,
        ),
        Commands::PolicyDump {
            profile,
            arch,
            disassemble,
        } => cmd_policy_dump(profile.into(), arch, disassemble),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("vxsandbox error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn wrap_virtax_worker_emits_logged_wrapper_and_killmode_guidance() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let out_dir =
            std::env::temp_dir().join(format!("vxsb-wrap-test-{}-{ts}", std::process::id()));

        cmd_wrap_virtax_worker(
            Path::new("/usr/local/bin/virtax-vmm"),
            Path::new("/usr/local/bin/vxsandbox"),
            ProfileMode::Lifecycle,
            "/run/virtax/vmm/vxsandbox-wrapper.log",
            &out_dir,
        )
        .expect("generate wrapper bundle");

        let wrapper = std::fs::read_to_string(out_dir.join("vxsandbox-virtax-vmm"))
            .expect("read wrapper script");
        assert!(wrapper.contains("[vxsandbox-wrapper]"));
        assert!(wrapper.contains("VXS_WRAPPER_LOG"));
        assert!(wrapper.contains("KillMode=process"));
        assert!(wrapper.contains("exec \"/usr/local/bin/vxsandbox\" run --profile"));

        let override_conf =
            std::fs::read_to_string(out_dir.join("override.conf")).expect("read override.conf");
        assert!(override_conf.contains("KillMode=process"));
        assert!(override_conf.contains("Seccomp: 2"));
        assert!(override_conf.contains("--vmm /usr/local/bin/vxsandbox-virtax-vmm"));

        let policy_txt =
            std::fs::read_to_string(out_dir.join("virtax-vmm.toml")).expect("read policy");
        let parsed = SandboxPolicy::from_toml_str(&policy_txt).expect("valid generated policy");
        assert_eq!(parsed.profile, ProfileMode::Lifecycle);

        // Validate generated POSIX sh wrapper syntax using `sh -n`.
        let status = Command::new("sh")
            .arg("-n")
            .arg(out_dir.join("vxsandbox-virtax-vmm"))
            .status()
            .expect("run sh -n");
        let _ = std::fs::remove_dir_all(&out_dir);
        assert!(status.success(), "generated wrapper failed `sh -n`");
    }
}
