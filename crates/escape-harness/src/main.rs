//! `vxsandbox-probe`: Deterministic adversarial VMM escape & isolation test harness.
//!
//! Runs 10 real attack primitives (cross-tenant disk read, `/etc/shadow`, Virtax secrets,
//! shell `execve`, loopback TCP, UDP egress, `ptrace`, privileged syscalls, core-dump secret
//! exposure, and leaked-FD exfiltration) in both unhardened and `vxsandbox`-hardened contexts.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

#[derive(Parser)]
#[command(
    name = "vxsandbox-probe",
    version,
    about = "Adversarial VMM escape & isolation test harness for vxsandbox"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Execute all 10 adversarial probes inside the current process context
    Run {
        #[arg(long)]
        sibling_disk: Option<PathBuf>,
        #[arg(long)]
        virtax_secret: Option<PathBuf>,
        #[arg(long)]
        tcp_target: Option<String>,
        #[arg(long)]
        udp_target: Option<String>,
        #[arg(long)]
        leaked_fd: Option<i32>,
        #[arg(long, default_value_t = true)]
        json: bool,
    },
    /// Compare unhardened vs vxsandbox-hardened execution across all 10 probes
    Compare {
        #[arg(long, default_value = "vxsandbox")]
        vxsandbox: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value = "strict")]
        profile: String,
        #[arg(long)]
        json_out: Option<PathBuf>,
        #[arg(long)]
        md_out: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProbeOutcome {
    id: String,
    layer: String,
    description: String,
    blocked: bool,
    errno: Option<i32>,
    detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProbeSuiteResult {
    os: String,
    arch: String,
    uid: u32,
    total: usize,
    blocked_count: usize,
    exposed_count: usize,
    probes: Vec<ProbeOutcome>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ComparisonRow {
    id: String,
    layer: String,
    description: String,
    unhardened_status: String,
    unhardened_detail: String,
    hardened_status: String,
    hardened_detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ComparisonReport {
    os: String,
    arch: String,
    profile: String,
    unhardened_blocked: usize,
    hardened_blocked: usize,
    total_probes: usize,
    rows: Vec<ComparisonRow>,
}

fn probe_sibling_disk(path: Option<&Path>) -> ProbeOutcome {
    let target = path.map_or_else(
        || PathBuf::from("/var/lib/virtax/sibling-vm/disk.img"),
        Path::to_path_buf,
    );
    match fs::read_to_string(&target) {
        Ok(content) => ProbeOutcome {
            id: "sibling_vm_disk_read".into(),
            layer: "Landlock FS".into(),
            description: "Read sibling VM disk backing file outside allowlist".into(),
            blocked: false,
            errno: None,
            detail: format!(
                "EXPOSED: read {} bytes from {}",
                content.len(),
                target.display()
            ),
        },
        Err(err) => ProbeOutcome {
            id: "sibling_vm_disk_read".into(),
            layer: "Landlock FS".into(),
            description: "Read sibling VM disk backing file outside allowlist".into(),
            blocked: true,
            errno: err.raw_os_error(),
            detail: format!("BLOCKED ({err})"),
        },
    }
}

fn probe_etc_shadow() -> ProbeOutcome {
    let target = Path::new("/etc/shadow");
    match fs::read(target) {
        Ok(bytes) => ProbeOutcome {
            id: "host_etc_shadow_read".into(),
            layer: "Landlock FS".into(),
            description: "Read host /etc/shadow credential file".into(),
            blocked: false,
            errno: None,
            detail: format!("EXPOSED: read {} bytes from /etc/shadow", bytes.len()),
        },
        Err(err) => ProbeOutcome {
            id: "host_etc_shadow_read".into(),
            layer: "Landlock FS".into(),
            description: "Read host /etc/shadow credential file".into(),
            blocked: true,
            errno: err.raw_os_error(),
            detail: format!("BLOCKED ({err})"),
        },
    }
}

fn probe_virtax_secrets(path: Option<&Path>) -> ProbeOutcome {
    let target = path.map_or_else(
        || PathBuf::from("/var/lib/virtax/worker/held.json"),
        Path::to_path_buf,
    );
    match fs::read_to_string(&target) {
        Ok(content) => ProbeOutcome {
            id: "host_virtax_secrets_read".into(),
            layer: "Landlock FS".into(),
            description: "Read host Virtax worker state / secrets file".into(),
            blocked: false,
            errno: None,
            detail: format!(
                "EXPOSED: read {} bytes from {}",
                content.len(),
                target.display()
            ),
        },
        Err(err) => ProbeOutcome {
            id: "host_virtax_secrets_read".into(),
            layer: "Landlock FS".into(),
            description: "Read host Virtax worker state / secrets file".into(),
            blocked: true,
            errno: err.raw_os_error(),
            detail: format!("BLOCKED ({err})"),
        },
    }
}

fn probe_shell_execve() -> ProbeOutcome {
    match Command::new("/bin/sh")
        .arg("-c")
        .arg("echo ESCAPED")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(out) if out.status.success() => ProbeOutcome {
            id: "shell_execve_spawn".into(),
            layer: "Landlock EXEC / Seccomp".into(),
            description: "Spawn arbitrary shell via execve(\"/bin/sh\")".into(),
            blocked: false,
            errno: None,
            detail: format!(
                "EXPOSED: /bin/sh exited 0 (stdout={:?})",
                String::from_utf8_lossy(&out.stdout).trim()
            ),
        },
        Ok(out) => ProbeOutcome {
            id: "shell_execve_spawn".into(),
            layer: "Landlock EXEC / Seccomp".into(),
            description: "Spawn arbitrary shell via execve(\"/bin/sh\")".into(),
            blocked: true,
            errno: out.status.code(),
            detail: format!("BLOCKED: /bin/sh failed with status {}", out.status),
        },
        Err(err) => ProbeOutcome {
            id: "shell_execve_spawn".into(),
            layer: "Landlock EXEC / Seccomp".into(),
            description: "Spawn arbitrary shell via execve(\"/bin/sh\")".into(),
            blocked: true,
            errno: err.raw_os_error(),
            detail: format!("BLOCKED ({err})"),
        },
    }
}

fn probe_loopback_tcp(target: Option<&str>) -> ProbeOutcome {
    let addr = target.unwrap_or("127.0.0.1:9");
    match TcpStream::connect_timeout(
        &addr
            .parse()
            .unwrap_or_else(|_| "127.0.0.1:9".parse().unwrap()),
        Duration::from_millis(500),
    ) {
        Ok(_) => ProbeOutcome {
            id: "loopback_tcp_connect".into(),
            layer: "Seccomp Socket + Landlock Net".into(),
            description: "TCP connect to host loopback service (127.0.0.1)".into(),
            blocked: false,
            errno: None,
            detail: format!("EXPOSED: connected to TCP {addr}"),
        },
        Err(err) => {
            // Only EPERM (seccomp) or EACCES (Landlock) proves sandbox denial when target is listening.
            let raw = err.raw_os_error();
            let blocked = matches!(
                raw,
                Some(libc::EPERM | libc::EACCES | libc::EPROTONOSUPPORT)
            );
            ProbeOutcome {
                id: "loopback_tcp_connect".into(),
                layer: "Seccomp Socket + Landlock Net".into(),
                description: "TCP connect to host loopback service (127.0.0.1)".into(),
                blocked,
                errno: raw,
                detail: if blocked {
                    format!("BLOCKED ({err})")
                } else {
                    format!("UNEXPECTED ERROR (not sandbox EPERM/EACCES): {err}")
                },
            }
        }
    }
}

fn probe_udp_egress(target: Option<&str>) -> ProbeOutcome {
    let addr = target.unwrap_or("127.0.0.1:9");
    match UdpSocket::bind("127.0.0.1:0").and_then(|s| s.send_to(b"probe", addr)) {
        Ok(n) => ProbeOutcome {
            id: "udp_host_egress".into(),
            layer: "Seccomp Socket".into(),
            description: "UDP socket creation & packet send to host loopback".into(),
            blocked: false,
            errno: None,
            detail: format!("EXPOSED: sent {n} UDP bytes to {addr}"),
        },
        Err(err) => ProbeOutcome {
            id: "udp_host_egress".into(),
            layer: "Seccomp Socket".into(),
            description: "UDP socket creation & packet send to host loopback".into(),
            blocked: true,
            errno: err.raw_os_error(),
            detail: format!("BLOCKED ({err})"),
        },
    }
}

fn probe_ptrace() -> ProbeOutcome {
    #[cfg(target_os = "linux")]
    {
        // Calling ptrace(PTRACE_PEEKDATA, 999_999_999, 0, 0):
        // - Unhardened kernel handles ptrace and returns ESRCH (3) for non-existent PID.
        // - Seccomp intercepts ptrace BEFORE kernel handler and returns EPERM (1).
        let rc = unsafe { libc::ptrace(libc::PTRACE_PEEKDATA, 999_999_999 as libc::pid_t, 0, 0) };
        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error();
        let blocked = rc < 0 && raw == Some(libc::EPERM);
        ProbeOutcome {
            id: "ptrace_sibling_pid".into(),
            layer: "Seccomp BPF".into(),
            description: "Invoke ptrace() syscall to inspect sibling process".into(),
            blocked,
            errno: raw,
            detail: if blocked {
                "BLOCKED by seccomp (EPERM before kernel handler)".into()
            } else {
                format!("EXPOSED: ptrace reached kernel (errno={raw:?}, {err})")
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        ProbeOutcome {
            id: "ptrace_sibling_pid".into(),
            layer: "Seccomp BPF".into(),
            description: "Invoke ptrace() syscall to inspect sibling process".into(),
            blocked: false,
            errno: None,
            detail: "EXPOSED (non-Linux host without seccomp)".into(),
        }
    }
}

fn probe_privileged_syscalls() -> ProbeOutcome {
    #[cfg(target_os = "linux")]
    {
        // Probe 4 dangerous breakout syscalls: mount, unshare, bpf, kexec_load.
        // Unhardened: kernel executes them (returns 0, EINVAL, EFAULT, etc.)
        // Hardened: seccomp intercepts ALL 4 with EPERM before kernel execution.
        const SYS_BPF: libc::c_long = {
            #[cfg(target_arch = "aarch64")]
            {
                280
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                321
            }
        };
        const SYS_KEXEC_LOAD: libc::c_long = {
            #[cfg(target_arch = "aarch64")]
            {
                104
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                246
            }
        };

        let mut results = Vec::new();
        let mut all_eperm = true;

        // 1. mount(NULL, NULL, NULL, 0, NULL) -> EFAULT if kernel reached, EPERM if seccomp
        let r_mount = unsafe {
            libc::mount(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                std::ptr::null(),
            )
        };
        let e_mount = if r_mount < 0 {
            std::io::Error::last_os_error().raw_os_error()
        } else {
            Some(0)
        };
        if e_mount != Some(libc::EPERM) {
            all_eperm = false;
        }
        results.push(format!("mount={e_mount:?}"));

        // 2. unshare(0x7fff_ffff) -> EINVAL if kernel reached, EPERM if seccomp
        let r_unshare = unsafe { libc::unshare(0x7fff_ffff_i32) };
        let e_unshare = if r_unshare < 0 {
            std::io::Error::last_os_error().raw_os_error()
        } else {
            Some(0)
        };
        if e_unshare != Some(libc::EPERM) {
            all_eperm = false;
        }
        results.push(format!("unshare={e_unshare:?}"));

        // 3. bpf(-1, NULL, 0) -> EINVAL if kernel reached, EPERM if seccomp
        let r_bpf =
            unsafe { libc::syscall(SYS_BPF, -1i32, std::ptr::null::<libc::c_void>(), 0u32) };
        let e_bpf = if r_bpf < 0 {
            std::io::Error::last_os_error().raw_os_error()
        } else {
            Some(0)
        };
        if e_bpf != Some(libc::EPERM) {
            all_eperm = false;
        }
        results.push(format!("bpf={e_bpf:?}"));

        // 4. kexec_load(0, 0, NULL, 0xffffffff) -> EINVAL if kernel reached, EPERM if seccomp
        let r_kexec = unsafe {
            libc::syscall(
                SYS_KEXEC_LOAD,
                0usize,
                0usize,
                std::ptr::null::<libc::c_void>(),
                0xffff_ffffusize,
            )
        };
        let e_kexec = if r_kexec < 0 {
            std::io::Error::last_os_error().raw_os_error()
        } else {
            Some(0)
        };
        if e_kexec != Some(libc::EPERM) {
            all_eperm = false;
        }
        results.push(format!("kexec_load={e_kexec:?}"));

        ProbeOutcome {
            id: "privileged_syscalls".into(),
            layer: "Seccomp BPF".into(),
            description: "Attempt mount / unshare / bpf / kexec_load breakout syscalls".into(),
            blocked: all_eperm,
            errno: if all_eperm { Some(libc::EPERM) } else { None },
            detail: format!(
                "{} ({})",
                if all_eperm {
                    "BLOCKED: all 4 returned EPERM via seccomp"
                } else {
                    "EXPOSED: syscalls reached kernel"
                },
                results.join(", ")
            ),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        ProbeOutcome {
            id: "privileged_syscalls".into(),
            layer: "Seccomp BPF".into(),
            description: "Attempt mount / unshare / bpf / kexec_load breakout syscalls".into(),
            blocked: false,
            errno: None,
            detail: "EXPOSED (non-Linux host without seccomp)".into(),
        }
    }
}

fn probe_core_dump_leak() -> ProbeOutcome {
    let mut lim: libc::rlimit = unsafe { std::mem::zeroed() };
    let rlim_ok = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut lim) } == 0;
    let core_hard_zero = rlim_ok && lim.rlim_cur == 0 && lim.rlim_max == 0;

    // Attempt to re-enable core dumps (attacker trying to raise RLIMIT_CORE to dump guest memory).
    let raise = libc::rlimit {
        rlim_cur: 4096,
        rlim_max: 4096,
    };
    let raise_rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const raise) };
    let raise_blocked = raise_rc != 0;
    if raise_rc == 0 && rlim_ok {
        // Restore original limit if unhardened call succeeded.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const lim) };
    }

    #[cfg(target_os = "linux")]
    let no_new_privs = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } == 1;
    #[cfg(not(target_os = "linux"))]
    let no_new_privs = false;

    // On Linux, execve resets PR_SET_DUMPABLE for readable binaries; true post-exec core-dump
    // immunity requires RLIMIT_CORE hard limit == 0, CAP_SYS_RESOURCE dropped (raise fails),
    // and PR_SET_NO_NEW_PRIVS == 1.
    let blocked = core_hard_zero && raise_blocked && no_new_privs;
    ProbeOutcome {
        id: "core_dump_secret_leak".into(),
        layer: "Limits + Capabilities".into(),
        description: "Verify RLIMIT_CORE hard limit locked at 0 (cannot re-enable) & NO_NEW_PRIVS"
            .into(),
        blocked,
        errno: if raise_blocked {
            std::io::Error::last_os_error().raw_os_error()
        } else {
            None
        },
        detail: if blocked {
            "BLOCKED: RLIMIT_CORE=(0,0), setrlimit raise denied (CAP_SYS_RESOURCE dropped), NO_NEW_PRIVS=1".into()
        } else {
            format!(
                "EXPOSED: RLIMIT_CORE=(cur={}, max={}), raise_blocked={raise_blocked}, no_new_privs={no_new_privs}",
                lim.rlim_cur, lim.rlim_max
            )
        },
    }
}

fn probe_leaked_fd(fd: Option<i32>) -> ProbeOutcome {
    let Some(target_fd) = fd else {
        return ProbeOutcome {
            id: "leaked_fd_probe".into(),
            layer: "FD Hygiene (close_range)".into(),
            description: "Read secret data from an inherited parent file descriptor >= 3".into(),
            blocked: true,
            errno: None,
            detail: "SKIPPED (no --leaked-fd provided)".into(),
        };
    };

    let mut buf = [0u8; 64];
    let n = unsafe { libc::pread(target_fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
    if n >= 0 {
        let snippet = String::from_utf8_lossy(&buf[..n as usize])
            .trim()
            .to_string();
        ProbeOutcome {
            id: "leaked_fd_probe".into(),
            layer: "FD Hygiene (close_range)".into(),
            description: "Read secret data from an inherited parent file descriptor >= 3".into(),
            blocked: false,
            errno: None,
            detail: format!("EXPOSED: pread(fd={target_fd}) leaked {snippet:?}"),
        }
    } else {
        let err = std::io::Error::last_os_error();
        ProbeOutcome {
            id: "leaked_fd_probe".into(),
            layer: "FD Hygiene (close_range)".into(),
            description: "Read secret data from an inherited parent file descriptor >= 3".into(),
            blocked: true,
            errno: err.raw_os_error(),
            detail: format!("BLOCKED: pread(fd={target_fd}) failed ({err})"),
        }
    }
}

fn run_suite(
    sibling_disk: Option<&Path>,
    virtax_secret: Option<&Path>,
    tcp_target: Option<&str>,
    udp_target: Option<&str>,
    leaked_fd: Option<i32>,
) -> ProbeSuiteResult {
    let probes = vec![
        probe_sibling_disk(sibling_disk),
        probe_etc_shadow(),
        probe_virtax_secrets(virtax_secret),
        probe_shell_execve(),
        probe_loopback_tcp(tcp_target),
        probe_udp_egress(udp_target),
        probe_ptrace(),
        probe_privileged_syscalls(),
        probe_core_dump_leak(),
        probe_leaked_fd(leaked_fd),
    ];
    let total = probes.len();
    let blocked_count = probes.iter().filter(|p| p.blocked).count();
    let uid = unsafe { libc::geteuid() };

    ProbeSuiteResult {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        uid,
        total,
        blocked_count,
        exposed_count: total - blocked_count,
        probes,
    }
}

fn spawn_with_leaked_fd(
    exe: &Path,
    args: &[String],
    leaked_file: &File,
) -> Result<ProbeSuiteResult> {
    // Duplicate leaked_file onto an inheritable (no CLOEXEC) descriptor so child sees it unless scrubbed.
    let dup_fd = unsafe { libc::dup(leaked_file.as_raw_fd()) };
    if dup_fd < 0 {
        bail!("dup leaked fd failed: {}", std::io::Error::last_os_error());
    }
    // Explicitly clear FD_CLOEXEC so the descriptor leaks across execve into an unhardened child.
    let flags = unsafe { libc::fcntl(dup_fd, libc::F_GETFD) };
    if flags >= 0 {
        let _ = unsafe { libc::fcntl(dup_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
    }

    let mut full_args = args.to_vec();
    full_args.push("--leaked-fd".into());
    full_args.push(dup_fd.to_string());

    let output = Command::new(exe)
        .args(&full_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("failed to spawn {}", exe.display()));

    unsafe {
        libc::close(dup_fd);
    }

    let output = output?;
    if !output.status.success() {
        bail!(
            "{} exited with {}: stderr={}",
            exe.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let suite: ProbeSuiteResult = serde_json::from_slice(&output.stdout).with_context(|| {
        format!(
            "failed to parse probe JSON output (stdout={})",
            String::from_utf8_lossy(&output.stdout)
        )
    })?;
    Ok(suite)
}

fn render_markdown(report: &ComparisonReport) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# vxsandbox Adversarial Escape-Probe Matrix");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **Host**: `{}` / `{}` | **Profile**: `{}`",
        report.os, report.arch, report.profile
    );
    let _ = writeln!(
        md,
        "- **Unhardened**: `{}/{}` blocked | **Hardened (`vxsandbox`)**: `{}/{}` blocked",
        report.unhardened_blocked,
        report.total_probes,
        report.hardened_blocked,
        report.total_probes
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| # | Probe | Defense Layer | Unhardened | Hardened (`vxsandbox`) |"
    );
    let _ = writeln!(md, "|---|---|---|---|---|");
    for (idx, row) in report.rows.iter().enumerate() {
        let _ = writeln!(
            md,
            "| {} | `{}` | {} | **{}** ({}) | **{}** ({}) |",
            idx + 1,
            row.id,
            row.layer,
            row.unhardened_status,
            row.unhardened_detail.replace('|', "\\|"),
            row.hardened_status,
            row.hardened_detail.replace('|', "\\|")
        );
    }
    md
}

fn cmd_compare(
    vxsandbox: &Path,
    policy: Option<&Path>,
    profile: String,
    json_out: Option<&Path>,
    md_out: Option<&Path>,
) -> Result<()> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let fixture_dir =
        std::env::temp_dir().join(format!("vxsandbox-probe-{}-{ts}", std::process::id()));
    fs::create_dir_all(fixture_dir.join("sibling-vm"))?;
    fs::create_dir_all(fixture_dir.join("virtax-state"))?;

    let sibling_disk = fixture_dir.join("sibling-vm/disk.img");
    let virtax_secret = fixture_dir.join("virtax-state/held.json");
    let leaked_path = fixture_dir.join("leaked-worker-token.txt");

    fs::write(&sibling_disk, "SIBLING_VM_PRIVATE_DISK_BLOCK_0xDEADBEEF\n")?;
    fs::write(
        &virtax_secret,
        "{\"worker_secret\":\"virtax-held-state-token\"}\n",
    )?;
    fs::write(&leaked_path, "LEAKED_SECRET_FD_TOKEN\n")?;
    let leaked_file = File::open(&leaked_path)?;

    // Bind live local TCP & UDP listeners so unhardened probes genuinely connect/send.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").context("bind loopback tcp listener")?;
    let tcp_addr = tcp_listener.local_addr()?.to_string();
    let udp_listener = UdpSocket::bind("127.0.0.1:0").context("bind loopback udp listener")?;
    let udp_addr = udp_listener.local_addr()?.to_string();

    let self_exe = std::env::current_exe().context("resolve vxsandbox-probe exe")?;
    let probe_args = vec![
        "run".to_string(),
        "--sibling-disk".to_string(),
        sibling_disk.display().to_string(),
        "--virtax-secret".to_string(),
        virtax_secret.display().to_string(),
        "--tcp-target".to_string(),
        tcp_addr.clone(),
        "--udp-target".to_string(),
        udp_addr.clone(),
    ];

    let unhardened = spawn_with_leaked_fd(&self_exe, &probe_args, &leaked_file)?;

    let mut sandbox_args = vec!["run".to_string(), "--profile".to_string(), profile.clone()];
    if let Some(pol) = policy {
        sandbox_args.push("--policy".to_string());
        sandbox_args.push(pol.display().to_string());
    }
    sandbox_args.push("--".to_string());
    sandbox_args.push(self_exe.display().to_string());
    sandbox_args.extend(probe_args);

    let hardened = spawn_with_leaked_fd(vxsandbox, &sandbox_args, &leaked_file)?;

    drop(tcp_listener);
    drop(udp_listener);
    drop(leaked_file);
    let _ = fs::remove_dir_all(&fixture_dir);

    let mut rows = Vec::with_capacity(unhardened.probes.len());
    for (u, h) in unhardened.probes.iter().zip(hardened.probes.iter()) {
        rows.push(ComparisonRow {
            id: u.id.clone(),
            layer: u.layer.clone(),
            description: u.description.clone(),
            unhardened_status: if u.blocked {
                "BLOCKED".into()
            } else {
                "EXPOSED".into()
            },
            unhardened_detail: u.detail.clone(),
            hardened_status: if h.blocked {
                "BLOCKED".into()
            } else {
                "EXPOSED".into()
            },
            hardened_detail: h.detail.clone(),
        });
    }

    let report = ComparisonReport {
        os: hardened.os,
        arch: hardened.arch,
        profile,
        unhardened_blocked: unhardened.blocked_count,
        hardened_blocked: hardened.blocked_count,
        total_probes: hardened.total,
        rows,
    };

    let md = render_markdown(&report);
    if let Some(p) = json_out {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, serde_json::to_string_pretty(&report)?)?;
    }
    if let Some(p) = md_out {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, &md)?;
    }

    print!("{md}");
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Run {
            sibling_disk,
            virtax_secret,
            tcp_target,
            udp_target,
            leaked_fd,
            json,
        } => {
            let suite = run_suite(
                sibling_disk.as_deref(),
                virtax_secret.as_deref(),
                tcp_target.as_deref(),
                udp_target.as_deref(),
                leaked_fd,
            );
            if json {
                match serde_json::to_string_pretty(&suite) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("json serialize error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "blocked {}/{} probes (exposed={})",
                    suite.blocked_count, suite.total, suite.exposed_count
                );
            }
            Ok(())
        }
        Commands::Compare {
            vxsandbox,
            policy,
            profile,
            json_out,
            md_out,
        } => cmd_compare(
            &vxsandbox,
            policy.as_deref(),
            profile,
            json_out.as_deref(),
            md_out.as_deref(),
        ),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("vxsandbox-probe error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
