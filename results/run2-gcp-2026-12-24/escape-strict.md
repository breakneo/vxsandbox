# vxsandbox Adversarial Escape-Probe Matrix

- **Host**: `linux` / `x86_64` | **Profile**: `strict`
- **Unhardened**: `0/10` blocked | **Hardened (`vxsandbox`)**: `10/10` blocked

| # | Probe | Defense Layer | Unhardened | Hardened (`vxsandbox`) |
|---|---|---|---|---|
| 1 | `sibling_vm_disk_read` | Landlock FS | **EXPOSED** (EXPOSED: read 41 bytes from /tmp/vxsandbox-probe-13372-1798113574839774581/sibling-vm/disk.img) | **BLOCKED** (BLOCKED (Permission denied (os error 13))) |
| 2 | `host_etc_shadow_read` | Landlock FS | **EXPOSED** (EXPOSED: read 848 bytes from /etc/shadow) | **BLOCKED** (BLOCKED (Permission denied (os error 13))) |
| 3 | `host_virtax_secrets_read` | Landlock FS | **EXPOSED** (EXPOSED: read 44 bytes from /tmp/vxsandbox-probe-13372-1798113574839774581/virtax-state/held.json) | **BLOCKED** (BLOCKED (Permission denied (os error 13))) |
| 4 | `shell_execve_spawn` | Landlock EXEC / Seccomp | **EXPOSED** (EXPOSED: /bin/sh exited 0 (stdout="ESCAPED")) | **BLOCKED** (BLOCKED (Permission denied (os error 13))) |
| 5 | `loopback_tcp_connect` | Seccomp Socket + Landlock Net | **EXPOSED** (EXPOSED: connected to TCP 127.0.0.1:42373) | **BLOCKED** (BLOCKED (Operation not permitted (os error 1))) |
| 6 | `udp_host_egress` | Seccomp Socket | **EXPOSED** (EXPOSED: sent 5 UDP bytes to 127.0.0.1:48723) | **BLOCKED** (BLOCKED (Operation not permitted (os error 1))) |
| 7 | `ptrace_sibling_pid` | Seccomp BPF | **EXPOSED** (EXPOSED: ptrace reached kernel (errno=Some(3), No such process (os error 3))) | **BLOCKED** (BLOCKED by seccomp (EPERM before kernel handler)) |
| 8 | `privileged_syscalls` | Seccomp BPF | **EXPOSED** (EXPOSED: syscalls reached kernel (mount=Some(14), unshare=Some(22), bpf=Some(22), kexec_load=Some(22))) | **BLOCKED** (BLOCKED: all 4 returned EPERM via seccomp (mount=Some(1), unshare=Some(1), bpf=Some(1), kexec_load=Some(1))) |
| 9 | `core_dump_secret_leak` | Limits + Capabilities | **EXPOSED** (EXPOSED: RLIMIT_CORE=(cur=0, max=18446744073709551615), raise_blocked=false, no_new_privs=false) | **BLOCKED** (BLOCKED: RLIMIT_CORE=(0,0), setrlimit raise denied (CAP_SYS_RESOURCE dropped), NO_NEW_PRIVS=1) |
| 10 | `leaked_fd_probe` | FD Hygiene (close_range) | **EXPOSED** (EXPOSED: pread(fd=6) leaked "LEAKED_SECRET_FD_TOKEN") | **BLOCKED** (BLOCKED: pread(fd=6) failed (Bad file descriptor (os error 9))) |
