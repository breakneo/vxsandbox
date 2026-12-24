# Virtax Holiday Hackathon Submission Draft

Target form: `https://virtax.dev/hackathon/submit/`

- **Team name**: `NeoStudio`
- **Your email**: `hi@breakneo.cv`
- **Code**: `https://github.com/breakneo/vxsandbox`
- **Video**: `https://youtu.be/Q7JeIpBXMMQ`
- **Demo**: *(optional — leave blank or link to `https://github.com/breakneo/vxsandbox#live-gcp-real-hardware-verification-run-2--2026-12-24`)*

---

## `What you built` (strictly <= 3,000 characters)

<!-- WHAT_YOU_BUILT_START -->
vxsandbox is a standalone Apache-2.0 five-layer Linux VMM process jailer for Virtax (boxd-sh/virtax v0.1.19), targeting Roadmap item "03 Safer -> Hardening: A sandbox around each machine's VMM" with zero patches to virtax.

What it does:
Stock virtax-vmm v0.1.19 runs as root with full capabilities (CapEff 0x01ffffffffff), NoNewPrivs=0, Seccomp=0, no Landlock rules, and LimitNOFILE=1048576. vxsandbox wraps each virtax-vmm in five kernel layers before exec:
1. Namespaces: UTS, IPC, Mount (MS_REC|MS_PRIVATE), opt-in PID (exit-status waitpid reaper; signal forwarding planned, relies on SO_PEERCRED SIGTERM to PID 1), User, Net.
2. Capability drop & priv lock: clears ambient/bounding/effective/permitted/inheritable sets to zero caps (strict) or CAP_NET_ADMIN only (0x1000 in lifecycle/audit for host TAP attach), plus NO_NEW_PRIVS=1 and DUMPABLE=0.
3. Landlock LSM (ABI v1-v6 graceful degradation, verified on kernel 7.0 ABI v8): per-VM allowlist granting IOCTL_DEV only on /dev/kvm, /dev/virtax-memory, /dev/net/tun, /dev/null; zero TCP bind/connect (ABI v4+); signal/abstract-Unix scoping (ABI v6). Prepares O_PATH rulesets + O_PATH|O_CLOEXEC exec FD before drop_caps() with execveat(AT_EMPTY_PATH) fallback for 0750 host dirs.
4. Native zero-dependency seccomp-bpf compiler (x86_64 & aarch64) + offline BPF VM simulator: arch check, arg-filtered socket()/prctl(), TSYNC, and strict (154 insns), lifecycle (189 insns), and audit (SECCOMP_RET_LOG) profiles paired with `vxsandbox diff-audit`.
5. Resource & FD hygiene: RLIMIT_CORE=0, bounded NOFILE (4096) / NPROC (256), and close_range(3, u32::MAX) FD scrubbing.

Virtax integration:
virtax-worker.service exposes `--vmm <path>`. `vxsandbox wrap-virtax-worker` generates a drop-in wrapper (`[vxsandbox-wrapper]` logging) + systemd override matched to virtax-vmm v0.1.19's OS surface (--orders, --storage, vhost-user sockets, /dev/virtax-memory, /usr/share/virtax/guest, tap.rs::up() SIOCGIFFLAGS). rfc/UPSTREAM_RFC.md proposes ~75 LOC upstream hooks (TAP FD passing, per-VM socket dirs, post-exec seccomp) to drop CAP_NET_ADMIN completely.

Live GCP KVM verification (Run #2, n2-standard-4, Ubuntu 26.04.1 LTS, kernel 7.0.0-1022-gcp x86_64, Landlock ABI v8, virtax_host ABI=2, virtax-vmm v0.1.19):
- Live `/proc/<vmm_pid>/status` on active KVM & post-wake VMMs: NoNewPrivs=1, Seccomp=2, CapEff=0x1000 (down from 0x01ffffffffff); 6 wrapper calls/mode.
- 10-probe escape suite (`vxsandbox-probe`): strict 0/10 -> 10/10 BLOCKED (+1,577 us); lifecycle 0/10 -> 9/10 BLOCKED (+1,658 us; UDP DGRAM kept for tap.rs::up(), TCP blocked).
- Lifecycle (exec/capture/resize/hibernate/wake): 2/2 passed in unhardened (1552.0 ms), audit (1551.5 ms), and enforced lifecycle (1562.5 ms, +10.5 ms); diff-audit parsed 0 events (caveat: host had audit_enabled=0, journald audit off, kauditd suppressed 158 printk callbacks, no SECCOMP_RET_LOG canary; lifecycle uses non-logging SECCOMP_RET_ERRNO).
<!-- WHAT_YOU_BUILT_END -->
