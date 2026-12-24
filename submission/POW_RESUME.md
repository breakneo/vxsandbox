# Proof of Work — `vxsandbox` (Virtax VMM Process Sandbox)

- **Project**: `vxsandbox` — Five-layer Linux VMM process jailer for `boxd-sh/virtax` (`virtax-vmm` v0.1.19)
- **Event**: virtax (by boxd) Holiday Hackathon (Roadmap `03 Safer -> Hardening: "A sandbox around each machine's VMM"`)
- **Team**: NeoStudio (`hi@breakneo.cv`)
- **License**: Apache-2.0 (standalone; zero PolyForm Core / GPL code copied)
- **Code**: `https://github.com/breakneo/vxsandbox`
- **Demo Video**: `https://youtu.be/Q7JeIpBXMMQ`

## Resume / Portfolio Bullets

- **Built `vxsandbox`**, a standalone Apache-2.0 Rust five-layer Linux VMM jailer (`vxsandbox-core`, `vxsandbox-cli`, `vxsandbox-probe`) for `boxd-sh/virtax` v0.1.19 with zero upstream patches via `virtax-worker --vmm`, combining Linux namespaces (`UTS`/`IPC`/`Mount` + opt-in `PID`/`User`/`Net`), capability dropping, Landlock LSM ABI v1–v6 (verified on kernel 7.0 ABI v8), a native zero-dependency `seccomp-bpf` compiler + offline BPF VM simulator (`x86_64`/`aarch64`), and `RLIMIT`/`close_range` FD hygiene.
- **Verified live on GCP KVM hardware** (`n2-standard-4`, Ubuntu 26.04.1 LTS, kernel `7.0.0-1022-gcp x86_64`, Landlock ABI v8, `virtax_host ABI=2`, `virtax-vmm v0.1.19`): enforced `NoNewPrivs: 1`, `Seccomp: 2`, and `CapEff: 0x1000` (`CAP_NET_ADMIN` only, down from `0x01ffffffffff`) across all active and post-`wake` VMMs while passing `exec`/`capture`/`resize`/`hibernate`/`wake` `2/2` with **`+10.5 ms`** median boot delta (`1,552.0 ms -> 1,562.5 ms`) and **`0` missing syscalls** in `diff-audit` (coverage caveat: Run #2 host had `audit_enabled=0`, journald audit collection disabled, `kauditd` suppressed 158 printk callbacks, and no `SECCOMP_RET_LOG` canary probe; `lifecycle` uses non-logging `SECCOMP_RET_ERRNO`).
- **Proved containment with a deterministic 10-probe adversarial escape suite**: improved containment from `0/10` to **`10/10` BLOCKED** (`strict`, `+1,577 µs` spawn overhead) and **`9/10` BLOCKED** (`lifecycle`, `+1,658 µs` spawn overhead; UDP `SOCK_DGRAM` explicitly kept for `tap.rs::up()` `SIOCGIFFLAGS`), and solved real-world `0750` host directory confinement via pre-`drop_caps` `O_PATH` + `execveat(AT_EMPTY_PATH)` fallback.

## Compact Engineering Case Study

1. **Problem**: Stock `boxd-sh/virtax` v0.1.19 runs every `virtax-vmm` process as `root` (`CapEff: 0x01ffffffffff`, `Seccomp: 0`, `NoNewPrivs: 0`, `LimitNOFILE=1048576`) with no Landlock or syscall filter. A guest-to-VMM device-emulation exploit gets full host access.
2. **Design & Real-Hardware Findings**:
   - Audited `virtax-vmm` v0.1.19's exact OS resource surface (`/dev/kvm`, `/dev/virtax-memory`, `/dev/net/tun`, `--orders`, `--storage`, `/usr/share/virtax/guest`, `tap.rs::up()` `SIOCGIFFLAGS`) to write minimal `strict`, `lifecycle`, and `audit` (`SECCOMP_RET_LOG`) policies (`154` / `189` compiled BPF instructions).
   - Fixed pre-`drop_caps` Landlock `O_PATH` preparation + `O_PATH|O_CLOEXEC` `execveat(AT_EMPTY_PATH)` fallback for `0750` host directories, verified with `CapEff: 0x0` under `strict`.
   - Caught and handled `virtax-worker.service`'s `KillMode=process` spare-VMM persistence during live switchover, adding wrapper invocation logging (`6` calls per mode) and hard `/proc/<vmm_pid>/status` assertions on live and post-`wake` VMM PIDs.
   - Authored [`rfc/UPSTREAM_RFC.md`](../rfc/UPSTREAM_RFC.md) (~75 LOC upstream hooks for TAP FD passing, per-VM socket dirs, and post-`execve` `seccomp`) to take `lifecycle` from `CAP_NET_ADMIN` down to zero capabilities and `CLONE_NEWNET`.
3. **Verified Artifacts**: [`results/run2-gcp-2026-12-24/`](../results/run2-gcp-2026-12-24/) (`gcp-run-summary.{md,json}`, `escape-{strict,lifecycle}.{json,md}`, `jail-overhead-{strict,lifecycle}.json`, `vmm-proc-status-{unhardened,audit,lifecycle}.txt`, `virtax-lifecycle-{unhardened,audit,lifecycle}.json`, `audit-diff.json`, `lifecycle-diff.json`).
