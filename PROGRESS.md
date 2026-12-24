# PROGRESS — vxsandbox (`earn-virtax-vxsandbox`)

- **Linear**: `NEO-228` (parent `NEO-25`)
- **Orca Item**: `#445`
- **Owner Decision (`e7843`, 2026-12-24)**: Approved **A2: `vxsandbox` VMM 沙盒加固**
- **Internal Freeze**: `2027-01-02 20:00 CST` (Hard deadline: `2027-01-03 06:59 CST` / `2027-01-02 23:59 CET`)
- **GCP Probe Baseline** (verified by `bot:Trinity` 2026-12-24, zero leftover resources):
  - `Welcome credit`: `$300.00` (expires `2027-03-02`) + monthly `$35.10`
  - `us-east4-a`: `n2-standard-4`, `--enable-nested-virtualization`, `--can-ip-forward`, `ubuntu-2604-lts-amd64` (kernel `7.0.0-1022-gcp x86_64`)
  - Gotchas:
    1. Must set `net.ipv4.conf.all.rp_filter = 2` (default `1` blocks guest traffic)
    2. Nested N2 lacks `ipi_virt`/`apicv` (non-blocking warning)
    3. `vx machine create` requires disk/network **IDs** (not names), `--net eth0=<net_id>`

## Stage Status
- [x] **Phase 1**: Rules, license split, 27-repo competitive audit, GCP nested KVM probe (`abi=2`, microVM `exec`+`capture`), owner decision (`A2`)
- [x] **PR #1 (Worker 1 — Complete 2026-12-24)**: Standalone Apache-2.0 Rust workspace (`vxsandbox-core`, `vxsandbox-cli`, `escape-harness`), real `virtax-vmm` v0.1.19 threat model & `docs/DESIGN.md`, `rfc/UPSTREAM_RFC.md`, `policies/virtax-vmm-{strict,lifecycle,audit}.toml`, `.github/workflows/ci.yml`, `scripts/gcp-verify.sh`
- [ ] **Phase 3 (Worker 2 Next)**: Live GCP `n2-standard-4` (Ubuntu 26.04 / kernel `7.0.0-1022-gcp` x86_64) end-to-end Virtax microVM lifecycle (`create/exec/capture/hibernate/wake/resize`) + `vxsandbox` audit/lifecycle verification + boot-overhead benchmarks (via `bot:Trinity`, auto-delete VM immediately after!)
- [ ] **Phase 4**: `bot:Oracle` UX/E2E verification + ≤3 min demo video + public GitHub repo + Trinity submission (`virtax.dev/hackathon/submit/`)

## PR #1 Verification Evidence (All Exit Code 0)

### 1. macOS `aarch64` (Offline Core, BPF VM Simulator, Lints & Scripts)
- `cargo fmt --all -- --check` → exit `0`
- `cargo clippy --workspace --all-targets -- -D warnings` → exit `0`
- `cargo test --workspace` → exit `0` (`11 passed, 0 failed`: BPF VM simulation for `x86_64` & `aarch64`, socket arg filtering, audit mode `SECCOMP_RET_LOG`, Landlock ABI v1–v6 degradation, TOML roundtrip, dangerous-path rejection, kernel audit log diffing)
- `docker run --rm -v "$PWD:/mnt:ro" koalaman/shellcheck:stable /mnt/scripts/gcp-verify.sh` → exit `0`

### 2. Real Linux Kernel `7.0.14-linuxkit` (`aarch64`, Privileged Docker Container)
- `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo build --workspace --release` → exit `0` (`11/11` unit tests passed)
- `vxsandbox check --policy policies/virtax-vmm-strict.toml --json` → exit `0` (`seccomp_supported=true`, `landlock_abi=8`, `compiled_bpf_instructions=140`, `ready_for_linux_enforcement=true`)
- `vxsandbox-probe compare --profile strict` → exit `0`:
  - **Unhardened**: `0/10` blocked (`10/10` EXPOSED)
  - **Hardened (`vxsandbox` strict)**: **`10/10` BLOCKED** (sibling VM disk, `/etc/shadow`, Virtax secrets, `/bin/sh` execve, loopback TCP, UDP egress, `ptrace`, `mount`/`unshare`/`bpf`/`kexec_load`, core dump lock + `NO_NEW_PRIVS`, leaked FD scrub)
- `vxsandbox-probe compare --profile lifecycle` → exit `0`:
  - **Unhardened**: `0/10` blocked → **Hardened (`vxsandbox` lifecycle)**: **`9/10` BLOCKED** (UDP DGRAM intentionally permitted for `virtax-vmm` `tap.rs::up()` `SIOCGIFFLAGS`; TCP loopback stays blocked; RFC Hook 1 removes even UDP DGRAM)
- `vxsandbox benchmark --runs 25 --profile strict -- /bin/true` → exit `0`:
  - Unhardened median `144 us` (p95 `157 us`, max `164 us`)
  - Hardened median `853 us` (p95 `934 us`, max `950 us`)
  - **Median 5-layer jail overhead: `+709 us` (`0.71 ms`)**

## Handoff to Worker 2 (Phase 3 — Live GCP `n2-standard-4`)
1. Have `bot:Trinity` spin up a short-lived `n2-standard-4` (`us-east4-a`, `--enable-nested-virtualization`, `--can-ip-forward`, `ubuntu-2604-lts-amd64`), install Virtax v0.1.19 + Rust toolchain, copy this repo, and run:
   ```bash
   sudo ./scripts/gcp-verify.sh
   ```
2. **Watchpoints for live `virtax-vmm` x86_64 testing**:
   - First run a quick VM lifecycle under `policies/virtax-vmm-audit.toml` (`SECCOMP_RET_LOG`) and inspect `dmesg | grep -i seccomp` with `vxsandbox diff-audit` in case Ubuntu 26.04 glibc or KVM `ioctl`/virtio-vmm paths invoke any extra benign syscall on x86_64 not yet in `virtax-vmm-lifecycle.toml`.
   - Confirm `virtax-worker` `SO_PEERCRED` + `SIGTERM` shutdown works cleanly with `vxsandbox-virtax-vmm` wrapper (note: `namespaces.pid = false` by default in `lifecycle`, so `vxsandbox` `execv`s directly into `virtax-vmm` with identical PID).
   - Pull `results/gcp-run-summary.{json,md}` and `results/escape-*.{json,md}` back into the repo and immediately delete the GCP VM (zero leftover resources!).
