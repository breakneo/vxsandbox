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
- **Current Stage**:
  - [x] Phase 1: Rules, license split, 27-repo competitive audit, GCP nested KVM probe (`abi=2`, microVM `exec`+`capture`), owner decision (`A2`)
  - [ ] PR #1: Standalone Rust workspace (`vxsandbox-core`, `vxsandbox-cli`, `escape-harness`), `seccomp-bpf` + Landlock + namespaces + caps design & implementation, unit tests, `rfc/UPSTREAM_RFC.md`, `scripts/gcp-verify.sh`
  - [ ] Phase 3: Live GCP `n2-standard-4` (Ubuntu 26.04 / kernel 7.0) end-to-end verification + escape-probe & boot-overhead benchmarks (via `bot:Trinity`, auto-delete immediately after!)
  - [ ] Phase 4: `bot:Oracle` UX/E2E verification + ≤3 min demo video + public GitHub repo + Trinity submission (`virtax.dev/hackathon/submit/`)
