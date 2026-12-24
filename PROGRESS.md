# PROGRESS — vxsandbox (`earn-virtax-vxsandbox`)

- **Linear**: `NEO-228` (parent `NEO-25`)
- **Orca Item**: `#445` / `#453`
- **Owner Decision (`e7843`, 2026-12-24)**: Approved **A2: `vxsandbox` VMM 沙盒加固**
- **Internal Freeze**: `2027-01-02 20:00 CST` (Hard deadline: `2027-01-03 06:59 CST` / `2027-01-02 23:59 CET`)
- **GCP Baseline** (verified by `bot:Trinity` 2026-12-24, zero leftover resources):
  - `us-east4-a`: `n2-standard-4`, `--enable-nested-virtualization`, `--can-ip-forward`, `ubuntu-2604-lts-amd64` (kernel `7.0.0-1022-gcp x86_64`, `Landlock ABI v8`, `virtax_host ABI=2`)
  - Verified Gotchas:
    1. Must set `net.ipv4.conf.all.rp_filter = 2` (default `1` blocks guest traffic)
    2. Nested N2 lacks `ipi_virt`/`apicv` (non-blocking warning)
    3. `vx 0.1.19` CLI syntax: `VIRTAX_API` must be bare host/IP (no `:7400`), `vx disk from-image` + `vx disk wait`, `vx network create --name`, `vx machine create <disk_id> --cpus 1 --memory 512M --most-memory 1G --net eth0=<net_id> --command /bin/sh --command -c --command "sleep 600" --wait`
    4. `virtax-worker.service` uses `KillMode=process`, so stale pre-warmed spare `virtax-vmm` PIDs survive `systemctl restart` unless explicitly recycled during test switchover

## Stage Status
- [x] **Phase 1**: Rules, license split, 27-repo competitive audit, GCP nested KVM probe (`abi=2`, microVM `exec`+`capture`), owner decision (`A2`)
- [x] **PR #1 (Worker 1 — Complete 2026-12-24)**: Standalone Apache-2.0 Rust workspace (`vxsandbox-core`, `vxsandbox-cli`, `escape-harness`), real `virtax-vmm` v0.1.19 threat model & `docs/DESIGN.md`, `rfc/UPSTREAM_RFC.md`, `policies/virtax-vmm-{strict,lifecycle,audit}.toml`, `.github/workflows/ci.yml`, `scripts/gcp-verify.sh`
- [x] **Phase 3 GCP Run #1 (`bot:Trinity`, 2026-12-24, `36m28s`, `~$0.13`, 0 leftovers)**: Real `x86_64` kernel `7.0.0-1022-gcp` (`Landlock ABI v8`, `virtax_host ABI=2`) verified escape matrix (`strict` `0/10 -> 10/10`, `lifecycle` `0/10 -> 9/10`), 5-layer overhead (`+1.58 ms` strict / `+1.63 ms` lifecycle), and caught 3 real bugs/blind spots (`O_PATH` after `drop_caps`, `KillMode=process` spare VMM blind spot, `vx 0.1.19` CLI flags). Verified artifacts archived under `results/run1-gcp-2026-12-24/`.
- [x] **PR #2 (Worker 2 — Complete 2026-12-24)**: Fixed all 3 real GCP Run #1 bugs + hardened `scripts/gcp-verify.sh` with stale-spare VMM switchover cleanup, `[vxsandbox-wrapper]` journald/file invocation logging, hard `/proc/<vmm_pid>/status` assertions (`NoNewPrivs: 1`, `Seccomp: 2`, bounded `CapEff`), automated `vxsandbox diff-audit`, and exact `vx 0.1.19` CLI commands.
- [x] **Phase 3 GCP Run #2 (`bot:Trinity`, 2026-12-24, `22m38s`, `~$0.08`, 0 leftovers)**: 100% hard-passed on live `virtax-vmm v0.1.19` (`Ubuntu 26.04.1 LTS`, kernel `7.0.0-1022-gcp x86_64`, `Landlock ABI v8`, `virtax_host ABI=2`). All live & post-`wake` VMMs verified `NoNewPrivs: 1`, `Seccomp: 2`, `CapEff: 0x1000` (`6` wrapper invocations each in `audit`/`lifecycle`); escape matrix `strict` `0/10 -> 10/10` (`+1,577 µs`), `lifecycle` `0/10 -> 9/10` (`+1,658 µs`); full `exec`/`capture`/`resize`/`hibernate`/`wake` `2/2` across unhardened (`1552.0 ms`), audit (`1551.5 ms`), and enforced lifecycle (`1562.5 ms`, `+10.5 ms` delta); `audit-diff.json` & `lifecycle-diff.json` `0` missing syscalls. Curated artifacts archived under `results/run2-gcp-2026-12-24/`.
- [x] **PR #3 (Worker 3 — Complete 2026-12-24)**: Applied 4 `scripts/gcp-verify.sh` harness fixes from Run #2, committed curated sanitized Run #2 evidence (`results/run2-gcp-2026-12-24/`), polished `README.md`, added `submission/POW_RESUME.md` & `submission/SUBMIT_DRAFT.md`, passed all verification & privacy gates.
- [ ] **Phase 4**: `bot:Oracle` UX/E2E verification + <=3 min demo video + public GitHub repo + Trinity submission (`virtax.dev/hackathon/submit/`)

## Live GCP `x86_64` Run #1 Verified Results (`results/run1-gcp-2026-12-24/`)
- Host: `Ubuntu 26.04.1 LTS`, kernel `7.0.0-1022-gcp x86_64`, `Landlock ABI v8`, `virtax_host ABI=2`, `rp_filter=2`, `compiled_bpf_instructions=153` (`strict`) / `188` (`lifecycle`)
- `cargo test --workspace` -> **11 passed, 0 failed** (`0.01s`); `cargo build --workspace --release` -> exit `0` (`22.60s`)
- Adversarial escape matrix:
  - `strict`: **`0/10` -> `10/10` BLOCKED** (`results/run1-gcp-2026-12-24/escape-strict.{json,md}`)
  - `lifecycle`: **`0/10` -> `9/10` BLOCKED** (`results/run1-gcp-2026-12-24/escape-lifecycle.{json,md}`; UDP `SOCK_DGRAM` intentionally permitted for `tap.rs::up()` `SIOCGIFFLAGS`)
- 5-layer jail spawn overhead (25 runs `/bin/true`):
  - `strict`: median `533 us -> 2,112 us` (**`+1,579 us` / `+1.58 ms`**, p95 `2,257 us`, max `2,375 us`)
  - `lifecycle`: median `564 us -> 2,198 us` (**`+1,634 us` / `+1.63 ms`**, p95 `2,411 us`, max `2,508 us`)
- Honest Run #1 blind spot: `virtax-worker.service` (`KillMode=process`) retained pre-warmed spare `virtax-vmm` processes across `systemctl restart`, so Run #1's `0` `dmesg` lines did not prove the new microVMs ran inside `vxsandbox`. PR #2 closes this blind spot with hard `/proc/<vmm_pid>/status` (`Seccomp: 2`, `NoNewPrivs: 1`) assertions that fail loudly on any unhardened VMM.

## PR #2 Changes & Readiness for GCP Run #2
1. **Bug #1 Fixed (`crates/vxsandbox-core/src/{landlock,sandbox,policy}.rs`)**:
   - Split Landlock into `PreparedLandlock::prepare()` (before `drop_capabilities()`) and `PreparedLandlock::restrict_self()` (after `PR_SET_NO_NEW_PRIVS = 1`).
   - Pre-open target executable with `O_PATH | O_CLOEXEC` before `drop_capabilities()` and fall back to `execveat(AT_EMPTY_PATH)` if `execv()` hits `EACCES` on a `0750` non-root parent directory.
   - Verified with Linux unit/integration tests + privileged Docker `7.0.14-linuxkit` `0750`-dir regression test + `/proc/self/status` `NoNewPrivs: 1`, `Seccomp: 2`, `CapEff: 0000000000000000`.
2. **Bug #2 Fixed (`crates/vxsandbox-cli/src/main.rs`, `scripts/gcp-verify.sh`)**:
   - `vxsandbox wrap-virtax-worker` now emits `[vxsandbox-wrapper]` journald stderr tags, optional `/run/virtax/vmm/vxsandbox-wrapper.log` invocation logging, and `KillMode=process` operator comments.
   - `scripts/gcp-verify.sh` explicitly recycles stale spare `virtax-vmm` PIDs on mode switchover, hard-asserts `/proc/<vmm_pid>/status` (`NoNewPrivs: 1`, `Seccomp: 2`, bounded `CapEff`) on both boot and post-wake restored VMMs (failing loudly if `Seccomp != 2`), saves `results/vmm-proc-status-{unhardened,audit,lifecycle}.txt`, and automatically runs `vxsandbox diff-audit` -> `results/audit-diff.json`.
3. **Bug #3 Fixed (`scripts/gcp-verify.sh`)**:
   - Fixed all `vx 0.1.19` CLI invocations (`VIRTAX_API` bare host/IP, `vx disk from-image` + `vx disk wait`, `vx network create --name`, `vx machine create <disk_id> --cpus 1 --memory 512M --most-cpus 2 --most-memory 1G --net eth0=<net_id> --command /bin/sleep --command 600 --wait --json`, `vx machine capture --name`, `vx machine stop --force --wait`, `vx machine/point/disk/network remove`), plus monotonic clock for `boot_ms`.
   - Passes `bash -n` and `shellcheck` with 0 warnings.
