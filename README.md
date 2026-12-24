# vxsandbox

> Five-layer Linux VMM process jailer for [Virtax](https://virtax.dev) (`boxd-sh/virtax` v0.1.19) microVMs — namespaces, capability drop (`CAP_NET_ADMIN` only in `lifecycle`, zero caps in `strict`), Landlock LSM ABI v1–v6 (verified on ABI v8), native zero-dependency `seccomp-bpf` compilation, resource/FD hygiene, and pre-drop `O_PATH` + `execveat(AT_EMPTY_PATH)` execution for `0750` host directories.

Built for the **virtax (by boxd) Holiday Hackathon**, directly addressing Roadmap item **03 Safer -> Hardening: "A sandbox around each machine's VMM"** with zero patches to `boxd-sh/virtax`.

**Demo video**: [Watch on YouTube](https://youtu.be/Q7JeIpBXMMQ) (`https://youtu.be/Q7JeIpBXMMQ`)

---

## Live GCP Real-Hardware Verification (Run #2 — 2026-12-24)

Verified end-to-end on GCP `n2-standard-4` (`Ubuntu 26.04.1 LTS`, kernel **`7.0.0-1022-gcp x86_64`**, **`Landlock ABI v8`**, **`virtax_host ABI=2`**, `rp_filter=2`, **`virtax-vmm v0.1.19`**, `154`/`189` compiled BPF instructions, `ready_for_linux_enforcement=true`). Full curated artifacts are checked into [`results/run2-gcp-2026-12-24/`](results/run2-gcp-2026-12-24/) (Run #1 baseline in [`results/run1-gcp-2026-12-24/`](results/run1-gcp-2026-12-24/)).

### 1. Live `virtax-vmm v0.1.19` Kernel Posture & E2E Lifecycle Matrix

All live `virtax-vmm` PIDs (spare pool, active KVM microVMs, and fresh post-`wake` restored VMMs) were hard-asserted via `/proc/<vmm_pid>/status` after recycling stale `KillMode=process` spares (`results/run2-gcp-2026-12-24/vmm-proc-status-{unhardened,audit,lifecycle}.txt`):

| Mode | `/proc/<vmm_pid>/status` | Wrapper Calls | Median Boot (`2` runs) | `exec` | `capture` | `resize` | `hibernate` | `wake` | `diff-audit` Drift |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| **Unhardened** (stock `v0.1.19`) | `NoNewPrivs: 0`, `Seccomp: 0`, `CapEff: 0x01ffffffffff` | `0` | `1,552.0 ms` (`[1519, 1585]`) | `2/2` | `2/2` | `2/2` | `2/2` | `2/2` | — |
| **Audit** (`SECCOMP_RET_LOG`) | **`NoNewPrivs: 1`**, **`Seccomp: 2`**, **`CapEff: 0x1000`** | `6` | `1,551.5 ms` (`[1556, 1547]`) | `2/2` | `2/2` | `2/2` | `2/2` | `2/2` | **`0` events / `0` missing** |
| **Lifecycle** (Enforced) | **`NoNewPrivs: 1`**, **`Seccomp: 2`**, **`CapEff: 0x1000`** | `6` | **`1,562.5 ms`** (`[1574, 1551]`, **`+10.5 ms`**) | `2/2` | `2/2` | `2/2` | `2/2` | `2/2` | **`0` events / `0` missing** |

> `CapEff: 0000000000001000` retains only `CAP_NET_ADMIN` so `virtax-vmm` can attach root-owned host persistent TAP devices without patching `virtax-worker` (eliminated in `rfc/UPSTREAM_RFC.md` Hook 1). Under `strict`, the `0750` non-root directory self-check (`strict-0750-proc-status.txt`) verified `NoNewPrivs: 1`, `Seccomp: 2`, `CapEff: 0000000000000000`.
>
> **Audit log coverage caveat**: On the Run #2 GCP host, `audit_enabled=0`, journald audit collection was disabled, `kauditd` suppressed 158 printk callbacks, and no `SECCOMP_RET_LOG` canary probe was triggered; `lifecycle` uses `SECCOMP_RET_ERRNO` (non-logging by default), so `0` parsed events should be read alongside the `2/2` live lifecycle pass rather than as a complete kernel audit trace.

### 2. Adversarial Escape Matrix & 5-Layer Jail Spawn Overhead

| Profile | Escape Probes Blocked (Unhardened -> Hardened) | 5-Layer Spawn Overhead (`25` runs `/bin/true`) | Hardened p95 / Max | Notes |
|---|---|---|---|---|
| **`strict`** (`154` BPF insns) | `0/10` -> **`10/10` BLOCKED** | `543` -> `2,120 µs` (**`+1,577 µs`**) | `2,286` / `2,335 µs` | Blocks sibling VM disk, `/etc/shadow`, Virtax secrets, `/bin/sh`, TCP, UDP, `ptrace`, breakout syscalls, core dump, leaked FD |
| **`lifecycle`** (`189` BPF insns) | `0/10` -> **`9/10` BLOCKED** | `506` -> `2,164 µs` (**`+1,658 µs`**) | `2,300` / `2,319 µs` | UDP `SOCK_DGRAM` intentionally permitted for `virtax-vmm` `tap.rs::up()` `SIOCGIFFLAGS`; TCP loopback remains blocked |

---

## Architecture & What Is New vs Upstream `boxd-sh/virtax`

Stock `boxd-sh/virtax` v0.1.19 has zero `seccomp`, `landlock`, `unshare`, or capability-dropping code, and runs every `virtax-vmm` process as `root` (`CapEff: 0x01ffffffffff`, `LimitNOFILE=1048576`). `vxsandbox` drops in cleanly via `virtax-worker --vmm` with zero upstream patches:

| Containment Layer | Stock `boxd-sh/virtax` v0.1.19 | With `vxsandbox` (Drop-in, Zero Patch) |
|---|---|---|
| **Layer 1: Namespaces** | None | `UTS`, `IPC`, `Mount` (`MS_REC\|MS_PRIVATE`), opt-in `PID` (with exit-status `waitpid` reaper; parent signal forwarding planned, relies on `SO_PEERCRED` `SIGTERM` to PID 1), `User`, `Net` |
| **Layer 2: Capabilities & Priv Lock** | `root` with full caps (`0x01ffffffffff`) | Drops bounding/effective/permitted/inheritable/ambient caps (`0x0` in `strict`, `CAP_NET_ADMIN` `0x1000` in `lifecycle`) + `PR_SET_NO_NEW_PRIVS=1` + `PR_SET_DUMPABLE=0` |
| **Layer 3: Landlock LSM** | None | Runtime ABI v1–v6 graceful degradation (verified on kernel 7.0 ABI v8): per-VM path allowlist, `IOCTL_DEV` only on `/dev/kvm` + `/dev/virtax-memory` + `/dev/net/tun` + `/dev/null`, zero TCP bind/connect (ABI v4+), signal & abstract Unix socket scoping (ABI v6). Prepares `O_PATH` rulesets and pre-opens `O_PATH\|O_CLOEXEC` exec FD *before* `drop_caps()` with `execveat(AT_EMPTY_PATH)` fallback for `0750` host dirs |
| **Layer 4: Native `seccomp-bpf`** | None | Zero-dependency classic BPF compiler (`x86_64` & `aarch64`) + offline BPF VM simulator: architecture check, argument-filtered `socket()` & `prctl()`, `TSYNC`, `strict` / `lifecycle` / `audit` (`SECCOMP_RET_LOG`) profiles + `vxsandbox diff-audit` |
| **Layer 5: Limits & FD Hygiene** | Inherits `NOFILE=1048576` | `RLIMIT_CORE=0`, bounded `NOFILE=4096` / `NPROC=256`, `close_range(3, u32::MAX)` FD scrubber |
| **Verification & Upstream Path** | None | `vxsandbox-probe` 10-probe adversarial escape comparator, `vxsandbox wrap-virtax-worker` systemd override generator (`[vxsandbox-wrapper]` logging), and [`rfc/UPSTREAM_RFC.md`](rfc/UPSTREAM_RFC.md) (~75 LOC upstream hooks for TAP FD passing, per-VM socket dirs, and post-`execve` `seccomp`) |

### Workspace Layout

```text
crates/
├── vxsandbox-core/    # Policy TOML/JSON schema, native BPF compiler + VM simulator,
│                      # Landlock ABI v1-v6 planner/enforcer, 5-layer sandbox, audit diff, preflight
├── vxsandbox-cli/     # `vxsandbox` binary: run, check, diff-audit, benchmark, wrap-virtax-worker, policy-dump
└── escape-harness/    # `vxsandbox-probe` binary: 10 real adversarial escape probes & comparator
policies/
├── virtax-vmm-strict.toml     # Zero-cap minimal profile (blocks all AF_INET TCP & UDP)
├── virtax-vmm-lifecycle.toml  # Full Virtax boot/exec/capture/resize/hibernate/wake profile
└── virtax-vmm-audit.toml      # SECCOMP_RET_LOG profiling profile for syscall drift auditing
docs/DESIGN.md                 # Threat model & virtax-vmm v0.1.19 OS resource surface audit
rfc/UPSTREAM_RFC.md            # Minimal upstream hooks (TAP FD passing, per-VM sockets, post-exec seccomp)
scripts/gcp-verify.sh          # Single-host KVM E2E verification harness (Ubuntu 26.04 / kernel 7.0)
results/run2-gcp-2026-12-24/   # Curated Run #2 verified artifacts (JSON, Markdown, /proc status, audit diffs)
```

---

## How to Reproduce (Single KVM Host)

### Prerequisites
- **Offline tests & BPF simulator**: macOS or Linux with Rust `>= 1.78`.
- **Live single-host KVM E2E (`scripts/gcp-verify.sh`)**:
  - Linux `x86_64` or `aarch64` host with `/dev/kvm` (nested KVM tested on GCP `n2-standard-4`, Ubuntu `26.04.1 LTS`, kernel `7.0.0-1022-gcp`, Landlock ABI `v8`).
  - `virtax` `v0.1.19` installed (`virtax-worker.service`, `/usr/local/bin/virtax-vmm`, `virtax_host` kernel module `abi=2`), `vx` CLI authenticated (`VIRTAX_API` set to bare host/IP with no scheme or `:7400` port).
  - `net.ipv4.conf.all.rp_filter = 2` (applied automatically by `scripts/gcp-verify.sh`), `python3`, and `/usr/bin/gnucat` or `gcc` (for the `0750` `execveat` self-check).

### 1. Build, Lint & Run Unit Tests (macOS or Linux)
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 2. Local CLI Preflight, Escape Probes, Benchmark & Wrapper Generation (Linux)
```bash
cargo build --workspace --release

# Kernel preflight & BPF compilation check
./target/release/vxsandbox check --policy policies/virtax-vmm-lifecycle.toml --json

# 10-probe adversarial escape matrix (unhardened vs hardened)
./target/release/vxsandbox-probe compare \
  --vxsandbox ./target/release/vxsandbox \
  --policy policies/virtax-vmm-strict.toml \
  --profile strict \
  --json-out results/escape-strict.json \
  --md-out results/escape-strict.md

# 5-layer jail spawn overhead benchmark (25 runs)
./target/release/vxsandbox benchmark \
  --runs 25 \
  --profile lifecycle \
  --policy policies/virtax-vmm-lifecycle.toml \
  --json -- /bin/true

# Generate drop-in virtax-worker.service wrapper & systemd override
./target/release/vxsandbox wrap-virtax-worker \
  --vmm-bin /usr/local/bin/virtax-vmm \
  --profile lifecycle \
  --output-dir ./virtax-wrapper

# Audit SECCOMP_RET_LOG drift against a policy profile
./target/release/vxsandbox diff-audit \
  --audit-log /tmp/vmm-audit.log \
  --profile policies/virtax-vmm-lifecycle.toml \
  --json
```

### 3. Full Live KVM E2E Suite (`unhardened` -> `audit` -> `lifecycle`)
```bash
sudo ./scripts/gcp-verify.sh
```

> **4 Harness Fixes Discovered & Patched During Run #2** (`vxsandbox` core had zero bugs; see `results/run2-gcp-2026-12-24/gcp-verify-harness-fixes.patch`):
> 1. `json_field()` switched from heredoc (`<<'PY'`, which overwrote piped stdin) to `python3 -c '...' "${field}"` and strips any `vx` spinner prefix before the first `{`.
> 2. `0750` `status-cat` check avoids Ubuntu 26.04 `rust-coreutils` multicall rejecting `execveat(AT_EMPTY_PATH)` argv[0] (`'4'`) by preferring `/usr/bin/gnucat` or compiling a 15-line C reader (`gcc -O2`).
> 3. BusyBox microVM startup uses `--command /bin/sh --command -c --command "sleep 600"` instead of `--command /bin/sleep --command 600`.
> 4. `collect_seccomp_audit_and_diff()` guards `cp` so `audit-diff.json` is not copied onto itself when `mode=audit`.

---

## License & Contact

- **License**: **Apache-2.0** (see [`LICENSE`](LICENSE)). All code in this repository is standalone Apache-2.0. Integration uses only public `virtax-worker` CLI flags (`--vmm`, `--orders`, `--storage`, `--assets`) and Linux kernel UAPI constants; no PolyForm Core or GPL source code from `boxd-sh/virtax` is copied into this repository.
- **Team / Contact**: NeoStudio — `hi@breakneo.cv`
