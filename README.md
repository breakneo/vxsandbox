# vxsandbox

> Defense-in-depth VMM sandboxing for [Virtax](https://virtax.dev) (`boxd-sh/virtax` v0.1.19) microVMs — five-layer kernel containment, native zero-dependency `seccomp-bpf` compilation, Landlock LSM ABI v1–v6 confinement, and an adversarial escape-probe harness.

Built for the **virtax (by boxd) Holiday Hackathon**, directly targeting official Roadmap item **03 Safer -> Hardening: "A sandbox around each machine's VMM"**.

---

## Why `vxsandbox` Exists (vs Stock `boxd-sh/virtax` v0.1.19)

| Capability | Stock `boxd-sh/virtax` v0.1.19 | With `vxsandbox` (Drop-in, Zero Patch) |
|---|---|---|
| `seccomp-bpf` syscall allowlist | None (`0` hits in repo) | Native compiled BPF (`x86_64` & `aarch64`), argument-filtered `socket()` & `prctl()`, `strict` / `lifecycle` / `audit` profiles |
| Landlock LSM filesystem & network confinement | None (`0` hits in repo) | ABI v1–v6 graceful degradation (Ubuntu 26.04 kernel 7.0 ready): per-VM path allowlist, `IOCTL_DEV` only on `/dev/kvm` + `/dev/virtax-memory` + `/dev/net/tun`, **zero TCP connect/bind** (ABI v4+), **signal & abstract UNIX socket scoping** (ABI v6) |
| Unprivileged namespaces | None | `UTS`, `IPC`, `Mount` (private propagation), optional `PID` / `User` / `Net` |
| Capability drop & privilege lock | Runs as `root` with full caps | Drops bounding/effective/permitted/inheritable/ambient caps + `PR_SET_NO_NEW_PRIVS` + `PR_SET_DUMPABLE=0` |
| Resource & FD hygiene | Inherits `RLIMIT_NOFILE=1048576` | `RLIMIT_CORE=0`, bounded `NOFILE`/`NPROC`, `close_range(3, MAX)` FD scrubber |
| Adversarial escape verification | None | `vxsandbox-probe` 10-probe deterministic escape matrix (`unhardened` vs `hardened` JSON + Markdown) |
| Profile drift auditing | None | `vxsandbox diff-audit` parses kernel `SECCOMP_RET_LOG` audit logs & classifies risk |

**Zero-patch integration**: `virtax-worker.service` already accepts `--vmm <path>`. `vxsandbox wrap-virtax-worker` generates a ready-to-install drop-in wrapper + systemd override without modifying a single line of `boxd-sh/virtax`. For even deeper zero-capability & post-`execve` lock-down, see [`rfc/UPSTREAM_RFC.md`](rfc/UPSTREAM_RFC.md).

---

## Architecture

See [`docs/DESIGN.md`](docs/DESIGN.md) for the full threat model and `virtax-vmm` v0.1.19 resource audit.

```text
crates/
├── vxsandbox-core/    # Policy TOML/JSON schema, native BPF compiler + VM simulator,
│                      # Landlock ABI v1–v6 planner/enforcer, 5-layer sandbox, audit diff, preflight
├── vxsandbox-cli/     # `vxsandbox` binary: run, check, diff-audit, benchmark, wrap-virtax-worker, policy-dump
└── escape-harness/    # `vxsandbox-probe` binary: 10 real adversarial escape probes & unhardened-vs-hardened comparator
policies/
├── virtax-vmm-strict.toml     # Minimal zero-cap runtime profile (blocks all AF_INET TCP & UDP)
├── virtax-vmm-lifecycle.toml  # Full Virtax boot/capture/hibernate/wake/move/resize/hotplug profile
└── virtax-vmm-audit.toml      # SECCOMP_RET_LOG profiling profile for drift detection
rfc/
└── UPSTREAM_RFC.md            # Minimal upstream hooks for TAP FD-passing, per-VM sockets & post-exec seccomp
scripts/
└── gcp-verify.sh              # Live GCP n2-standard-4 (Ubuntu 26.04 / kernel 7.0) E2E verification harness
```

---

## Quick Start

### Build & Run Tests (macOS or Linux)
```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### Preflight Kernel Check & Policy Compilation
```bash
cargo run -p vxsandbox-cli -- check --policy policies/virtax-vmm-lifecycle.toml --json
```

### Run the 10-Probe Adversarial Escape Comparison (Linux)
```bash
cargo build --workspace --release
./target/release/vxsandbox-probe compare \
  --vxsandbox ./target/release/vxsandbox \
  --policy policies/virtax-vmm-strict.toml \
  --profile strict \
  --json-out results/escape-strict.json \
  --md-out results/escape-strict.md
```

### Benchmark Jail Overhead (Linux)
```bash
./target/release/vxsandbox benchmark \
  --runs 25 \
  --profile strict \
  --policy policies/virtax-vmm-strict.toml -- /bin/true
```

### Generate Drop-In `virtax-worker` Wrapper & Systemd Override
```bash
./target/release/vxsandbox wrap-virtax-worker \
  --vmm-bin /usr/local/bin/virtax-vmm \
  --profile lifecycle \
  --output-dir ./virtax-wrapper
```

### Audit Syscall Drift from Kernel `SECCOMP_RET_LOG` Output
```bash
dmesg | grep -i seccomp > /tmp/vmm-audit.log
./target/release/vxsandbox diff-audit \
  --audit-log /tmp/vmm-audit.log \
  --profile policies/virtax-vmm-strict.toml
```

### Live GCP `n2-standard-4` (Ubuntu 26.04 / Kernel 7.0) Verification
```bash
sudo ./scripts/gcp-verify.sh
```

---

## License

**Apache-2.0** (see [`LICENSE`](LICENSE)).

All code in this repository is standalone Apache-2.0. Upstream integration uses public `virtax-worker` CLI flags (`--vmm`, `--orders`, `--storage`, `--assets`) and standard Linux kernel UAPI constants; no PolyForm-licensed or GPL-licensed source code from `boxd-sh/virtax` is copied into this repository.
