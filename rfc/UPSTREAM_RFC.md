# Upstream RFC: Native VMM Sandbox Hook Points for `boxd-sh/virtax`

- **Status**: Proposed (Hackathon Reference Implementation in `vxsandbox`, Apache-2.0)
- **Target**: `boxd-sh/virtax` v0.1.19+ (`worker/bin` and `worker/vmm`)
- **Roadmap Alignment**: `03 Safer -> Hardening: "A sandbox around each machine's VMM"`
- **License Note**: This RFC describes minimal architectural interfaces only. No PolyForm-licensed source code from `virtax` is copied into `vxsandbox`.

---

## 1. Motivation

In `virtax` v0.1.19, `virtax-worker` spawns one `virtax-vmm` process per microVM as `root` without namespaces, capability drops, Landlock confinement, or `seccomp-bpf` filtering.

Today, **`vxsandbox` already works with unmodified `virtax` v0.1.19** via `virtax-worker --vmm /usr/local/bin/vxsandbox-virtax-vmm`. However, three small upstream hook points would eliminate the last remaining broad permissions required by an external wrapper and enable **zero-capability, post-`execve` `seccomp` lock-down**.

---

## 2. Proposed Minimal Upstream Hooks

### Hook 1: Pre-Opened TAP File Descriptors (Eliminates `CAP_NET_ADMIN` & `/dev/net/tun` inside `virtax-vmm`)

**Current behavior (v0.1.19)**:
- `virtax-worker` creates persistent TAP devices (`vx...`), brings them UP, and tells `virtax-vmm` the TAP device name via gRPC `Start`/`Plug`.
- `virtax-vmm` opens `/dev/net/tun`, issues `TUNSETIFF`/`TUNGETIFF`/`TUNSETVNETHDRSZ`/`TUNSETOFFLOAD`, and opens an `AF_INET` `SOCK_DGRAM` socket to check `SIOCGIFFLAGS`.
- Because `virtax-worker` runs as `root` without `TUNSETOWNER`, attaching to the TAP from a non-root or capability-dropped `virtax-vmm` requires either `CAP_NET_ADMIN` or matching UID ownership, and prevents placing `virtax-vmm` in an isolated network namespace (`CLONE_NEWNET`).

**Proposed hook (~30 LOC in `worker/bin` + `worker/vmm`)**:
- Option A (simplest): `virtax-worker` calls `TUNSETOWNER` / `TUNSETGROUP` when creating the TAP (matching a dedicated per-VM or `virtax-vmm` unprivileged UID/GID) so `virtax-vmm` can drop all capabilities (`keep_caps = []`) and run unprivileged.
- Option B (strongest): `virtax-worker` passes pre-attached TAP queue FDs to `virtax-vmm` over the `--orders` Unix socket via `SCM_RIGHTS` (or via inherited FDs at spawn). This allows `virtax-vmm` to run inside an **empty `CLONE_NEWNET` network namespace** with zero `/dev/net/tun` access and zero `AF_INET` socket syscalls.

### Hook 2: Per-VM Socket & Asset Subdirectory Scoping (Tightens Landlock from Directory to Single VM)

**Current behavior (v0.1.19)**:
- All VMM sockets live in the flat directory `/run/virtax/vmm/<id>.sock`.
- All vhost-user storage sockets live in `/run/virtax/storage/vhost/<vol>.sock`.
- External wrapper `vxsandbox` already inspects `--orders <path>` and grants Landlock access to the exact socket parent or pre-bound socket path, while `/run/virtax/storage/vhost/` currently must be granted at directory level if disks are hotplugged dynamically.

**Proposed hook (~25 LOC in `worker/bin` + `worker/storage`)**:
- Place each VMM's orders socket in `/run/virtax/vmm/<vm-id>/orders.sock` (or pass a pre-bound listening FD via `LISTEN_FDS` / `--orders-fd <N>`), so Landlock can restrict each VMM strictly to `/run/virtax/vmm/<vm-id>/` and guarantee sibling VMM sockets are unreachable even if a socket is recreated.
- Similarly, expose per-VM vhost-user symlinks/sockets under `/run/virtax/storage/vhost/<vm-id>/`, isolating storage sockets per tenant.

### Hook 3: Two-Stage Self-Sandboxing Hook in `virtax-vmm` (Blocks `execve` at Seccomp Layer)

**Current behavior (v0.1.19)**:
- An external launcher (`vxsandbox run ... -- virtax-vmm`) installs Landlock and seccomp *before* `execve("virtax-vmm")`.
- Because `execve` must succeed once to launch `virtax-vmm`, the external launcher blocks post-boot shell execution via **Landlock** (denying `LANDLOCK_ACCESS_FS_EXECUTE` on all paths except the `virtax-vmm` binary and dynamic linker) rather than blocking the `execve` syscall itself in seccomp.

**Proposed hook (~20 LOC in `worker/vmm/src/main.rs`)**:
- Add an optional `--sandbox-profile <path>` flag (or call `vxsandbox_core::apply_post_exec_seccomp()` inside `virtax-vmm` immediately after `Flags::parse()` and before starting the gRPC server / KVM loop, or after `Start` completes for `strict` runtime lock-down).
- Because `vxsandbox-core` is **Apache-2.0**, `virtax-vmm` can depend on it directly as a library crate with zero license conflict, enabling:
  1. `execve` / `execveat` **100% blocked in `seccomp-bpf`** (`SECCOMP_RET_KILL_PROCESS` or `EPERM`).
  2. Two-stage transition: `lifecycle` filter during boot/setup, tightened to `strict` filter once vCPUs enter steady-state execution.

---

## 3. Compatibility & Rollout Plan

| Phase | Upstream `virtax` Changes Required | Protection Achieved |
|---|---|---|
| **Phase A (Today — Zero Patch)** | **None** (`virtax-worker --vmm /usr/local/bin/vxsandbox-virtax-vmm`) | Namespaces (`UTS`/`IPC`/optional `Mount`+`PID`), capability drop, `NO_NEW_PRIVS`, `RLIMIT_CORE=0`, FD scrub, Landlock ABI v1–v6 (FS + TCP deny + ABI v6 signal/abstract-unix scope + `EXECUTE` restricted to `virtax-vmm`), `seccomp-bpf` allowlist. |
| **Phase B (Hooks 1 + 2)** | ~55 LOC in `worker/bin` & `worker/storage` | Zero capabilities (`keep_caps = []`), full `CLONE_NEWNET`, per-VM socket isolation. |
| **Phase C (Hook 3)** | ~20 LOC in `worker/vmm/src/main.rs` | Post-exec `seccomp-bpf` blocking `execve`/`execveat` directly in kernel BPF + two-stage `lifecycle -> strict` ratchet. |

## 4. Verification Criteria
Any upstream adoption of Hooks 1–3 must pass:
1. Full `virtax` microVM lifecycle: `create`, `exec`, `capture`, `hibernate`, `wake`, `resize`, `plug/unplug`, `move`.
2. Zero regressions in `vxsandbox-probe compare` (all 10 adversarial escape probes blocked).
3. Median VMM spawn overhead `< 2 ms` (target `< 500 us` for in-process Hook 3).
