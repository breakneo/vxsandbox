# vxsandbox Design & Threat Model

> Defense-in-depth VMM sandboxing for **Virtax (`boxd-sh/virtax` v0.1.19)** microVMs, targeting official Roadmap item **03 Safer -> Hardening: "A sandbox around each machine's VMM"**.

## 1. Ground Truth: How `virtax-vmm` v0.1.19 Actually Runs

Before designing syscall filters or filesystem confinement, we audited `boxd-sh/virtax` `v0.1.19` (`worker/bin/src/vmm.rs`, `worker/vmm/src/main.rs`, `worker/vmm/src/storage.rs`, `worker/vmm/src/vm/memory.rs`, `worker/vmm/src/vm/virtio/{tap,vhost_user,vsock}.rs`, `worker/vmm/src/assets/mod.rs`, `worker/kernel/src/lib.rs`, and `installer/node/systemd/virtax-worker.service`).

### 1.1 Existing Hardening Posture in `virtax` v0.1.19
- Zero occurrences of `seccomp`, `landlock`, `unshare`, or `chroot` across the repository.
- `virtax-worker.service` runs as `root` with `KillMode=process`, `LimitNOFILE=1048576`, and `LimitMEMLOCK=infinity`.
  - **Operational subtlety (`KillMode=process`)**: Because `virtax-worker.service` keeps running VMMs alive across worker restarts, pre-warmed spare `virtax-vmm` processes started *before* enabling the `vxsandbox` wrapper survive `systemctl restart virtax-worker` and are reused for subsequent microVMs unless recycled. Operators and verification harnesses must verify `/proc/<vmm_pid>/status` (`NoNewPrivs: 1`, `Seccomp: 2`) on live VMM PIDs (and recycle stale spares when switching sandbox modes).
- `virtax-worker` spawns one `virtax-vmm` process per microVM with:
  ```text
  /usr/local/bin/virtax-vmm --orders /run/virtax/vmm/<id>.sock --storage /run/virtax/storage/blocks.sock [--assets /run/virtax/assets]
  ```
- Because `virtax-worker` accepts `--vmm <path>` directly in `virtax-worker.service`, **`vxsandbox` can drop in with zero patches to `virtax-worker` or `virtax-vmm`**, while [`rfc/UPSTREAM_RFC.md`](../rfc/UPSTREAM_RFC.md) specifies minimal upstream hooks for even tighter per-VM isolation.

### 1.2 Observed OS Resource Surface of `virtax-vmm`
| Resource Class | Exact Paths / Devices / Sockets | Why `virtax-vmm` Needs It | Must Be Denied |
|---|---|---|---|
| Control Plane (gRPC over Unix) | `--orders` (`/run/virtax/vmm/<id>.sock`) | Worker sends `Start`, `Prepare`, `Restore`, `Save`, `Resize`, `Plug`, `Unplug`, `Console`, `Call`, `Telemetry` RPCs. Worker reads `SO_PEERCRED` on this socket to signal the VMM PID. | Sibling VM sockets `/run/virtax/vmm/<other>.sock` |
| Storage Plane (gRPC + vhost-user) | `--storage` (`/run/virtax/storage/blocks.sock`) + `<parent>/vhost/*` | Attach/detach volumes (`StorageClient`), connect to vhost-user block sockets. | `/run/virtax/storage/link.sock`, raw host disks, `/dev/virtax-storage` |
| Guest Memory | `/dev/kvm`, `/dev/virtax-memory`, `/sys/module/virtax_host/parameters/abi`, `memfd_create` | KVM VM/vCPU ioctls, host-module shared memory regions (`take`/`take_open`/`seal`/`release`), plain memfd + `fallocate(FALLOC_FL_PUNCH_HOLE)`. | `/dev/virtax-control` (host-wide region admin), `/dev/mem`, `/proc/kcore` |
| Guest Assets & Boot Artifacts | `/usr/share/virtax/guest/` (RO: `bzImage`, `firmware.fd`, `assets/`), `--assets` cache (`/run/virtax/assets`, RW for `.seen` + EROFS cache) | Kernel/firmware boot and merged EROFS guest asset mapping. | Host `/etc/virtax/`, `/var/lib/virtax/worker/held.json`, `/var/lib/virtax/services`, `~/.ssh`, `/etc/shadow` |
| Networking (TAP) | `/dev/net/tun` (`TUNSETIFF`, `TUNGETIFF`, `TUNSETVNETHDRSZ`, `TUNSETOFFLOAD`) + `AF_INET SOCK_DGRAM` `SIOCGIFFLAGS` | Attaches to persistent TAP created & brought UP by `virtax-worker`. Never creates TAPs or opens TCP/UDP egress. | Any `AF_INET`/`AF_INET6` `connect()`/`bind()`/`sendto()`, `AF_PACKET`, `AF_NETLINK`, host loopback (`127.0.0.1`) |
| Vsocks & Eventing | In-process `virtio-vsock` over `EventFd` (`eventfd2`), `epoll`, `timerfd` | Guest `Call`/`Console` channels multiplexed inside VMM. | `AF_VSOCK` raw host sockets (not needed by host VMM) |
| Runtime & Dynamic Loader | `/lib`, `/lib64`, `/usr/lib`, `/etc/ld.so.cache`, `/dev/null`, `/dev/zero`, `/dev/urandom`, `/proc/self` | Rust/glibc/tokio multi-threaded runtime startup and signal handling (`stop_on_signals()`). | `/proc/<other_pid>`, `/sys` write access |

---

## 2. Threat Model

### 2.1 Adversary
A malicious guest workload exploits a vulnerability in Virtax's userspace VMM device emulation (virtio-net, virtio-blk, virtio-vsock, virtio-mem, serial/PCI, EROFS asset parser, or protobuf state decoder) and achieves **arbitrary native code execution inside the `virtax-vmm` process**.

### 2.2 Security Goals
Even with full code execution inside `virtax-vmm`, the attacker must be prevented from:
1. **Cross-tenant data exfiltration**: reading sibling VM sockets, sibling disk backing files, or `/dev/virtax-control` / `/dev/virtax-storage`.
2. **Host credential & secret theft**: reading `/etc/shadow`, `/etc/virtax/*`, `/var/lib/virtax/worker/held.json`, `/root/.ssh`, or `.virtax-state`.
3. **Host lateral movement over loopback / network**: connecting to `virtax-control`, `virtax-ingress`, cloud metadata (`169.254.169.254`), or localhost services via TCP or UDP.
4. **Privilege escalation & container/host breakout**: spawning shells (`execve("/bin/sh")`), calling `ptrace`, `mount`, `unshare`, `bpf`, `kexec_load`, `init_module`, `setuid`, or regaining capabilities.
5. **Memory / FD leakage**: dumping guest secrets via core dumps (`RLIMIT_CORE`), exposing `/proc/<pid>/mem` (`PR_SET_DUMPABLE`), or abusing leaked file descriptors inherited from a parent process.

### 2.3 Non-Goals (Explicitly Out of Scope)
- KVM kernel hypervisor CVEs (host kernel bugs beneath `/dev/kvm`).
- Side-channel attacks across shared physical CPU cores (mitigated via kernel SMT/Spectre controls).
- Compromising `virtax-worker` or `virtax-storage` daemons themselves (separate control-plane hardening).

---

## 3. Five-Layer Defense-in-Depth Architecture

`vxsandbox` enforces five independent kernel containment layers in strict order immediately before `execve()` of `virtax-vmm`:

```text
virtax-worker
   └─ spawns: vxsandbox run --profile lifecycle --policy ... -- /usr/local/bin/virtax-vmm ...
        ├─ Layer 5: Resource & FD containment (close_range, RLIMIT_CORE/NOFILE/NPROC)
        ├─ Layer 1: Namespaces (UTS, IPC, optional Mount [MS_REC|MS_PRIVATE], optional PID w/ exit-status waitpid reaper, optional User/Net)
        ├─ Layer 3 (Phase A — Prepare): Create Landlock ruleset & open O_PATH FDs (+ O_PATH|O_CLOEXEC exec_fd) BEFORE drop_caps
        ├─ Layer 2: Capability drop (PR_CAPBSET_DROP, capset -> empty or minimal CAP_NET_ADMIN, ambient clear, DUMPABLE=0, NO_NEW_PRIVS=1)
        ├─ Layer 3 (Phase B — Enforce): landlock_restrict_self (ABI v1–v6 graceful degradation on up to ABI v8 kernels) & close ruleset_fd
        ├─ Layer 4: Native seccomp-bpf allowlist (compiled classic BPF, arch check + arg-level filters + TSYNC)
        └─ execv(/usr/local/bin/virtax-vmm, argv) [with O_PATH execveat(AT_EMPTY_PATH) fallback on 0750-dir EACCES]
```

> **Why Landlock `O_PATH` preparation precedes `drop_capabilities()`**: Caught on live Ubuntu 26.04 (`0750` user home directory) during GCP Run #1 and verified live in Run #2 (`results/run2-gcp-2026-12-24/strict-0750-proc-status.txt`: `NoNewPrivs: 1`, `Seccomp: 2`, `CapEff: 0000000000000000`). Once `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH` are dropped, an `euid=0` launcher can no longer traverse a non-root `0750` parent directory to open `O_PATH` or `execv()`. Preparing the Landlock ruleset and pre-opening an `O_PATH | O_CLOEXEC` executable handle *before* `drop_capabilities()`, then calling `landlock_restrict_self()` *after* `PR_SET_NO_NEW_PRIVS = 1`, preserves full security guarantees (zero leaked FDs, zero retained caps in `strict`) while working seamlessly from `0750` paths.

### Layer 1: Unprivileged Namespaces & Mount Confinement
- **UTS (`CLONE_NEWUTS`)** and **IPC (`CLONE_NEWIPC`)**: Isolates hostname and SysV IPC / POSIX mqueues with zero compatibility cost to `virtax-vmm`.
- **Mount (`CLONE_NEWNS`)**: Marks root propagation `MS_REC | MS_PRIVATE` (`pivot_root_dir` in policy is reserved/planned and currently unimplemented; filesystem scoping uses `MS_REC | MS_PRIVATE` + Landlock LSM).
- **PID (`CLONE_NEWPID`)** (opt-in via policy): Requires `fork()` so `virtax-vmm` runs as PID 1 in its isolated PID namespace (hiding all host and sibling VMM PIDs in `/proc`).
  - **Real `virtax-vmm` Compatibility Detail**: `virtax-worker` discovers the VMM PID using `SO_PEERCRED` on `--orders` socket and terminates it with `SIGTERM`. On Linux, `SO_PEERCRED` automatically translates the peer's PID into `virtax-worker`'s host PID namespace, and `virtax-vmm` explicitly installs signal handlers (`virtax_program::stop_on_signals()`), so PID 1 receives and handles `SIGTERM` cleanly. Currently `vxsandbox` acts as an exit-status `waitpid` reaper for the PID-ns child (parent-to-child signal forwarding is planned; shutdown relies on `SO_PEERCRED` `SIGTERM` delivered to PID 1).
- **User (`CLONE_NEWUSER`)**: Supported for unprivileged/non-root deployments (writing `/proc/self/setgroups=deny`, `uid_map`, `gid_map`). Disabled by default when `virtax-worker` runs as root and attaches persistent TAP interfaces owned by root.
- **Network (`CLONE_NEWNET`)**: Optional for network-less microVMs or when upstream RFC TAP FD-passing is enabled. When host TAP attachment via `/dev/net/tun` is used, Layer 3 (Landlock ABI v4 TCP deny) + Layer 4 (seccomp `socket()` domain/type filtering) still block all TCP/UDP host egress without breaking TAP visibility.

### Layer 2: Capability Drop & `PR_SET_NO_NEW_PRIVS`
- Clears all ambient capabilities (`PR_CAP_AMBIENT_CLEAR_ALL`).
- Drops every bounding-set capability (`PR_CAPBSET_DROP`) not in the explicit `keep_caps` list (default empty in `strict`; optionally `CAP_NET_ADMIN` only when host root-owned TAP attach is required without FD passing).
- Drops effective, permitted, and inheritable sets via raw `capset` (version `_LINUX_CAPABILITY_VERSION_3`).
- Locks privilege escalation permanently with `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` (also required for unprivileged `seccomp` and `landlock_restrict_self`).
- Sets `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` to block `ptrace` attachment from unprivileged processes and prevent `/proc/self/mem` leakage.

### Layer 3: Landlock LSM (ABI v1–v6 Graceful Degradation, Verified on Kernel 7.0 ABI v8)
Targeted specifically for **Ubuntu 26.04 LTS (`kernel 7.0.0-1022-gcp`, kernel reports Landlock ABI v8)** while degrading cleanly down to Linux 5.13+:

| Landlock ABI | Min Kernel | Features Used by `vxsandbox` |
|---|---|---|
| ABI v1 | 5.13 | File/dir read, write, execute, make_char/reg/sock/dir, remove |
| ABI v2 | 5.19 | `LANDLOCK_ACCESS_FS_REFER` (cross-dir rename/link control) |
| ABI v3 | 6.2 | `LANDLOCK_ACCESS_FS_TRUNCATE` (required for `O_TRUNC` / `set_len` on asset cache & memfd) |
| ABI v4 | 6.7 | `LANDLOCK_ACCESS_NET_BIND_TCP` & `LANDLOCK_ACCESS_NET_CONNECT_TCP` — **handled with ZERO allowed ports** to block 100% of IPv4/IPv6 TCP loopback & egress at kernel level! |
| ABI v5 | 6.10 | `LANDLOCK_ACCESS_FS_IOCTL_DEV` — granted **only** to `/dev/kvm`, `/dev/virtax-memory`, `/dev/net/tun`, `/dev/null` (blocks arbitrary device ioctls everywhere else!) |
| ABI v6 | 6.12 / 7.0 | `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` & `LANDLOCK_SCOPE_SIGNAL` — prevents sandboxed VMM from signaling host processes or connecting to host abstract Unix sockets! |

`vxsandbox` queries `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` at runtime and masks handled flags strictly to the running kernel's ABI version, guaranteeing zero `EINVAL` failures across kernels while unlocking full ABI v6 defense on Ubuntu 26.04 kernel 7.0!

### Layer 4: Native `seccomp-bpf` Allowlist Compiler
Zero external dependencies (`libseccomp` not required): `vxsandbox-core` compiles policy rules directly into classic `struct sock_filter` BPF bytecode and validates every jump target, instruction bound (`<= 4096`), and architecture check (`AUDIT_ARCH_X86_64` or `AUDIT_ARCH_AARCH64`) before installation.

#### Three Profile Modes
1. **`strict`** (Post-boot minimal runtime / hardened probe mode):
   - Minimal KVM vCPU loop, virtio ring/eventfd/epoll, memory mapping, Unix socket IPC, file I/O on already-allowed paths.
   - **Blocks** `execve` / `execveat` (post-exec), `fork`/`vfork`, `ptrace`, `mount`/`umount2`, `unshare`/`setns`, `bpf`, `kexec_load`, `init_module`/`finit_module`, `userfaultfd`, `io_uring_setup`, `process_vm_readv`/`writev`, `AF_INET6`/`AF_PACKET`/`AF_NETLINK`, and `socket(AF_INET, SOCK_STREAM, ...)`.
   - Default denial action: `SECCOMP_RET_ERRNO(EPERM)` (or configurable `SECCOMP_RET_KILL_PROCESS` for zero-tolerance production).
2. **`lifecycle`** (Full `virtax-vmm` v0.1.19 boot + `capture`/`hibernate`/`wake`/`move`/`resize`/`hotplug` mode):
   - Includes everything in `strict` plus exact syscalls needed during `virtax-vmm` process startup (`execve` of the target binary only — note: `seccomp` is installed right before `execve` by allowing `execve` once OR installing inside the launcher with `execve` blocked for child spawns via `vxsandbox` self-exec / Landlock `EXECUTE` denied on `/bin`/`/usr/bin`! Specifically: in `vxsandbox run`, `execve` is required for the single `execve` transition into the target binary when invoked as an external wrapper; to prevent post-launch shell spawning, **Landlock denies `ACCESS_FS_EXECUTE` on all shell/system binary paths** (`/bin`, `/usr/bin`, `/sbin`) while allowing execute ONLY on the exact target binary path + dynamic linker! And in RFC Phase 2 inside `virtax-vmm`, `seccomp` is installed *after* `main()` starts so `execve`/`execveat` are 100% blocked at the seccomp layer too!).
   - Also allows `memfd_create`, `fallocate` (for balloon/virtio-mem hole punching), `socket(AF_INET, SOCK_DGRAM, 0)` (for `tap.rs::up` `SIOCGIFFLAGS` check), `renameat2`/`unlinkat` (for EROFS asset cache `.seen` atomic rename), and `sched_setaffinity`/`setpriority` (for `Throttle` RPC).
3. **`audit`** (Discovery & Drift Verification Mode):
   - Compiles the same allowlist structure, but replaces the default deny action with `SECCOMP_RET_LOG` (kernel logs every non-allowlisted syscall to auditd/dmesg without breaking the VM).
   - Paired with `vxsandbox diff-audit --audit-log <path> --profile <path>` to derive minimal profiles and catch syscall drift across `virtax` releases.

### Layer 5: Resource & File Descriptor Containment
- `RLIMIT_CORE = 0` (prevents core dumps containing guest memory / secrets).
- `RLIMIT_NOFILE` capped to policy limit (default `4096` instead of `1048576` inherited from `virtax-worker.service`).
- `RLIMIT_NPROC` capped to prevent fork-bombing the host from a compromised VMM (default `256` threads/processes).
- **FD Hygiene**: Closes all file descriptors `>= 3` (excluding any explicitly whitelisted inherited FDs) via `close_range(3, u32::MAX, 0)` with fallback iteration over `/proc/self/fd`, eliminating leaked worker sockets or secret FDs.

---

## 4. License Boundary Compliance

Per `boxd-sh/virtax` `REUSE.toml`:
- **Edge** (`sdk/`, `cli/`, `client/`, `control/api/`, `cluster/protocol/`, `cluster/proto/`, `machine/`, `monitoring/`): `Apache-2.0`
- **Core** (`worker/vmm/`, `worker/bin/`, `control/bin/`, `cluster/`, `installer/`): `PolyForm-Noncommercial-1.0.0` (+ Small Company Exception)
- **Kernel/eBPF**: `GPL-2.0-only` (ABI/maps `GPL-2.0-only OR MIT`)

**`vxsandbox` is 100% standalone `Apache-2.0`**:
- Zero lines of PolyForm or GPL code are copied into this repository.
- All integration with `virtax` happens via public CLI flags (`--vmm`, `--orders`, `--storage`, `--assets`), standard Linux kernel UAPI constants, and a clean design proposal in [`rfc/UPSTREAM_RFC.md`](../rfc/UPSTREAM_RFC.md).
