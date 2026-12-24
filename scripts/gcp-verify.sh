#!/usr/bin/env bash
# End-to-end live GCP verification script for vxsandbox on Virtax v0.1.19
#
# Target baseline (verified 2026-12-24 on GCP Run #1 & Run #2):
#   - GCP n2-standard-4 (us-east4-a), --enable-nested-virtualization, --can-ip-forward
#   - OS: ubuntu-2604-lts-amd64 (kernel 7.0.0-1022-gcp x86_64, Landlock ABI v8, virtax_host ABI=2)
#
# Handles all verified GCP & Virtax v0.1.19 gotchas:
#   1. Sets net.ipv4.conf.all.rp_filter = 2 (default 1 drops guest traffic)
#   2. Notes nested N2 ipi_virt/apicv warning as non-blocking
#   3. Uses exact vx 0.1.19 CLI syntax:
#        - VIRTAX_API as bare host/IP (NO :7400 port!)
#        - `vx disk from-image --name ... <image>` + `vx disk wait`
#        - `vx network create --name ...`
#        - `vx machine create <disk_id> --cpus 1 --memory 512M --most-cpus 2 --most-memory 1G
#             --net eth0=<net_id> --command /bin/sh --command -c --command "sleep 600" --wait --json`
#   4. Handles virtax-worker.service `KillMode=process`:
#        - Explicitly drains/terminates stale spare `virtax-vmm` processes on mode switchover
#        - HARD-ASSERTS `/proc/<vmm_pid>/status` shows `NoNewPrivs: 1`, `Seccomp: 2`, and
#          strictly bounded `CapEff` (fails loudly with exit != 0 if Seccomp != 2!)
#        - Runs `vxsandbox diff-audit` automatically on kernel audit logs -> results/audit-diff.json
#
# Emits:
#   results/preflight-{strict,lifecycle}.json
#   results/escape-{strict,lifecycle}.{json,md}
#   results/jail-overhead-{strict,lifecycle}.json
#   results/vmm-proc-status-{unhardened,audit,lifecycle}.txt
#   results/virtax-lifecycle-{unhardened,audit,lifecycle}.json
#   results/dmesg-{audit,lifecycle}.log
#   results/audit-diff.json
#   results/gcp-run-summary.{json,md}

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RESULTS_DIR="${REPO_ROOT}/results"
mkdir -p "${RESULTS_DIR}"

VIRTAX_VMM_BIN="${VIRTAX_VMM_BIN:-/usr/local/bin/virtax-vmm}"
VX_BIN="${VX_BIN:-$(command -v vx || true)}"
TEST_IMAGE="${TEST_IMAGE:-docker.io/library/busybox:1.37}"
BENCH_RUNS="${BENCH_RUNS:-25}"
LIFECYCLE_RUNS="${LIFECYCLE_RUNS:-2}"
SKIP_VIRTAX_E2E="${SKIP_VIRTAX_E2E:-0}"
WRAPPER_LOG_PATH="/run/virtax/vmm/vxsandbox-wrapper.log"

log() {
  printf '[gcp-verify] %s\n' "$*"
}

die() {
  printf '[gcp-verify] FATAL: %s\n' "$*" >&2
  exit 1
}

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    die "please run with sudo/root on the GCP host so systemd, sysctl & /proc/<vmm_pid>/status checks can execute."
  fi
}

monotonic_ms() {
  python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

json_field() {
  local field="$1"
  python3 -c '
import json, sys
field = sys.argv[1]
raw = sys.stdin.read().strip()
if not raw:
    print("")
    sys.exit(0)
idx = raw.find("{")
if idx > 0:
    raw = raw[idx:]
try:
    d = json.loads(raw)
except Exception:
    print("")
    sys.exit(0)
if isinstance(d, dict):
    val = d.get(field)
    if val is None:
        for nested in ("machine", "disk", "network", "point"):
            sub = d.get(nested)
            if isinstance(sub, dict) and sub.get(field) is not None:
                val = sub.get(field)
                break
    print(val if val is not None else "")
else:
    print("")
' "${field}"
}

# Normalize VIRTAX_API (vx 0.1.19 requires bare host/IP with NO scheme or :port) and verify auth.
prepare_vx_env() {
  if [ -z "${VX_BIN}" ]; then
    return 1
  fi

  if [ -n "${VIRTAX_API:-}" ]; then
    # Strip accidental scheme or :port suffix (e.g. https://10.0.0.10:7400 -> 10.0.0.10)
    local cleaned="${VIRTAX_API}"
    cleaned="${cleaned#http://}"
    cleaned="${cleaned#https://}"
    cleaned="${cleaned%%/*}"
    cleaned="${cleaned%%:*}"
    if [ "${cleaned}" != "${VIRTAX_API}" ]; then
      log "Normalized VIRTAX_API from '${VIRTAX_API}' to bare host/IP '${cleaned}' (vx 0.1.19 requirement)"
    fi
    export VIRTAX_API="${cleaned}"
  fi

  # If invoked via sudo without VIRTAX_API_KEY, reuse SUDO_USER's saved CLI state/key if present.
  if [ -z "${VIRTAX_API_KEY:-}" ] && [ -n "${SUDO_USER:-}" ]; then
    local sudo_home=""
    sudo_home="$(getent passwd "${SUDO_USER}" | cut -d: -f6 || true)"
    if [ -n "${sudo_home}" ] && [ -f "${sudo_home}/vx/.virtax-state/api-key" ]; then
      local key_val=""
      key_val="$(tr -d '\r\n' < "${sudo_home}/vx/.virtax-state/api-key")"
      if [ -n "${key_val}" ]; then
        export VIRTAX_API_KEY="${key_val}"
      fi
    fi
  fi

  if [ -z "${VIRTAX_API:-}" ]; then
    if "${VX_BIN}" whoami --json >/dev/null 2>&1; then
      return 0
    fi
    # Auto-detect bare IP where virtax-control listens on :7400 (prefer non-10.255.255.*).
    local detected_ip=""
    detected_ip="$(ss -tlnp 2>/dev/null | awk '/virtax-control/ && /:7400 / {print $4}' | sed 's/:7400$//' | grep -v '^10\.255\.255\.' | head -n1 || true)"
    if [ -z "${detected_ip}" ]; then
      detected_ip="$(ss -tlnp 2>/dev/null | awk '/virtax-control/ && /:7400 / {print $4}' | sed 's/:7400$//' | head -n1 || true)"
    fi
    if [ -n "${detected_ip}" ]; then
      export VIRTAX_API="${detected_ip}"
      log "Auto-detected bare VIRTAX_API=${VIRTAX_API}"
    fi
  fi

  if ! "${VX_BIN}" whoami --json >/dev/null 2>&1; then
    log "WARNING: vx whoami failed (VIRTAX_API=${VIRTAX_API:-unset}); ensure vx login or VIRTAX_API + VIRTAX_API_KEY are configured."
    return 1
  fi
  return 0
}

# Verify Bug #1 fix on this host: executing a target binary inside a `0750` non-root directory
# under `vxsandbox run --profile strict` must succeed AND show NoNewPrivs=1, Seccomp=2, CapEff=0.
verify_0750_and_strict_proc_status() {
  local vxs="$1"
  local tmp_dir=""
  tmp_dir="$(mktemp -d /tmp/vxsb-0750-check.XXXXXX)"
  chmod 0750 "${tmp_dir}"

  # Ubuntu 26.04 rust-coreutils multicall rejects execveat(AT_EMPTY_PATH) argv[0] mismatch ('4').
  # Prefer GNU cat (/usr/bin/gnucat) or compile a minimal standalone C reader.
  if [ -x /usr/bin/gnucat ]; then
    cp /usr/bin/gnucat "${tmp_dir}/status-cat"
  else
    command -v gcc >/dev/null 2>&1 || {
      rm -rf "${tmp_dir}"
      die "neither /usr/bin/gnucat nor gcc found for 0750 /proc/self/status check"
    }
    cat > "${tmp_dir}/status-cat.c" <<'CEOF'
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
  const char *path = argc > 1 ? argv[1] : "/proc/self/status";
  int fd = open(path, O_RDONLY);
  if (fd < 0) return 2;
  char buf[4096];
  ssize_t n;
  while ((n = read(fd, buf, sizeof(buf))) > 0) {
    if (write(1, buf, (size_t)n) < 0) return 3;
  }
  close(fd);
  return 0;
}
CEOF
    gcc -O2 "${tmp_dir}/status-cat.c" -o "${tmp_dir}/status-cat"
    rm -f "${tmp_dir}/status-cat.c"
  fi
  chmod 0755 "${tmp_dir}/status-cat"
  # Chown the 0750 dir to nobody (65534) so root WITHOUT CAP_DAC_OVERRIDE/CAP_DAC_READ_SEARCH
  # genuinely exercises the pre-drop_caps O_PATH + execveat fallback path!
  chown 65534:65534 "${tmp_dir}" || true

  local status_out="${RESULTS_DIR}/strict-0750-proc-status.txt"
  if ! "${vxs}" run --profile strict --policy "${REPO_ROOT}/policies/virtax-vmm-strict.toml" \
    -- "${tmp_dir}/status-cat" /proc/self/status > "${status_out}"; then
    rm -rf "${tmp_dir}"
    die "Bug #1 regression: vxsandbox run failed on 0750-directory binary!"
  fi
  rm -rf "${tmp_dir}"

  python3 - "${status_out}" <<'PY'
import pathlib, sys

text = pathlib.Path(sys.argv[1]).read_text()
fields = {}
for line in text.splitlines():
    if ":" in line:
        k, v = line.split(":", 1)
        fields[k.strip()] = v.strip()

nnp = fields.get("NoNewPrivs")
seccomp = fields.get("Seccomp")
cap_eff = fields.get("CapEff")
print(f"[gcp-verify] 0750-dir strict self-check: NoNewPrivs={nnp} Seccomp={seccomp} CapEff={cap_eff}")

errors = []
if nnp != "1":
    errors.append(f"expected NoNewPrivs=1, got {nnp!r}")
if seccomp != "2":
    errors.append(f"expected Seccomp=2, got {seccomp!r}")
if cap_eff != "0000000000000000":
    errors.append(f"expected CapEff=0000000000000000, got {cap_eff!r}")
if errors:
    print("FATAL: strict 0750 self-check failed: " + "; ".join(errors), file=sys.stderr)
    sys.exit(1)
PY
}

# Switch virtax-worker.service cleanly between unhardened / audit / lifecycle modes.
# Because virtax-worker.service uses `KillMode=process`, pre-warmed spare `virtax-vmm` processes
# survive `systemctl restart` and would bypass the new wrapper unless explicitly recycled here.
switch_virtax_worker_mode() {
  local mode="$1" # unhardened | audit | lifecycle
  local vxs_src="$2"

  log "Switching virtax-worker.service -> mode=${mode} (with KillMode=process stale spare VMM cleanup)..."
  systemctl stop virtax-worker.service

  # Terminate stale spare virtax-vmm processes left alive by KillMode=process (test harness only).
  local stale_pids=""
  stale_pids="$(pgrep -x virtax-vmm || true)"
  if [ -n "${stale_pids}" ]; then
    log "Terminating stale spare virtax-vmm PID(s): ${stale_pids//$'\n'/ }"
    pkill -TERM -x virtax-vmm || true
    for _ in $(seq 1 25); do
      if ! pgrep -x virtax-vmm >/dev/null 2>&1; then
        break
      fi
      sleep 0.2
    done
    if pgrep -x virtax-vmm >/dev/null 2>&1; then
      log "Force-killing stubborn stale virtax-vmm PID(s)..."
      pkill -KILL -x virtax-vmm || true
      sleep 0.5
    fi
  fi

  if pgrep -x virtax-vmm >/dev/null 2>&1; then
    die "stale virtax-vmm processes still alive after cleanup: $(pgrep -a -x virtax-vmm || true)"
  fi

  # Clean orphaned spare VMM sockets only now that 0 virtax-vmm processes remain.
  rm -f /run/virtax/vmm/vmm.*.sock "${WRAPPER_LOG_PATH}"

  if [ "${mode}" = "unhardened" ]; then
    rm -f /etc/systemd/system/virtax-worker.service.d/vxsandbox.conf
  else
    install -m 0755 "${vxs_src}" /usr/local/bin/vxsandbox
    local wrap_tmp=""
    wrap_tmp="$(mktemp -d)"
    /usr/local/bin/vxsandbox wrap-virtax-worker \
      --vmm-bin "${VIRTAX_VMM_BIN}" \
      --vxsandbox-bin /usr/local/bin/vxsandbox \
      --profile "${mode}" \
      --wrapper-log "${WRAPPER_LOG_PATH}" \
      --output-dir "${wrap_tmp}"
    install -d /etc/virtax /etc/systemd/system/virtax-worker.service.d
    install -m 0644 "${wrap_tmp}/virtax-vmm.toml" /etc/virtax/vxsandbox-vmm.toml
    install -m 0755 "${wrap_tmp}/vxsandbox-virtax-vmm" /usr/local/bin/vxsandbox-virtax-vmm
    install -m 0644 "${wrap_tmp}/override.conf" /etc/systemd/system/virtax-worker.service.d/vxsandbox.conf
    rm -rf "${wrap_tmp}"
  fi

  systemctl daemon-reload
  systemctl start virtax-worker.service

  for _ in $(seq 1 40); do
    if systemctl is-active --quiet virtax-worker.service; then
      break
    fi
    sleep 0.25
  done
  if ! systemctl is-active --quiet virtax-worker.service; then
    journalctl -u virtax-worker.service -n 40 --no-pager >&2 || true
    die "virtax-worker.service failed to become active in mode=${mode}"
  fi

  # Give worker a moment to establish its fresh spare VMM pool.
  sleep 2
}

# Inspect every live `virtax-vmm` PID's `/proc/<pid>/status` and HARD-ASSERT sandbox enforcement
# for `audit` / `lifecycle` / `strict` modes. Fails loudly (exit != 0) if Seccomp != 2!
verify_vmm_proc_status() {
  local mode="$1"      # unhardened | audit | lifecycle | strict
  local phase_tag="$2" # boot | wake
  local out_file="${RESULTS_DIR}/vmm-proc-status-${mode}.txt"

  python3 - "${mode}" "${phase_tag}" "${out_file}" <<'PY'
import os, pathlib, subprocess, sys

mode, phase_tag, out_path = sys.argv[1:4]
res = subprocess.run(["pgrep", "-x", "virtax-vmm"], capture_output=True, text=True)
pids = [p.strip() for p in res.stdout.splitlines() if p.strip()]
if not pids:
    print(f"FATAL: no live virtax-vmm processes found during mode={mode} ({phase_tag})!", file=sys.stderr)
    sys.exit(1)

wanted_keys = (
    "Name",
    "Pid",
    "PPid",
    "Uid",
    "Gid",
    "NoNewPrivs",
    "Seccomp",
    "Seccomp_filters",
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
)

# strict allows zero caps (0x0); lifecycle/audit retain at most CAP_NET_ADMIN (bit 12 = 0x1000)
# for attaching root-owned host persistent TAPs until RFC Hook 1 lands.
allowed_cap_mask = 0x0 if mode == "strict" else 0x1000

lines = [f"=== mode={mode} phase={phase_tag} live_vmm_pids={','.join(pids)} ==="]
failures = []
active_kvm_pids = []

for pid in pids:
    proc_dir = pathlib.Path(f"/proc/{pid}")
    if not proc_dir.exists():
        continue
    try:
        status_raw = (proc_dir / "status").read_text()
        cmdline = (proc_dir / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
    except OSError as exc:
        failures.append(f"pid={pid}: failed reading /proc status: {exc}")
        continue

    has_kvm_fd = False
    fd_dir = proc_dir / "fd"
    if fd_dir.is_dir():
        for entry in fd_dir.iterdir():
            try:
                target = os.readlink(entry)
                if "kvm" in target:
                    has_kvm_fd = True
                    break
            except OSError:
                pass
    if has_kvm_fd:
        active_kvm_pids.append(pid)

    fields = {}
    lines.append(f"--- pid={pid} active_kvm={has_kvm_fd} cmdline={cmdline} ---")
    for line in status_raw.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            k = k.strip()
            v = v.strip()
            if k in wanted_keys:
                fields[k] = v
                lines.append(f"{k}:\t{v}")

    if mode != "unhardened":
        nnp = fields.get("NoNewPrivs", "")
        seccomp = fields.get("Seccomp", "")
        cap_eff = fields.get("CapEff", "")
        if nnp != "1":
            failures.append(f"pid={pid}: expected NoNewPrivs=1, got {nnp!r}")
        if seccomp != "2":
            failures.append(f"pid={pid}: expected Seccomp=2 (BPF filter active), got {seccomp!r}")
        try:
            cap_val = int(cap_eff, 16)
        except ValueError:
            failures.append(f"pid={pid}: unparseable CapEff={cap_eff!r}")
        else:
            disallowed = cap_val & ~allowed_cap_mask
            if disallowed != 0:
                failures.append(
                    f"pid={pid}: CapEff={cap_eff} contains disallowed capabilities (mask=0x{disallowed:x}, allowed=0x{allowed_cap_mask:x})"
                )

if not active_kvm_pids:
    lines.append(f"NOTE: no live virtax-vmm held an active KVM fd at phase={phase_tag}")

path = pathlib.Path(out_path)
existing = path.read_text() if path.exists() else ""
path.write_text(existing + "\n".join(lines) + "\n\n")

print(f"[gcp-verify] /proc/<vmm_pid>/status ({mode}/{phase_tag}): pids={pids} active_kvm={active_kvm_pids}")
if failures:
    print("FATAL: VMM sandbox /proc/<pid>/status verification FAILED:", file=sys.stderr)
    for f in failures:
        print(f"  - {f}", file=sys.stderr)
    sys.exit(1)
PY
}

run_virtax_lifecycle_suite() {
  local mode="$1" # unhardened | audit | lifecycle
  local out_file="${RESULTS_DIR}/virtax-lifecycle-${mode}.json"

  if [ "${SKIP_VIRTAX_E2E}" = "1" ] || [ -z "${VX_BIN}" ]; then
    log "Skipping live Virtax CLI lifecycle suite (${mode}): vx CLI not installed or SKIP_VIRTAX_E2E=1"
    printf '{"mode":"%s","skipped":true,"reason":"vx CLI unavailable or skipped"}\n' "${mode}" > "${out_file}"
    return 0
  fi

  log "Running Virtax v0.1.19 microVM lifecycle suite (mode=${mode}, iterations=${LIFECYCLE_RUNS}, image=${TEST_IMAGE})..."
  rm -f "${RESULTS_DIR}/vmm-proc-status-${mode}.txt"

  # Gotcha #3: `vx machine create` requires disk & network IDs (not names).
  local net_name="vxsb-net-${mode}-$$"
  local net_json=""
  local net_id=""
  net_json="$("${VX_BIN}" network create --name "${net_name}" --json 2>/dev/null || true)"
  net_id="$(printf '%s' "${net_json}" | json_field id)"
  if [ -z "${net_id}" ]; then
    die "failed to create Virtax network (${net_name}): ${net_json}"
  fi

  local disk_name="vxsb-disk-${mode}-$$"
  local disk_json=""
  local disk_id=""
  disk_json="$("${VX_BIN}" disk from-image --name "${disk_name}" --json "${TEST_IMAGE}" 2>/dev/null || true)"
  disk_id="$(printf '%s' "${disk_json}" | json_field id)"
  if [ -z "${disk_id}" ]; then
    "${VX_BIN}" network remove "${net_id}" >/dev/null 2>&1 || true
    die "failed to create OCI disk from ${TEST_IMAGE}: ${disk_json}"
  fi
  log "Waiting for disk ${disk_id} (${TEST_IMAGE}) to become ready..."
  if ! "${VX_BIN}" disk wait "${disk_id}" >/dev/null 2>&1; then
    "${VX_BIN}" disk remove "${disk_id}" >/dev/null 2>&1 || true
    "${VX_BIN}" network remove "${net_id}" >/dev/null 2>&1 || true
    die "vx disk wait ${disk_id} failed"
  fi

  local boot_ms_list=()
  local exec_ok=0
  local capture_ok=0
  local resize_ok=0
  local hibernate_ok=0
  local wake_ok=0
  local proc_verified=0
  local wrapper_invocations=0

  for i in $(seq 1 "${LIFECYCLE_RUNS}"); do
    local vm_name="vxsb-${mode}-${i}-$$"
    local mch_json=""
    local mch_id=""
    local point_id=""
    local t0 t1 elapsed_ms

    t0="$(monotonic_ms)"
    mch_json="$("${VX_BIN}" machine create "${disk_id}" \
      --name "${vm_name}" \
      --cpus 1 \
      --memory 512M \
      --most-cpus 2 \
      --most-memory 1G \
      --net "eth0=${net_id}" \
      --command /bin/sh \
      --command -c \
      --command "sleep 600" \
      --wait \
      --json 2>&1 || true)"
    t1="$(monotonic_ms)"
    elapsed_ms=$((t1 - t0))
    mch_id="$(printf '%s' "${mch_json}" | json_field id)"

    if [ -z "${mch_id}" ]; then
      "${VX_BIN}" disk remove "${disk_id}" >/dev/null 2>&1 || true
      "${VX_BIN}" network remove "${net_id}" >/dev/null 2>&1 || true
      die "vx machine create failed in mode=${mode} iter=${i}: ${mch_json}"
    fi
    boot_ms_list+=("${elapsed_ms}")
    log "mode=${mode} iter=${i}: machine ${mch_id} booted in ${elapsed_ms} ms"

    # HARD ASSERTION while microVM is actively running: inspect live /proc/<vmm_pid>/status!
    if ! verify_vmm_proc_status "${mode}" "boot-iter${i}"; then
      "${VX_BIN}" machine stop "${mch_id}" --force --wait >/dev/null 2>&1 || true
      "${VX_BIN}" machine remove "${mch_id}" >/dev/null 2>&1 || true
      "${VX_BIN}" disk remove "${disk_id}" >/dev/null 2>&1 || true
      "${VX_BIN}" network remove "${net_id}" >/dev/null 2>&1 || true
      die "HARD ASSERTION FAILED: live virtax-vmm in mode=${mode} failed /proc/<vmm_pid>/status check!"
    fi
    proc_verified=$((proc_verified + 1))

    if "${VX_BIN}" machine exec "${mch_id}" -- uname -a > "${RESULTS_DIR}/exec-${mode}-${i}.txt" 2>&1; then
      exec_ok=$((exec_ok + 1))
    else
      log "WARNING: exec failed for ${mch_id}: $(cat "${RESULTS_DIR}/exec-${mode}-${i}.txt")"
    fi

    local cap_json=""
    cap_json="$("${VX_BIN}" machine capture "${mch_id}" --name "snap-${mode}-${i}" --json 2>&1 || true)"
    point_id="$(printf '%s' "${cap_json}" | json_field id)"
    if [ -n "${point_id}" ]; then
      capture_ok=$((capture_ok + 1))
    else
      log "WARNING: capture failed for ${mch_id}: ${cap_json}"
    fi

    if "${VX_BIN}" machine resize "${mch_id}" --memory 1G > "${RESULTS_DIR}/resize-${mode}-${i}.txt" 2>&1; then
      resize_ok=$((resize_ok + 1))
    else
      log "WARNING: resize failed for ${mch_id}: $(cat "${RESULTS_DIR}/resize-${mode}-${i}.txt")"
    fi

    if "${VX_BIN}" machine hibernate "${mch_id}" --wait > "${RESULTS_DIR}/hibernate-${mode}-${i}.txt" 2>&1; then
      hibernate_ok=$((hibernate_ok + 1))
      if "${VX_BIN}" machine wake "${mch_id}" --wait > "${RESULTS_DIR}/wake-${mode}-${i}.txt" 2>&1; then
        wake_ok=$((wake_ok + 1))
        # Re-verify /proc/<vmm_pid>/status after wake (fresh restored VMM must also have Seccomp=2!).
        if ! verify_vmm_proc_status "${mode}" "wake-iter${i}"; then
          "${VX_BIN}" machine stop "${mch_id}" --force --wait >/dev/null 2>&1 || true
          "${VX_BIN}" machine remove "${mch_id}" >/dev/null 2>&1 || true
          if [ -n "${point_id}" ]; then
            "${VX_BIN}" point remove "${point_id}" >/dev/null 2>&1 || true
          fi
          "${VX_BIN}" disk remove "${disk_id}" >/dev/null 2>&1 || true
          "${VX_BIN}" network remove "${net_id}" >/dev/null 2>&1 || true
          die "HARD ASSERTION FAILED: restored virtax-vmm after wake in mode=${mode} failed Seccomp=2 check!"
        fi
      else
        log "WARNING: wake failed for ${mch_id}: $(cat "${RESULTS_DIR}/wake-${mode}-${i}.txt")"
      fi
    else
      log "WARNING: hibernate failed for ${mch_id}: $(cat "${RESULTS_DIR}/hibernate-${mode}-${i}.txt")"
    fi

    "${VX_BIN}" machine stop "${mch_id}" --force --wait >/dev/null 2>&1 || true
    "${VX_BIN}" machine remove "${mch_id}" >/dev/null 2>&1 || true
    if [ -n "${point_id}" ]; then
      "${VX_BIN}" point remove "${point_id}" >/dev/null 2>&1 || true
    fi
  done

  "${VX_BIN}" disk remove "${disk_id}" >/dev/null 2>&1 || true
  "${VX_BIN}" network remove "${net_id}" >/dev/null 2>&1 || true

  if [ "${mode}" != "unhardened" ]; then
    if [ -f "${WRAPPER_LOG_PATH}" ]; then
      cp "${WRAPPER_LOG_PATH}" "${RESULTS_DIR}/wrapper-invocations-${mode}.log"
      wrapper_invocations="$(wc -l < "${WRAPPER_LOG_PATH}" | tr -d ' ')"
    fi
    if [ "${wrapper_invocations}" -eq 0 ]; then
      wrapper_invocations="$(journalctl -u virtax-worker.service --since "5 minutes ago" --no-pager 2>/dev/null | grep -c '\[vxsandbox-wrapper\]' || true)"
    fi
    log "mode=${mode}: recorded ${wrapper_invocations} wrapper invocation(s)"
    if [ "${wrapper_invocations}" -eq 0 ]; then
      die "HARD ASSERTION FAILED: zero [vxsandbox-wrapper] invocations recorded in mode=${mode}!"
    fi
  fi

  local boots_csv
  boots_csv="$(IFS=,; echo "${boot_ms_list[*]:-}")"
  python3 - "${mode}" "${LIFECYCLE_RUNS}" "${boots_csv}" "${exec_ok}" "${capture_ok}" "${resize_ok}" "${hibernate_ok}" "${wake_ok}" "${proc_verified}" "${wrapper_invocations}" > "${out_file}" <<'PY'
import json, statistics, sys
mode, runs, boots_csv, ex, cap, rsz, hib, wake, pv, wraps = sys.argv[1:]
boots = [int(x) for x in boots_csv.split(",") if x]
out = {
    "mode": mode,
    "skipped": False,
    "iterations": int(runs),
    "boot_ms_samples": boots,
    "boot_ms_median": statistics.median(boots) if boots else None,
    "proc_status_verified_runs": int(pv),
    "wrapper_invocations": int(wraps),
    "ops_passed": {
        "exec": int(ex),
        "capture": int(cap),
        "resize": int(rsz),
        "hibernate": int(hib),
        "wake": int(wake),
    },
}
print(json.dumps(out, indent=2))
PY
}

collect_seccomp_audit_and_diff() {
  local mode="$1"      # audit | lifecycle
  local since_ts="$2"  # YYYY-MM-DD HH:MM:SS UTC
  local vxs="$3"
  local log_out="${RESULTS_DIR}/dmesg-${mode}.log"
  local diff_out="${RESULTS_DIR}/${mode}-diff.json"

  {
    journalctl -k --since "${since_ts}" --no-pager 2>/dev/null | grep -iE 'seccomp|type=1326' || true
    dmesg --ctime 2>/dev/null | grep -iE 'seccomp|type=1326' | grep -E 'virtax-vmm|syscall=' || true
  } | sort -u > "${log_out}"

  "${vxs}" diff-audit \
    --audit-log "${log_out}" \
    --profile "${REPO_ROOT}/policies/virtax-vmm-lifecycle.toml" \
    --json > "${diff_out}"

  if [ "${mode}" = "audit" ] && [ "${diff_out}" != "${RESULTS_DIR}/audit-diff.json" ]; then
    cp "${diff_out}" "${RESULTS_DIR}/audit-diff.json"
  fi
  log "Saved ${log_out} ($(wc -l < "${log_out}" | tr -d ' ') lines) and ${diff_out}"
}

require_root

log "=== Step 1: Apply GCP Gotcha #1 (rp_filter=2) & record kernel/KVM posture ==="
sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null
sysctl -w net.ipv4.conf.default.rp_filter=2 >/dev/null || true

KERNEL_REL="$(uname -r)"
ARCH="$(uname -m)"
VIRTAX_HOST_ABI="$(cat /sys/module/virtax_host/parameters/abi 2>/dev/null || echo 'not_loaded')"
NESTED_N2_NOTE="Nested GCP N2 hosts may emit a non-blocking kvm_intel ipi_virt/apicv warning; expected."
log "Kernel=${KERNEL_REL} Arch=${ARCH} virtax_host_abi=${VIRTAX_HOST_ABI}"
log "Note (Gotcha #2): ${NESTED_N2_NOTE}"

log "=== Step 2: Build release binaries, preflight checks & Bug #1 (0750 dir) regression check ==="
cd "${REPO_ROOT}"
cargo build --workspace --release
VXS="${REPO_ROOT}/target/release/vxsandbox"
PROBE="${REPO_ROOT}/target/release/vxsandbox-probe"

"${VXS}" check --policy "${REPO_ROOT}/policies/virtax-vmm-strict.toml" --json \
  > "${RESULTS_DIR}/preflight-strict.json"
"${VXS}" check --policy "${REPO_ROOT}/policies/virtax-vmm-lifecycle.toml" --json \
  > "${RESULTS_DIR}/preflight-lifecycle.json"
cat "${RESULTS_DIR}/preflight-lifecycle.json"

verify_0750_and_strict_proc_status "${VXS}"

log "=== Step 3: Run 10-probe adversarial escape matrix (strict & lifecycle) ==="
"${PROBE}" compare \
  --vxsandbox "${VXS}" \
  --policy "${REPO_ROOT}/policies/virtax-vmm-strict.toml" \
  --profile strict \
  --json-out "${RESULTS_DIR}/escape-strict.json" \
  --md-out "${RESULTS_DIR}/escape-strict.md"

"${PROBE}" compare \
  --vxsandbox "${VXS}" \
  --policy "${REPO_ROOT}/policies/virtax-vmm-lifecycle.toml" \
  --profile lifecycle \
  --json-out "${RESULTS_DIR}/escape-lifecycle.json" \
  --md-out "${RESULTS_DIR}/escape-lifecycle.md"

log "=== Step 4: Measure raw 5-layer jail spawn overhead (${BENCH_RUNS} runs, strict & lifecycle) ==="
"${VXS}" benchmark \
  --runs "${BENCH_RUNS}" \
  --profile strict \
  --policy "${REPO_ROOT}/policies/virtax-vmm-strict.toml" \
  --json -- /bin/true > "${RESULTS_DIR}/jail-overhead-strict.json"
"${VXS}" benchmark \
  --runs "${BENCH_RUNS}" \
  --profile lifecycle \
  --policy "${REPO_ROOT}/policies/virtax-vmm-lifecycle.toml" \
  --json -- /bin/true > "${RESULTS_DIR}/jail-overhead-lifecycle.json"
cat "${RESULTS_DIR}/jail-overhead-lifecycle.json"

CAN_RUN_VIRTAX=0
if [ "${SKIP_VIRTAX_E2E}" != "1" ] && [ -x "${VIRTAX_VMM_BIN}" ] && systemctl list-unit-files virtax-worker.service >/dev/null 2>&1; then
  if prepare_vx_env; then
    CAN_RUN_VIRTAX=1
  fi
fi

if [ "${CAN_RUN_VIRTAX}" -eq 1 ]; then
  log "=== Step 5: Virtax v0.1.19 E2E lifecycle — UNHARDENED baseline ==="
  switch_virtax_worker_mode "unhardened" "${VXS}"
  run_virtax_lifecycle_suite "unhardened"

  log "=== Step 6: Virtax v0.1.19 E2E lifecycle — AUDIT mode (SECCOMP_RET_LOG + Seccomp: 2 proof + diff-audit) ==="
  AUDIT_SINCE="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  switch_virtax_worker_mode "audit" "${VXS}"
  run_virtax_lifecycle_suite "audit"
  collect_seccomp_audit_and_diff "audit" "${AUDIT_SINCE}" "${VXS}"

  log "=== Step 7: Virtax v0.1.19 E2E lifecycle — LIFECYCLE mode (enforced Seccomp: 2 + Landlock + caps) ==="
  LIFECYCLE_SINCE="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  switch_virtax_worker_mode "lifecycle" "${VXS}"
  run_virtax_lifecycle_suite "lifecycle"
  collect_seccomp_audit_and_diff "lifecycle" "${LIFECYCLE_SINCE}" "${VXS}"
else
  log "Skipping live Virtax worker E2E (SKIP_VIRTAX_E2E=${SKIP_VIRTAX_E2E}, virtax-worker or vx auth unavailable)"
  for m in unhardened audit lifecycle; do
    printf '{"mode":"%s","skipped":true,"reason":"virtax-worker.service or vx auth unavailable"}\n' "${m}" \
      > "${RESULTS_DIR}/virtax-lifecycle-${m}.json"
  done
fi

log "=== Step 8: Emit consolidated results/gcp-run-summary.{json,md} ==="
python3 - "${RESULTS_DIR}" "${KERNEL_REL}" "${ARCH}" "${VIRTAX_HOST_ABI}" "${NESTED_N2_NOTE}" <<'PY'
import json, pathlib, sys

res_dir = pathlib.Path(sys.argv[1])
kernel_rel, arch, virtax_abi, n2_note = sys.argv[2:6]

def load(name):
    p = res_dir / name
    return json.loads(p.read_text()) if p.exists() else None

preflight = load("preflight-lifecycle.json")
esc_strict = load("escape-strict.json")
esc_life = load("escape-lifecycle.json")
overhead_strict = load("jail-overhead-strict.json")
overhead_life = load("jail-overhead-lifecycle.json")
lc_unh = load("virtax-lifecycle-unhardened.json")
lc_aud = load("virtax-lifecycle-audit.json")
lc_lif = load("virtax-lifecycle-lifecycle.json")
audit_diff = load("audit-diff.json")

summary = {
    "host": {
        "kernel": kernel_rel,
        "arch": arch,
        "virtax_host_abi": virtax_abi,
        "landlock_abi": preflight.get("landlock_abi") if preflight else None,
        "rp_filter_all": preflight.get("rp_filter_all") if preflight else None,
        "nested_n2_note": n2_note,
    },
    "escape_matrix_strict": esc_strict,
    "escape_matrix_lifecycle": esc_life,
    "jail_overhead_us": {
        "strict": overhead_strict,
        "lifecycle": overhead_life,
    },
    "virtax_lifecycle": {
        "unhardened": lc_unh,
        "audit": lc_aud,
        "lifecycle": lc_lif,
    },
    "audit_diff": audit_diff,
}

(res_dir / "gcp-run-summary.json").write_text(json.dumps(summary, indent=2) + "\n")

lines = [
    "# vxsandbox GCP Verification Summary",
    "",
    f"- **Kernel**: `{kernel_rel}` (`{arch}`)",
    f"- **Landlock ABI**: `v{summary['host']['landlock_abi']}`",
    f"- **virtax_host ABI**: `{virtax_abi}`",
    f"- **rp_filter**: `{summary['host']['rp_filter_all']}` (Gotcha #1 applied)",
    f"- **Nested N2 note**: {n2_note}",
    "",
    "## Escape-Probe Matrix Summary",
    "",
    "| Profile | Unhardened Blocked | Hardened (`vxsandbox`) Blocked |",
    "|---|---|---|",
]
if esc_strict:
    lines.append(f"| `strict` | {esc_strict['unhardened_blocked']}/{esc_strict['total_probes']} | **{esc_strict['hardened_blocked']}/{esc_strict['total_probes']}** |")
if esc_life:
    lines.append(f"| `lifecycle` | {esc_life['unhardened_blocked']}/{esc_life['total_probes']} | **{esc_life['hardened_blocked']}/{esc_life['total_probes']}** |")

lines += [
    "",
    "## Jail Spawn Overhead (Microseconds)",
    "",
    "| Profile | Unhardened Median (us) | Hardened Median (us) | Overhead (us) | Hardened p95 (us) | Hardened Max (us) |",
    "|---|---|---|---|---|---|",
]
for label, ov in [("strict", overhead_strict), ("lifecycle", overhead_life)]:
    if ov and ov.get("hardened"):
        u = ov["unhardened"]
        h = ov["hardened"]
        lines.append(
            f"| `{label}` | {u['median_us']} | {h['median_us']} | **+{ov['overhead_median_us']}** | {h['p95_us']} | {h['max_us']} |"
        )

lines += [
    "",
    "## Virtax MicroVM Lifecycle (Unhardened vs Audit vs Lifecycle)",
    "",
]
for label, obj in [("Unhardened", lc_unh), ("Audit (`SECCOMP_RET_LOG`)", lc_aud), ("Lifecycle (Enforced)", lc_lif)]:
    if not obj or obj.get("skipped"):
        lines.append(f"- **{label}**: skipped ({(obj or {}).get('reason', 'n/a')})")
    else:
        ops = obj["ops_passed"]
        lines.append(
            f"- **{label}**: median boot `{obj['boot_ms_median']} ms`, "
            f"`/proc/<vmm_pid>/status` verified `{obj.get('proc_status_verified_runs', 0)}/{obj['iterations']}`, "
            f"wrapper invocations `{obj.get('wrapper_invocations', 0)}`, "
            f"exec `{ops['exec']}/{obj['iterations']}`, capture `{ops['capture']}/{obj['iterations']}`, "
            f"resize `{ops['resize']}/{obj['iterations']}`, hibernate `{ops['hibernate']}/{obj['iterations']}`, "
            f"wake `{ops['wake']}/{obj['iterations']}`"
        )

if audit_diff:
    lines += [
        "",
        "## Audit Syscall Drift (`vxsandbox diff-audit`)",
        "",
        f"- **Events parsed**: `{audit_diff['total_events_parsed']}`",
        f"- **Missing low/medium risk**: `{len(audit_diff['missing_low_medium_risk'])}`",
        f"- **Missing high/critical risk**: `{len(audit_diff['missing_high_critical_risk'])}`",
    ]

(res_dir / "gcp-run-summary.md").write_text("\n".join(lines) + "\n")
print((res_dir / "gcp-run-summary.md").read_text())
PY

log "Done! Summary written to ${RESULTS_DIR}/gcp-run-summary.json and ${RESULTS_DIR}/gcp-run-summary.md"
