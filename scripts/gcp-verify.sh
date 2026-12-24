#!/usr/bin/env bash
# End-to-end live GCP verification script for vxsandbox on Virtax v0.1.19
#
# Target baseline (verified 2026-12-24):
#   - GCP n2-standard-4 (us-east4-a), --enable-nested-virtualization, --can-ip-forward
#   - OS: ubuntu-2604-lts-amd64 (kernel 7.0.0-1022-gcp x86_64, Landlock ABI v6)
#
# Handles all 3 verified GCP gotchas:
#   1. Sets net.ipv4.conf.all.rp_filter = 2 (default 1 drops guest traffic)
#   2. Notes nested N2 ipi_virt/apicv warning as non-blocking
#   3. Resolves disk & network IDs before calling `vx machine create --net eth0=<net_id>`
#
# Emits:
#   results/gcp-run-summary.json
#   results/gcp-run-summary.md

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RESULTS_DIR="${REPO_ROOT}/results"
mkdir -p "${RESULTS_DIR}"

VIRTAX_VMM_BIN="${VIRTAX_VMM_BIN:-/usr/local/bin/virtax-vmm}"
VX_BIN="${VX_BIN:-$(command -v vx || true)}"
BENCH_RUNS="${BENCH_RUNS:-20}"
LIFECYCLE_RUNS="${LIFECYCLE_RUNS:-3}"
SKIP_VIRTAX_E2E="${SKIP_VIRTAX_E2E:-0}"

log() {
  printf '[gcp-verify] %s\n' "$*"
}

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    log "ERROR: please run with sudo/root on the GCP host so systemd & sysctl checks can execute."
    exit 1
  fi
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

log "=== Step 2: Build release binaries & run preflight checks ==="
cd "${REPO_ROOT}"
cargo build --workspace --release
VXS="${REPO_ROOT}/target/release/vxsandbox"
PROBE="${REPO_ROOT}/target/release/vxsandbox-probe"

"${VXS}" check --policy "${REPO_ROOT}/policies/virtax-vmm-lifecycle.toml" --json \
  > "${RESULTS_DIR}/preflight-lifecycle.json"
cat "${RESULTS_DIR}/preflight-lifecycle.json"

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

log "=== Step 4: Measure raw exec/jail overhead (${BENCH_RUNS} runs) ==="
"${VXS}" benchmark \
  --runs "${BENCH_RUNS}" \
  --profile lifecycle \
  --policy "${REPO_ROOT}/policies/virtax-vmm-lifecycle.toml" \
  --json -- /bin/true > "${RESULTS_DIR}/jail-overhead.json"
cat "${RESULTS_DIR}/jail-overhead.json"

run_virtax_lifecycle_suite() {
  local mode="$1" # unhardened | hardened
  local out_file="${RESULTS_DIR}/virtax-lifecycle-${mode}.json"

  if [ "${SKIP_VIRTAX_E2E}" = "1" ] || [ -z "${VX_BIN}" ]; then
    log "Skipping live Virtax CLI lifecycle suite (${mode}): vx CLI not installed or SKIP_VIRTAX_E2E=1"
    printf '{"mode":"%s","skipped":true,"reason":"vx CLI unavailable or skipped"}\n' "${mode}" > "${out_file}"
    return 0
  fi

  log "Running Virtax microVM lifecycle suite (${mode}, ${LIFECYCLE_RUNS} iterations)..."

  # Gotcha #3: `vx machine create` requires disk & network IDs (not names).
  local net_name="vxsb-net-${mode}-$$"
  local net_id=""
  net_id="$("${VX_BIN}" network create "${net_name}" --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("id") or d.get("network",{}).get("id",""))' || true)"
  if [ -z "${net_id}" ]; then
    net_id="$("${VX_BIN}" network list --json 2>/dev/null | python3 -c 'import json,sys; arr=json.load(sys.stdin); print(arr[0]["id"] if isinstance(arr,list) and arr else "")' || true)"
  fi

  local boot_ms_list=()
  local exec_ok=0
  local capture_ok=0
  local hibernate_ok=0
  local wake_ok=0
  local resize_ok=0

  for i in $(seq 1 "${LIFECYCLE_RUNS}"); do
    local vm_name="vxsb-${mode}-${i}-$$"
    local disk_name="vxsb-disk-${mode}-${i}-$$"
    local disk_id=""
    disk_id="$("${VX_BIN}" disk create "${disk_name}" --size 1G --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("id") or d.get("disk",{}).get("id",""))' || true)"

    local t0 t1 elapsed_ms
    t0="$(date +%s%3N)"
    local create_args=("machine" "create" "${vm_name}")
    if [ -n "${disk_id}" ]; then
      create_args+=("--disk" "vda=${disk_id}")
    fi
    if [ -n "${net_id}" ]; then
      create_args+=("--net" "eth0=${net_id}")
    fi

    if "${VX_BIN}" "${create_args[@]}" >/dev/null 2>&1; then
      t1="$(date +%s%3N)"
      elapsed_ms=$((t1 - t0))
      boot_ms_list+=("${elapsed_ms}")

      if "${VX_BIN}" machine exec "${vm_name}" -- uname -a >/dev/null 2>&1; then
        exec_ok=$((exec_ok + 1))
      fi
      if "${VX_BIN}" machine capture "${vm_name}" "snap-${mode}-${i}" >/dev/null 2>&1; then
        capture_ok=$((capture_ok + 1))
      fi
      if "${VX_BIN}" machine hibernate "${vm_name}" >/dev/null 2>&1; then
        hibernate_ok=$((hibernate_ok + 1))
      fi
      if "${VX_BIN}" machine wake "${vm_name}" >/dev/null 2>&1; then
        wake_ok=$((wake_ok + 1))
      fi
      if "${VX_BIN}" machine resize "${vm_name}" --memory 512M >/dev/null 2>&1; then
        resize_ok=$((resize_ok + 1))
      fi
      "${VX_BIN}" machine delete "${vm_name}" --force >/dev/null 2>&1 || true
    fi
    if [ -n "${disk_id}" ]; then
      "${VX_BIN}" disk delete "${disk_id}" --force >/dev/null 2>&1 || true
    fi
  done

  if [ -n "${net_id}" ]; then
    "${VX_BIN}" network delete "${net_id}" --force >/dev/null 2>&1 || true
  fi

  local boots_csv
  boots_csv="$(IFS=,; echo "${boot_ms_list[*]:-}")"
  python3 - "${mode}" "${LIFECYCLE_RUNS}" "${boots_csv}" "${exec_ok}" "${capture_ok}" "${hibernate_ok}" "${wake_ok}" "${resize_ok}" > "${out_file}" <<'PY'
import json, statistics, sys
mode, runs, boots_csv, ex, cap, hib, wake, rsz = sys.argv[1:]
boots = [int(x) for x in boots_csv.split(",") if x]
out = {
    "mode": mode,
    "skipped": False,
    "iterations": int(runs),
    "boot_ms_samples": boots,
    "boot_ms_median": statistics.median(boots) if boots else None,
    "ops_passed": {
        "exec": int(ex),
        "capture": int(cap),
        "hibernate": int(hib),
        "wake": int(wake),
        "resize": int(rsz),
    },
}
print(json.dumps(out, indent=2))
PY
}

log "=== Step 5: Virtax E2E lifecycle — UNHARDENED baseline ==="
run_virtax_lifecycle_suite "unhardened"

if [ "${SKIP_VIRTAX_E2E}" != "1" ] && [ -x "${VIRTAX_VMM_BIN}" ] && systemctl list-unit-files virtax-worker.service >/dev/null 2>&1; then
  log "=== Step 6: Install vxsandbox drop-in wrapper for virtax-worker.service ==="
  install -m 0755 "${VXS}" /usr/local/bin/vxsandbox
  WRAP_TMP="$(mktemp -d)"
  "${VXS}" wrap-virtax-worker \
    --vmm-bin "${VIRTAX_VMM_BIN}" \
    --vxsandbox-bin /usr/local/bin/vxsandbox \
    --profile lifecycle \
    --output-dir "${WRAP_TMP}"
  install -d /etc/virtax /etc/systemd/system/virtax-worker.service.d
  install -m 0644 "${WRAP_TMP}/virtax-vmm.toml" /etc/virtax/vxsandbox-vmm.toml
  install -m 0755 "${WRAP_TMP}/vxsandbox-virtax-vmm" /usr/local/bin/vxsandbox-virtax-vmm
  install -m 0644 "${WRAP_TMP}/override.conf" /etc/systemd/system/virtax-worker.service.d/vxsandbox.conf
  rm -rf "${WRAP_TMP}"

  systemctl daemon-reload
  systemctl restart virtax-worker.service
  sleep 2

  log "=== Step 7: Virtax E2E lifecycle — HARDENED under vxsandbox ==="
  run_virtax_lifecycle_suite "hardened"
else
  log "Skipping virtax-worker systemd drop-in switch (service or binary not present)"
  printf '{"mode":"hardened","skipped":true,"reason":"virtax-worker.service not present"}\n' \
    > "${RESULTS_DIR}/virtax-lifecycle-hardened.json"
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
overhead = load("jail-overhead.json")
lc_unh = load("virtax-lifecycle-unhardened.json")
lc_hrd = load("virtax-lifecycle-hardened.json")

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
    "jail_overhead_us": overhead,
    "virtax_lifecycle": {
        "unhardened": lc_unh,
        "hardened": lc_hrd,
    },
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
]
if overhead and overhead.get("hardened"):
    u = overhead["unhardened"]
    h = overhead["hardened"]
    lines += [
        "| Metric | Unhardened (us) | Hardened (us) | Overhead (us) |",
        "|---|---|---|---|",
        f"| Median | {u['median_us']} | {h['median_us']} | **+{overhead['overhead_median_us']}** |",
        f"| p95 | {u['p95_us']} | {h['p95_us']} | +{h['p95_us'] - u['p95_us']} |",
        f"| Max | {u['max_us']} | {h['max_us']} | +{h['max_us'] - u['max_us']} |",
    ]
else:
    lines.append("_Hardened overhead benchmark not available on this host._")

lines += [
    "",
    "## Virtax MicroVM Lifecycle (Unhardened vs Hardened)",
    "",
]
for label, obj in [("Unhardened", lc_unh), ("Hardened", lc_hrd)]:
    if not obj or obj.get("skipped"):
        lines.append(f"- **{label}**: skipped ({(obj or {}).get('reason', 'n/a')})")
    else:
        ops = obj["ops_passed"]
        lines.append(
            f"- **{label}**: median boot `{obj['boot_ms_median']} ms`, "
            f"exec `{ops['exec']}/{obj['iterations']}`, capture `{ops['capture']}/{obj['iterations']}`, "
            f"hibernate `{ops['hibernate']}/{obj['iterations']}`, wake `{ops['wake']}/{obj['iterations']}`, "
            f"resize `{ops['resize']}/{obj['iterations']}`"
        )

(res_dir / "gcp-run-summary.md").write_text("\n".join(lines) + "\n")
print((res_dir / "gcp-run-summary.md").read_text())
PY

log "Done! Summary written to ${RESULTS_DIR}/gcp-run-summary.json and ${RESULTS_DIR}/gcp-run-summary.md"
