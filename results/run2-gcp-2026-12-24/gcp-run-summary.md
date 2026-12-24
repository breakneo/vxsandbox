# vxsandbox GCP Verification Summary

- **Kernel**: `7.0.0-1022-gcp` (`x86_64`)
- **Landlock ABI**: `v8`
- **virtax_host ABI**: `2`
- **rp_filter**: `2` (Gotcha #1 applied)
- **Nested N2 note**: Nested GCP N2 hosts may emit a non-blocking kvm_intel ipi_virt/apicv warning; expected.

## Escape-Probe Matrix Summary

| Profile | Unhardened Blocked | Hardened (`vxsandbox`) Blocked |
|---|---|---|
| `strict` | 0/10 | **10/10** |
| `lifecycle` | 0/10 | **9/10** |

## Jail Spawn Overhead (Microseconds)

| Profile | Unhardened Median (us) | Hardened Median (us) | Overhead (us) | Hardened p95 (us) | Hardened Max (us) |
|---|---|---|---|---|---|
| `strict` | 543 | 2120 | **+1577** | 2286 | 2335 |
| `lifecycle` | 506 | 2164 | **+1658** | 2300 | 2319 |

## Virtax MicroVM Lifecycle (Unhardened vs Audit vs Lifecycle)

- **Unhardened**: median boot `1552.0 ms`, `/proc/<vmm_pid>/status` verified `2/2`, wrapper invocations `0`, exec `2/2`, capture `2/2`, resize `2/2`, hibernate `2/2`, wake `2/2`
- **Audit (`SECCOMP_RET_LOG`)**: median boot `1551.5 ms`, `/proc/<vmm_pid>/status` verified `2/2`, wrapper invocations `6`, exec `2/2`, capture `2/2`, resize `2/2`, hibernate `2/2`, wake `2/2`
- **Lifecycle (Enforced)**: median boot `1562.5 ms`, `/proc/<vmm_pid>/status` verified `2/2`, wrapper invocations `6`, exec `2/2`, capture `2/2`, resize `2/2`, hibernate `2/2`, wake `2/2`

## Audit Syscall Drift (`vxsandbox diff-audit`)

- **Events parsed**: `0`
- **Missing low/medium risk**: `0`
- **Missing high/critical risk**: `0`
