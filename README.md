# vxsandbox

> Defense-in-depth VMM sandboxing for [Virtax](https://virtax.dev) microVMs — minimal `seccomp-bpf` allowlisting, Landlock LSM confinement, unprivileged namespaces, capability dropping, and an adversarial escape-probe harness.

Built for the **virtax (by boxd) Holiday Hackathon** (Dec 21, 2026 – Jan 2, 2027), targeting official Roadmap item **03 Safer → Hardening: "A sandbox around each machine's VMM"**.

## Status

Active development — **PR #1** in progress (Phase 2 kickoff: 2026-12-24).

## License

Apache-2.0 (standalone launcher, harness, and tooling). Upstream RFC patches reference `boxd-sh/virtax` Edge (`Apache-2.0`) and Core (`PolyForm-Noncommercial-1.0.0`) boundaries cleanly.
