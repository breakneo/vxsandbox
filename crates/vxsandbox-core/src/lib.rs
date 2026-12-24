//! `vxsandbox-core`: Defense-in-depth VMM sandbox engine for Virtax (`boxd-sh/virtax`).
//!
//! Provides:
//! - Typed TOML/JSON [`policy::SandboxPolicy`] with real `virtax-vmm` v0.1.19 presets
//! - Native classic BPF [`bpf`] compiler, static validator, and portable BPF VM simulator
//! - Linux `x86_64` & `aarch64` [`syscalls`] tables and profile allowlists
//! - [`landlock`] ABI v1–v6 graceful degradation ruleset planner & Linux enforcer
//! - [`sandbox`] five-layer containment orchestrator (rlimits/FD scrub, namespaces, caps, Landlock, seccomp)
//! - [`audit`] kernel seccomp audit-log parser & profile drift diffing
//! - [`preflight`] host kernel capability detector

pub mod audit;
pub mod bpf;
pub mod error;
pub mod landlock;
pub mod policy;
pub mod preflight;
pub mod sandbox;
pub mod syscalls;

pub use error::{Result, SandboxError};
pub use policy::{ProfileMode, SandboxPolicy};
