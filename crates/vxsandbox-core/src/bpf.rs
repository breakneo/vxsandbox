//! Native classic BPF (`sock_filter`) compiler, static validator, and portable VM evaluator.
//!
//! Compiles [`SandboxPolicy`] directly into Linux `seccomp-bpf` bytecode with zero external C
//! dependencies (`libseccomp` not required), and validates + simulates every instruction portably
//! on both macOS and Linux.

use serde::{Deserialize, Serialize};

use crate::error::{Result, SandboxError};
use crate::policy::{ProfileMode, SandboxPolicy, SeccompDefaultAction};
use crate::syscalls::{syscall_name, syscall_number, TargetArch};

// Classic BPF instruction classes & opcodes (Linux UAPI <linux/filter.h>)
pub const BPF_LD: u16 = 0x00;
pub const BPF_ALU: u16 = 0x04;
pub const BPF_JMP: u16 = 0x05;
pub const BPF_RET: u16 = 0x06;

pub const BPF_W: u16 = 0x00;
pub const BPF_ABS: u16 = 0x20;
pub const BPF_AND: u16 = 0x50;
pub const BPF_JA: u16 = 0x00;
pub const BPF_JEQ: u16 = 0x10;
pub const BPF_K: u16 = 0x00;

// Seccomp return values (Linux UAPI <linux/seccomp.h>)
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | 1; // EPERM = 1
pub const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

// struct seccomp_data field offsets (little-endian 64-bit Linux: x86_64 & aarch64)
pub const OFFSET_NR: u32 = 0;
pub const OFFSET_ARCH: u32 = 4;
pub const OFFSET_ARG0_LO: u32 = 16;
pub const OFFSET_ARG0_HI: u32 = 20;
pub const OFFSET_ARG1_LO: u32 = 24;
pub const OFFSET_ARG1_HI: u32 = 28;

/// Maximum classic BPF program length accepted by Linux kernel (`BPF_MAXINSNS`).
pub const BPF_MAXINSNS: usize = 4096;

/// Linux `AF_UNIX` & `AF_INET` and `SOCK_DGRAM` constants.
pub const AF_UNIX: u32 = 1;
pub const AF_INET: u32 = 2;
pub const SOCK_DGRAM: u32 = 2;
/// Mask extracting base socket type (strips `SOCK_NONBLOCK` / `SOCK_CLOEXEC`).
pub const SOCK_TYPE_MASK: u32 = 0x0000_000F;

/// Safe `prctl()` options allowed inside a sandboxed `virtax-vmm`.
pub const SAFE_PRCTL_OPTIONS: &[u32] = &[
    3,           // PR_GET_DUMPABLE
    4,           // PR_SET_DUMPABLE
    15,          // PR_SET_NAME
    16,          // PR_GET_NAME
    23,          // PR_CAPBSET_READ
    29,          // PR_SET_TIMERSLACK
    30,          // PR_GET_TIMERSLACK
    38,          // PR_SET_NO_NEW_PRIVS
    39,          // PR_GET_NO_NEW_PRIVS
    41,          // PR_SET_THP_DISABLE
    42,          // PR_GET_THP_DISABLE
    0x5356_4d41, // PR_SET_VMA (glibc/jemalloc/malloc anonymous VMA naming)
];

/// Binary-compatible representation of Linux `struct sock_filter`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    #[must_use]
    pub const fn stmt(code: u16, k: u32) -> Self {
        Self {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    #[must_use]
    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }
}

/// Portable representation of `struct seccomp_data` for BPF simulation/unit tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompData {
    pub nr: u32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

impl SeccompData {
    #[must_use]
    pub const fn new(arch: TargetArch, nr: u32, args: [u64; 6]) -> Self {
        Self {
            nr,
            arch: arch.audit_arch(),
            instruction_pointer: 0,
            args,
        }
    }

    #[must_use]
    fn load_word(&self, offset: u32) -> Option<u32> {
        match offset {
            0 => Some(self.nr),
            4 => Some(self.arch),
            8 => Some(self.instruction_pointer as u32),
            12 => Some((self.instruction_pointer >> 32) as u32),
            16..=60 if offset % 4 == 0 => {
                let idx = ((offset - 16) / 8) as usize;
                let high = ((offset - 16) / 4) % 2 == 1;
                let val = *self.args.get(idx)?;
                Some(if high { (val >> 32) as u32 } else { val as u32 })
            }
            _ => None,
        }
    }
}

/// Compiled, validated `seccomp-bpf` program.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BpfProgram {
    pub arch: TargetArch,
    pub profile: ProfileMode,
    pub default_action: u32,
    pub allowed_syscall_count: usize,
    pub instructions: Vec<SockFilter>,
}

impl BpfProgram {
    /// Compiles and statically validates a `seccomp-bpf` filter from `policy` for `arch`.
    pub fn compile(policy: &SandboxPolicy, arch: TargetArch) -> Result<Self> {
        policy.validate(arch)?;

        let default_action = match (policy.profile, policy.seccomp.default_action) {
            (ProfileMode::Audit, _) | (_, SeccompDefaultAction::Log) => SECCOMP_RET_LOG,
            (_, SeccompDefaultAction::ErrnoEperm) => SECCOMP_RET_ERRNO_EPERM,
            (_, SeccompDefaultAction::KillProcess) => SECCOMP_RET_KILL_PROCESS,
        };

        let resolved = policy.resolved_syscalls(arch)?;
        let mut numbers: Vec<u32> = Vec::with_capacity(resolved.len());
        for name in &resolved {
            let nr = syscall_number(arch, name).ok_or_else(|| SandboxError::UnknownSyscall {
                name: name.clone(),
                arch: arch.to_string(),
            })?;
            numbers.push(nr);
        }
        numbers.sort_unstable();
        numbers.dedup();

        let mut insns: Vec<SockFilter> = Vec::with_capacity(numbers.len() + 48);

        // 1. Validate architecture: kill process immediately on ABI mismatch (e.g. x32 / compat int80).
        insns.push(SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH));
        insns.push(SockFilter::jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            arch.audit_arch(),
            1,
            0,
        ));
        insns.push(SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

        // 2. Load syscall number into accumulator A.
        insns.push(SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

        // 3. Argument-filtered `socket(domain, type, protocol)`.
        if let Some(socket_nr) = syscall_number(arch, "socket") {
            let mut sub: Vec<SockFilter> = vec![
                // Load arg0 (domain) high word == 0 check, then low word
                SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_HI),
                SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
                SockFilter::stmt(BPF_RET | BPF_K, default_action),
                SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO),
            ];

            if policy.seccomp.allow_unix_sockets {
                sub.push(SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 0, 1));
                sub.push(SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
            }
            if policy.seccomp.allow_inet_dgram_for_tap {
                // Allow AF_INET ONLY when (type & 0xF) == SOCK_DGRAM (used by virtax tap.rs::up SIOCGIFFLAGS)
                sub.push(SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 0, 4));
                sub.push(SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG1_LO));
                sub.push(SockFilter::stmt(BPF_ALU | BPF_AND | BPF_K, SOCK_TYPE_MASK));
                sub.push(SockFilter::jump(
                    BPF_JMP | BPF_JEQ | BPF_K,
                    SOCK_DGRAM,
                    0,
                    1,
                ));
                sub.push(SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
            }
            sub.push(SockFilter::stmt(BPF_RET | BPF_K, default_action));

            let skip = u8::try_from(sub.len())
                .map_err(|_| SandboxError::BpfCompile("socket filter block too large".into()))?;
            insns.push(SockFilter::jump(
                BPF_JMP | BPF_JEQ | BPF_K,
                socket_nr,
                0,
                skip,
            ));
            insns.extend(sub);
        }

        // 4. Argument-filtered `prctl(option, ...)` — allow only safe process/thread options.
        if let Some(prctl_nr) = syscall_number(arch, "prctl") {
            let mut sub: Vec<SockFilter> = vec![
                SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_HI),
                SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
                SockFilter::stmt(BPF_RET | BPF_K, default_action),
                SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO),
            ];
            for (idx, &opt) in SAFE_PRCTL_OPTIONS.iter().enumerate() {
                let remaining = SAFE_PRCTL_OPTIONS.len() - 1 - idx;
                // Jump over remaining JEQ checks + final default RET to reach RET_ALLOW
                let jt = u8::try_from(remaining + 1)
                    .map_err(|_| SandboxError::BpfCompile("prctl table overflow".into()))?;
                sub.push(SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, opt, jt, 0));
            }
            sub.push(SockFilter::stmt(BPF_RET | BPF_K, default_action));
            sub.push(SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

            let skip = u8::try_from(sub.len())
                .map_err(|_| SandboxError::BpfCompile("prctl filter block too large".into()))?;
            insns.push(SockFilter::jump(
                BPF_JMP | BPF_JEQ | BPF_K,
                prctl_nr,
                0,
                skip,
            ));
            insns.extend(sub);
        }

        // 5. Chunked unconditional syscall allowlist (chunks of <= 200 keep u8 jump offsets safe).
        for chunk in numbers.chunks(200) {
            for (idx, &nr) in chunk.iter().enumerate() {
                // Jump over remaining JEQs in this chunk + the JA(1) instruction to land on RET_ALLOW
                let jt = u8::try_from(chunk.len() - idx)
                    .map_err(|_| SandboxError::BpfCompile("chunk jump offset overflow".into()))?;
                insns.push(SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, nr, jt, 0));
            }
            insns.push(SockFilter::stmt(BPF_JMP | BPF_JA, 1));
            insns.push(SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        }

        // 6. Default action for all non-allowlisted syscalls.
        insns.push(SockFilter::stmt(BPF_RET | BPF_K, default_action));

        let prog = Self {
            arch,
            profile: policy.profile,
            default_action,
            allowed_syscall_count: numbers.len(),
            instructions: insns,
        };
        prog.validate()?;
        Ok(prog)
    }

    /// Statically validates instruction count, jump bounds, and termination.
    pub fn validate(&self) -> Result<()> {
        if self.instructions.is_empty() {
            return Err(SandboxError::BpfValidation("empty BPF program".into()));
        }
        if self.instructions.len() > BPF_MAXINSNS {
            return Err(SandboxError::BpfValidation(format!(
                "program length {} exceeds BPF_MAXINSNS ({BPF_MAXINSNS})",
                self.instructions.len()
            )));
        }
        let len = self.instructions.len();
        for (pc, insn) in self.instructions.iter().enumerate() {
            let class = insn.code & 0x07;
            match class {
                BPF_JMP => {
                    let op = insn.code & 0xf0;
                    if op == BPF_JA {
                        let target = pc + 1 + insn.k as usize;
                        if target >= len {
                            return Err(SandboxError::BpfValidation(format!(
                                "pc={pc}: JA target {target} out of bounds (len={len})"
                            )));
                        }
                    } else {
                        let t_target = pc + 1 + usize::from(insn.jt);
                        let f_target = pc + 1 + usize::from(insn.jf);
                        if t_target >= len || f_target >= len {
                            return Err(SandboxError::BpfValidation(format!(
                                "pc={pc}: conditional jump target ({t_target}, {f_target}) out of bounds (len={len})"
                            )));
                        }
                    }
                }
                BPF_RET | BPF_LD | BPF_ALU => {}
                other => {
                    return Err(SandboxError::BpfValidation(format!(
                        "pc={pc}: unsupported BPF class 0x{other:x}"
                    )));
                }
            }
        }
        let last = self.instructions[len - 1];
        if (last.code & 0x07) != BPF_RET {
            return Err(SandboxError::BpfValidation(
                "last instruction must be BPF_RET".into(),
            ));
        }
        Ok(())
    }

    /// Evaluates this BPF program against synthetic [`SeccompData`] in pure Rust.
    pub fn evaluate(&self, data: &SeccompData) -> Result<u32> {
        let mut pc: usize = 0;
        let mut acc: u32 = 0;
        let mut steps: usize = 0;

        while pc < self.instructions.len() {
            steps += 1;
            if steps > self.instructions.len() + 1 {
                return Err(SandboxError::BpfValidation("infinite loop detected".into()));
            }
            let insn = self.instructions[pc];
            let class = insn.code & 0x07;
            match class {
                BPF_LD => {
                    acc = data.load_word(insn.k).ok_or_else(|| {
                        SandboxError::BpfValidation(format!(
                            "pc={pc}: out-of-bounds seccomp_data offset {}",
                            insn.k
                        ))
                    })?;
                    pc += 1;
                }
                BPF_ALU => {
                    if insn.code == (BPF_ALU | BPF_AND | BPF_K) {
                        acc &= insn.k;
                        pc += 1;
                    } else {
                        return Err(SandboxError::BpfValidation(format!(
                            "pc={pc}: unsupported ALU opcode 0x{:x}",
                            insn.code
                        )));
                    }
                }
                BPF_JMP => {
                    let op = insn.code & 0xf0;
                    if op == BPF_JA {
                        pc += 1 + insn.k as usize;
                    } else if op == BPF_JEQ {
                        let offset = if acc == insn.k { insn.jt } else { insn.jf };
                        pc += 1 + usize::from(offset);
                    } else {
                        return Err(SandboxError::BpfValidation(format!(
                            "pc={pc}: unsupported JMP opcode 0x{:x}",
                            insn.code
                        )));
                    }
                }
                BPF_RET => return Ok(insn.k),
                _ => {
                    return Err(SandboxError::BpfValidation(format!(
                        "pc={pc}: unsupported instruction 0x{:x}",
                        insn.code
                    )));
                }
            }
        }
        Err(SandboxError::BpfValidation(
            "program fell off the end without BPF_RET".into(),
        ))
    }

    /// Produces a compact human-readable summary of the compiled filter.
    #[must_use]
    pub fn summary(&self) -> String {
        let action_label = match self.default_action {
            SECCOMP_RET_LOG => "SECCOMP_RET_LOG",
            SECCOMP_RET_KILL_PROCESS => "SECCOMP_RET_KILL_PROCESS",
            SECCOMP_RET_ERRNO_EPERM => "SECCOMP_RET_ERRNO(EPERM)",
            _ => "CUSTOM",
        };
        format!(
            "arch={} profile={} instructions={} allowed_syscalls={} default={}",
            self.arch,
            self.profile,
            self.instructions.len(),
            self.allowed_syscall_count,
            action_label
        )
    }

    /// Returns a readable disassembly listing for debugging/auditing.
    #[must_use]
    pub fn disassemble(&self) -> Vec<String> {
        self.instructions
            .iter()
            .enumerate()
            .map(|(pc, i)| match i.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => format!("{pc:04}: ld [{}]", i.k),
                c if c == (BPF_ALU | BPF_AND | BPF_K) => format!("{pc:04}: and #0x{:x}", i.k),
                c if c == (BPF_JMP | BPF_JA) => {
                    format!("{pc:04}: ja {:04}", pc + 1 + i.k as usize)
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    let hint = syscall_name(self.arch, i.k)
                        .map(|n| format!(" ({n})"))
                        .unwrap_or_default();
                    format!(
                        "{pc:04}: jeq #0x{:x}{hint} jt={:04} jf={:04}",
                        i.k,
                        pc + 1 + usize::from(i.jt),
                        pc + 1 + usize::from(i.jf)
                    )
                }
                c if c == (BPF_RET | BPF_K) => format!("{pc:04}: ret #0x{:08x}", i.k),
                other => format!("{pc:04}: raw 0x{other:04x} k=0x{:x}", i.k),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscalls::FORBIDDEN_ESCAPE_SYSCALLS;

    #[test]
    fn strict_and_lifecycle_bpf_allow_virtax_and_block_escape_syscalls() {
        for arch in [TargetArch::X86_64, TargetArch::Aarch64] {
            let mut strict = SandboxPolicy::virtax_preset(ProfileMode::Strict);
            strict.seccomp.allow_initial_exec = false; // post-exec strict mode
            let prog = BpfProgram::compile(&strict, arch).expect("compile strict");

            // Allowed KVM/virtio/tokio syscalls
            for name in [
                "read",
                "write",
                "ioctl",
                "mmap",
                "epoll_ctl",
                "eventfd2",
                "futex",
            ] {
                let nr = syscall_number(arch, name).unwrap();
                let res = prog.evaluate(&SeccompData::new(arch, nr, [0; 6])).unwrap();
                assert_eq!(res, SECCOMP_RET_ALLOW, "{name} must be allowed on {arch}");
            }

            // Forbidden escape syscalls + execve in post-exec strict mode
            for name in FORBIDDEN_ESCAPE_SYSCALLS
                .iter()
                .chain(["execve", "execveat"].iter())
            {
                let nr = syscall_number(arch, name).unwrap();
                let res = prog.evaluate(&SeccompData::new(arch, nr, [0; 6])).unwrap();
                assert_eq!(
                    res, SECCOMP_RET_ERRNO_EPERM,
                    "{name} must be blocked on {arch}"
                );
            }

            // Wrong architecture must be killed immediately
            let wrong_arch = if arch == TargetArch::X86_64 {
                TargetArch::Aarch64
            } else {
                TargetArch::X86_64
            };
            let res = prog
                .evaluate(&SeccompData::new(wrong_arch, 0, [0; 6]))
                .unwrap();
            assert_eq!(res, SECCOMP_RET_KILL_PROCESS);
        }
    }

    #[test]
    fn socket_arg_filtering_allows_unix_blocks_tcp_and_gates_udp_by_profile() {
        let arch = TargetArch::X86_64;
        let sock_nr = syscall_number(arch, "socket").unwrap();

        // Strict: AF_UNIX allowed; AF_INET TCP & UDP blocked; AF_INET6/AF_NETLINK blocked
        let strict = SandboxPolicy::virtax_preset(ProfileMode::Strict);
        let strict_prog = BpfProgram::compile(&strict, arch).unwrap();
        assert_eq!(
            strict_prog
                .evaluate(&SeccompData::new(
                    arch,
                    sock_nr,
                    [u64::from(AF_UNIX), 1, 0, 0, 0, 0]
                ))
                .unwrap(),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            strict_prog
                .evaluate(&SeccompData::new(
                    arch,
                    sock_nr,
                    [u64::from(AF_INET), 1, 0, 0, 0, 0]
                ))
                .unwrap(),
            SECCOMP_RET_ERRNO_EPERM
        );
        assert_eq!(
            strict_prog
                .evaluate(&SeccompData::new(
                    arch,
                    sock_nr,
                    [u64::from(AF_INET), 2, 0, 0, 0, 0]
                ))
                .unwrap(),
            SECCOMP_RET_ERRNO_EPERM
        );
        assert_eq!(
            strict_prog
                .evaluate(&SeccompData::new(arch, sock_nr, [10, 1, 0, 0, 0, 0])) // AF_INET6
                .unwrap(),
            SECCOMP_RET_ERRNO_EPERM
        );

        // Lifecycle: AF_INET SOCK_DGRAM (+ SOCK_CLOEXEC) allowed for tap.rs SIOCGIFFLAGS,
        // while AF_INET SOCK_STREAM (TCP) remains strictly blocked!
        let lifecycle = SandboxPolicy::virtax_preset(ProfileMode::Lifecycle);
        let life_prog = BpfProgram::compile(&lifecycle, arch).unwrap();
        assert_eq!(
            life_prog
                .evaluate(&SeccompData::new(
                    arch,
                    sock_nr,
                    [
                        u64::from(AF_INET),
                        u64::from(SOCK_DGRAM) | 0x80000,
                        0,
                        0,
                        0,
                        0
                    ]
                ))
                .unwrap(),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            life_prog
                .evaluate(&SeccompData::new(
                    arch,
                    sock_nr,
                    [u64::from(AF_INET), 1, 0, 0, 0, 0]
                ))
                .unwrap(),
            SECCOMP_RET_ERRNO_EPERM
        );
    }

    #[test]
    fn audit_mode_emits_seccomp_ret_log_for_unknown_syscalls() {
        let arch = TargetArch::X86_64;
        let audit = SandboxPolicy::virtax_preset(ProfileMode::Audit);
        let prog = BpfProgram::compile(&audit, arch).unwrap();
        let ptrace_nr = syscall_number(arch, "ptrace").unwrap();
        assert_eq!(
            prog.evaluate(&SeccompData::new(arch, ptrace_nr, [0; 6]))
                .unwrap(),
            SECCOMP_RET_LOG
        );
    }

    #[test]
    fn allow_initial_exec_gates_execve_and_execveat_for_0750_fallback() {
        for arch in [TargetArch::X86_64, TargetArch::Aarch64] {
            let mut launcher = SandboxPolicy::virtax_preset(ProfileMode::Strict);
            launcher.seccomp.allow_initial_exec = true;
            let launcher_prog = BpfProgram::compile(&launcher, arch).unwrap();

            let mut post_exec = launcher.clone();
            post_exec.seccomp.allow_initial_exec = false;
            let post_prog = BpfProgram::compile(&post_exec, arch).unwrap();

            for name in ["execve", "execveat"] {
                let nr = syscall_number(arch, name).unwrap();
                assert_eq!(
                    launcher_prog
                        .evaluate(&SeccompData::new(arch, nr, [0; 6]))
                        .unwrap(),
                    SECCOMP_RET_ALLOW,
                    "{name} must be allowed when allow_initial_exec=true ({arch})"
                );
                assert_eq!(
                    post_prog
                        .evaluate(&SeccompData::new(arch, nr, [0; 6]))
                        .unwrap(),
                    SECCOMP_RET_ERRNO_EPERM,
                    "{name} must be blocked when allow_initial_exec=false ({arch})"
                );
            }
        }
    }
}
