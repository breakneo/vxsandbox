//! Typed errors for `vxsandbox-core`.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, SandboxError>;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("policy validation failed: {0}")]
    InvalidPolicy(String),

    #[error("unknown syscall `{name}` for architecture `{arch}`")]
    UnknownSyscall { name: String, arch: String },

    #[error("BPF compilation error: {0}")]
    BpfCompile(String),

    #[error("BPF validation failed: {0}")]
    BpfValidation(String),

    #[error("Landlock error: {0}")]
    Landlock(String),

    #[error("namespace setup failed ({namespace}): {source}")]
    Namespace {
        namespace: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("capability drop failed ({step}): {source}")]
    Capability {
        step: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("resource limit failed ({resource}): {source}")]
    ResourceLimit {
        resource: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("seccomp installation failed: {0}")]
    Seccomp(#[source] std::io::Error),

    #[error("sandbox enforcement requires Linux; current OS is `{0}`")]
    UnsupportedPlatform(&'static str),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TOML parse error: {0}")]
    TomlParse(#[from] toml::de::Error),

    #[error("TOML serialize error: {0}")]
    TomlSerialize(#[from] toml::ser::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
