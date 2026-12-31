use thiserror::Error;

#[derive(Debug, Error)]
pub enum ArpWitchError {
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("network interface error: {0}")]
    Interface(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("unsupported placeholder in --exec command: {0} (valid: {{IP}}, {{HW}}, {{DST_IP}}, {{DST_HW}}, {{OP}}, {{TRIGGER}}, {{TS}}, {{ts}}, {{IFACE}}, {{VENDOR}})")]
    InvalidExecTemplate(String),

    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, ArpWitchError>;
