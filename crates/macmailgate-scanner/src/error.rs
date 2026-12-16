use thiserror::Error;

/// Unified error type for `macmailgate-scanner`.
#[derive(Debug, Error)]
pub enum ScannerError {
    #[error("MIME parse error: {0}")]
    Parse(String),

    #[error("YARA engine error: {0}")]
    Yara(String),

    #[error("ClamAV engine error: {0}")]
    Clamd(String),

    #[error("threat intelligence error: {0}")]
    ThreatIntel(String),

    #[error("core error: {0}")]
    Core(#[from] macmailgate_core::CoreError),

    #[error("scan timed out after {0}s")]
    Timeout(u64),

    #[error("message exceeds max scan size ({size} bytes > {limit} bytes)")]
    Oversized { size: usize, limit: usize },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, ScannerError>;
