use thiserror::Error;

/// Errors produced by the IMAP proxy, upstream client, codec, OAuth2, and mail gate.
#[derive(Debug, Error)]
pub enum ImapError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("IMAP protocol error: {0}")]
    Protocol(String),

    #[error("IMAP server rejected command ({status}): {text}")]
    ServerRejected { status: String, text: String },

    #[error("authentication failed: {0}")]
    AuthFailed(String),

    #[error("OAuth2 error: {0}")]
    OAuth(String),

    #[error("TLS configuration or handshake error: {0}")]
    Tls(String),

    #[error("core storage/config error: {0}")]
    Core(#[from] macmailgate_core::CoreError),

    #[error("internal error: {0}")]
    Other(#[from] anyhow::Error),
}

pub type Result<T> = std::result::Result<T, ImapError>;
