use crate::mime::ParsedEmail;
use macmailgate_core::{EngineHealth, EngineState, Finding, FindingCategory};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

/// Common macOS / Homebrew / Linux clamd Unix socket paths checked during auto-detection.
pub const DEFAULT_CLAMD_SOCKETS: &[&str] = &[
    "/opt/homebrew/var/run/clamav/clamd.sock",
    "/usr/local/var/run/clamav/clamd.sock",
    "/var/run/clamav/clamd.sock",
    "/tmp/clamd.socket",
];

const INSTREAM_CHUNK_SIZE: usize = 64 * 1024;
const MAX_CLAMD_RESPONSE_BYTES: usize = 4096;

/// Target endpoint for `clamd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamdEndpoint {
    Unix(PathBuf),
    Tcp(String),
}

impl ClamdEndpoint {
    /// Parses a configured override (`unix:///path`, `/path/to/sock`, `tcp://host:port`, `host:port`).
    pub fn from_override(raw: &str) -> Self {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("tcp://") {
            return Self::Tcp(rest.to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("unix://") {
            return Self::Unix(PathBuf::from(rest));
        }
        if !trimmed.starts_with('/') && !trimmed.starts_with('.') && trimmed.contains(':') {
            return Self::Tcp(trimmed.to_string());
        }
        Self::Unix(PathBuf::from(trimmed))
    }

    /// Human-readable description of the endpoint.
    pub fn display_str(&self) -> String {
        match self {
            Self::Unix(p) => p.display().to_string(),
            Self::Tcp(addr) => format!("tcp://{addr}"),
        }
    }
}

/// Outcome of scanning a single buffer via `clamd` `zINSTREAM`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamdScanOutcome {
    Clean,
    Infected(String),
    Unavailable(String),
}

/// Async ClamAV (`clamd`) client supporting `zPING` and `zINSTREAM` over Unix sockets and TCP.
#[derive(Debug, Clone)]
pub struct ClamdClient {
    enabled: bool,
    override_endpoint: Option<String>,
    io_timeout: Duration,
}

impl ClamdClient {
    pub fn new(enabled: bool, override_endpoint: Option<String>) -> Self {
        Self {
            enabled,
            override_endpoint,
            io_timeout: Duration::from_secs(10),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Resolves the configured override endpoint or auto-detects an existing default socket.
    pub fn resolve_endpoint(&self) -> Option<ClamdEndpoint> {
        if let Some(ref ov) = self.override_endpoint {
            let trimmed = ov.trim();
            if !trimmed.is_empty() {
                return Some(ClamdEndpoint::from_override(trimmed));
            }
        }
        for path in DEFAULT_CLAMD_SOCKETS {
            let pb = PathBuf::from(path);
            if pb.exists() {
                return Some(ClamdEndpoint::Unix(pb));
            }
        }
        None
    }

    /// Sends `zPING\0` to verify `clamd` responsiveness and returns `EngineHealth`.
    pub async fn health(&self) -> EngineHealth {
        if !self.enabled {
            return EngineHealth {
                name: "clamav".to_string(),
                state: EngineState::Disabled,
                detail: "ClamAV disabled in configuration".to_string(),
            };
        }

        let Some(endpoint) = self.resolve_endpoint() else {
            return EngineHealth {
                name: "clamav".to_string(),
                state: EngineState::Unavailable,
                detail: "No clamd socket detected (checked Homebrew/system paths)".to_string(),
            };
        };

        let res = tokio::time::timeout(self.io_timeout, async {
            match &endpoint {
                ClamdEndpoint::Unix(path) => {
                    let mut stream = UnixStream::connect(path).await?;
                    Ok::<EngineHealth, std::io::Error>(
                        self.ping_stream(&mut stream, &endpoint.display_str()).await,
                    )
                }
                ClamdEndpoint::Tcp(addr) => {
                    let mut stream = TcpStream::connect(addr).await?;
                    Ok(self.ping_stream(&mut stream, &endpoint.display_str()).await)
                }
            }
        })
        .await;

        match res {
            Ok(Ok(health)) => health,
            Ok(Err(err)) => EngineHealth {
                name: "clamav".to_string(),
                state: EngineState::Unavailable,
                detail: format!("clamd unavailable at {}: {err}", endpoint.display_str()),
            },
            Err(_) => EngineHealth {
                name: "clamav".to_string(),
                state: EngineState::Unavailable,
                detail: format!("clamd ping timed out at {}", endpoint.display_str()),
            },
        }
    }

    /// Runs `zPING\0` over an already-connected async stream.
    pub async fn ping_stream<S>(&self, stream: &mut S, endpoint_label: &str) -> EngineHealth
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match tokio::time::timeout(self.io_timeout, send_ping(stream)).await {
            Ok(Ok(pong)) if pong == "PONG" => EngineHealth {
                name: "clamav".to_string(),
                state: EngineState::Ready,
                detail: format!("clamd responsive at {endpoint_label}"),
            },
            Ok(Ok(other)) => EngineHealth {
                name: "clamav".to_string(),
                state: EngineState::Unavailable,
                detail: format!("unexpected clamd PING reply: {other}"),
            },
            Ok(Err(err)) => EngineHealth {
                name: "clamav".to_string(),
                state: EngineState::Unavailable,
                detail: format!("clamd unavailable at {endpoint_label}: {err}"),
            },
            Err(_) => EngineHealth {
                name: "clamav".to_string(),
                state: EngineState::Unavailable,
                detail: format!("clamd ping timed out at {endpoint_label}"),
            },
        }
    }

    /// Scans a single in-memory payload using `zINSTREAM\0`.
    pub async fn scan_bytes(&self, data: &[u8]) -> ClamdScanOutcome {
        if !self.enabled {
            return ClamdScanOutcome::Clean;
        }
        let Some(endpoint) = self.resolve_endpoint() else {
            return ClamdScanOutcome::Unavailable("no clamd socket detected".to_string());
        };

        let fut = async {
            match &endpoint {
                ClamdEndpoint::Unix(path) => {
                    let mut stream = UnixStream::connect(path).await?;
                    Ok::<ClamdScanOutcome, std::io::Error>(
                        self.scan_stream(&mut stream, data).await,
                    )
                }
                ClamdEndpoint::Tcp(addr) => {
                    let mut stream = TcpStream::connect(addr).await?;
                    Ok(self.scan_stream(&mut stream, data).await)
                }
            }
        };

        match tokio::time::timeout(self.io_timeout, fut).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(err)) => {
                ClamdScanOutcome::Unavailable(format!("clamd connection failed: {err}"))
            }
            Err(_) => ClamdScanOutcome::Unavailable("clamd zINSTREAM timed out".to_string()),
        }
    }

    /// Runs `zINSTREAM\0` over an already-connected async stream.
    pub async fn scan_stream<S>(&self, stream: &mut S, data: &[u8]) -> ClamdScanOutcome
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if !self.enabled {
            return ClamdScanOutcome::Clean;
        }
        match tokio::time::timeout(self.io_timeout, send_instream(stream, data)).await {
            Ok(Ok(reply)) => parse_instream_reply(&reply),
            Ok(Err(err)) => {
                ClamdScanOutcome::Unavailable(format!("clamd stream I/O failed: {err}"))
            }
            Err(_) => ClamdScanOutcome::Unavailable("clamd zINSTREAM timed out".to_string()),
        }
    }

    /// Scans the full raw RFC 5322 message plus extracted attachments and archive buffers.
    /// Returns `(findings, Some(unavailable_reason))` if `clamd` could not be reached.
    pub async fn scan_email(
        &self,
        raw_rfc822: &[u8],
        parsed: &ParsedEmail,
    ) -> (Vec<Finding>, Option<String>) {
        if !self.enabled {
            return (Vec::new(), None);
        }

        let mut findings = Vec::new();

        match self.scan_bytes(raw_rfc822).await {
            ClamdScanOutcome::Clean => {}
            ClamdScanOutcome::Infected(sig) => {
                findings.push(Finding {
                    engine: "clamav".to_string(),
                    rule_id: sig.clone(),
                    category: FindingCategory::ClamAv,
                    score: 10.0,
                    description: format!("ClamAV detected signature '{sig}' in message"),
                    attachment_name: None,
                });
            }
            ClamdScanOutcome::Unavailable(reason) => return (findings, Some(reason)),
        }

        for att in &parsed.attachments {
            match self.scan_bytes(&att.data).await {
                ClamdScanOutcome::Clean => {}
                ClamdScanOutcome::Infected(sig) => {
                    findings.push(Finding {
                        engine: "clamav".to_string(),
                        rule_id: sig.clone(),
                        category: FindingCategory::ClamAv,
                        score: 10.0,
                        description: format!(
                            "ClamAV detected signature '{sig}' in attachment '{}'",
                            att.filename
                        ),
                        attachment_name: Some(att.filename.clone()),
                    });
                }
                ClamdScanOutcome::Unavailable(reason) => return (findings, Some(reason)),
            }
        }

        for entry in &parsed.archive_buffers {
            match self.scan_bytes(&entry.data).await {
                ClamdScanOutcome::Clean => {}
                ClamdScanOutcome::Infected(sig) => {
                    findings.push(Finding {
                        engine: "clamav".to_string(),
                        rule_id: sig.clone(),
                        category: FindingCategory::ClamAv,
                        score: 10.0,
                        description: format!(
                            "ClamAV detected signature '{sig}' in archive entry '{}'",
                            entry.path
                        ),
                        attachment_name: Some(entry.path.clone()),
                    });
                }
                ClamdScanOutcome::Unavailable(reason) => return (findings, Some(reason)),
            }
        }

        (findings, None)
    }
}

async fn send_ping<S>(stream: &mut S) -> std::io::Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(b"zPING\0").await?;
    stream.flush().await?;
    read_zreply(stream).await
}

async fn send_instream<S>(stream: &mut S, data: &[u8]) -> std::io::Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(b"zINSTREAM\0").await?;
    for chunk in data.chunks(INSTREAM_CHUNK_SIZE) {
        let len_be = (chunk.len() as u32).to_be_bytes();
        stream.write_all(&len_be).await?;
        stream.write_all(chunk).await?;
    }
    stream.write_all(&0u32.to_be_bytes()).await?;
    stream.flush().await?;
    read_zreply(stream).await
}

async fn read_zreply<S>(stream: &mut S) -> std::io::Result<String>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    while buf.len() < MAX_CLAMD_RESPONSE_BYTES {
        let n = stream.read(&mut byte).await?;
        if n == 0 || byte[0] == 0 {
            break;
        }
        buf.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&buf).trim().to_string())
}

fn parse_instream_reply(reply: &str) -> ClamdScanOutcome {
    let trimmed = reply.trim().trim_end_matches('\0');
    if trimmed.is_empty() {
        return ClamdScanOutcome::Unavailable("empty reply from clamd".to_string());
    }
    let body = trimmed.strip_prefix("stream:").unwrap_or(trimmed).trim();
    if body == "OK" {
        return ClamdScanOutcome::Clean;
    }
    if let Some(sig) = body.strip_suffix("FOUND") {
        let sig_name = sig.trim().to_string();
        return ClamdScanOutcome::Infected(if sig_name.is_empty() {
            "ClamAV.Signature".to_string()
        } else {
            sig_name
        });
    }
    if let Some(err) = body.strip_suffix("ERROR") {
        return ClamdScanOutcome::Unavailable(format!("clamd error: {}", err.trim()));
    }
    ClamdScanOutcome::Unavailable(format!("unexpected clamd response: {trimmed}"))
}
