use crate::protocol::{IpcEnvelope, IpcEvent, IpcReply, IpcRequest, IpcResponse};
use anyhow::{Context, Result};
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, watch};
use tracing::{debug, warn};

/// Heap-allocated future alias used by [`DaemonBackend`] so `macmailgate-ipc` stays free of proc-macro dependencies.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Backend handler trait implemented by `macmailgated` to serve IPC requests.
pub trait DaemonBackend: Send + Sync {
    fn handle_request<'a>(&'a self, request: IpcRequest) -> BoxFuture<'a, Result<IpcResponse>>;
}

/// Authenticated `0600` Unix domain socket IPC server for `macmailgated`.
pub struct IpcServer {
    socket_path: PathBuf,
    backend: Arc<dyn DaemonBackend>,
    event_tx: broadcast::Sender<IpcEvent>,
}

impl IpcServer {
    /// Creates a new IPC server bound to `socket_path`.
    pub fn new(socket_path: impl Into<PathBuf>, backend: Arc<dyn DaemonBackend>) -> Self {
        let (event_tx, _) = broadcast::channel(256);
        Self {
            socket_path: socket_path.into(),
            backend,
            event_tx,
        }
    }

    /// Creates a new IPC server reusing an existing event broadcast channel.
    pub fn with_event_channel(
        socket_path: impl Into<PathBuf>,
        backend: Arc<dyn DaemonBackend>,
        event_tx: broadcast::Sender<IpcEvent>,
    ) -> Self {
        Self {
            socket_path: socket_path.into(),
            backend,
            event_tx,
        }
    }

    /// Returns a clone of the broadcast sender for emitting [`IpcEvent`] notifications.
    pub fn event_sender(&self) -> broadcast::Sender<IpcEvent> {
        self.event_tx.clone()
    }

    /// Broadcasts an event to all active `SubscribeEvents` clients.
    pub fn emit(&self, event: IpcEvent) {
        let _ = self.event_tx.send(event);
    }

    /// Returns the configured Unix domain socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Binds the `0600` Unix domain socket, removing any stale socket file first.
    pub fn bind(&self) -> Result<UnixListener> {
        if let Some(parent) = self.socket_path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create socket parent dir {}", parent.display())
            })?;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }

        if self.socket_path.exists() {
            std::fs::remove_file(&self.socket_path).with_context(|| {
                format!(
                    "failed to remove stale socket {}",
                    self.socket_path.display()
                )
            })?;
        }

        let listener = UnixListener::bind(&self.socket_path)
            .with_context(|| format!("failed to bind socket {}", self.socket_path.display()))?;
        std::fs::set_permissions(&self.socket_path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| {
                format!(
                    "failed to set 0600 permissions on {}",
                    self.socket_path.display()
                )
            })?;
        Ok(listener)
    }

    /// Runs the accept loop until `shutdown_rx` becomes `true` (or sender drops).
    pub async fn serve(
        self: Arc<Self>,
        listener: UnixListener,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let server = Arc::clone(&self);
                            tokio::spawn(async move {
                                if let Err(err) = server.handle_connection(stream).await {
                                    debug!(error = %err, "IPC client connection closed with error");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "IPC accept error");
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn handle_connection(&self, stream: UnixStream) -> Result<()> {
        verify_peer_same_uid(&stream)?;
        self.handle_stream(stream).await
    }

    /// Handles newline-delimited JSON IPC framing over any authenticated async stream.
    pub async fn handle_stream<S>(&self, stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (reader, mut writer) = tokio::io::split(stream);
        let mut lines = BufReader::new(reader).lines();

        while let Some(line) = lines.next_line().await? {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let envelope: IpcEnvelope = match serde_json::from_str(trimmed) {
                Ok(env) => env,
                Err(err) => {
                    let reply = IpcReply {
                        id: String::new(),
                        ok: false,
                        response: None,
                        error: Some(format!("invalid IPC JSON envelope: {err}")),
                    };
                    write_json_line(&mut writer, &reply).await?;
                    continue;
                }
            };

            if matches!(envelope.request, IpcRequest::SubscribeEvents) {
                let ack = IpcReply {
                    id: envelope.id,
                    ok: true,
                    response: Some(IpcResponse::Subscribed),
                    error: None,
                };
                write_json_line(&mut writer, &ack).await?;

                let mut rx = self.event_tx.subscribe();
                let mut reader_lines = lines;
                loop {
                    tokio::select! {
                        recv = rx.recv() => {
                            match recv {
                                Ok(event) => {
                                    write_json_line(&mut writer, &event).await?;
                                }
                                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                    warn!(skipped, "IPC event subscriber lagged");
                                }
                                Err(broadcast::error::RecvError::Closed) => break,
                            }
                        }
                        client_line = reader_lines.next_line() => {
                            match client_line {
                                Ok(None) | Err(_) => break,
                                Ok(Some(_)) => {}
                            }
                        }
                    }
                }
                return Ok(());
            }

            let reply = match self.backend.handle_request(envelope.request).await {
                Ok(response) => IpcReply {
                    id: envelope.id,
                    ok: true,
                    response: Some(response),
                    error: None,
                },
                Err(err) => IpcReply {
                    id: envelope.id,
                    ok: false,
                    response: None,
                    error: Some(err.to_string()),
                },
            };
            write_json_line(&mut writer, &reply).await?;
        }

        Ok(())
    }
}

async fn write_json_line<W, T>(writer: &mut W, value: &T) -> Result<()>
where
    W: AsyncWriteExt + Unpin,
    T: serde::Serialize,
{
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Verifies that the connected Unix socket peer runs under the same effective UID as this daemon.
pub fn verify_peer_same_uid(stream: &UnixStream) -> Result<()> {
    let peer_uid = query_peer_uid(stream)?;
    let my_uid = unsafe { libc::geteuid() };
    if peer_uid != my_uid {
        anyhow::bail!("unauthorized IPC peer UID {peer_uid} (expected {my_uid})");
    }
    Ok(())
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn query_peer_uid(stream: &UnixStream) -> Result<libc::uid_t> {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("getpeereid failed");
    }
    Ok(euid)
}

#[cfg(target_os = "linux")]
fn query_peer_uid(stream: &UnixStream) -> Result<libc::uid_t> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("getsockopt(SO_PEERCRED) failed");
    }
    Ok(cred.uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use macmailgate_core::{DaemonStatus, Verdict};
    use tempfile::tempdir;

    struct DummyBackend;

    impl DaemonBackend for DummyBackend {
        fn handle_request<'a>(&'a self, request: IpcRequest) -> BoxFuture<'a, Result<IpcResponse>> {
            Box::pin(async move {
                match request {
                    IpcRequest::GetStatus => Ok(IpcResponse::Status(DaemonStatus {
                        running: true,
                        version: "0.1.0".into(),
                        imaps_bind: "127.0.0.1:1993".into(),
                        starttls_bind: Some("127.0.0.1:1143".into()),
                        account_count: 1,
                        incomplete_scan_count: 0,
                        total_scanned: 42,
                        total_quarantined: 1,
                        total_spam: 3,
                        ca_trusted: true,
                        engines: vec![],
                    })),
                    _ => anyhow::bail!("unsupported in dummy"),
                }
            })
        }
    }

    #[tokio::test]
    async fn ipc_server_serves_requests_and_events_over_stream() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("macmailgated.sock");
        let server = Arc::new(IpcServer::new(&sock_path, Arc::new(DummyBackend)));
        // Note: UnixListener::bind works in sandbox, while UnixStream::connect may be denied by sandbox.
        if let Ok(listener) = server.bind() {
            let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            drop(listener);
        }

        let (server_side, client_side) = tokio::io::duplex(64 * 1024);
        let s1 = Arc::clone(&server);
        tokio::spawn(async move {
            let _ = s1.handle_stream(server_side).await;
        });

        let (r, mut w) = tokio::io::split(client_side);
        let mut reader = BufReader::new(r).lines();

        let req = IpcEnvelope {
            id: "req-1".into(),
            request: IpcRequest::GetStatus,
        };
        let mut line = serde_json::to_vec(&req).unwrap();
        line.push(b'\n');
        w.write_all(&line).await.unwrap();

        let reply_line = reader.next_line().await.unwrap().unwrap();
        let reply: IpcReply = serde_json::from_str(&reply_line).unwrap();
        assert_eq!(reply.id, "req-1");
        assert!(reply.ok);
        match reply.response.unwrap() {
            IpcResponse::Status(st) => assert_eq!(st.total_scanned, 42),
            other => panic!("unexpected response: {other:?}"),
        }

        let (sub_srv, sub_cli) = tokio::io::duplex(64 * 1024);
        let s2 = Arc::clone(&server);
        tokio::spawn(async move {
            let _ = s2.handle_stream(sub_srv).await;
        });

        let (sr, mut sw) = tokio::io::split(sub_cli);
        let mut sub_reader = BufReader::new(sr).lines();
        let sub_req = IpcEnvelope {
            id: "sub-1".into(),
            request: IpcRequest::SubscribeEvents,
        };
        let mut sub_bytes = serde_json::to_vec(&sub_req).unwrap();
        sub_bytes.push(b'\n');
        sw.write_all(&sub_bytes).await.unwrap();

        let ack_line = sub_reader.next_line().await.unwrap().unwrap();
        let ack: IpcReply = serde_json::from_str(&ack_line).unwrap();
        assert!(matches!(ack.response, Some(IpcResponse::Subscribed)));

        server.emit(IpcEvent::ThreatDetected {
            account_id: "acc1".into(),
            folder: "INBOX".into(),
            verdict: Verdict::Malware,
            from_addr: "evil@example.com".into(),
            subject_summary: "Invoice".into(),
            routed_to: "Quarantine".into(),
            total_score: 12.0,
        });

        let ev_line = sub_reader.next_line().await.unwrap().unwrap();
        let ev: IpcEvent = serde_json::from_str(&ev_line).unwrap();
        match ev {
            IpcEvent::ThreatDetected { verdict, .. } => assert_eq!(verdict, Verdict::Malware),
            other => panic!("unexpected event: {other:?}"),
        }
    }
}
