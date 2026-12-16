use crate::codec::{
    parse_server_response, read_client_command_line, sanitize_capabilities, ClientCommand,
    FetchAttr, ImapValue, RawImapLine, ResponseCode, ServerResponse, UntaggedResponse,
};
use crate::error::{ImapError, Result};
use crate::feedback;
use crate::gate::MailGate;
use crate::idle_watcher::TransportResolver;
use crate::quarantine_view::{self, QuarantineViewCache};
use crate::scanner::MessageScanner;
use crate::upstream::{AsyncReadWrite, UpstreamClient};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use macmailgate_core::{keys, AccountConfig, AppConfig, Database, SecretStore};
use std::sync::Arc;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, RwLock};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

enum ProxyStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    Custom(Box<dyn AsyncReadWrite>),
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            ProxyStream::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            ProxyStream::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            ProxyStream::Custom(s) => std::pin::Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            ProxyStream::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            ProxyStream::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            ProxyStream::Custom(s) => std::pin::Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            ProxyStream::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            ProxyStream::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
            ProxyStream::Custom(s) => std::pin::Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            ProxyStream::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            ProxyStream::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            ProxyStream::Custom(s) => std::pin::Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerMode {
    Imaps,
    StartTls,
    PlainTest,
}

/// Localhost IMAPS / STARTTLS IMAP security proxy.
pub struct ProxyServer {
    pub config: Arc<RwLock<AppConfig>>,
    pub db: Arc<Database>,
    pub secrets: Arc<dyn SecretStore>,
    pub gate: Arc<MailGate>,
    pub scanner: Arc<dyn MessageScanner>,
    pub quarantine_cache: Arc<QuarantineViewCache>,
    pub transport_resolver: Option<TransportResolver>,
    pub http_client: reqwest::Client,
}

impl ProxyServer {
    pub fn new(
        config: Arc<RwLock<AppConfig>>,
        db: Arc<Database>,
        secrets: Arc<dyn SecretStore>,
        gate: Arc<MailGate>,
        scanner: Arc<dyn MessageScanner>,
        quarantine_cache: Arc<QuarantineViewCache>,
    ) -> Self {
        Self {
            config,
            db,
            secrets,
            gate,
            scanner,
            quarantine_cache,
            transport_resolver: None,
            http_client: reqwest::Client::new(),
        }
    }

    pub fn with_transport_resolver(mut self, resolver: TransportResolver) -> Self {
        self.transport_resolver = Some(resolver);
        self
    }

    /// Serves implicit TLS IMAPS connections (`127.0.0.1:1993`).
    pub async fn serve_imaps(
        self: Arc<Self>,
        listener: TcpListener,
        tls_acceptor: TlsAcceptor,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        self.accept_loop(
            listener,
            ListenerMode::Imaps,
            Some(tls_acceptor),
            shutdown_rx,
        )
        .await
    }

    /// Serves STARTTLS IMAP connections (`127.0.0.1:1143`).
    pub async fn serve_starttls(
        self: Arc<Self>,
        listener: TcpListener,
        tls_acceptor: TlsAcceptor,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        self.accept_loop(
            listener,
            ListenerMode::StartTls,
            Some(tls_acceptor),
            shutdown_rx,
        )
        .await
    }

    /// Serves plain TCP IMAP connections (used by integration tests).
    pub async fn serve_plain(
        self: Arc<Self>,
        listener: TcpListener,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        self.accept_loop(listener, ListenerMode::PlainTest, None, shutdown_rx)
            .await
    }

    async fn accept_loop(
        self: Arc<Self>,
        listener: TcpListener,
        mode: ListenerMode,
        tls_acceptor: Option<TlsAcceptor>,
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
                        Ok((tcp, peer)) => {
                            let server = Arc::clone(&self);
                            let acceptor = tls_acceptor.clone();
                            tokio::spawn(async move {
                                debug!(%peer, ?mode, "accepted local IMAP client");
                                if let Err(err) = server.handle_tcp_client(tcp, mode, acceptor).await {
                                    debug!(%peer, error = %err, "IMAP proxy session ended");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "IMAP proxy accept failed");
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Serves a single pre-connected plain stream (e.g. `tokio::io::DuplexStream` in tests).
    pub async fn handle_plain_stream<S>(&self, stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.handle_proxy_stream(
            ProxyStream::Custom(Box::new(stream)),
            false,
            ListenerMode::PlainTest,
            None,
        )
        .await
    }

    async fn handle_tcp_client(
        &self,
        tcp: TcpStream,
        mode: ListenerMode,
        tls_acceptor: Option<TlsAcceptor>,
    ) -> Result<()> {
        let (stream, is_tls) = match mode {
            ListenerMode::Imaps => {
                let acc = tls_acceptor
                    .as_ref()
                    .ok_or_else(|| ImapError::Tls("IMAPS listener missing TlsAcceptor".into()))?;
                let tls = acc
                    .accept(tcp)
                    .await
                    .map_err(|e| ImapError::Tls(format!("client TLS handshake failed: {e}")))?;
                (ProxyStream::Tls(Box::new(tls)), true)
            }
            ListenerMode::StartTls | ListenerMode::PlainTest => (ProxyStream::Plain(tcp), false),
        };
        self.handle_proxy_stream(stream, is_tls, mode, tls_acceptor)
            .await
    }

    async fn handle_proxy_stream(
        &self,
        stream: ProxyStream,
        mut is_tls: bool,
        mode: ListenerMode,
        tls_acceptor: Option<TlsAcceptor>,
    ) -> Result<()> {
        let (r, w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);
        let mut writer = w;

        // Greeting
        let greeting_caps = if mode == ListenerMode::StartTls && !is_tls {
            "IMAP4rev1 IDLE UIDPLUS MOVE LITERAL+ STARTTLS AUTH=PLAIN"
        } else {
            "IMAP4rev1 IDLE UIDPLUS MOVE LITERAL+ AUTH=PLAIN"
        };
        writer
            .write_all(
                format!("* OK [CAPABILITY {greeting_caps}] macmailgate IMAP4rev1 proxy ready\r\n")
                    .as_bytes(),
            )
            .await?;
        writer.flush().await?;

        // Phase 1: Pre-authentication loop
        let (account, mut upstream) = loop {
            let Some(raw_line) = read_client_command_line(&mut reader, Some(&mut writer)).await?
            else {
                return Ok(());
            };
            let cmd = match ClientCommand::parse(raw_line) {
                Ok(c) => c,
                Err(err) => {
                    writer
                        .write_all(format!("* BAD {err}\r\n").as_bytes())
                        .await?;
                    writer.flush().await?;
                    continue;
                }
            };

            match cmd.name.as_str() {
                "CAPABILITY" => {
                    let caps = if mode == ListenerMode::StartTls && !is_tls {
                        "IMAP4rev1 IDLE UIDPLUS MOVE LITERAL+ STARTTLS AUTH=PLAIN"
                    } else {
                        "IMAP4rev1 IDLE UIDPLUS MOVE LITERAL+ AUTH=PLAIN"
                    };
                    writer
                        .write_all(format!("* CAPABILITY {caps}\r\n").as_bytes())
                        .await?;
                    writer
                        .write_all(format!("{} OK CAPABILITY completed\r\n", cmd.tag).as_bytes())
                        .await?;
                    writer.flush().await?;
                }
                "NOOP" => {
                    writer
                        .write_all(format!("{} OK NOOP completed\r\n", cmd.tag).as_bytes())
                        .await?;
                    writer.flush().await?;
                }
                "LOGOUT" => {
                    writer
                        .write_all(b"* BYE macmailgate logging out\r\n")
                        .await?;
                    writer
                        .write_all(format!("{} OK LOGOUT completed\r\n", cmd.tag).as_bytes())
                        .await?;
                    writer.flush().await?;
                    return Ok(());
                }
                "STARTTLS" if mode == ListenerMode::StartTls && !is_tls => {
                    let Some(ref acc) = tls_acceptor else {
                        writer
                            .write_all(
                                format!("{} BAD STARTTLS unavailable\r\n", cmd.tag).as_bytes(),
                            )
                            .await?;
                        writer.flush().await?;
                        continue;
                    };
                    writer
                        .write_all(
                            format!("{} OK Begin TLS negotiation now\r\n", cmd.tag).as_bytes(),
                        )
                        .await?;
                    writer.flush().await?;

                    let inner_r: ReadHalf<ProxyStream> = reader.into_inner();
                    let inner_w: WriteHalf<ProxyStream> = writer;
                    let plain_stream = inner_r.unsplit(inner_w);
                    let ProxyStream::Plain(raw_tcp) = plain_stream else {
                        return Err(ImapError::Tls("STARTTLS already active".into()));
                    };
                    let tls = acc
                        .accept(raw_tcp)
                        .await
                        .map_err(|e| ImapError::Tls(format!("STARTTLS handshake failed: {e}")))?;
                    let (nr, nw) = tokio::io::split(ProxyStream::Tls(Box::new(tls)));
                    reader = BufReader::new(nr);
                    writer = nw;
                    is_tls = true;
                }
                "LOGIN" => {
                    if mode == ListenerMode::StartTls && !is_tls {
                        writer
                            .write_all(
                                format!("{} NO [PRIVACYREQUIRED] STARTTLS required\r\n", cmd.tag)
                                    .as_bytes(),
                            )
                            .await?;
                        writer.flush().await?;
                        continue;
                    }
                    let user = cmd.args.first().and_then(|v| v.as_str()).unwrap_or("");
                    let pass = cmd.args.get(1).and_then(|v| v.as_str()).unwrap_or("");
                    match self.authenticate_local_and_connect(user, pass).await {
                        Ok((acc, up)) => {
                            let caps = sanitize_capabilities(&up.capabilities, false).join(" ");
                            writer
                                .write_all(
                                    format!(
                                        "{} OK [CAPABILITY {caps}] LOGIN completed\r\n",
                                        cmd.tag
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            writer.flush().await?;
                            break (acc, up);
                        }
                        Err(err) => {
                            writer
                                .write_all(
                                    format!("{} NO [AUTHENTICATIONFAILED] {err}\r\n", cmd.tag)
                                        .as_bytes(),
                                )
                                .await?;
                            writer.flush().await?;
                        }
                    }
                }
                "AUTHENTICATE" => {
                    if mode == ListenerMode::StartTls && !is_tls {
                        writer
                            .write_all(
                                format!("{} NO [PRIVACYREQUIRED] STARTTLS required\r\n", cmd.tag)
                                    .as_bytes(),
                            )
                            .await?;
                        writer.flush().await?;
                        continue;
                    }
                    let mech = cmd
                        .args
                        .first()
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_ascii_uppercase();
                    if mech != "PLAIN" {
                        writer
                            .write_all(
                                format!("{} NO unsupported SASL mechanism {mech}\r\n", cmd.tag)
                                    .as_bytes(),
                            )
                            .await?;
                        writer.flush().await?;
                        continue;
                    }

                    let b64_payload = if let Some(ir) = cmd.args.get(1).and_then(|v| v.as_str()) {
                        ir.to_string()
                    } else {
                        writer.write_all(b"+\r\n").await?;
                        writer.flush().await?;
                        let mut line = String::new();
                        reader.read_line(&mut line).await?;
                        line.trim().to_string()
                    };

                    match parse_sasl_plain(&b64_payload) {
                        Some((user, pass)) => {
                            match self.authenticate_local_and_connect(&user, &pass).await {
                                Ok((acc, up)) => {
                                    let caps =
                                        sanitize_capabilities(&up.capabilities, false).join(" ");
                                    writer
                                        .write_all(
                                            format!(
                                                "{} OK [CAPABILITY {caps}] AUTHENTICATE completed\r\n",
                                                cmd.tag
                                            )
                                            .as_bytes(),
                                        )
                                        .await?;
                                    writer.flush().await?;
                                    break (acc, up);
                                }
                                Err(err) => {
                                    writer
                                        .write_all(
                                            format!(
                                                "{} NO [AUTHENTICATIONFAILED] {err}\r\n",
                                                cmd.tag
                                            )
                                            .as_bytes(),
                                        )
                                        .await?;
                                    writer.flush().await?;
                                }
                            }
                        }
                        None => {
                            writer
                                .write_all(
                                    format!("{} BAD invalid SASL PLAIN payload\r\n", cmd.tag)
                                        .as_bytes(),
                                )
                                .await?;
                            writer.flush().await?;
                        }
                    }
                }
                _ => {
                    writer
                        .write_all(
                            format!("{} BAD command requires authentication\r\n", cmd.tag)
                                .as_bytes(),
                        )
                        .await?;
                    writer.flush().await?;
                }
            }
        };

        info!(account_id = %account.id, "local client authenticated to IMAP proxy");

        // Phase 2: Authenticated session loop
        let mut selected_folder: Option<String> = None;
        let mut selected_uidvalidity: u32 = 0;
        let mut last_known_exists: u32 = 0;

        loop {
            let Some(raw_line) = read_client_command_line(&mut reader, Some(&mut writer)).await?
            else {
                let _ = upstream.logout().await;
                return Ok(());
            };
            let cmd = match ClientCommand::parse(raw_line) {
                Ok(c) => c,
                Err(err) => {
                    writer
                        .write_all(format!("* BAD {err}\r\n").as_bytes())
                        .await?;
                    writer.flush().await?;
                    continue;
                }
            };

            let (eff_name, is_uid, eff_args) = cmd.effective_command();
            let eff_upper = eff_name.to_ascii_uppercase();

            match eff_upper.as_str() {
                "CAPABILITY" => {
                    let caps = sanitize_capabilities(&upstream.capabilities, false).join(" ");
                    writer
                        .write_all(format!("* CAPABILITY {caps}\r\n").as_bytes())
                        .await?;
                    writer
                        .write_all(format!("{} OK CAPABILITY completed\r\n", cmd.tag).as_bytes())
                        .await?;
                    writer.flush().await?;
                }
                "LOGOUT" => {
                    let _ = upstream.logout().await;
                    writer
                        .write_all(b"* BYE macmailgate logging out\r\n")
                        .await?;
                    writer
                        .write_all(format!("{} OK LOGOUT completed\r\n", cmd.tag).as_bytes())
                        .await?;
                    writer.flush().await?;
                    return Ok(());
                }
                "SELECT" | "EXAMINE" => {
                    let folder = eff_args
                        .first()
                        .and_then(|v| v.as_str())
                        .unwrap_or("INBOX")
                        .to_string();

                    if account.should_scan_folder(&folder) {
                        if let Err(err) = self
                            .gate
                            .scan_folder(&account, &mut upstream, &folder)
                            .await
                        {
                            warn!(account_id = %account.id, folder = %folder, error = %err, "pre-SELECT gate failed");
                        }
                    }

                    let (untagged, tagged) = upstream.forward_command(&cmd.tag, &cmd.raw).await?;
                    let mut uv = selected_uidvalidity;
                    let mut exists = last_known_exists;

                    for line in untagged {
                        if let Ok(parsed) = parse_server_response(&line) {
                            match &parsed {
                                ServerResponse::Untagged(UntaggedResponse::Exists(n)) => {
                                    exists = *n;
                                }
                                ServerResponse::Untagged(UntaggedResponse::StatusResponse {
                                    code: Some(ResponseCode::UidValidity(n)),
                                    ..
                                }) => {
                                    uv = *n;
                                }
                                ServerResponse::Untagged(UntaggedResponse::StatusResponse {
                                    code: Some(ResponseCode::Other(s)),
                                    ..
                                }) if s.to_ascii_uppercase().starts_with("HIGHESTMODSEQ") => {
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        writer.write_all(&line.to_wire_bytes()).await?;
                    }
                    writer.write_all(&tagged.to_wire_bytes()).await?;
                    writer.flush().await?;

                    if is_tagged_ok(&tagged) {
                        selected_folder = Some(folder);
                        selected_uidvalidity = uv;
                        last_known_exists = exists;
                    }
                }
                "STATUS" => {
                    let folder = eff_args
                        .first()
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();

                    if !folder.is_empty()
                        && account.should_scan_folder(&folder)
                        && self
                            .folder_needs_gate_scan(&account, &mut upstream, &folder)
                            .await
                    {
                        let _ = self
                            .gate
                            .scan_folder(&account, &mut upstream, &folder)
                            .await;
                        if let Some(ref prev) = selected_folder {
                            if !prev.eq_ignore_ascii_case(&folder) {
                                let _ = upstream.select(prev).await;
                            }
                        }
                    }

                    self.relay_command_verbatim(&cmd, &mut upstream, &mut writer)
                        .await?;
                }
                "NOOP" | "CHECK" => {
                    if let Some(ref folder) = selected_folder {
                        if account.should_scan_folder(folder) {
                            let _ = self.gate.scan_folder(&account, &mut upstream, folder).await;
                        }
                    }
                    let wm_uid = self.current_watermark(&account, selected_folder.as_deref());
                    let (untagged, tagged) = upstream.forward_command(&cmd.tag, &cmd.raw).await?;
                    for line in untagged {
                        if should_mask_response_line(&line, wm_uid) {
                            continue;
                        }
                        if let Ok(ServerResponse::Untagged(UntaggedResponse::Exists(n))) =
                            parse_server_response(&line)
                        {
                            last_known_exists = n;
                        }
                        writer.write_all(&line.to_wire_bytes()).await?;
                    }
                    writer.write_all(&tagged.to_wire_bytes()).await?;
                    writer.flush().await?;
                }
                "SEARCH" => {
                    if let Some(ref folder) = selected_folder {
                        if account.should_scan_folder(folder) {
                            let _ = self.gate.scan_folder(&account, &mut upstream, folder).await;
                        }
                    }
                    let wm_uid = self.current_watermark(&account, selected_folder.as_deref());
                    let (untagged, tagged) = upstream.forward_command(&cmd.tag, &cmd.raw).await?;
                    for line in untagged {
                        if is_uid {
                            if let Some(max_uid) = wm_uid {
                                if let Ok(ServerResponse::Untagged(UntaggedResponse::Search(
                                    uids,
                                ))) = parse_server_response(&line)
                                {
                                    let filtered: Vec<String> = uids
                                        .into_iter()
                                        .filter(|&u| u <= max_uid)
                                        .map(|u| u.to_string())
                                        .collect();
                                    let resp = if filtered.is_empty() {
                                        "* SEARCH\r\n".to_string()
                                    } else {
                                        format!("* SEARCH {}\r\n", filtered.join(" "))
                                    };
                                    writer.write_all(resp.as_bytes()).await?;
                                    continue;
                                }
                            }
                        }
                        writer.write_all(&line.to_wire_bytes()).await?;
                    }
                    writer.write_all(&tagged.to_wire_bytes()).await?;
                    writer.flush().await?;
                }
                "FETCH" => {
                    if let Some(ref folder) = selected_folder {
                        if folder.eq_ignore_ascii_case(&account.quarantine_folder) {
                            let seq_set =
                                eff_args.first().and_then(|v| v.as_str()).unwrap_or("1:*");
                            let items_val = eff_args.get(1).cloned().unwrap_or(ImapValue::Nil);
                            match quarantine_view::handle_quarantine_fetch(
                                &account.id,
                                selected_uidvalidity,
                                is_uid,
                                seq_set,
                                &items_val,
                                &mut upstream,
                                &self.db,
                                self.scanner.as_ref(),
                                &self.quarantine_cache,
                            )
                            .await
                            {
                                Ok(lines) => {
                                    for l in lines {
                                        writer.write_all(&l).await?;
                                    }
                                    writer
                                        .write_all(
                                            format!("{} OK FETCH completed\r\n", cmd.tag)
                                                .as_bytes(),
                                        )
                                        .await?;
                                    writer.flush().await?;
                                    continue;
                                }
                                Err(err) => {
                                    writer
                                        .write_all(
                                            format!("{} NO FETCH failed: {err}\r\n", cmd.tag)
                                                .as_bytes(),
                                        )
                                        .await?;
                                    writer.flush().await?;
                                    continue;
                                }
                            }
                        }

                        if account.should_scan_folder(folder) {
                            let _ = self.gate.scan_folder(&account, &mut upstream, folder).await;
                        }
                    }

                    let wm_uid = self.current_watermark(&account, selected_folder.as_deref());
                    let (untagged, tagged) = upstream.forward_command(&cmd.tag, &cmd.raw).await?;
                    for line in untagged {
                        if should_mask_response_line(&line, wm_uid) {
                            continue;
                        }
                        writer.write_all(&line.to_wire_bytes()).await?;
                    }
                    writer.write_all(&tagged.to_wire_bytes()).await?;
                    writer.flush().await?;
                }
                "MOVE" | "COPY" => {
                    let seq_set = eff_args.first().and_then(|v| v.as_str()).unwrap_or("");
                    let dest = eff_args.get(1).and_then(|v| v.as_str()).unwrap_or("");
                    if let Some(ref folder) = selected_folder {
                        if !seq_set.is_empty() && !dest.is_empty() {
                            if let Err(err) = feedback::handle_move_or_copy(
                                &account,
                                folder,
                                is_uid,
                                seq_set,
                                dest,
                                &mut upstream,
                                &self.db,
                                self.scanner.as_ref(),
                            )
                            .await
                            {
                                warn!(account_id = %account.id, error = %err, "feedback hook error");
                            }
                        }
                    }

                    if eff_upper == "MOVE" && is_uid && !upstream.has_capability("MOVE") {
                        match upstream.uid_move(seq_set, dest).await {
                            Ok(_) => {
                                writer
                                    .write_all(
                                        format!("{} OK MOVE completed\r\n", cmd.tag).as_bytes(),
                                    )
                                    .await?;
                            }
                            Err(err) => {
                                writer
                                    .write_all(
                                        format!("{} NO MOVE failed: {err}\r\n", cmd.tag).as_bytes(),
                                    )
                                    .await?;
                            }
                        }
                        writer.flush().await?;
                    } else {
                        self.relay_command_verbatim(&cmd, &mut upstream, &mut writer)
                            .await?;
                    }
                }
                "IDLE" => {
                    self.handle_proxy_idle(
                        &cmd.tag,
                        &account,
                        selected_folder.as_deref(),
                        &mut last_known_exists,
                        &mut upstream,
                        &mut reader,
                        &mut writer,
                    )
                    .await?;
                }
                "CLOSE" => {
                    self.relay_command_verbatim(&cmd, &mut upstream, &mut writer)
                        .await?;
                    selected_folder = None;
                }
                _ => {
                    self.relay_command_verbatim(&cmd, &mut upstream, &mut writer)
                        .await?;
                }
            }
        }
    }

    async fn authenticate_local_and_connect(
        &self,
        username: &str,
        password: &str,
    ) -> Result<(AccountConfig, UpstreamClient)> {
        let account = {
            let cfg = self.config.read().await;
            cfg.find_account_by_local_user(username).cloned()
        }
        .ok_or_else(|| ImapError::AuthFailed(format!("unknown local user '{username}'")))?;

        let expected = self
            .secrets
            .get_secret(&keys::local_proxy_password(&account.id))?
            .ok_or_else(|| {
                ImapError::AuthFailed(format!(
                    "missing local proxy password for account {}",
                    account.id
                ))
            })?;

        if !constant_time_eq(password.as_bytes(), expected.as_bytes()) {
            return Err(ImapError::AuthFailed("invalid local proxy password".into()));
        }

        let transport_override = self.transport_resolver.as_ref().map(|f| f(&account));
        let upstream = UpstreamClient::connect_and_authenticate(
            &account,
            self.secrets.as_ref(),
            transport_override,
            Some(&self.http_client),
        )
        .await?;

        Ok((account, upstream))
    }

    async fn folder_needs_gate_scan(
        &self,
        account: &AccountConfig,
        upstream: &mut UpstreamClient,
        folder: &str,
    ) -> bool {
        let Ok(Some(wm)) = self.db.get_watermark(&account.id, folder) else {
            return true;
        };
        let Ok(status) = upstream.status(folder, &["UIDNEXT", "UIDVALIDITY"]).await else {
            return true;
        };
        if status.uidvalidity.is_some_and(|uv| uv != wm.uidvalidity) {
            return true;
        }
        status
            .uidnext
            .is_none_or(|next| next > wm.last_scanned_uid.saturating_add(1))
    }

    fn current_watermark(&self, account: &AccountConfig, folder: Option<&str>) -> Option<u32> {
        let folder = folder?;
        if !account.should_scan_folder(folder) {
            return None;
        }
        self.db
            .get_watermark(&account.id, folder)
            .ok()
            .flatten()
            .map(|wm| wm.last_scanned_uid)
    }

    async fn relay_command_verbatim<W: AsyncWrite + Unpin>(
        &self,
        cmd: &ClientCommand,
        upstream: &mut UpstreamClient,
        writer: &mut W,
    ) -> Result<()> {
        let (untagged, tagged) = upstream.forward_command(&cmd.tag, &cmd.raw).await?;
        for line in untagged {
            writer.write_all(&line.to_wire_bytes()).await?;
        }
        writer.write_all(&tagged.to_wire_bytes()).await?;
        writer.flush().await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_proxy_idle<R, W>(
        &self,
        client_tag: &str,
        account: &AccountConfig,
        selected_folder: Option<&str>,
        last_known_exists: &mut u32,
        upstream: &mut UpstreamClient,
        reader: &mut BufReader<R>,
        writer: &mut W,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut idle_tag = upstream.start_idle().await?;
        writer.write_all(b"+ idling\r\n").await?;
        writer.flush().await?;

        let mut client_buf = Vec::new();
        let mut server_buf = Vec::new();

        loop {
            tokio::select! {
                client_read = reader.read_until(b'\n', &mut client_buf) => {
                    let n = client_read?;
                    if n == 0 {
                        let _ = upstream.finish_idle(&idle_tag).await;
                        return Err(ImapError::Protocol("client disconnected during IDLE".into()));
                    }
                    let line = String::from_utf8_lossy(&client_buf);
                    if line.trim().eq_ignore_ascii_case("DONE") {
                        client_buf.clear();
                        let _ = upstream.finish_idle(&idle_tag).await?;
                        writer.write_all(format!("{client_tag} OK IDLE terminated\r\n").as_bytes()).await?;
                        writer.flush().await?;
                        return Ok(());
                    }
                    client_buf.clear();
                }
                server_read = upstream.read_idle_line(&mut server_buf) => {
                    match server_read? {
                        None => {
                            return Err(ImapError::Protocol("upstream disconnected during IDLE".into()));
                        }
                        Some(raw_line) => {
                            let parsed = parse_server_response(&raw_line)?;
                            match parsed {
                                ServerResponse::Untagged(UntaggedResponse::Exists(_)) => {
                                    let _ = upstream.finish_idle(&idle_tag).await?;
                                    if let Some(folder) = selected_folder {
                                        if account.should_scan_folder(folder) {
                                            let _ = self.gate.scan_folder(account, upstream, folder).await;
                                        }
                                        // Re-check post-gate EXISTS count on upstream.
                                        let new_exists = if let Some(mb) = &upstream.selected_mailbox {
                                            mb.exists
                                        } else {
                                            upstream.select(folder).await?.exists
                                        };
                                        if new_exists != *last_known_exists {
                                            *last_known_exists = new_exists;
                                            writer.write_all(format!("* {new_exists} EXISTS\r\n").as_bytes()).await?;
                                            writer.flush().await?;
                                        }
                                    } else {
                                        writer.write_all(&raw_line.to_wire_bytes()).await?;
                                        writer.flush().await?;
                                    }
                                    idle_tag = upstream.start_idle().await?;
                                }
                                ServerResponse::Untagged(UntaggedResponse::Expunge(_)) => {
                                    writer.write_all(&raw_line.to_wire_bytes()).await?;
                                    writer.flush().await?;
                                }
                                ServerResponse::Untagged(UntaggedResponse::StatusResponse { kind: crate::codec::StatusKind::Bye, .. }) => {
                                    writer.write_all(&raw_line.to_wire_bytes()).await?;
                                    writer.flush().await?;
                                    return Ok(());
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Ensures `FETCH` responses whose UID exceeds `wm_uid` are masked from the client.
fn should_mask_response_line(line: &RawImapLine, wm_uid: Option<u32>) -> bool {
    let Some(max_uid) = wm_uid else {
        return false;
    };
    if let Ok(ServerResponse::Untagged(UntaggedResponse::Fetch { items, .. })) =
        parse_server_response(line)
    {
        return items
            .iter()
            .any(|attr| matches!(attr, FetchAttr::Uid(u) if *u > max_uid));
    }
    false
}

fn is_tagged_ok(line: &RawImapLine) -> bool {
    matches!(
        parse_server_response(line),
        Ok(ServerResponse::Tagged {
            kind: crate::codec::StatusKind::Ok,
            ..
        })
    )
}

fn parse_sasl_plain(b64: &str) -> Option<(String, String)> {
    let bytes = STANDARD.decode(b64.trim()).ok()?;
    let parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    if parts.len() == 3 {
        let user = String::from_utf8(parts[1].to_vec()).ok()?;
        let pass = String::from_utf8(parts[2].to_vec()).ok()?;
        Some((user, pass))
    } else if parts.len() == 2 {
        let user = String::from_utf8(parts[0].to_vec()).ok()?;
        let pass = String::from_utf8(parts[1].to_vec()).ok()?;
        Some((user, pass))
    } else {
        None
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
