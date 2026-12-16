use crate::codec::{
    format_imap_string, format_mailbox_arg, parse_server_response, read_server_response_line,
    FetchAttr, ImapValue, RawImapLine, RawPart, ResponseCode, ServerResponse, StatusKind,
    UntaggedResponse,
};
use crate::error::{ImapError, Result};
use crate::oauth::{format_xoauth2_sasl, get_valid_access_token};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use macmailgate_core::{keys, AccountConfig, AuthKind, SecretStore};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::future::Future;
use std::io::BufReader as StdBufReader;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

/// Boxed async stream trait for custom/in-memory transports.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

/// Factory closure producing an in-memory or custom async stream.
pub type CustomStreamFactory = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<Box<dyn AsyncReadWrite>>> + Send>> + Send + Sync,
>;

/// Transport configuration for connecting to an upstream IMAP server.
#[derive(Clone)]
pub enum UpstreamTransport {
    Tls {
        host: String,
        port: u16,
        tls_config: Option<Arc<ClientConfig>>,
    },
    Plain {
        host: String,
        port: u16,
    },
    Custom {
        host: String,
        port: u16,
        factory: CustomStreamFactory,
    },
}

impl UpstreamTransport {
    pub fn host(&self) -> &str {
        match self {
            UpstreamTransport::Tls { host, .. }
            | UpstreamTransport::Plain { host, .. }
            | UpstreamTransport::Custom { host, .. } => host,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            UpstreamTransport::Tls { port, .. }
            | UpstreamTransport::Plain { port, .. }
            | UpstreamTransport::Custom { port, .. } => *port,
        }
    }
}

/// Selected mailbox state returned by `SELECT` / `EXAMINE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxState {
    pub name: String,
    pub uidvalidity: u32,
    pub uidnext: Option<u32>,
    pub exists: u32,
    pub read_only: bool,
}

/// Result of `LIST` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListEntry {
    pub flags: Vec<String>,
    pub delimiter: Option<String>,
    pub mailbox: String,
}

/// Result of `STATUS` command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusResult {
    pub mailbox: String,
    pub messages: Option<u32>,
    pub recent: Option<u32>,
    pub uidnext: Option<u32>,
    pub uidvalidity: Option<u32>,
    pub unseen: Option<u32>,
}

/// Result of `UID MOVE` or `UID COPY` (`COPYUID` if server supports `UIDPLUS`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MoveResult {
    pub dst_uidvalidity: Option<u32>,
    pub first_dst_uid: Option<u32>,
}

/// Outcome of a single `IDLE` wait window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdleOutcome {
    Exists(u32),
    OtherUpdate,
    Timeout,
    ServerBye,
}

/// Metadata fetched for a message without downloading its raw body.
#[derive(Debug, Clone)]
pub struct MessageEnvelopeMeta {
    pub seq: u32,
    pub uid: u32,
    pub flags: Vec<String>,
    pub internal_date: Option<String>,
    pub rfc822_size: Option<u64>,
    pub envelope: Option<ImapValue>,
}

/// Async RFC 3501 / 2177 / 4315 / 6851 / 7628 upstream IMAP client.
pub struct UpstreamClient {
    reader: BufReader<tokio::io::ReadHalf<Box<dyn AsyncReadWrite>>>,
    writer: tokio::io::WriteHalf<Box<dyn AsyncReadWrite>>,
    tag_counter: u64,
    pub capabilities: Vec<String>,
    pub selected_mailbox: Option<MailboxState>,
}

impl UpstreamClient {
    /// Connects to an upstream IMAP server and reads its initial greeting.
    pub async fn connect(transport: UpstreamTransport) -> Result<Self> {
        let boxed: Box<dyn AsyncReadWrite> = match transport {
            UpstreamTransport::Plain { host, port } => {
                let stream = TcpStream::connect((host.as_str(), port)).await?;
                Box::new(stream)
            }
            UpstreamTransport::Custom { factory, .. } => (factory)().await?,
            UpstreamTransport::Tls {
                host,
                port,
                tls_config,
            } => {
                let cfg = match tls_config {
                    Some(c) => c,
                    None => build_default_client_tls_config()?,
                };
                let connector = TlsConnector::from(cfg);
                let tcp = TcpStream::connect((host.as_str(), port)).await?;
                let server_name = ServerName::try_from(host.clone()).map_err(|e| {
                    ImapError::Tls(format!("invalid TLS server name '{host}': {e}"))
                })?;
                let tls = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| ImapError::Tls(format!("upstream TLS handshake failed: {e}")))?;
                Box::new(tls)
            }
        };

        Self::connect_boxed(boxed).await
    }

    /// Wraps an already-connected stream (e.g. `tokio::io::DuplexStream`) and reads its greeting.
    pub async fn connect_stream<S>(stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::connect_boxed(Box::new(stream)).await
    }

    async fn connect_boxed(boxed: Box<dyn AsyncReadWrite>) -> Result<Self> {
        let (read_half, write_half) = tokio::io::split(boxed);
        let mut client = Self {
            reader: BufReader::new(read_half),
            writer: write_half,
            tag_counter: 0,
            capabilities: Vec::new(),
            selected_mailbox: None,
        };

        let greeting = read_server_response_line(&mut client.reader)
            .await?
            .ok_or_else(|| ImapError::Protocol("upstream closed before greeting".into()))?;
        match parse_server_response(&greeting)? {
            ServerResponse::Untagged(UntaggedResponse::StatusResponse { kind, code, text }) => {
                if kind == StatusKind::Bye {
                    return Err(ImapError::Protocol(format!(
                        "upstream rejected connection with BYE: {text}"
                    )));
                }
                if let Some(ResponseCode::Capability(caps)) = code {
                    client.capabilities = caps;
                }
            }
            other => {
                debug!(?other, "unexpected greeting format, continuing");
            }
        }

        if client.capabilities.is_empty() {
            let _ = client.capability().await;
        }

        Ok(client)
    }

    /// Connects and authenticates according to `account.auth_kind`.
    pub async fn connect_and_authenticate(
        account: &AccountConfig,
        secrets: &dyn SecretStore,
        transport_override: Option<UpstreamTransport>,
        http_client: Option<&reqwest::Client>,
    ) -> Result<Self> {
        let transport = transport_override.unwrap_or_else(|| UpstreamTransport::Tls {
            host: account.upstream_host.clone(),
            port: account.upstream_port,
            tls_config: None,
        });
        let mut client = Self::connect(transport).await?;

        match account.auth_kind {
            AuthKind::Password => {
                let password = secrets
                    .get_secret(&keys::upstream_password(&account.id))?
                    .ok_or_else(|| {
                        ImapError::AuthFailed(format!(
                            "missing upstream password in Keychain for account {}",
                            account.id
                        ))
                    })?;
                if client.has_capability("AUTH=PLAIN") && client.has_capability("LOGINDISABLED") {
                    client
                        .authenticate_plain(&account.upstream_username, &password)
                        .await?;
                } else {
                    client.login(&account.upstream_username, &password).await?;
                }
            }
            AuthKind::OAuth2Gmail | AuthKind::OAuth2Microsoft365 => {
                let owned_client;
                let http = match http_client {
                    Some(c) => c,
                    None => {
                        owned_client = reqwest::Client::new();
                        &owned_client
                    }
                };
                let access_token = get_valid_access_token(account, secrets, http).await?;
                client
                    .authenticate_xoauth2(&account.upstream_username, &access_token)
                    .await?;
            }
        }

        // Refresh post-auth capabilities if server didn't send them in OK [CAPABILITY ...].
        let _ = client.capability().await;
        Ok(client)
    }

    pub fn has_capability(&self, cap: &str) -> bool {
        self.capabilities
            .iter()
            .any(|c| c.eq_ignore_ascii_case(cap))
    }

    fn next_tag(&mut self) -> String {
        self.tag_counter += 1;
        format!("M{:04}", self.tag_counter)
    }

    async fn send_raw_command(
        &mut self,
        cmd_without_tag: &str,
    ) -> Result<(Vec<ServerResponse>, Option<ResponseCode>, String)> {
        let tag = self.next_tag();
        let wire = format!("{tag} {cmd_without_tag}\r\n");
        self.writer.write_all(wire.as_bytes()).await?;
        self.writer.flush().await?;
        self.read_until_tagged(&tag).await
    }

    async fn read_until_tagged(
        &mut self,
        tag: &str,
    ) -> Result<(Vec<ServerResponse>, Option<ResponseCode>, String)> {
        let mut untagged = Vec::new();
        loop {
            let line = read_server_response_line(&mut self.reader)
                .await?
                .ok_or_else(|| {
                    ImapError::Protocol("upstream EOF waiting for tagged reply".into())
                })?;
            let parsed = parse_server_response(&line)?;
            match parsed {
                ServerResponse::Tagged {
                    tag: resp_tag,
                    kind,
                    code,
                    text,
                } if resp_tag == tag => {
                    if let Some(ResponseCode::Capability(ref caps)) = code {
                        self.capabilities = caps.clone();
                    }
                    match kind {
                        StatusKind::Ok => return Ok((untagged, code, text)),
                        StatusKind::No => {
                            return Err(ImapError::ServerRejected {
                                status: "NO".into(),
                                text,
                            });
                        }
                        StatusKind::Bad => {
                            return Err(ImapError::ServerRejected {
                                status: "BAD".into(),
                                text,
                            });
                        }
                        _ => {
                            return Err(ImapError::Protocol(format!(
                                "unexpected tagged status for {tag}"
                            )));
                        }
                    }
                }
                ServerResponse::Untagged(ref u) => {
                    if let UntaggedResponse::Capability(caps) = u {
                        self.capabilities = caps.clone();
                    }
                    untagged.push(parsed);
                }
                other => {
                    untagged.push(other);
                }
            }
        }
    }

    /// Forwards a client command verbatim (rewriting only the command tag to keep upstream tags unique)
    /// and returns `(untagged_raw_lines, tagged_raw_line)`.
    pub async fn forward_command(
        &mut self,
        client_tag: &str,
        raw: &RawImapLine,
    ) -> Result<(Vec<RawImapLine>, RawImapLine)> {
        let upstream_tag = self.next_tag();
        let mut parts = raw.parts.clone();
        if let Some(RawPart::Text(first)) = parts.first_mut() {
            if let Some(rest) = first.strip_prefix(client_tag.as_bytes()) {
                let mut replaced = upstream_tag.as_bytes().to_vec();
                replaced.extend_from_slice(rest);
                *first = replaced;
            }
        }

        // Write command, honoring synchronizing literals against upstream.
        for (idx, part) in parts.iter().enumerate() {
            match part {
                RawPart::Text(text) => {
                    self.writer.write_all(text).await?;
                    if let Some(RawPart::Literal(lit)) = parts.get(idx + 1) {
                        if self.has_capability("LITERAL+") {
                            self.writer
                                .write_all(format!("{{{}+}}\r\n", lit.len()).as_bytes())
                                .await?;
                        } else {
                            self.writer
                                .write_all(format!("{{{}}}\r\n", lit.len()).as_bytes())
                                .await?;
                            self.writer.flush().await?;
                            // Wait for `+` continuation from upstream.
                            loop {
                                let cont = read_server_response_line(&mut self.reader)
                                    .await?
                                    .ok_or_else(|| {
                                        ImapError::Protocol(
                                            "upstream EOF waiting for literal continuation".into(),
                                        )
                                    })?;
                                match parse_server_response(&cont)? {
                                    ServerResponse::Continuation(_) => break,
                                    _ => continue,
                                }
                            }
                        }
                    }
                }
                RawPart::Literal(lit) => {
                    self.writer.write_all(lit).await?;
                }
            }
        }
        self.writer.write_all(b"\r\n").await?;
        self.writer.flush().await?;

        let mut untagged_raw = Vec::new();
        loop {
            let line = read_server_response_line(&mut self.reader)
                .await?
                .ok_or_else(|| {
                    ImapError::Protocol("upstream EOF during forwarded command".into())
                })?;
            let parsed = parse_server_response(&line)?;
            if let ServerResponse::Tagged { tag, .. } = &parsed {
                if tag == &upstream_tag {
                    let rewritten_tagged = rewrite_line_tag(&line, &upstream_tag, client_tag);
                    return Ok((untagged_raw, rewritten_tagged));
                }
            }
            if let ServerResponse::Untagged(UntaggedResponse::Capability(caps)) = &parsed {
                self.capabilities = caps.clone();
            }
            untagged_raw.push(line);
        }
    }

    pub async fn capability(&mut self) -> Result<Vec<String>> {
        let (untagged, _, _) = self.send_raw_command("CAPABILITY").await?;
        for resp in untagged {
            if let ServerResponse::Untagged(UntaggedResponse::Capability(caps)) = resp {
                self.capabilities = caps;
            }
        }
        Ok(self.capabilities.clone())
    }

    pub async fn login(&mut self, user: &str, password: &str) -> Result<()> {
        let tag = self.next_tag();
        let u_wire = format_imap_string(user);
        let p_wire = format_imap_string(password);

        self.writer.write_all(tag.as_bytes()).await?;
        self.writer.write_all(b" LOGIN ").await?;
        self.write_str_or_literal(&u_wire).await?;
        self.writer.write_all(b" ").await?;
        self.write_str_or_literal(&p_wire).await?;
        self.writer.write_all(b"\r\n").await?;
        self.writer.flush().await?;

        self.read_until_tagged(&tag)
            .await
            .map(|_| ())
            .map_err(|e| ImapError::AuthFailed(e.to_string()))
    }

    async fn write_str_or_literal(&mut self, wire: &[u8]) -> Result<()> {
        if wire.starts_with(b"{") {
            if let Some(crlf) = wire.windows(2).position(|w| w == b"\r\n") {
                let prefix = &wire[..crlf + 2];
                let body = &wire[crlf + 2..];
                self.writer.write_all(prefix).await?;
                self.writer.flush().await?;
                let cont = read_server_response_line(&mut self.reader)
                    .await?
                    .ok_or_else(|| ImapError::Protocol("EOF waiting for continuation".into()))?;
                if !matches!(
                    parse_server_response(&cont)?,
                    ServerResponse::Continuation(_)
                ) {
                    return Err(ImapError::Protocol("expected '+' continuation".into()));
                }
                self.writer.write_all(body).await?;
                return Ok(());
            }
        }
        self.writer.write_all(wire).await?;
        Ok(())
    }

    pub async fn authenticate_plain(&mut self, user: &str, password: &str) -> Result<()> {
        let payload = format!("\0{user}\0{password}");
        let b64 = STANDARD.encode(payload.as_bytes());
        let tag = self.next_tag();

        if self.has_capability("SASL-IR") {
            let line = format!("{tag} AUTHENTICATE PLAIN {b64}\r\n");
            self.writer.write_all(line.as_bytes()).await?;
            self.writer.flush().await?;
        } else {
            let line = format!("{tag} AUTHENTICATE PLAIN\r\n");
            self.writer.write_all(line.as_bytes()).await?;
            self.writer.flush().await?;
            let cont = read_server_response_line(&mut self.reader)
                .await?
                .ok_or_else(|| ImapError::AuthFailed("EOF during AUTHENTICATE PLAIN".into()))?;
            if !matches!(
                parse_server_response(&cont)?,
                ServerResponse::Continuation(_)
            ) {
                return Err(ImapError::AuthFailed(
                    "expected '+' for AUTHENTICATE PLAIN".into(),
                ));
            }
            self.writer
                .write_all(format!("{b64}\r\n").as_bytes())
                .await?;
            self.writer.flush().await?;
        }

        self.read_until_tagged(&tag)
            .await
            .map(|_| ())
            .map_err(|e| ImapError::AuthFailed(e.to_string()))
    }

    pub async fn authenticate_xoauth2(&mut self, user: &str, access_token: &str) -> Result<()> {
        let ir = format_xoauth2_sasl(user, access_token);
        let tag = self.next_tag();
        let cmd = format!("{tag} AUTHENTICATE XOAUTH2 {ir}\r\n");
        self.writer.write_all(cmd.as_bytes()).await?;
        self.writer.flush().await?;

        loop {
            let line = read_server_response_line(&mut self.reader)
                .await?
                .ok_or_else(|| ImapError::AuthFailed("EOF during XOAUTH2".into()))?;
            match parse_server_response(&line)? {
                ServerResponse::Continuation(challenge) => {
                    warn!(challenge = %challenge, "XOAUTH2 error challenge received, aborting auth");
                    self.writer.write_all(b"\r\n").await?;
                    self.writer.flush().await?;
                }
                ServerResponse::Tagged {
                    tag: resp_tag,
                    kind,
                    text,
                    code,
                } if resp_tag == tag => {
                    if let Some(ResponseCode::Capability(caps)) = code {
                        self.capabilities = caps;
                    }
                    return match kind {
                        StatusKind::Ok => Ok(()),
                        _ => Err(ImapError::AuthFailed(format!("XOAUTH2 failed: {text}"))),
                    };
                }
                ServerResponse::Untagged(UntaggedResponse::Capability(caps)) => {
                    self.capabilities = caps;
                }
                _ => {}
            }
        }
    }

    pub async fn select(&mut self, folder: &str) -> Result<MailboxState> {
        self.select_or_examine(folder, false).await
    }

    pub async fn examine(&mut self, folder: &str) -> Result<MailboxState> {
        self.select_or_examine(folder, true).await
    }

    async fn select_or_examine(&mut self, folder: &str, examine: bool) -> Result<MailboxState> {
        let verb = if examine { "EXAMINE" } else { "SELECT" };
        let arg = format_mailbox_arg(folder);
        let (untagged, code, _) = self.send_raw_command(&format!("{verb} {arg}")).await?;

        let mut uidvalidity = 0u32;
        let mut uidnext = None;
        let mut exists = 0u32;
        let mut read_only = matches!(code, Some(ResponseCode::ReadOnly)) || examine;

        for resp in untagged {
            if let ServerResponse::Untagged(u) = resp {
                match u {
                    UntaggedResponse::Exists(n) => exists = n,
                    UntaggedResponse::StatusResponse { code: Some(c), .. } => match c {
                        ResponseCode::UidValidity(uv) => uidvalidity = uv,
                        ResponseCode::UidNext(un) => uidnext = Some(un),
                        ResponseCode::ReadOnly => read_only = true,
                        ResponseCode::ReadWrite => read_only = false,
                        _ => {}
                    },
                    _ => {}
                }
            }
        }

        let state = MailboxState {
            name: folder.to_string(),
            uidvalidity,
            uidnext,
            exists,
            read_only,
        };
        self.selected_mailbox = Some(state.clone());
        Ok(state)
    }

    pub async fn list(&mut self, reference: &str, pattern: &str) -> Result<Vec<ListEntry>> {
        let r = format_mailbox_arg(if reference.is_empty() {
            "\"\""
        } else {
            reference
        });
        let ref_arg = if reference.is_empty() {
            "\"\"".to_string()
        } else {
            r
        };
        let pat_arg = format_mailbox_arg(pattern);
        let (untagged, _, _) = self
            .send_raw_command(&format!("LIST {ref_arg} {pat_arg}"))
            .await?;

        let mut out = Vec::new();
        for resp in untagged {
            if let ServerResponse::Untagged(UntaggedResponse::List {
                flags,
                delimiter,
                mailbox,
            }) = resp
            {
                out.push(ListEntry {
                    flags,
                    delimiter,
                    mailbox,
                });
            }
        }
        Ok(out)
    }

    pub async fn create(&mut self, folder: &str) -> Result<()> {
        let arg = format_mailbox_arg(folder);
        self.send_raw_command(&format!("CREATE {arg}"))
            .await
            .map(|_| ())
    }

    pub async fn status(&mut self, folder: &str, items: &[&str]) -> Result<StatusResult> {
        let arg = format_mailbox_arg(folder);
        let items_str = items.join(" ");
        let (untagged, _, _) = self
            .send_raw_command(&format!("STATUS {arg} ({items_str})"))
            .await?;

        let mut res = StatusResult {
            mailbox: folder.to_string(),
            ..Default::default()
        };
        for resp in untagged {
            if let ServerResponse::Untagged(UntaggedResponse::Status { mailbox, items }) = resp {
                res.mailbox = mailbox;
                for (k, v) in items {
                    match k.as_str() {
                        "MESSAGES" => res.messages = Some(v as u32),
                        "RECENT" => res.recent = Some(v as u32),
                        "UIDNEXT" => res.uidnext = Some(v as u32),
                        "UIDVALIDITY" => res.uidvalidity = Some(v as u32),
                        "UNSEEN" => res.unseen = Some(v as u32),
                        _ => {}
                    }
                }
            }
        }
        Ok(res)
    }

    pub async fn noop(&mut self) -> Result<Vec<UntaggedResponse>> {
        let (untagged, _, _) = self.send_raw_command("NOOP").await?;
        Ok(untagged
            .into_iter()
            .filter_map(|r| match r {
                ServerResponse::Untagged(u) => Some(u),
                _ => None,
            })
            .collect())
    }

    /// Sends `<tag> IDLE\r\n`, waits for `+` continuation, and returns the tag for [`Self::finish_idle`].
    pub async fn start_idle(&mut self) -> Result<String> {
        let tag = self.next_tag();
        self.writer
            .write_all(format!("{tag} IDLE\r\n").as_bytes())
            .await?;
        self.writer.flush().await?;

        loop {
            let line = read_server_response_line(&mut self.reader)
                .await?
                .ok_or_else(|| ImapError::Protocol("upstream EOF starting IDLE".into()))?;
            match parse_server_response(&line)? {
                ServerResponse::Continuation(_) => return Ok(tag),
                ServerResponse::Tagged {
                    tag: rtag,
                    kind,
                    text,
                    ..
                } if rtag == tag => {
                    return Err(ImapError::ServerRejected {
                        status: format!("{kind:?}"),
                        text,
                    });
                }
                _ => {}
            }
        }
    }

    /// Reads a single untagged line while in `IDLE`. Cancel-safe when used with a caller-owned buffer.
    pub async fn read_idle_line(&mut self, buf: &mut Vec<u8>) -> Result<Option<RawImapLine>> {
        use tokio::io::AsyncBufReadExt;
        buf.clear();
        let n = self.reader.read_until(b'\n', buf).await?;
        if n == 0 {
            return Ok(None);
        }
        let mut end = buf.len();
        if end > 0 && buf[end - 1] == b'\n' {
            end -= 1;
        }
        if end > 0 && buf[end - 1] == b'\r' {
            end -= 1;
        }
        Ok(Some(RawImapLine::from_text(&buf[..end])))
    }

    /// Terminates an active `IDLE` session by sending `DONE\r\n` and reading until `<tag> OK`.
    pub async fn finish_idle(&mut self, tag: &str) -> Result<Vec<ServerResponse>> {
        self.writer.write_all(b"DONE\r\n").await?;
        self.writer.flush().await?;
        let (untagged, _, _) = self.read_until_tagged(tag).await?;
        Ok(untagged)
    }

    /// Enters RFC 2177 `IDLE`, waiting up to `timeout` for a mailbox update, then sends `DONE`.
    pub async fn idle_wait(&mut self, timeout: Duration) -> Result<IdleOutcome> {
        let tag = self.start_idle().await?;
        let mut buf = Vec::new();
        let outcome = match tokio::time::timeout(timeout, self.read_idle_line(&mut buf)).await {
            Err(_) => IdleOutcome::Timeout,
            Ok(Err(e)) => return Err(e),
            Ok(Ok(None)) => return Err(ImapError::Protocol("upstream EOF during IDLE".into())),
            Ok(Ok(Some(line))) => match parse_server_response(&line)? {
                ServerResponse::Untagged(UntaggedResponse::Exists(n)) => IdleOutcome::Exists(n),
                ServerResponse::Untagged(UntaggedResponse::StatusResponse {
                    kind: StatusKind::Bye,
                    ..
                }) => return Ok(IdleOutcome::ServerBye),
                _ => IdleOutcome::OtherUpdate,
            },
        };

        let _ = self.finish_idle(&tag).await?;
        Ok(outcome)
    }

    pub async fn uid_search(&mut self, criteria: &str) -> Result<Vec<u32>> {
        let (untagged, _, _) = self
            .send_raw_command(&format!("UID SEARCH {criteria}"))
            .await?;
        let mut uids = Vec::new();
        for resp in untagged {
            if let ServerResponse::Untagged(UntaggedResponse::Search(found)) = resp {
                uids.extend(found);
            }
        }
        uids.sort_unstable();
        uids.dedup();
        Ok(uids)
    }

    pub async fn uid_fetch_raw(&mut self, uid: u32) -> Result<Option<Vec<u8>>> {
        let (untagged, _, _) = self
            .send_raw_command(&format!("UID FETCH {uid} (UID BODY.PEEK[])"))
            .await?;
        for resp in untagged {
            if let ServerResponse::Untagged(UntaggedResponse::Fetch { items, .. }) = resp {
                for item in items {
                    if let FetchAttr::BodySection {
                        data: Some(bytes), ..
                    } = item
                    {
                        return Ok(Some(bytes));
                    }
                }
            }
        }
        Ok(None)
    }

    pub async fn uid_fetch_metadata(&mut self, uid_set: &str) -> Result<Vec<MessageEnvelopeMeta>> {
        let (untagged, _, _) = self
            .send_raw_command(&format!(
                "UID FETCH {uid_set} (UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE)"
            ))
            .await?;
        let mut out = Vec::new();
        for resp in untagged {
            if let ServerResponse::Untagged(UntaggedResponse::Fetch { seq, items }) = resp {
                let mut uid = 0u32;
                let mut flags = Vec::new();
                let mut internal_date = None;
                let mut rfc822_size = None;
                let mut envelope = None;
                for item in items {
                    match item {
                        FetchAttr::Uid(u) => uid = u,
                        FetchAttr::Flags(f) => flags = f,
                        FetchAttr::InternalDate(d) => internal_date = Some(d),
                        FetchAttr::Rfc822Size(s) => rfc822_size = Some(s),
                        FetchAttr::Envelope(e) => envelope = Some(e),
                        _ => {}
                    }
                }
                if uid != 0 {
                    out.push(MessageEnvelopeMeta {
                        seq,
                        uid,
                        flags,
                        internal_date,
                        rfc822_size,
                        envelope,
                    });
                }
            }
        }
        Ok(out)
    }

    pub async fn uid_move(&mut self, uid_set: &str, dest_folder: &str) -> Result<MoveResult> {
        let dst_arg = format_mailbox_arg(dest_folder);
        if self.has_capability("MOVE") {
            let (untagged, code, _) = self
                .send_raw_command(&format!("UID MOVE {uid_set} {dst_arg}"))
                .await?;
            return Ok(extract_copyuid(code, &untagged));
        }

        // RFC 6851 fallback: UID COPY + UID STORE +FLAGS.SILENT (\Deleted) + UID EXPUNGE / EXPUNGE
        let res = self.uid_copy(uid_set, dest_folder).await?;
        self.uid_store(uid_set, "+FLAGS.SILENT", &["\\Deleted"])
            .await?;
        if self.has_capability("UIDPLUS") {
            let _ = self
                .send_raw_command(&format!("UID EXPUNGE {uid_set}"))
                .await;
        } else {
            let _ = self.send_raw_command("EXPUNGE").await;
        }
        Ok(res)
    }

    pub async fn uid_copy(&mut self, uid_set: &str, dest_folder: &str) -> Result<MoveResult> {
        let dst_arg = format_mailbox_arg(dest_folder);
        let (untagged, code, _) = self
            .send_raw_command(&format!("UID COPY {uid_set} {dst_arg}"))
            .await?;
        Ok(extract_copyuid(code, &untagged))
    }

    pub async fn uid_store(&mut self, uid_set: &str, flags_op: &str, flags: &[&str]) -> Result<()> {
        let flag_list = flags.join(" ");
        self.send_raw_command(&format!("UID STORE {uid_set} {flags_op} ({flag_list})"))
            .await
            .map(|_| ())
    }

    pub async fn logout(&mut self) -> Result<()> {
        let _ = self.send_raw_command("LOGOUT").await;
        Ok(())
    }
}

fn extract_copyuid(code: Option<ResponseCode>, untagged: &[ServerResponse]) -> MoveResult {
    if let Some(ResponseCode::CopyUid {
        uidvalidity,
        dst_uids,
        ..
    }) = code
    {
        return MoveResult {
            dst_uidvalidity: Some(uidvalidity),
            first_dst_uid: parse_first_uid(&dst_uids),
        };
    }
    for resp in untagged {
        if let ServerResponse::Untagged(UntaggedResponse::StatusResponse {
            code:
                Some(ResponseCode::CopyUid {
                    uidvalidity,
                    dst_uids,
                    ..
                }),
            ..
        }) = resp
        {
            return MoveResult {
                dst_uidvalidity: Some(*uidvalidity),
                first_dst_uid: parse_first_uid(dst_uids),
            };
        }
    }
    MoveResult::default()
}

fn parse_first_uid(spec: &str) -> Option<u32> {
    let first_part = spec.split(',').next()?.trim();
    let num = first_part.split(':').next()?.trim();
    num.parse::<u32>().ok()
}

fn rewrite_line_tag(line: &RawImapLine, old_tag: &str, new_tag: &str) -> RawImapLine {
    let mut parts = line.parts.clone();
    if let Some(RawPart::Text(first)) = parts.first_mut() {
        if let Some(rest) = first.strip_prefix(old_tag.as_bytes()) {
            let mut out = new_tag.as_bytes().to_vec();
            out.extend_from_slice(rest);
            *first = out;
        }
    }
    RawImapLine { parts }
}

/// Builds a `rustls::ClientConfig` trusting macOS system root certificates (`/etc/ssl/cert.pem`).
pub fn build_default_client_tls_config() -> Result<Arc<ClientConfig>> {
    let mut root_store = RootCertStore::empty();
    let pem_path = std::path::Path::new("/etc/ssl/cert.pem");
    if pem_path.exists() {
        let file = std::fs::File::open(pem_path)
            .map_err(|e| ImapError::Tls(format!("failed to open /etc/ssl/cert.pem: {e}")))?;
        let mut reader = StdBufReader::new(file);
        for der in rustls_pemfile::certs(&mut reader).flatten() {
            let _ = root_store.add(der);
        }
    }

    if root_store.is_empty() {
        // Fallback: query macOS SystemRootCertificates keychain via `/usr/bin/security`.
        if let Ok(output) = std::process::Command::new("/usr/bin/security")
            .args([
                "find-certificate",
                "-a",
                "-p",
                "/System/Library/Keychains/SystemRootCertificates.keychain",
            ])
            .output()
        {
            if output.status.success() {
                let mut reader = StdBufReader::new(output.stdout.as_slice());
                for der in rustls_pemfile::certs(&mut reader).flatten() {
                    let _ = root_store.add(der);
                }
            }
        }
    }

    if root_store.is_empty() {
        return Err(ImapError::Tls(
            "no trusted root certificates found on system".into(),
        ));
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ImapError::Tls(e.to_string()))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}
