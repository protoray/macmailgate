use async_trait::async_trait;
use chrono::Utc;
use macmailgate_core::{
    keys, AccountConfig, AppConfig, AuthKind, Database, EngineHealth, EngineState,
    MemorySecretStore, ProxyConfig, ScanReport, ScanStatus, ScannerConfig, SecretStore,
    StorageConfig, Verdict,
};
use macmailgate_imap::codec::{
    parse_server_response, read_client_command_line, sequence_set_contains,
    serialize_fetch_response, ClientCommand, FetchAttr, ImapValue, ServerResponse,
    UntaggedResponse,
};
use macmailgate_imap::{
    AsyncReadWrite, CustomStreamFactory, DefangedView, MailGate, MessageScanner, ProxyServer,
    QuarantineViewCache, TransportResolver, UpstreamClient, UpstreamTransport,
};
use macmailgate_ipc::IpcEvent;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, RwLock};

#[derive(Clone)]
struct MockMessage {
    uid: u32,
    flags: Vec<String>,
    raw: Vec<u8>,
}

struct MockFolder {
    uidvalidity: u32,
    next_uid: u32,
    messages: Vec<MockMessage>,
}

struct MockServerState {
    folders: HashMap<String, MockFolder>,
    next_uidvalidity: u32,
}

impl MockServerState {
    fn new() -> Self {
        let mut folders = HashMap::new();
        folders.insert(
            "INBOX".to_string(),
            MockFolder {
                uidvalidity: 1001,
                next_uid: 1,
                messages: Vec::new(),
            },
        );
        folders.insert(
            "Junk".to_string(),
            MockFolder {
                uidvalidity: 1002,
                next_uid: 1,
                messages: Vec::new(),
            },
        );
        Self {
            folders,
            next_uidvalidity: 1003,
        }
    }

    fn inject(&mut self, folder: &str, raw: &[u8], seen: bool) -> u32 {
        let f = self.folders.entry(folder.to_string()).or_insert_with(|| {
            let uv = self.next_uidvalidity;
            self.next_uidvalidity += 1;
            MockFolder {
                uidvalidity: uv,
                next_uid: 1,
                messages: Vec::new(),
            }
        });
        let uid = f.next_uid;
        f.next_uid += 1;
        let flags = if seen {
            vec!["\\Seen".to_string()]
        } else {
            Vec::new()
        };
        f.messages.push(MockMessage {
            uid,
            flags,
            raw: raw.to_vec(),
        });
        uid
    }

    fn folder_messages(&self, folder: &str) -> Vec<MockMessage> {
        self.folders
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(folder))
            .map(|(_, v)| v.messages.clone())
            .unwrap_or_default()
    }
}

fn make_mock_upstream_factory(state: Arc<Mutex<MockServerState>>) -> CustomStreamFactory {
    Arc::new(move || {
        let st = Arc::clone(&state);
        Box::pin(async move {
            let (client_side, server_side) = tokio::io::duplex(256 * 1024);
            tokio::spawn(async move {
                let _ = run_mock_upstream_conn(server_side, st).await;
            });
            let boxed: Box<dyn AsyncReadWrite> = Box::new(client_side);
            Ok(boxed)
        })
    })
}

async fn run_mock_upstream_conn<S>(
    stream: S,
    state: Arc<Mutex<MockServerState>>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);

    w.write_all(
        b"* OK [CAPABILITY IMAP4rev1 IDLE UIDPLUS MOVE LITERAL+ CONDSTORE] Mock IMAP Ready\r\n",
    )
    .await?;
    w.flush().await?;

    let mut selected: Option<String> = None;

    loop {
        let Some(raw_line) = read_client_command_line(&mut reader, Some(&mut w)).await? else {
            return Ok(());
        };
        let cmd = ClientCommand::parse(raw_line)?;
        let (eff_name, is_uid, eff_args) = cmd.effective_command();
        let upper = eff_name.to_ascii_uppercase();

        match upper.as_str() {
            "CAPABILITY" => {
                w.write_all(b"* CAPABILITY IMAP4rev1 IDLE UIDPLUS MOVE LITERAL+ CONDSTORE\r\n")
                    .await?;
                w.write_all(format!("{} OK CAPABILITY completed\r\n", cmd.tag).as_bytes())
                    .await?;
            }
            "LOGIN" => {
                w.write_all(
                    format!(
                        "{} OK [CAPABILITY IMAP4rev1 IDLE UIDPLUS MOVE LITERAL+] Logged in\r\n",
                        cmd.tag
                    )
                    .as_bytes(),
                )
                .await?;
            }
            "NOOP" => {
                w.write_all(format!("{} OK NOOP completed\r\n", cmd.tag).as_bytes())
                    .await?;
            }
            "LOGOUT" => {
                w.write_all(b"* BYE Mock server closing\r\n").await?;
                w.write_all(format!("{} OK LOGOUT completed\r\n", cmd.tag).as_bytes())
                    .await?;
                w.flush().await?;
                return Ok(());
            }
            "CREATE" => {
                let name = eff_args
                    .first()
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                {
                    let mut st = state.lock().unwrap();
                    if !st.folders.keys().any(|k| k.eq_ignore_ascii_case(&name)) {
                        let uv = st.next_uidvalidity;
                        st.next_uidvalidity += 1;
                        st.folders.insert(
                            name,
                            MockFolder {
                                uidvalidity: uv,
                                next_uid: 1,
                                messages: Vec::new(),
                            },
                        );
                    }
                }
                w.write_all(format!("{} OK CREATE completed\r\n", cmd.tag).as_bytes())
                    .await?;
            }
            "LIST" => {
                let pat = eff_args.get(1).and_then(|v| v.as_str()).unwrap_or("*");
                let names: Vec<String> = {
                    let st = state.lock().unwrap();
                    st.folders.keys().cloned().collect()
                };
                for name in names {
                    if pat == "*" || pat == "%" || name.eq_ignore_ascii_case(pat) {
                        w.write_all(format!("* LIST () \"/\" \"{name}\"\r\n").as_bytes())
                            .await?;
                    }
                }
                w.write_all(format!("{} OK LIST completed\r\n", cmd.tag).as_bytes())
                    .await?;
            }
            "STATUS" => {
                let folder = eff_args.first().and_then(|v| v.as_str()).unwrap_or("INBOX");
                let resp = {
                    let st = state.lock().unwrap();
                    if let Some((_, f)) = st
                        .folders
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(folder))
                    {
                        let unseen = f
                            .messages
                            .iter()
                            .filter(|m| !m.flags.iter().any(|fl| fl.eq_ignore_ascii_case("\\Seen")))
                            .count();
                        Some((f.messages.len(), f.uidvalidity, f.next_uid, unseen))
                    } else {
                        None
                    }
                };
                if let Some((msgs, uv, un, unseen)) = resp {
                    w.write_all(
                        format!(
                            "* STATUS \"{folder}\" (MESSAGES {msgs} UIDVALIDITY {uv} UIDNEXT {un} UNSEEN {unseen})\r\n"
                        )
                        .as_bytes(),
                    )
                    .await?;
                    w.write_all(format!("{} OK STATUS completed\r\n", cmd.tag).as_bytes())
                        .await?;
                } else {
                    w.write_all(format!("{} NO No such mailbox\r\n", cmd.tag).as_bytes())
                        .await?;
                }
            }
            "SELECT" | "EXAMINE" => {
                let folder = eff_args
                    .first()
                    .and_then(|v| v.as_str())
                    .unwrap_or("INBOX")
                    .to_string();
                let info = {
                    let st = state.lock().unwrap();
                    st.folders
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(&folder))
                        .map(|(k, f)| (k.clone(), f.messages.len(), f.uidvalidity, f.next_uid))
                };
                if let Some((canonical, count, uv, un)) = info {
                    selected = Some(canonical);
                    w.write_all(b"* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n")
                        .await?;
                    w.write_all(format!("* {count} EXISTS\r\n").as_bytes())
                        .await?;
                    w.write_all(b"* 0 RECENT\r\n").await?;
                    w.write_all(format!("* OK [UIDVALIDITY {uv}] UIDs valid\r\n").as_bytes())
                        .await?;
                    w.write_all(format!("* OK [UIDNEXT {un}] Predicted next UID\r\n").as_bytes())
                        .await?;
                    w.write_all(b"* OK [HIGHESTMODSEQ 99] modseq\r\n").await?;
                    w.write_all(
                        format!("{} OK [READ-WRITE] {upper} completed\r\n", cmd.tag).as_bytes(),
                    )
                    .await?;
                } else {
                    w.write_all(format!("{} NO No such mailbox\r\n", cmd.tag).as_bytes())
                        .await?;
                }
            }
            "SEARCH" => {
                let cur = selected.clone().unwrap_or_else(|| "INBOX".into());
                let query = eff_args
                    .iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
                    .to_ascii_uppercase();
                let results: Vec<u32> = {
                    let st = state.lock().unwrap();
                    let f = &st.folders[&cur];
                    let max_uid = f.messages.iter().map(|m| m.uid).max().unwrap_or(0);
                    f.messages
                        .iter()
                        .enumerate()
                        .filter(|(_, m)| {
                            if query.contains("UNSEEN") {
                                !m.flags.iter().any(|fl| fl.eq_ignore_ascii_case("\\Seen"))
                            } else if let Some(rest) = query.strip_prefix("UID ") {
                                sequence_set_contains(rest.trim(), m.uid, max_uid)
                            } else {
                                true
                            }
                        })
                        .map(|(idx, m)| if is_uid { m.uid } else { (idx + 1) as u32 })
                        .collect()
                };
                let joined = results
                    .iter()
                    .map(|u| u.to_string())
                    .collect::<Vec<_>>()
                    .join(" ");
                let line = if joined.is_empty() {
                    "* SEARCH\r\n".to_string()
                } else {
                    format!("* SEARCH {joined}\r\n")
                };
                w.write_all(line.as_bytes()).await?;
                w.write_all(format!("{} OK SEARCH completed\r\n", cmd.tag).as_bytes())
                    .await?;
            }
            "FETCH" => {
                let cur = selected.clone().unwrap_or_else(|| "INBOX".into());
                let set = eff_args.first().and_then(|v| v.as_str()).unwrap_or("1:*");
                let items_req: Vec<String> = match eff_args.get(1) {
                    Some(ImapValue::List(l)) => l
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect(),
                    Some(v) => v.as_str().map(|s| vec![s.to_string()]).unwrap_or_default(),
                    None => vec!["FLAGS".to_string()],
                };
                let msgs: Vec<(u32, MockMessage)> = {
                    let st = state.lock().unwrap();
                    let f = &st.folders[&cur];
                    let max_id = if is_uid {
                        f.messages.iter().map(|m| m.uid).max().unwrap_or(0)
                    } else {
                        f.messages.len() as u32
                    };
                    f.messages
                        .iter()
                        .enumerate()
                        .filter_map(|(i, m)| {
                            let seq = (i + 1) as u32;
                            let id = if is_uid { m.uid } else { seq };
                            if sequence_set_contains(set, id, max_id) {
                                Some((seq, m.clone()))
                            } else {
                                None
                            }
                        })
                        .collect()
                };
                for (seq, m) in msgs {
                    let mut attrs = Vec::new();
                    if is_uid {
                        attrs.push(FetchAttr::Uid(m.uid));
                    }
                    for req in &items_req {
                        let up = req.to_ascii_uppercase();
                        match up.as_str() {
                            "UID" => {
                                if !is_uid {
                                    attrs.push(FetchAttr::Uid(m.uid));
                                }
                            }
                            "FLAGS" => attrs.push(FetchAttr::Flags(m.flags.clone())),
                            "INTERNALDATE" => attrs.push(FetchAttr::InternalDate(
                                "01-Dec-2026 10:00:00 +0000".to_string(),
                            )),
                            "RFC822.SIZE" => attrs.push(FetchAttr::Rfc822Size(m.raw.len() as u64)),
                            "ENVELOPE" => attrs.push(FetchAttr::Envelope(ImapValue::List(vec![
                                ImapValue::Quoted("Mon, 1 Dec 2026 10:00:00 +0000".into()),
                                ImapValue::Quoted("Mock Subject".into()),
                            ]))),
                            "BODYSTRUCTURE" => {
                                attrs.push(FetchAttr::BodyStructure(ImapValue::List(vec![
                                    ImapValue::Quoted("TEXT".into()),
                                    ImapValue::Quoted("PLAIN".into()),
                                ])))
                            }
                            "BODY[]" | "BODY.PEEK[]" | "RFC822" => {
                                attrs.push(FetchAttr::BodySection {
                                    section: if up == "RFC822" {
                                        "RFC822".into()
                                    } else {
                                        "BODY[]".into()
                                    },
                                    origin: None,
                                    data: Some(m.raw.clone()),
                                });
                            }
                            _ => {}
                        }
                    }
                    w.write_all(&serialize_fetch_response(seq, &attrs)).await?;
                }
                w.write_all(format!("{} OK FETCH completed\r\n", cmd.tag).as_bytes())
                    .await?;
            }
            "MOVE" => {
                let cur = selected.clone().unwrap_or_else(|| "INBOX".into());
                let set = eff_args.first().and_then(|v| v.as_str()).unwrap_or("");
                let dest = eff_args.get(1).and_then(|v| v.as_str()).unwrap_or("");
                let copyuid = {
                    let mut st = state.lock().unwrap();
                    let max_id = {
                        let f = &st.folders[&cur];
                        if is_uid {
                            f.messages.iter().map(|m| m.uid).max().unwrap_or(0)
                        } else {
                            f.messages.len() as u32
                        }
                    };
                    let mut moved = Vec::new();
                    let mut src_uids = Vec::new();
                    {
                        let f = st.folders.get_mut(&cur).unwrap();
                        let mut remaining = Vec::new();
                        for (idx, m) in f.messages.drain(..).enumerate() {
                            let id = if is_uid { m.uid } else { (idx + 1) as u32 };
                            if sequence_set_contains(set, id, max_id) {
                                src_uids.push(m.uid);
                                moved.push(m);
                            } else {
                                remaining.push(m);
                            }
                        }
                        f.messages = remaining;
                    }
                    let dst_uv;
                    let mut dst_uids = Vec::new();
                    {
                        if !st.folders.keys().any(|k| k.eq_ignore_ascii_case(dest)) {
                            let uv = st.next_uidvalidity;
                            st.next_uidvalidity += 1;
                            st.folders.insert(
                                dest.to_string(),
                                MockFolder {
                                    uidvalidity: uv,
                                    next_uid: 1,
                                    messages: Vec::new(),
                                },
                            );
                        }
                        let dst_key = st
                            .folders
                            .keys()
                            .find(|k| k.eq_ignore_ascii_case(dest))
                            .unwrap()
                            .clone();
                        let dst_f = st.folders.get_mut(&dst_key).unwrap();
                        dst_uv = dst_f.uidvalidity;
                        for mut m in moved {
                            let new_uid = dst_f.next_uid;
                            dst_f.next_uid += 1;
                            m.uid = new_uid;
                            dst_uids.push(new_uid);
                            dst_f.messages.push(m);
                        }
                    }
                    (dst_uv, src_uids, dst_uids)
                };
                if !copyuid.1.is_empty() {
                    let s = copyuid
                        .1
                        .iter()
                        .map(|u| u.to_string())
                        .collect::<Vec<_>>()
                        .join(",");
                    let d = copyuid
                        .2
                        .iter()
                        .map(|u| u.to_string())
                        .collect::<Vec<_>>()
                        .join(",");
                    w.write_all(
                        format!("* OK [COPYUID {} {s} {d}] Moved\r\n", copyuid.0).as_bytes(),
                    )
                    .await?;
                }
                w.write_all(format!("{} OK MOVE completed\r\n", cmd.tag).as_bytes())
                    .await?;
            }
            "IDLE" => {
                w.write_all(b"+ idling\r\n").await?;
                w.flush().await?;
                let mut buf = String::new();
                loop {
                    buf.clear();
                    let n = reader.read_line(&mut buf).await?;
                    if n == 0 || buf.trim().eq_ignore_ascii_case("DONE") {
                        break;
                    }
                }
                w.write_all(format!("{} OK IDLE terminated\r\n", cmd.tag).as_bytes())
                    .await?;
            }
            _ => {
                w.write_all(format!("{} OK {upper} completed\r\n", cmd.tag).as_bytes())
                    .await?;
            }
        }
        w.flush().await?;
    }
}

struct MockScanner {
    fail_open: AtomicBool,
    trained_spam: Mutex<Vec<Vec<u8>>>,
    trained_ham: Mutex<Vec<Vec<u8>>>,
}

impl MockScanner {
    fn new() -> Self {
        Self {
            fail_open: AtomicBool::new(false),
            trained_spam: Mutex::new(Vec::new()),
            trained_ham: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl MessageScanner for MockScanner {
    async fn scan(&self, _account: &AccountConfig, raw: &[u8]) -> ScanReport {
        let sha256 = hex::encode(Sha256::digest(raw));
        let text = String::from_utf8_lossy(raw);
        let msg_id = text
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("message-id:"))
            .map(|l| l.split_once(':').unwrap().1.trim().to_string());
        let subject = text
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("subject:"))
            .map(|l| l.split_once(':').unwrap().1.trim().to_string())
            .unwrap_or_default();

        if self.fail_open.load(Ordering::SeqCst) {
            return ScanReport {
                message_id: msg_id,
                content_sha256: sha256,
                from_addr: "sender@example.com".into(),
                subject_summary: subject,
                verdict: Verdict::Clean,
                status: ScanStatus::Incomplete,
                total_score: 0.0,
                findings: vec![],
                attachments: vec![],
                skipped_engines: vec!["clamd".into()],
                error_reason: Some("clamd unavailable".into()),
                scanned_at: Utc::now(),
            };
        }

        let verdict = if text.contains("RAW_MALWARE_PAYLOAD") || text.contains("X-MALWARE") {
            Verdict::Malware
        } else if text.contains("X-PHISH") {
            Verdict::Phishing
        } else if text.contains("X-SPAM") {
            Verdict::Spam
        } else {
            Verdict::Clean
        };

        ScanReport {
            message_id: msg_id,
            content_sha256: sha256,
            from_addr: "sender@example.com".into(),
            subject_summary: subject,
            verdict,
            status: ScanStatus::Complete,
            total_score: if verdict == Verdict::Clean { 0.0 } else { 10.0 },
            findings: vec![],
            attachments: vec![],
            skipped_engines: vec![],
            error_reason: None,
            scanned_at: Utc::now(),
        }
    }

    async fn train(&self, raw: &[u8], is_spam: bool) -> anyhow::Result<usize> {
        if is_spam {
            self.trained_spam.lock().unwrap().push(raw.to_vec());
        } else {
            self.trained_ham.lock().unwrap().push(raw.to_vec());
        }
        Ok(5)
    }

    fn defang(&self, raw: &[u8], report: &ScanReport) -> DefangedView {
        let text = String::from_utf8_lossy(raw);
        let from = text
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("from:"))
            .unwrap_or("From: unknown@example.com");
        let subject = text
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("subject:"))
            .unwrap_or("Subject: Quarantined");
        let defanged_rfc822 = format!(
            "{from}\r\n{subject}\r\nContent-Type: text/plain; charset=\"UTF-8\"\r\n\r\n[MACMAILGATE DEFANGED - {}]\r\nOriginal dangerous content stripped.\r\n",
            report.verdict.label()
        );
        DefangedView::from_raw_rfc822(defanged_rfc822.into_bytes())
    }

    async fn engine_health(&self) -> Vec<EngineHealth> {
        vec![EngineHealth {
            name: "mock".into(),
            state: EngineState::Ready,
            detail: "ok".into(),
        }]
    }

    async fn reload_yara(&self) -> anyhow::Result<usize> {
        Ok(0)
    }
}

struct TestHarness {
    upstream_state: Arc<Mutex<MockServerState>>,
    upstream_factory: CustomStreamFactory,
    proxy: Arc<ProxyServer>,
    account: AccountConfig,
    db: Arc<Database>,
    _secrets: Arc<MemorySecretStore>,
    scanner: Arc<MockScanner>,
    gate: Arc<MailGate>,
    _event_rx: broadcast::Receiver<IpcEvent>,
}

impl TestHarness {
    async fn start(recent_unread_window: usize) -> Self {
        let upstream_state = Arc::new(Mutex::new(MockServerState::new()));
        let upstream_factory = make_mock_upstream_factory(Arc::clone(&upstream_state));

        let account = AccountConfig {
            id: "acc-test".into(),
            display_name: "Test Account".into(),
            local_username: "alice@local".into(),
            upstream_host: "127.0.0.1".into(),
            upstream_port: 1993,
            upstream_username: "alice@upstream.example".into(),
            auth_kind: AuthKind::Password,
            oauth_client_id_override: None,
            monitored_folders: vec!["INBOX".into()],
            junk_folder: "Junk".into(),
            quarantine_folder: "Quarantine".into(),
            enabled: true,
        };

        let secrets = Arc::new(MemorySecretStore::new());
        let db_key = secrets.get_or_create_db_key().unwrap();
        secrets
            .set_secret(&keys::local_proxy_password(&account.id), "local-pass")
            .unwrap();
        secrets
            .set_secret(&keys::upstream_password(&account.id), "up-pass")
            .unwrap();

        let db = Arc::new(Database::open_in_memory(&db_key).unwrap());
        let scanner = Arc::new(MockScanner::new());
        let proxy_cfg = ProxyConfig {
            bind_addr: "127.0.0.1:0".into(),
            starttls_addr: None,
            cert_dir: std::path::PathBuf::from("/tmp"),
            recent_unread_window,
            max_scan_bytes: 26_214_400,
            scan_timeout_secs: 10,
        };
        let app_cfg = Arc::new(RwLock::new(AppConfig {
            proxy: proxy_cfg.clone(),
            scanner: ScannerConfig::default(),
            storage: StorageConfig::default(),
            accounts: vec![account.clone()],
        }));

        let (event_tx, event_rx) = broadcast::channel(64);
        let gate = Arc::new(MailGate::new(
            Arc::clone(&db),
            Arc::clone(&scanner) as Arc<dyn MessageScanner>,
            proxy_cfg,
            Some(event_tx),
        ));
        let quarantine_cache = Arc::new(QuarantineViewCache::new(64));

        let factory_for_resolver = Arc::clone(&upstream_factory);
        let resolver: TransportResolver = Arc::new(move |acc| UpstreamTransport::Custom {
            host: acc.upstream_host.clone(),
            port: acc.upstream_port,
            factory: Arc::clone(&factory_for_resolver),
        });

        let proxy = Arc::new(
            ProxyServer::new(
                app_cfg,
                Arc::clone(&db),
                Arc::clone(&secrets) as Arc<dyn SecretStore>,
                Arc::clone(&gate),
                Arc::clone(&scanner) as Arc<dyn MessageScanner>,
                quarantine_cache,
            )
            .with_transport_resolver(resolver),
        );

        Self {
            upstream_state,
            upstream_factory,
            proxy,
            account,
            db,
            _secrets: secrets,
            scanner,
            gate,
            _event_rx: event_rx,
        }
    }

    async fn connect_proxy_client(&self) -> UpstreamClient {
        let (client_side, server_side) = tokio::io::duplex(256 * 1024);
        let proxy = Arc::clone(&self.proxy);
        tokio::spawn(async move {
            let _ = proxy.handle_plain_stream(server_side).await;
        });

        let mut client = UpstreamClient::connect_stream(client_side).await.unwrap();
        assert!(
            !client.has_capability("CONDSTORE"),
            "CONDSTORE must be stripped by proxy"
        );
        assert!(client.has_capability("MOVE"));
        client
            .login(&self.account.local_username, "local-pass")
            .await
            .unwrap();
        client
    }

    async fn connect_upstream_direct(&self) -> UpstreamClient {
        let mut client = UpstreamClient::connect(UpstreamTransport::Custom {
            host: "127.0.0.1".into(),
            port: 1993,
            factory: Arc::clone(&self.upstream_factory),
        })
        .await
        .unwrap();
        client
            .login(&self.account.upstream_username, "up-pass")
            .await
            .unwrap();
        client
    }
}

#[tokio::test]
async fn scenario_1_clean_mail_passes_through_inbox() {
    let h = TestHarness::start(50).await;
    let raw = b"From: friend@example.com\r\nSubject: Lunch\r\nMessage-ID: <clean-1@ex>\r\n\r\nSee you at noon.\r\n";
    let uid = h.upstream_state.lock().unwrap().inject("INBOX", raw, false);

    let mut client = h.connect_proxy_client().await;
    let mb = client.select("INBOX").await.unwrap();
    assert_eq!(mb.exists, 1);
    let uids = client.uid_search("ALL").await.unwrap();
    assert_eq!(uids, vec![uid]);
    let fetched = client.uid_fetch_raw(uid).await.unwrap().unwrap();
    assert_eq!(fetched, raw);
}

#[tokio::test]
async fn scenario_2_and_3_spam_to_junk_and_malware_to_quarantine() {
    let h = TestHarness::start(50).await;
    let clean_raw = b"From: a@b.com\r\nSubject: Clean\r\nMessage-ID: <c1@ex>\r\n\r\nHello\r\n";
    let spam_raw = b"From: promo@b.com\r\nSubject: Buy Now X-SPAM\r\nMessage-ID: <s1@ex>\r\n\r\nX-SPAM deal\r\n";
    let mal_raw = b"From: evil@b.com\r\nSubject: Invoice X-MALWARE\r\nMessage-ID: <m1@ex>\r\n\r\nRAW_MALWARE_PAYLOAD\r\n";

    {
        let mut st = h.upstream_state.lock().unwrap();
        st.inject("INBOX", clean_raw, false);
        st.inject("INBOX", spam_raw, false);
        st.inject("INBOX", mal_raw, false);
    }

    let mut client = h.connect_proxy_client().await;
    let mb = client.select("INBOX").await.unwrap();
    assert_eq!(mb.exists, 1, "only clean message should remain in INBOX");

    let st = h.upstream_state.lock().unwrap();
    assert_eq!(st.folder_messages("INBOX").len(), 1);
    assert_eq!(st.folder_messages("Junk").len(), 1);
    assert_eq!(st.folder_messages("Quarantine").len(), 1);
}

#[tokio::test]
async fn scenario_4_quarantine_fetch_serves_defanged_copy_and_retains_untouched_original() {
    let h = TestHarness::start(50).await;
    let mal_raw = b"From: evil@bad.com\r\nSubject: Malware Invoice\r\nMessage-ID: <mal-4@ex>\r\n\r\nRAW_MALWARE_PAYLOAD\r\n";
    h.upstream_state
        .lock()
        .unwrap()
        .inject("INBOX", mal_raw, false);

    let mut client = h.connect_proxy_client().await;
    let inbox = client.select("INBOX").await.unwrap();
    assert_eq!(inbox.exists, 0);

    // Now select Quarantine as Apple Mail and fetch RFC822.SIZE, BODYSTRUCTURE, and BODY[]
    let q_mb = client.select("Quarantine").await.unwrap();
    assert_eq!(q_mb.exists, 1);
    let q_uids = client.uid_search("ALL").await.unwrap();
    assert_eq!(q_uids.len(), 1);
    let q_uid = q_uids[0];

    let cmd = macmailgate_imap::codec::RawImapLine::from_text(
        format!("Q1 UID FETCH {q_uid} (UID RFC822.SIZE BODYSTRUCTURE BODY.PEEK[])").as_bytes(),
    );
    let (untagged, _) = client.forward_command("Q1", &cmd).await.unwrap();
    assert_eq!(untagged.len(), 1);

    let ServerResponse::Untagged(UntaggedResponse::Fetch { items, .. }) =
        parse_server_response(&untagged[0]).unwrap()
    else {
        panic!("expected FETCH response");
    };

    let mut seen_size = None;
    let mut seen_bs = false;
    let mut seen_body = None;
    for item in items {
        match item {
            FetchAttr::Rfc822Size(sz) => seen_size = Some(sz),
            FetchAttr::BodyStructure(_) => seen_bs = true,
            FetchAttr::BodySection { data: Some(b), .. } => seen_body = Some(b),
            _ => {}
        }
    }

    let body_bytes = seen_body.unwrap();
    let body_str = String::from_utf8_lossy(&body_bytes);
    assert!(seen_bs);
    assert_eq!(seen_size.unwrap() as usize, body_bytes.len());
    assert!(body_str.contains("[MACMAILGATE DEFANGED - MALWARE]"));
    assert!(!body_str.contains("RAW_MALWARE_PAYLOAD"));

    // Verify Mock Upstream still holds the untouched original bytes
    let st = h.upstream_state.lock().unwrap();
    let up_q = st.folder_messages("Quarantine");
    assert_eq!(up_q[0].raw, mal_raw);
}

#[tokio::test]
async fn scenario_5_client_uid_move_inbox_to_junk_triggers_spam_training() {
    let h = TestHarness::start(50).await;
    let msg =
        b"From: sneaky@ex.com\r\nSubject: Sneaky\r\nMessage-ID: <sneaky-5@ex>\r\n\r\nBuy pills\r\n";
    let uid = h.upstream_state.lock().unwrap().inject("INBOX", msg, false);

    let mut client = h.connect_proxy_client().await;
    client.select("INBOX").await.unwrap();
    client.uid_move(&uid.to_string(), "Junk").await.unwrap();

    let trained = h.scanner.trained_spam.lock().unwrap();
    assert_eq!(trained.len(), 1);
    assert_eq!(trained[0], msg);
}

#[tokio::test]
async fn scenario_6_client_uid_move_quarantine_to_inbox_releases_untouched_without_requarantine() {
    let h = TestHarness::start(50).await;
    let fp_raw = b"From: colleague@ex.com\r\nSubject: False Positive\r\nMessage-ID: <fp-6@ex>\r\n\r\nRAW_MALWARE_PAYLOAD\r\n";
    h.upstream_state
        .lock()
        .unwrap()
        .inject("INBOX", fp_raw, false);

    let mut client = h.connect_proxy_client().await;
    // Initial sync quarantines the message.
    assert_eq!(client.select("INBOX").await.unwrap().exists, 0);

    // Client selects Quarantine and moves it back to INBOX.
    assert_eq!(client.select("Quarantine").await.unwrap().exists, 1);
    let q_uid = client.uid_search("ALL").await.unwrap()[0];
    client.uid_move(&q_uid.to_string(), "INBOX").await.unwrap();

    // Ham training happened.
    assert_eq!(h.scanner.trained_ham.lock().unwrap().len(), 1);

    // Untouched original is back in INBOX and survives re-selection / rescan!
    let inbox = client.select("INBOX").await.unwrap();
    assert_eq!(inbox.exists, 1);
    let inbox_uid = client.uid_search("ALL").await.unwrap()[0];
    let fetched = client.uid_fetch_raw(inbox_uid).await.unwrap().unwrap();
    assert_eq!(fetched, fp_raw);
}

#[tokio::test]
async fn scenario_7_fail_open_records_incomplete_and_rescan_retroactively_quarantines() {
    let h = TestHarness::start(50).await;
    h.scanner.fail_open.store(true, Ordering::SeqCst);

    let threat_raw = b"From: evil@ex.com\r\nSubject: Delayed Threat\r\nMessage-ID: <inc-7@ex>\r\n\r\nRAW_MALWARE_PAYLOAD\r\n";
    h.upstream_state
        .lock()
        .unwrap()
        .inject("INBOX", threat_raw, false);

    let mut client = h.connect_proxy_client().await;
    // Fail-open passes message through to INBOX and logs incomplete_scans.
    let mb = client.select("INBOX").await.unwrap();
    assert_eq!(mb.exists, 1);
    let incomplete = h.db.list_incomplete_scans(false).unwrap();
    assert_eq!(incomplete.len(), 1);

    // Engine recovers; run rescan_incomplete.
    h.scanner.fail_open.store(false, Ordering::SeqCst);
    let mut up = h.connect_upstream_direct().await;
    let res = h
        .gate
        .rescan_incomplete(&h.account, &mut up, None)
        .await
        .unwrap();
    assert_eq!(res.attempted, 1);
    assert_eq!(res.resolved, 1);
    assert_eq!(res.moved_count, 1);

    assert!(h.db.list_incomplete_scans(false).unwrap().is_empty());
    let st = h.upstream_state.lock().unwrap();
    assert_eq!(st.folder_messages("INBOX").len(), 0);
    assert_eq!(st.folder_messages("Quarantine").len(), 1);
}

#[tokio::test]
async fn scenario_8_first_connect_recent_unread_window_and_older_read_passthrough() {
    // Window of 2 recent unread messages.
    let h = TestHarness::start(2).await;

    let old_read_spam =
        b"From: old@ex.com\r\nSubject: Old Read X-SPAM\r\nMessage-ID: <old@ex>\r\n\r\nX-SPAM\r\n";
    let unread_1_spam =
        b"From: u1@ex.com\r\nSubject: Unread 1 X-SPAM\r\nMessage-ID: <u1@ex>\r\n\r\nX-SPAM\r\n";
    let unread_2_clean =
        b"From: u2@ex.com\r\nSubject: Unread 2\r\nMessage-ID: <u2@ex>\r\n\r\nClean\r\n";
    let unread_3_spam =
        b"From: u3@ex.com\r\nSubject: Unread 3 X-SPAM\r\nMessage-ID: <u3@ex>\r\n\r\nX-SPAM\r\n";

    {
        let mut st = h.upstream_state.lock().unwrap();
        st.inject("INBOX", old_read_spam, true); // seen -> NOT scanned, passes through
        st.inject("INBOX", unread_1_spam, false); // older unread outside window of 2 -> NOT scanned
        st.inject("INBOX", unread_2_clean, false); // inside window -> clean
        st.inject("INBOX", unread_3_spam, false); // inside window -> moved to Junk
    }

    let mut client = h.connect_proxy_client().await;
    let mb = client.select("INBOX").await.unwrap();
    // 3 remain in INBOX (old_read_spam, unread_1_spam, unread_2_clean); unread_3_spam moved to Junk
    assert_eq!(mb.exists, 3);
    assert_eq!(
        h.upstream_state
            .lock()
            .unwrap()
            .folder_messages("Junk")
            .len(),
        1
    );

    // Future mail arriving after watermark MUST be scanned immediately.
    let future_mal = b"From: new@ex.com\r\nSubject: Future Malware\r\nMessage-ID: <fut@ex>\r\n\r\nRAW_MALWARE_PAYLOAD\r\n";
    h.upstream_state
        .lock()
        .unwrap()
        .inject("INBOX", future_mal, false);

    let mb2 = client.select("INBOX").await.unwrap();
    assert_eq!(mb2.exists, 3);
    assert_eq!(
        h.upstream_state
            .lock()
            .unwrap()
            .folder_messages("Quarantine")
            .len(),
        1
    );
}
