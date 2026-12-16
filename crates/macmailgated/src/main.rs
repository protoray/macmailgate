use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use clap::Parser;
use macmailgate_core::{
    default_socket_path, keys, AccountConfig, AppConfig, DaemonStatus, Database, EngineHealth,
    LocalTlsMaterial, MacOsKeychain, ScanReport, SecretStore,
};
use macmailgate_imap::{
    run_account_idle_watcher, run_interactive_pkce_flow, DefangedView, MailGate, MessageScanner,
    ProxyServer, QuarantineViewCache, UpstreamClient,
};
use macmailgate_ipc::{
    generate_mobileconfig, mobileconfig_filename, parse_port_from_bind_addr, BoxFuture,
    DaemonBackend, IpcEvent, IpcRequest, IpcResponse, IpcServer,
};
use macmailgate_scanner::{bayesian, defang_message, ScannerPipeline};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch, Mutex, RwLock};
use tokio_rustls::TlsAcceptor;
use tracing::{error, info};

/// Local macOS IMAPS security proxy and full-suite mail scanner daemon.
#[derive(Debug, Parser)]
#[command(name = "macmailgated", version, about)]
struct Args {
    /// Path to TOML configuration file (defaults to ~/Library/Application Support/macmailgate/config.toml).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Path to 0600 Unix domain socket (defaults to ~/Library/Application Support/macmailgate/macmailgated.sock).
    #[arg(long)]
    socket: Option<PathBuf>,
}

/// Bridges `macmailgate_scanner::ScannerPipeline` onto the `macmailgate_imap::MessageScanner` boundary.
struct PipelineScannerAdapter {
    pipeline: Arc<ScannerPipeline>,
    db: Arc<Database>,
}

#[async_trait]
impl MessageScanner for PipelineScannerAdapter {
    async fn scan(&self, account: &AccountConfig, raw: &[u8]) -> ScanReport {
        self.pipeline.scan(Some(&account.id), raw).await
    }

    async fn train(&self, raw: &[u8], is_spam: bool) -> Result<usize> {
        bayesian::train_raw(&self.db, raw, is_spam)
            .map_err(|e| anyhow!("Bayesian training failed: {e}"))
    }

    fn defang(&self, raw: &[u8], report: &ScanReport) -> DefangedView {
        let msg = defang_message(raw, report);
        DefangedView {
            raw_defanged_bytes: msg.raw_rfc822,
            rfc822_size: msg.rfc822_size,
            bodystructure: msg.bodystructure,
            header_bytes: msg.header_bytes,
            text_bytes: msg.text_bytes,
            parts: Vec::new(),
            raw_sections: msg.parts,
        }
    }

    async fn engine_health(&self) -> Vec<EngineHealth> {
        self.pipeline.engine_health().await
    }

    async fn reload_yara(&self) -> Result<usize> {
        self.pipeline
            .reload_yara()
            .map_err(|e| anyhow!("YARA reload failed: {e}"))
    }
}

/// Tracks per-account background `IDLE` watcher cancellation channels.
struct WatcherRegistry {
    handles: Mutex<HashMap<String, watch::Sender<bool>>>,
    secrets: Arc<dyn SecretStore>,
    gate: Arc<MailGate>,
}

impl WatcherRegistry {
    fn new(secrets: Arc<dyn SecretStore>, gate: Arc<MailGate>) -> Self {
        Self {
            handles: Mutex::new(HashMap::new()),
            secrets,
            gate,
        }
    }

    async fn sync_account(&self, account: AccountConfig) {
        self.stop_account(&account.id).await;
        if !account.enabled {
            return;
        }
        let (tx, rx) = watch::channel(false);
        let account_id = account.id.clone();
        let secrets = Arc::clone(&self.secrets);
        let gate = Arc::clone(&self.gate);
        tokio::spawn(async move {
            run_account_idle_watcher(account, secrets, gate, None, rx).await;
        });
        let mut guard = self.handles.lock().await;
        guard.insert(account_id, tx);
    }

    async fn stop_account(&self, account_id: &str) {
        let mut guard = self.handles.lock().await;
        if let Some(tx) = guard.remove(account_id) {
            let _ = tx.send(true);
        }
    }

    async fn stop_all(&self) {
        let mut guard = self.handles.lock().await;
        for (_, tx) in guard.drain() {
            let _ = tx.send(true);
        }
    }
}

/// IPC request handler backing `macmailgated`.
struct AppBackend {
    config_path: PathBuf,
    config: Arc<RwLock<AppConfig>>,
    db: Arc<Database>,
    secrets: Arc<dyn SecretStore>,
    tls_material: LocalTlsMaterial,
    pipeline: Arc<ScannerPipeline>,
    scanner: Arc<dyn MessageScanner>,
    gate: Arc<MailGate>,
    quarantine_cache: Arc<QuarantineViewCache>,
    watchers: Arc<WatcherRegistry>,
    event_tx: broadcast::Sender<IpcEvent>,
    http_client: reqwest::Client,
}

impl AppBackend {
    async fn handle_inner(&self, request: IpcRequest) -> Result<IpcResponse> {
        match request {
            IpcRequest::GetStatus => {
                let cfg = self.config.read().await.clone();
                let (total_scanned, total_quarantined, total_spam, incomplete_scan_count) =
                    self.db.counts_summary()?;
                let engines = self.scanner.engine_health().await;
                let ca_trusted = self.tls_material.is_trusted_on_macos();
                Ok(IpcResponse::Status(DaemonStatus {
                    running: true,
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    imaps_bind: cfg.proxy.bind_addr,
                    starttls_bind: cfg.proxy.starttls_addr,
                    account_count: cfg.accounts.len(),
                    incomplete_scan_count,
                    total_scanned,
                    total_quarantined,
                    total_spam,
                    ca_trusted,
                    engines,
                }))
            }
            IpcRequest::ListAccounts => {
                let cfg = self.config.read().await;
                Ok(IpcResponse::Accounts(cfg.accounts.clone()))
            }
            IpcRequest::UpsertAccount {
                account,
                local_password,
                upstream_password,
            } => {
                let account_id = account.id.clone();
                if let Some(pw) = local_password.filter(|s| !s.is_empty()) {
                    self.secrets
                        .set_secret(&keys::local_proxy_password(&account_id), &pw)?;
                }
                if let Some(pw) = upstream_password.filter(|s| !s.is_empty()) {
                    self.secrets
                        .set_secret(&keys::upstream_password(&account_id), &pw)?;
                }

                {
                    let mut cfg = self.config.write().await;
                    if let Some(existing) = cfg.accounts.iter_mut().find(|a| a.id == account_id) {
                        *existing = account.clone();
                    } else {
                        cfg.accounts.push(account.clone());
                    }
                    cfg.save(&self.config_path)?;
                }

                self.watchers.sync_account(account).await;
                Ok(IpcResponse::AccountSaved { account_id })
            }
            IpcRequest::DeleteAccount { account_id } => {
                self.watchers.stop_account(&account_id).await;
                {
                    let mut cfg = self.config.write().await;
                    cfg.accounts.retain(|a| a.id != account_id);
                    cfg.save(&self.config_path)?;
                }
                let _ = self
                    .secrets
                    .delete_secret(&keys::local_proxy_password(&account_id));
                let _ = self
                    .secrets
                    .delete_secret(&keys::upstream_password(&account_id));
                let _ = self
                    .secrets
                    .delete_secret(&keys::oauth_access_token(&account_id));
                let _ = self
                    .secrets
                    .delete_secret(&keys::oauth_refresh_token(&account_id));
                Ok(IpcResponse::AccountDeleted { account_id })
            }
            IpcRequest::StartOAuthFlow {
                account_id,
                auth_kind,
                client_id_override,
            } => {
                let (login_hint, effective_override) = {
                    let cfg = self.config.read().await;
                    let acc = cfg.accounts.iter().find(|a| a.id == account_id);
                    let hint = acc.map(|a| a.upstream_username.clone());
                    let override_id = client_id_override
                        .or_else(|| acc.and_then(|a| a.oauth_client_id_override.clone()));
                    (hint, override_id)
                };
                let token = run_interactive_pkce_flow(
                    &account_id,
                    auth_kind,
                    effective_override.as_deref(),
                    login_hint.as_deref(),
                    self.secrets.as_ref(),
                    &self.http_client,
                )
                .await?;
                Ok(IpcResponse::OAuthCompleted {
                    account_id,
                    expires_at: token.expires_at,
                })
            }
            IpcRequest::GenerateMobileConfig { account_id } => {
                let (account, imaps_port) = {
                    let cfg = self.config.read().await;
                    let acc = cfg
                        .accounts
                        .iter()
                        .find(|a| a.id == account_id)
                        .cloned()
                        .ok_or_else(|| anyhow!("account '{account_id}' not found"))?;
                    (acc, parse_port_from_bind_addr(&cfg.proxy.bind_addr))
                };
                let ca_pem = std::fs::read_to_string(&self.tls_material.ca_cert_path)
                    .context("failed to read local CA certificate PEM")?;
                let xml_content = generate_mobileconfig(&account, &ca_pem, imaps_port)?;
                let filename = mobileconfig_filename(&account);
                Ok(IpcResponse::MobileConfig {
                    filename,
                    xml_content,
                })
            }
            IpcRequest::ExportCaCert => {
                let pem_content = std::fs::read_to_string(&self.tls_material.ca_cert_path)
                    .context("failed to read local CA certificate PEM")?;
                Ok(IpcResponse::CaCert {
                    pem_content,
                    path: self.tls_material.ca_cert_path.to_string_lossy().to_string(),
                })
            }
            IpcRequest::TrustLocalCa => {
                self.tls_material.trust_in_macos_login_keychain()?;
                let trusted = self.tls_material.is_trusted_on_macos();
                Ok(IpcResponse::CaTrusted { trusted })
            }
            IpcRequest::ListScanLogs {
                verdict_filter,
                limit,
            } => {
                let logs = self
                    .db
                    .list_scan_logs(verdict_filter, limit.unwrap_or(200))?;
                Ok(IpcResponse::ScanLogs(logs))
            }
            IpcRequest::ListIncompleteScans { include_resolved } => {
                let items = self.db.list_incomplete_scans(include_resolved)?;
                Ok(IpcResponse::IncompleteScans(items))
            }
            IpcRequest::RescanIncomplete { incomplete_id } => {
                let records = self.db.list_incomplete_scans(false)?;
                let target_account_ids: Vec<String> = records
                    .iter()
                    .filter(|r| incomplete_id.is_none_or(|id| r.id == id))
                    .map(|r| r.account_id.clone())
                    .collect();

                let accounts: Vec<AccountConfig> = {
                    let cfg = self.config.read().await;
                    cfg.accounts
                        .iter()
                        .filter(|a| target_account_ids.iter().any(|id| id == &a.id))
                        .cloned()
                        .collect()
                };

                let mut attempted = 0usize;
                let mut resolved = 0usize;
                let mut moved_count = 0usize;

                for account in accounts {
                    let mut upstream = UpstreamClient::connect_and_authenticate(
                        &account,
                        self.secrets.as_ref(),
                        None,
                        Some(&self.http_client),
                    )
                    .await
                    .with_context(|| {
                        format!(
                            "failed to connect upstream for account '{}' during rescan",
                            account.id
                        )
                    })?;

                    let summary = self
                        .gate
                        .rescan_incomplete(&account, &mut upstream, incomplete_id)
                        .await?;
                    let _ = upstream.logout().await;
                    attempted += summary.attempted;
                    resolved += summary.resolved;
                    moved_count += summary.moved_count;
                }

                Ok(IpcResponse::RescanSummary {
                    attempted,
                    resolved,
                    moved_count,
                })
            }
            IpcRequest::TriggerRetroScan {
                account_id,
                folder,
                limit,
            } => {
                let account = self.find_account(&account_id).await?;
                let mut upstream = UpstreamClient::connect_and_authenticate(
                    &account,
                    self.secrets.as_ref(),
                    None,
                    Some(&self.http_client),
                )
                .await?;
                let summary = self
                    .gate
                    .retro_scan(&account, &mut upstream, &folder, limit.unwrap_or(50))
                    .await?;
                let _ = upstream.logout().await;
                Ok(IpcResponse::RetroScanSummary {
                    scanned: summary.scanned,
                    moved_count: summary.moved_count,
                    incomplete_count: summary.incomplete_count,
                })
            }
            IpcRequest::ReleaseQuarantinedMessage {
                account_id,
                quarantine_uid,
                uidvalidity,
            } => {
                let account = self.find_account(&account_id).await?;
                let mut upstream = UpstreamClient::connect_and_authenticate(
                    &account,
                    self.secrets.as_ref(),
                    None,
                    Some(&self.http_client),
                )
                .await?;
                self.gate
                    .release_quarantined_message(
                        &account,
                        &mut upstream,
                        quarantine_uid,
                        uidvalidity,
                    )
                    .await?;
                let _ = upstream.logout().await;
                if let Some(uv) = uidvalidity {
                    self.quarantine_cache
                        .invalidate(&account_id, uv, quarantine_uid)
                        .await;
                }
                Ok(IpcResponse::MessageReleased {
                    account_id,
                    quarantine_uid,
                })
            }
            IpcRequest::ListAllowBlock => {
                let entries = self.db.list_allow_block()?;
                Ok(IpcResponse::AllowBlockList(entries))
            }
            IpcRequest::AddAllowBlock {
                entry_kind,
                scope,
                value,
            } => {
                let entry = self.db.add_allow_block(entry_kind, scope, &value)?;
                Ok(IpcResponse::AllowBlockAdded(entry))
            }
            IpcRequest::RemoveAllowBlock { id } => {
                self.db.remove_allow_block(id)?;
                Ok(IpcResponse::AllowBlockRemoved { id })
            }
            IpcRequest::GetEngineHealth => {
                let engines = self.scanner.engine_health().await;
                Ok(IpcResponse::EngineHealth(engines))
            }
            IpcRequest::ReloadYaraRules => {
                let rule_count = self.scanner.reload_yara().await?;
                let engines = self.scanner.engine_health().await;
                let _ = self
                    .event_tx
                    .send(IpcEvent::EngineHealthChanged { engines });
                Ok(IpcResponse::YaraReloaded { rule_count })
            }
            IpcRequest::GetScannerConfig => {
                let cfg = self.config.read().await;
                Ok(IpcResponse::ScannerConfig(cfg.scanner.clone()))
            }
            IpcRequest::UpdateScannerConfig {
                scanner,
                virustotal_api_key,
                safe_browsing_api_key,
            } => {
                if let Some(vt_key) = virustotal_api_key {
                    if vt_key.trim().is_empty() {
                        let _ = self.secrets.delete_secret(keys::virustotal_api_key());
                    } else {
                        self.secrets
                            .set_secret(keys::virustotal_api_key(), vt_key.trim())?;
                    }
                }
                if let Some(sb_key) = safe_browsing_api_key {
                    if sb_key.trim().is_empty() {
                        let _ = self.secrets.delete_secret(keys::safe_browsing_api_key());
                    } else {
                        self.secrets
                            .set_secret(keys::safe_browsing_api_key(), sb_key.trim())?;
                    }
                }

                {
                    let mut cfg = self.config.write().await;
                    cfg.scanner = scanner.clone();
                    cfg.save(&self.config_path)?;
                }
                self.pipeline.update_config(scanner.clone());
                let engines = self.scanner.engine_health().await;
                let _ = self
                    .event_tx
                    .send(IpcEvent::EngineHealthChanged { engines });
                Ok(IpcResponse::ScannerConfig(scanner))
            }
            IpcRequest::TrainMessage {
                raw_base64,
                is_spam,
            } => {
                let raw = STANDARD
                    .decode(raw_base64.trim())
                    .context("invalid base64 payload for TrainMessage")?;
                let tokens = self.scanner.train(&raw, is_spam).await?;
                Ok(IpcResponse::Trained { is_spam, tokens })
            }
            IpcRequest::SubscribeEvents => Ok(IpcResponse::Subscribed),
        }
    }

    async fn find_account(&self, account_id: &str) -> Result<AccountConfig> {
        let cfg = self.config.read().await;
        cfg.accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
            .ok_or_else(|| anyhow!("account '{account_id}' not found"))
    }
}

impl DaemonBackend for AppBackend {
    fn handle_request<'a>(&'a self, request: IpcRequest) -> BoxFuture<'a, Result<IpcResponse>> {
        Box::pin(async move { self.handle_inner(request).await })
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args = Args::parse();
    let config_path = args.config.unwrap_or_else(AppConfig::default_path);
    let socket_path = args.socket.unwrap_or_else(default_socket_path);

    let cfg = AppConfig::load_or_create(&config_path)
        .with_context(|| format!("failed to load config at {}", config_path.display()))?;

    let secrets: Arc<dyn SecretStore> = Arc::new(MacOsKeychain::new());
    let db_key = secrets
        .get_or_create_db_key()
        .context("failed to obtain SQLCipher master key from macOS Keychain")?;
    let db = Arc::new(
        Database::open(&cfg.storage.db_path, &db_key).with_context(|| {
            format!(
                "failed to open encrypted SQLCipher DB at {}",
                cfg.storage.db_path.display()
            )
        })?,
    );

    if let Ok(pruned) = db.prune_old_logs(cfg.storage.log_retention_days) {
        if pruned > 0 {
            info!(pruned, "pruned expired scan log entries");
        }
    }

    let tls_material = LocalTlsMaterial::ensure_generated(&cfg.proxy.cert_dir)
        .context("failed to ensure local CA and localhost TLS certificate")?;
    let tls_server_cfg = tls_material
        .build_server_config()
        .context("failed to load localhost rustls ServerConfig")?;
    let tls_acceptor = TlsAcceptor::from(tls_server_cfg);

    let pipeline = Arc::new(
        ScannerPipeline::new(
            cfg.scanner.clone(),
            cfg.proxy.max_scan_bytes,
            Duration::from_secs(cfg.proxy.scan_timeout_secs),
            Some(Arc::clone(&db)),
            Some(Arc::clone(&secrets)),
        )
        .context("failed to initialize ScannerPipeline")?,
    );

    let scanner: Arc<dyn MessageScanner> = Arc::new(PipelineScannerAdapter {
        pipeline: Arc::clone(&pipeline),
        db: Arc::clone(&db),
    });

    let (event_tx, _) = broadcast::channel::<IpcEvent>(256);
    let gate = Arc::new(MailGate::new(
        Arc::clone(&db),
        Arc::clone(&scanner),
        cfg.proxy.clone(),
        Some(event_tx.clone()),
    ));
    let quarantine_cache = Arc::new(QuarantineViewCache::new(128));
    let watchers = Arc::new(WatcherRegistry::new(
        Arc::clone(&secrets),
        Arc::clone(&gate),
    ));

    let shared_cfg = Arc::new(RwLock::new(cfg.clone()));

    let backend = Arc::new(AppBackend {
        config_path,
        config: Arc::clone(&shared_cfg),
        db: Arc::clone(&db),
        secrets: Arc::clone(&secrets),
        tls_material,
        pipeline,
        scanner: Arc::clone(&scanner),
        gate: Arc::clone(&gate),
        quarantine_cache: Arc::clone(&quarantine_cache),
        watchers: Arc::clone(&watchers),
        event_tx: event_tx.clone(),
        http_client: reqwest::Client::new(),
    });

    let ipc_server = Arc::new(IpcServer::with_event_channel(
        &socket_path,
        backend,
        event_tx,
    ));
    let ipc_listener = ipc_server
        .bind()
        .context("failed to bind IPC Unix socket")?;

    let proxy = Arc::new(ProxyServer::new(
        Arc::clone(&shared_cfg),
        Arc::clone(&db),
        Arc::clone(&secrets),
        Arc::clone(&gate),
        Arc::clone(&scanner),
        Arc::clone(&quarantine_cache),
    ));

    let imaps_listener = TcpListener::bind(&cfg.proxy.bind_addr)
        .await
        .with_context(|| format!("failed to bind IMAPS listener on {}", cfg.proxy.bind_addr))?;

    let starttls_listener = match &cfg.proxy.starttls_addr {
        Some(addr) if !addr.trim().is_empty() => Some(
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("failed to bind STARTTLS listener on {addr}"))?,
        ),
        _ => None,
    };

    for account in &cfg.accounts {
        watchers.sync_account(account.clone()).await;
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    info!(
        version = env!("CARGO_PKG_VERSION"),
        imaps = %cfg.proxy.bind_addr,
        starttls = ?cfg.proxy.starttls_addr,
        socket = %socket_path.display(),
        accounts = cfg.accounts.len(),
        "macmailgated started"
    );

    let ipc_task = {
        let server = Arc::clone(&ipc_server);
        let rx = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Err(err) = server.serve(ipc_listener, rx).await {
                error!(error = %err, "IPC server stopped with error");
            }
        })
    };

    let imaps_task = {
        let srv = Arc::clone(&proxy);
        let acc = tls_acceptor.clone();
        let rx = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Err(err) = srv.serve_imaps(imaps_listener, acc, rx).await {
                error!(error = %err, "IMAPS proxy stopped with error");
            }
        })
    };

    let starttls_task = starttls_listener.map(|listener| {
        let srv = Arc::clone(&proxy);
        let acc = tls_acceptor.clone();
        let rx = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Err(err) = srv.serve_starttls(listener, acc, rx).await {
                error!(error = %err, "STARTTLS proxy stopped with error");
            }
        })
    });

    wait_for_shutdown_signal().await;
    info!("shutdown signal received, stopping macmailgated...");

    let _ = shutdown_tx.send(true);
    watchers.stop_all().await;

    let _ = ipc_task.await;
    let _ = imaps_task.await;
    if let Some(t) = starttls_task {
        let _ = t.await;
    }

    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }

    info!("macmailgated exited cleanly");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
