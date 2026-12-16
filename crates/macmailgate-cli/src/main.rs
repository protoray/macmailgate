use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use clap::{Args, Parser, Subcommand, ValueEnum};
use macmailgate_core::{
    default_socket_path, AccountConfig, AppConfig, AuthKind, ListEntryKind, ListScope,
    LocalTlsMaterial, Verdict,
};
use macmailgate_ipc::{IpcEnvelope, IpcReply, IpcRequest, IpcResponse};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use uuid::Uuid;

/// Command-line client for `macmailgated`.
#[derive(Debug, Parser)]
#[command(
    name = "macmailgate",
    version,
    about = "CLI for the macmailgate local IMAPS mail scanner"
)]
struct Cli {
    /// Path to macmailgated Unix domain socket.
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    /// Output raw JSON responses instead of formatted text.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show daemon status, counts, CA trust, and engine health.
    Status,

    /// Manage IMAP accounts.
    Accounts {
        #[command(subcommand)]
        action: AccountsCmd,
    },

    /// Manage the local CA and localhost TLS certificate.
    Cert {
        #[command(subcommand)]
        action: CertCmd,
    },

    /// Export an Apple .mobileconfig profile for an account.
    Mobileconfig {
        #[arg(long)]
        account: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// List recent scan log entries.
    Logs {
        #[arg(long)]
        verdict: Option<CliVerdict>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },

    /// List incomplete (fail-open) scans queued for re-scan.
    Incomplete {
        #[arg(long)]
        all: bool,
    },

    /// Re-scan incomplete messages once engines are available.
    Rescan {
        #[arg(long)]
        id: Option<i64>,
    },

    /// Manually retro-scan existing messages in a folder.
    RetroScan {
        #[arg(long)]
        account: String,
        #[arg(long, default_value = "INBOX")]
        folder: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },

    /// Release an original message from Quarantine back to INBOX.
    Release {
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
        #[arg(long)]
        uidvalidity: Option<u32>,
    },

    /// Manage allowlist entries.
    Allow {
        #[command(subcommand)]
        action: ListCmd,
    },

    /// Manage blocklist entries.
    Block {
        #[command(subcommand)]
        action: ListCmd,
    },

    /// Inspect engine health or reload YARA rules.
    Engines {
        #[command(subcommand)]
        action: EnginesCmd,
    },

    /// Train the local Bayesian classifier from a raw .eml RFC 5322 file.
    Train {
        #[arg(long)]
        file: PathBuf,
        #[command(flatten)]
        label: TrainLabel,
    },
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct TrainLabel {
    #[arg(long)]
    spam: bool,
    #[arg(long)]
    ham: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliVerdict {
    Clean,
    Spam,
    Phishing,
    Malware,
}

impl From<CliVerdict> for Verdict {
    fn from(v: CliVerdict) -> Self {
        match v {
            CliVerdict::Clean => Verdict::Clean,
            CliVerdict::Spam => Verdict::Spam,
            CliVerdict::Phishing => Verdict::Phishing,
            CliVerdict::Malware => Verdict::Malware,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliAuthKind {
    Password,
    Gmail,
    Microsoft365,
}

impl From<CliAuthKind> for AuthKind {
    fn from(k: CliAuthKind) -> Self {
        match k {
            CliAuthKind::Password => AuthKind::Password,
            CliAuthKind::Gmail => AuthKind::OAuth2Gmail,
            CliAuthKind::Microsoft365 => AuthKind::OAuth2Microsoft365,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliListScope {
    Sender,
    Domain,
}

impl From<CliListScope> for ListScope {
    fn from(s: CliListScope) -> Self {
        match s {
            CliListScope::Sender => ListScope::Sender,
            CliListScope::Domain => ListScope::Domain,
        }
    }
}

#[derive(Debug, Subcommand)]
enum AccountsCmd {
    List,
    Add {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        local_user: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 993)]
        port: u16,
        #[arg(long)]
        upstream_user: String,
        #[arg(long, default_value = "password")]
        auth: CliAuthKind,
        #[arg(long)]
        local_password: Option<String>,
        #[arg(long)]
        upstream_password: Option<String>,
        #[arg(long)]
        oauth_client_id: Option<String>,
        #[arg(long, value_delimiter = ',', default_value = "INBOX")]
        folders: Vec<String>,
    },
    Remove {
        #[arg(long)]
        id: String,
    },
    Oauth {
        #[arg(long)]
        id: String,
        #[arg(long)]
        auth: CliAuthKind,
        #[arg(long)]
        client_id: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum CertCmd {
    /// Generate the local CA & localhost TLS certificate offline (or via config).
    Init {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Trust the local CA in the macOS Login Keychain.
    Trust {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Export the local CA PEM certificate from the running daemon.
    Export {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum ListCmd {
    List,
    Add {
        #[arg(long, default_value = "sender")]
        scope: CliListScope,
        value: String,
    },
    Remove {
        id: i64,
    },
}

#[derive(Debug, Subcommand)]
enum EnginesCmd {
    Status,
    ReloadYara,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let socket_path = cli.socket.unwrap_or_else(default_socket_path);

    match cli.command {
        Command::Cert {
            action: CertCmd::Init { config },
        } => {
            let cfg_path = config.unwrap_or_else(AppConfig::default_path);
            let cfg = AppConfig::load_or_create(&cfg_path)?;
            let mat = LocalTlsMaterial::ensure_generated(&cfg.proxy.cert_dir)?;
            println!("Local CA: {}", mat.ca_cert_path.display());
            println!("Server cert: {}", mat.server_cert_path.display());
            return Ok(());
        }
        Command::Cert {
            action: CertCmd::Trust { config },
        } => {
            if socket_path.exists() {
                if let Ok(resp) = send_ipc(&socket_path, IpcRequest::TrustLocalCa).await {
                    print_response(&resp, cli.json)?;
                    return Ok(());
                }
            }
            let cfg_path = config.unwrap_or_else(AppConfig::default_path);
            let cfg = AppConfig::load_or_create(&cfg_path)?;
            let mat = LocalTlsMaterial::ensure_generated(&cfg.proxy.cert_dir)?;
            mat.trust_in_macos_login_keychain()?;
            println!(
                "Trusted local CA in macOS Login Keychain: {}",
                mat.ca_cert_path.display()
            );
            return Ok(());
        }
        _ => {}
    }

    let request = match cli.command {
        Command::Status => IpcRequest::GetStatus,
        Command::Accounts { action } => match action {
            AccountsCmd::List => IpcRequest::ListAccounts,
            AccountsCmd::Add {
                id,
                name,
                local_user,
                host,
                port,
                upstream_user,
                auth,
                local_password,
                upstream_password,
                oauth_client_id,
                folders,
            } => IpcRequest::UpsertAccount {
                account: AccountConfig {
                    id,
                    display_name: name,
                    local_username: local_user,
                    upstream_host: host,
                    upstream_port: port,
                    upstream_username: upstream_user,
                    auth_kind: auth.into(),
                    oauth_client_id_override: oauth_client_id,
                    monitored_folders: folders,
                    junk_folder: "Junk".to_string(),
                    quarantine_folder: "Quarantine".to_string(),
                    enabled: true,
                },
                local_password,
                upstream_password,
            },
            AccountsCmd::Remove { id } => IpcRequest::DeleteAccount { account_id: id },
            AccountsCmd::Oauth {
                id,
                auth,
                client_id,
            } => IpcRequest::StartOAuthFlow {
                account_id: id,
                auth_kind: auth.into(),
                client_id_override: client_id,
            },
        },
        Command::Cert {
            action: CertCmd::Export { out },
        } => {
            let resp = send_ipc(&socket_path, IpcRequest::ExportCaCert).await?;
            if let (Some(out_path), IpcResponse::CaCert { pem_content, .. }) = (out, &resp) {
                std::fs::write(&out_path, pem_content)?;
                println!("Wrote local CA PEM to {}", out_path.display());
            } else {
                print_response(&resp, cli.json)?;
            }
            return Ok(());
        }
        Command::Cert { .. } => unreachable!(),
        Command::Mobileconfig { account, out } => {
            let resp = send_ipc(
                &socket_path,
                IpcRequest::GenerateMobileConfig {
                    account_id: account,
                },
            )
            .await?;
            if let IpcResponse::MobileConfig {
                filename,
                xml_content,
            } = &resp
            {
                let dest = out.unwrap_or_else(|| PathBuf::from(filename));
                std::fs::write(&dest, xml_content)?;
                println!("Wrote mobileconfig profile to {}", dest.display());
            } else {
                print_response(&resp, cli.json)?;
            }
            return Ok(());
        }
        Command::Logs { verdict, limit } => IpcRequest::ListScanLogs {
            verdict_filter: verdict.map(Into::into),
            limit: Some(limit),
        },
        Command::Incomplete { all } => IpcRequest::ListIncompleteScans {
            include_resolved: all,
        },
        Command::Rescan { id } => IpcRequest::RescanIncomplete { incomplete_id: id },
        Command::RetroScan {
            account,
            folder,
            limit,
        } => IpcRequest::TriggerRetroScan {
            account_id: account,
            folder,
            limit: Some(limit),
        },
        Command::Release {
            account,
            uid,
            uidvalidity,
        } => IpcRequest::ReleaseQuarantinedMessage {
            account_id: account,
            quarantine_uid: uid,
            uidvalidity,
        },
        Command::Allow { action } => match action {
            ListCmd::List => IpcRequest::ListAllowBlock,
            ListCmd::Add { scope, value } => IpcRequest::AddAllowBlock {
                entry_kind: ListEntryKind::Allow,
                scope: scope.into(),
                value,
            },
            ListCmd::Remove { id } => IpcRequest::RemoveAllowBlock { id },
        },
        Command::Block { action } => match action {
            ListCmd::List => IpcRequest::ListAllowBlock,
            ListCmd::Add { scope, value } => IpcRequest::AddAllowBlock {
                entry_kind: ListEntryKind::Block,
                scope: scope.into(),
                value,
            },
            ListCmd::Remove { id } => IpcRequest::RemoveAllowBlock { id },
        },
        Command::Engines { action } => match action {
            EnginesCmd::Status => IpcRequest::GetEngineHealth,
            EnginesCmd::ReloadYara => IpcRequest::ReloadYaraRules,
        },
        Command::Train { file, label } => {
            let bytes = std::fs::read(&file)
                .with_context(|| format!("failed to read message file {}", file.display()))?;
            IpcRequest::TrainMessage {
                raw_base64: STANDARD.encode(bytes),
                is_spam: label.spam,
            }
        }
    };

    let resp = send_ipc(&socket_path, request).await?;
    print_response(&resp, cli.json)?;
    Ok(())
}

async fn send_ipc(socket_path: &Path, request: IpcRequest) -> Result<IpcResponse> {
    let stream = UnixStream::connect(socket_path).await.with_context(|| {
        format!(
            "failed to connect to macmailgated socket at {} (is macmailgated running?)",
            socket_path.display()
        )
    })?;

    let envelope = IpcEnvelope {
        id: Uuid::new_v4().to_string(),
        request,
    };
    let mut line = serde_json::to_string(&envelope)?;
    line.push('\n');

    let (reader, mut writer) = stream.into_split();
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;

    let mut lines = BufReader::new(reader).lines();
    let reply_line = lines
        .next_line()
        .await?
        .ok_or_else(|| anyhow!("macmailgated closed IPC connection without replying"))?;
    let reply: IpcReply = serde_json::from_str(&reply_line)?;
    if !reply.ok {
        return Err(anyhow!(
            "{}",
            reply.error.unwrap_or_else(|| "unknown IPC error".into())
        ));
    }
    reply
        .response
        .ok_or_else(|| anyhow!("missing response payload in IPC reply"))
}

fn print_response(resp: &IpcResponse, raw_json: bool) -> Result<()> {
    if raw_json {
        println!("{}", serde_json::to_string_pretty(resp)?);
        return Ok(());
    }

    match resp {
        IpcResponse::Status(s) => {
            println!("macmailgated v{} (running: {})", s.version, s.running);
            println!("  IMAPS: {}", s.imaps_bind);
            if let Some(st) = &s.starttls_bind {
                println!("  STARTTLS: {st}");
            }
            println!("  CA trusted: {}", s.ca_trusted);
            println!(
                "  Accounts: {} | Scanned: {} | Quarantined: {} | Spam: {} | Incomplete: {}",
                s.account_count,
                s.total_scanned,
                s.total_quarantined,
                s.total_spam,
                s.incomplete_scan_count
            );
            for eng in &s.engines {
                println!("  [{}] {:?}: {}", eng.name, eng.state, eng.detail);
            }
        }
        IpcResponse::Accounts(accounts) => {
            if accounts.is_empty() {
                println!("No accounts configured.");
            }
            for a in accounts {
                println!(
                    "{} | {} | local={} -> {}:{} ({:?}, enabled={})",
                    a.id,
                    a.display_name,
                    a.local_username,
                    a.upstream_host,
                    a.upstream_port,
                    a.auth_kind,
                    a.enabled
                );
            }
        }
        IpcResponse::ScanLogs(logs) => {
            for log in logs {
                println!(
                    "#{} [{} / {:?}] {} | {} -> {} | score={:.2} routed={}",
                    log.id,
                    log.verdict.label(),
                    log.status,
                    log.from_addr,
                    log.subject_summary,
                    log.folder,
                    log.total_score,
                    log.routed_to.as_deref().unwrap_or("INBOX")
                );
            }
        }
        IpcResponse::IncompleteScans(items) => {
            for item in items {
                println!(
                    "#{} account={} folder={} uid={} skipped={:?} resolved={} reason={}",
                    item.id,
                    item.account_id,
                    item.folder,
                    item.uid,
                    item.skipped_engines,
                    item.resolved,
                    item.error_reason
                );
            }
        }
        IpcResponse::AllowBlockList(entries) => {
            for e in entries {
                println!("#{} {:?} {:?}: {}", e.id, e.entry_kind, e.scope, e.value);
            }
        }
        IpcResponse::EngineHealth(engines) => {
            for eng in engines {
                println!("[{}] {:?}: {}", eng.name, eng.state, eng.detail);
            }
        }
        other => {
            println!("{}", serde_json::to_string_pretty(other)?);
        }
    }
    Ok(())
}
