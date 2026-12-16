use crate::gate::MailGate;
use crate::upstream::{IdleOutcome, UpstreamClient, UpstreamTransport};
use macmailgate_core::{AccountConfig, SecretStore};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{debug, info, warn};

const RFC2177_IDLE_CYCLE: Duration = Duration::from_secs(24 * 60);
const INITIAL_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(300);

pub type TransportResolver = Arc<dyn Fn(&AccountConfig) -> UpstreamTransport + Send + Sync>;

/// Runs a persistent background upstream `IDLE` watcher for a single enabled account.
///
/// Cycles `IDLE` every 24 minutes (RFC 2177), triggers `gate.scan_folder` immediately on
/// `EXISTS`, and reconnects with exponential backoff on network or server drops.
pub async fn run_account_idle_watcher(
    account: AccountConfig,
    secrets: Arc<dyn SecretStore>,
    gate: Arc<MailGate>,
    transport_resolver: Option<TransportResolver>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if !account.enabled {
        return;
    }

    let http = reqwest::Client::new();
    let mut backoff = INITIAL_BACKOFF;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let transport_override = transport_resolver.as_ref().map(|f| f(&account));
        let connect_res = UpstreamClient::connect_and_authenticate(
            &account,
            secrets.as_ref(),
            transport_override,
            Some(&http),
        )
        .await;

        let mut client = match connect_res {
            Ok(c) => c,
            Err(err) => {
                warn!(account_id = %account.id, error = %err, backoff_secs = backoff.as_secs(), "IDLE watcher upstream connect failed");
                if sleep_or_shutdown(backoff, &mut shutdown_rx).await {
                    break;
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };

        info!(account_id = %account.id, "IDLE watcher connected to upstream");
        backoff = INITIAL_BACKOFF;

        // Initial scan across monitored folders, finishing with INBOX selected for IDLE.
        for folder in &account.monitored_folders {
            if folder.eq_ignore_ascii_case("INBOX") {
                continue;
            }
            if account.should_scan_folder(folder) {
                if let Err(err) = gate.scan_folder(&account, &mut client, folder).await {
                    warn!(account_id = %account.id, folder = %folder, error = %err, "IDLE initial folder scan failed");
                }
            }
        }

        let watch_folder = account
            .monitored_folders
            .iter()
            .find(|f| f.eq_ignore_ascii_case("INBOX"))
            .cloned()
            .unwrap_or_else(|| "INBOX".to_string());

        if let Err(err) = gate.scan_folder(&account, &mut client, &watch_folder).await {
            warn!(account_id = %account.id, error = %err, "IDLE initial INBOX scan failed");
            if sleep_or_shutdown(backoff, &mut shutdown_rx).await {
                break;
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
            continue;
        }

        // Persistent IDLE loop on `watch_folder` (selected by scan_folder above).
        loop {
            if *shutdown_rx.borrow() {
                let _ = client.logout().await;
                return;
            }

            let idle_res = tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        let _ = client.logout().await;
                        return;
                    }
                    continue;
                }
                res = client.idle_wait(RFC2177_IDLE_CYCLE) => res,
            };

            match idle_res {
                Ok(IdleOutcome::Exists(_)) | Ok(IdleOutcome::OtherUpdate) => {
                    debug!(account_id = %account.id, "IDLE wakeup; scanning monitored folders");
                    if let Err(err) = gate.scan_folder(&account, &mut client, &watch_folder).await {
                        warn!(account_id = %account.id, error = %err, "scan_folder failed after IDLE wakeup");
                        break;
                    }
                }
                Ok(IdleOutcome::Timeout) => {
                    debug!(account_id = %account.id, "24-minute IDLE cycle renewed");
                    if let Err(err) = gate.scan_folder(&account, &mut client, &watch_folder).await {
                        warn!(account_id = %account.id, error = %err, "periodic scan_folder failed");
                        break;
                    }
                }
                Ok(IdleOutcome::ServerBye) => {
                    info!(account_id = %account.id, "upstream sent BYE during IDLE; reconnecting");
                    break;
                }
                Err(err) => {
                    warn!(account_id = %account.id, error = %err, "IDLE connection error; reconnecting");
                    break;
                }
            }
        }

        if sleep_or_shutdown(backoff, &mut shutdown_rx).await {
            break;
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

async fn sleep_or_shutdown(dur: Duration, shutdown_rx: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(dur) => false,
        changed = shutdown_rx.changed() => {
            changed.is_err() || *shutdown_rx.borrow()
        }
    }
}
