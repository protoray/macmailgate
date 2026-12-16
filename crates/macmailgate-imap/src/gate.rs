use crate::error::{ImapError, Result};
use crate::scanner::MessageScanner;
use crate::upstream::UpstreamClient;
use chrono::Utc;
use macmailgate_core::{AccountConfig, Database, ProxyConfig, ScanReport, ScanStatus, Verdict};
use macmailgate_ipc::IpcEvent;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::{broadcast, Mutex as AsyncMutex};
use tracing::{debug, info, warn};

/// Summary returned by [`MailGate::scan_folder`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanFolderOutcome {
    pub scanned: usize,
    pub moved_spam: usize,
    pub moved_quarantine: usize,
    pub incomplete: usize,
    pub watermark_uid: u32,
}

/// Summary returned by [`MailGate::rescan_incomplete`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RescanOutcome {
    pub attempted: usize,
    pub resolved: usize,
    pub moved_count: usize,
}

/// Summary returned by [`MailGate::retro_scan`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetroScanOutcome {
    pub scanned: usize,
    pub moved_count: usize,
    pub incomplete_count: usize,
}

type FolderLockMap = HashMap<(String, String), Arc<AsyncMutex<()>>>;

/// Pre-delivery mail gating engine enforcing watermark tracking, scanning, quarantine routing,
/// fail-open incomplete scan queueing, retro-scans, and release allowlisting.
pub struct MailGate {
    db: Arc<Database>,
    scanner: Arc<dyn MessageScanner>,
    proxy_config: ProxyConfig,
    event_tx: Option<broadcast::Sender<IpcEvent>>,
    folder_locks: StdMutex<FolderLockMap>,
}

impl MailGate {
    pub fn new(
        db: Arc<Database>,
        scanner: Arc<dyn MessageScanner>,
        proxy_config: ProxyConfig,
        event_tx: Option<broadcast::Sender<IpcEvent>>,
    ) -> Self {
        Self {
            db,
            scanner,
            proxy_config,
            event_tx,
            folder_locks: StdMutex::new(HashMap::new()),
        }
    }

    fn folder_lock(&self, account_id: &str, folder: &str) -> Arc<AsyncMutex<()>> {
        let key = (account_id.to_string(), folder.to_ascii_lowercase());
        let mut guard = self.folder_locks.lock().expect("folder_locks poisoned");
        guard
            .entry(key)
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    fn emit(&self, event: IpcEvent) {
        if let Some(ref tx) = self.event_tx {
            let _ = tx.send(event);
        }
    }

    /// Scans any unseen messages in `folder` above the persisted `(account_id, folder)` watermark.
    ///
    /// On first connect (or when `UIDVALIDITY` changes), inspects up to
    /// `proxy_config.recent_unread_window` recent unread messages and initializes the watermark
    /// to `UIDNEXT - 1` so older read mail passes through and all future mail is gated.
    pub async fn scan_folder(
        &self,
        account: &AccountConfig,
        upstream: &mut UpstreamClient,
        folder: &str,
    ) -> Result<ScanFolderOutcome> {
        if !account.should_scan_folder(folder) {
            return Ok(ScanFolderOutcome::default());
        }

        let lock = self.folder_lock(&account.id, folder);
        let _guard = lock.lock().await;

        let mailbox = upstream.select(folder).await?;
        let uidvalidity = mailbox.uidvalidity;
        let uidnext = match mailbox.uidnext {
            Some(n) => n,
            None => upstream
                .status(folder, &["UIDNEXT"])
                .await?
                .uidnext
                .unwrap_or(1),
        };

        let existing_wm = self.db.get_watermark(&account.id, folder)?;
        let mut outcome = ScanFolderOutcome::default();

        match existing_wm {
            None => {
                self.scan_initial_window(
                    account,
                    upstream,
                    folder,
                    uidvalidity,
                    uidnext,
                    &mut outcome,
                )
                .await?;
            }
            Some(wm) if wm.uidvalidity != uidvalidity => {
                info!(
                    account_id = %account.id,
                    folder = %folder,
                    old_uv = wm.uidvalidity,
                    new_uv = uidvalidity,
                    "UIDVALIDITY changed; resetting folder watermark"
                );
                self.scan_initial_window(
                    account,
                    upstream,
                    folder,
                    uidvalidity,
                    uidnext,
                    &mut outcome,
                )
                .await?;
            }
            Some(wm) => {
                let start_uid = wm.last_scanned_uid.saturating_add(1);
                let mut current_wm = wm.last_scanned_uid;

                if uidnext > start_uid {
                    let query = format!("UID {start_uid}:*");
                    let mut candidates = upstream.uid_search(&query).await?;
                    // RFC 3501 `UID X:*` always includes the highest existing UID even if < X.
                    candidates.retain(|&u| u >= start_uid);
                    candidates.sort_unstable();

                    for uid in candidates {
                        self.process_uid(account, upstream, folder, uid, uidvalidity, &mut outcome)
                            .await?;
                        if uid > current_wm {
                            current_wm = uid;
                            self.db.upsert_watermark(
                                &account.id,
                                folder,
                                uidvalidity,
                                current_wm,
                            )?;
                        }
                    }

                    let floor_wm = uidnext.saturating_sub(1);
                    if floor_wm > current_wm {
                        current_wm = floor_wm;
                        self.db
                            .upsert_watermark(&account.id, folder, uidvalidity, current_wm)?;
                    }
                }
                outcome.watermark_uid = current_wm;
            }
        }

        Ok(outcome)
    }

    async fn scan_initial_window(
        &self,
        account: &AccountConfig,
        upstream: &mut UpstreamClient,
        folder: &str,
        uidvalidity: u32,
        uidnext: u32,
        outcome: &mut ScanFolderOutcome,
    ) -> Result<()> {
        let window = self.proxy_config.recent_unread_window;
        let mut max_scanned_uid = 0u32;

        if window > 0 {
            let mut unseen = upstream.uid_search("UNSEEN").await?;
            unseen.sort_unstable();
            if unseen.len() > window {
                let drain_count = unseen.len() - window;
                unseen.drain(0..drain_count);
            }
            for uid in unseen {
                self.process_uid(account, upstream, folder, uid, uidvalidity, outcome)
                    .await?;
                if uid > max_scanned_uid {
                    max_scanned_uid = uid;
                }
            }
        }

        let initial_wm = uidnext.saturating_sub(1).max(max_scanned_uid);
        self.db
            .upsert_watermark(&account.id, folder, uidvalidity, initial_wm)?;
        outcome.watermark_uid = initial_wm;
        Ok(())
    }

    async fn process_uid(
        &self,
        account: &AccountConfig,
        upstream: &mut UpstreamClient,
        folder: &str,
        uid: u32,
        uidvalidity: u32,
        outcome: &mut ScanFolderOutcome,
    ) -> Result<()> {
        let Some(raw) = upstream.uid_fetch_raw(uid).await? else {
            debug!(account_id = %account.id, folder, uid, "message vanished before scan");
            return Ok(());
        };

        let sha256 = hex::encode(Sha256::digest(&raw));
        let msg_id = extract_message_id(&raw);

        if self
            .db
            .is_message_released(&account.id, msg_id.as_deref(), &sha256)?
        {
            let clean_report = build_synthetic_report(
                msg_id,
                sha256,
                &raw,
                Verdict::Clean,
                ScanStatus::Complete,
                Vec::new(),
                None,
            );
            self.db
                .insert_scan_log(&account.id, folder, uid, uidvalidity, &clean_report, None)?;
            outcome.scanned += 1;
            return Ok(());
        }

        let report = self
            .run_scan_with_limits(account, &raw, msg_id, sha256)
            .await;
        outcome.scanned += 1;

        self.apply_scan_verdict(
            account,
            upstream,
            folder,
            uid,
            uidvalidity,
            &report,
            outcome,
        )
        .await?;

        Ok(())
    }

    async fn run_scan_with_limits(
        &self,
        account: &AccountConfig,
        raw: &[u8],
        msg_id: Option<String>,
        sha256: String,
    ) -> ScanReport {
        if raw.len() > self.proxy_config.max_scan_bytes {
            return build_synthetic_report(
                msg_id,
                sha256,
                raw,
                Verdict::Clean,
                ScanStatus::Incomplete,
                vec!["size_limit".to_string()],
                Some(format!(
                    "message size {} exceeds max_scan_bytes {}",
                    raw.len(),
                    self.proxy_config.max_scan_bytes
                )),
            );
        }

        let timeout = Duration::from_secs(self.proxy_config.scan_timeout_secs.max(1));
        match tokio::time::timeout(timeout, self.scanner.scan(account, raw)).await {
            Ok(report) => report,
            Err(_) => build_synthetic_report(
                msg_id,
                sha256,
                raw,
                Verdict::Clean,
                ScanStatus::Incomplete,
                vec!["scan_timeout".to_string()],
                Some(format!(
                    "scan timed out after {}s",
                    self.proxy_config.scan_timeout_secs
                )),
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_scan_verdict(
        &self,
        account: &AccountConfig,
        upstream: &mut UpstreamClient,
        folder: &str,
        uid: u32,
        uidvalidity: u32,
        report: &ScanReport,
        outcome: &mut ScanFolderOutcome,
    ) -> Result<Option<String>> {
        match report.verdict {
            Verdict::Phishing | Verdict::Malware => {
                ensure_folder_exists(upstream, &account.quarantine_folder).await?;
                let move_res = upstream
                    .uid_move(&uid.to_string(), &account.quarantine_folder)
                    .await?;
                if let (Some(dst_uv), Some(dst_uid)) =
                    (move_res.dst_uidvalidity, move_res.first_dst_uid)
                {
                    self.db
                        .save_quarantine_meta(&account.id, dst_uid, dst_uv, report)?;
                }
                self.db.insert_scan_log(
                    &account.id,
                    folder,
                    uid,
                    uidvalidity,
                    report,
                    Some(&account.quarantine_folder),
                )?;
                outcome.moved_quarantine += 1;
                self.emit(IpcEvent::ThreatDetected {
                    account_id: account.id.clone(),
                    folder: folder.to_string(),
                    verdict: report.verdict,
                    from_addr: report.from_addr.clone(),
                    subject_summary: report.subject_summary.clone(),
                    routed_to: account.quarantine_folder.clone(),
                    total_score: report.total_score,
                });
                Ok(Some(account.quarantine_folder.clone()))
            }
            Verdict::Spam => {
                ensure_folder_exists(upstream, &account.junk_folder).await?;
                upstream
                    .uid_move(&uid.to_string(), &account.junk_folder)
                    .await?;
                self.db.insert_scan_log(
                    &account.id,
                    folder,
                    uid,
                    uidvalidity,
                    report,
                    Some(&account.junk_folder),
                )?;
                outcome.moved_spam += 1;
                self.emit(IpcEvent::ThreatDetected {
                    account_id: account.id.clone(),
                    folder: folder.to_string(),
                    verdict: report.verdict,
                    from_addr: report.from_addr.clone(),
                    subject_summary: report.subject_summary.clone(),
                    routed_to: account.junk_folder.clone(),
                    total_score: report.total_score,
                });
                Ok(Some(account.junk_folder.clone()))
            }
            Verdict::Clean if report.status == ScanStatus::Incomplete => {
                self.db
                    .insert_scan_log(&account.id, folder, uid, uidvalidity, report, None)?;
                let reason = report.error_reason.as_deref().unwrap_or("incomplete scan");
                self.db.record_incomplete_scan(
                    &account.id,
                    folder,
                    uid,
                    uidvalidity,
                    report.message_id.as_deref(),
                    &report.skipped_engines,
                    reason,
                )?;
                outcome.incomplete += 1;
                self.emit(IpcEvent::ScanIncomplete {
                    account_id: account.id.clone(),
                    folder: folder.to_string(),
                    uid,
                    from_addr: report.from_addr.clone(),
                    subject_summary: report.subject_summary.clone(),
                    skipped_engines: report.skipped_engines.clone(),
                    error_reason: reason.to_string(),
                });
                Ok(None)
            }
            Verdict::Clean => {
                self.db
                    .insert_scan_log(&account.id, folder, uid, uidvalidity, report, None)?;
                Ok(None)
            }
        }
    }

    /// Re-scans unresolved `incomplete_scans` records for `account`, resolving entries once
    /// engines succeed and retroactively moving newly flagged messages to `Junk` / `Quarantine`.
    pub async fn rescan_incomplete(
        &self,
        account: &AccountConfig,
        upstream: &mut UpstreamClient,
        incomplete_id: Option<i64>,
    ) -> Result<RescanOutcome> {
        let records = self.db.list_incomplete_scans(false)?;
        let mut summary = RescanOutcome::default();

        for rec in records {
            if rec.account_id != account.id {
                continue;
            }
            if let Some(target_id) = incomplete_id {
                if rec.id != target_id {
                    continue;
                }
            }

            summary.attempted += 1;
            let mb = upstream.select(&rec.folder).await?;
            if mb.uidvalidity != rec.uidvalidity {
                warn!(
                    incomplete_id = rec.id,
                    folder = %rec.folder,
                    "UIDVALIDITY changed since incomplete scan; marking resolved"
                );
                self.db.mark_incomplete_resolved(rec.id)?;
                summary.resolved += 1;
                continue;
            }

            let Some(raw) = upstream.uid_fetch_raw(rec.uid).await? else {
                self.db.mark_incomplete_resolved(rec.id)?;
                summary.resolved += 1;
                continue;
            };

            let sha256 = hex::encode(Sha256::digest(&raw));
            let msg_id = extract_message_id(&raw);
            if self
                .db
                .is_message_released(&account.id, msg_id.as_deref(), &sha256)?
            {
                self.db.mark_incomplete_resolved(rec.id)?;
                summary.resolved += 1;
                self.emit(IpcEvent::RescanResolved {
                    incomplete_id: rec.id,
                    verdict: Verdict::Clean,
                    routed_to: None,
                });
                continue;
            }

            let report = self
                .run_scan_with_limits(account, &raw, msg_id, sha256)
                .await;
            if report.status == ScanStatus::Complete || report.verdict != Verdict::Clean {
                let mut folder_outcome = ScanFolderOutcome::default();
                let routed_to = self
                    .apply_scan_verdict(
                        account,
                        upstream,
                        &rec.folder,
                        rec.uid,
                        rec.uidvalidity,
                        &report,
                        &mut folder_outcome,
                    )
                    .await?;
                self.db.mark_incomplete_resolved(rec.id)?;
                summary.resolved += 1;
                if routed_to.is_some() {
                    summary.moved_count += 1;
                }
                self.emit(IpcEvent::RescanResolved {
                    incomplete_id: rec.id,
                    verdict: report.verdict,
                    routed_to,
                });
            } else {
                let reason = report
                    .error_reason
                    .as_deref()
                    .unwrap_or("incomplete scan on retry");
                self.db.record_incomplete_scan(
                    &account.id,
                    &rec.folder,
                    rec.uid,
                    rec.uidvalidity,
                    report.message_id.as_deref(),
                    &report.skipped_engines,
                    reason,
                )?;
            }
        }

        Ok(summary)
    }

    /// Manually scans up to `limit` most recent messages in `folder`.
    pub async fn retro_scan(
        &self,
        account: &AccountConfig,
        upstream: &mut UpstreamClient,
        folder: &str,
        limit: usize,
    ) -> Result<RetroScanOutcome> {
        let mb = upstream.select(folder).await?;
        let mut uids = upstream.uid_search("ALL").await?;
        uids.sort_unstable();
        if limit > 0 && uids.len() > limit {
            let drain_count = uids.len() - limit;
            uids.drain(0..drain_count);
        }

        let mut folder_outcome = ScanFolderOutcome::default();
        for uid in uids {
            self.process_uid(
                account,
                upstream,
                folder,
                uid,
                mb.uidvalidity,
                &mut folder_outcome,
            )
            .await?;
        }

        Ok(RetroScanOutcome {
            scanned: folder_outcome.scanned,
            moved_count: folder_outcome.moved_spam + folder_outcome.moved_quarantine,
            incomplete_count: folder_outcome.incomplete,
        })
    }

    /// Releases a false-positive message from `Quarantine`:
    /// 1. Fetches untouched original bytes from `Quarantine`.
    /// 2. Records `(account_id, message_id, sha256)` in `released_messages` allowlist.
    /// 3. Trains Bayesian ham.
    /// 4. Moves the untouched original back to `INBOX`.
    pub async fn release_quarantined_message(
        &self,
        account: &AccountConfig,
        upstream: &mut UpstreamClient,
        quarantine_uid: u32,
        uidvalidity_hint: Option<u32>,
    ) -> Result<()> {
        let mb = upstream.select(&account.quarantine_folder).await?;
        if let Some(expected_uv) = uidvalidity_hint {
            if mb.uidvalidity != expected_uv {
                return Err(ImapError::Protocol(format!(
                    "Quarantine UIDVALIDITY mismatch: expected {expected_uv}, got {}",
                    mb.uidvalidity
                )));
            }
        }

        let raw = upstream
            .uid_fetch_raw(quarantine_uid)
            .await?
            .ok_or_else(|| {
                ImapError::Protocol(format!(
                    "quarantined UID {quarantine_uid} not found in {}",
                    account.quarantine_folder
                ))
            })?;

        let sha256 = hex::encode(Sha256::digest(&raw));
        let msg_id = extract_message_id(&raw);
        self.db
            .mark_message_released(&account.id, msg_id.as_deref(), &sha256)?;

        if let Err(err) = self.scanner.train(&raw, false).await {
            warn!(error = %err, "ham training during quarantine release failed");
        }

        upstream
            .uid_move(&quarantine_uid.to_string(), "INBOX")
            .await?;
        Ok(())
    }
}

/// Ensures `folder` exists on the upstream IMAP server, creating it if missing.
pub async fn ensure_folder_exists(upstream: &mut UpstreamClient, folder: &str) -> Result<()> {
    let existing = upstream.list("", folder).await?;
    if existing
        .iter()
        .any(|e| e.mailbox.eq_ignore_ascii_case(folder))
    {
        return Ok(());
    }
    match upstream.create(folder).await {
        Ok(()) => Ok(()),
        Err(ImapError::ServerRejected { status, text }) => {
            // Some servers return NO ALREADYEXISTS even if LIST filtered it.
            if text.to_ascii_uppercase().contains("ALREADYEXISTS") {
                Ok(())
            } else {
                Err(ImapError::ServerRejected { status, text })
            }
        }
        Err(e) => Err(e),
    }
}

pub(crate) fn extract_message_id(raw: &[u8]) -> Option<String> {
    extract_header_value(raw, "message-id").map(|s| s.trim().to_string())
}

pub(crate) fn extract_header_value(raw: &[u8], header_name: &str) -> Option<String> {
    let header_block = if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        &raw[..pos]
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        &raw[..pos]
    } else {
        raw
    };

    let text = String::from_utf8_lossy(header_block);
    let target = header_name.to_ascii_lowercase();
    let mut collecting = false;
    let mut val = String::new();

    for line in text.lines() {
        let trimmed_end = line.trim_end_matches('\r');
        if collecting {
            if trimmed_end.starts_with(' ') || trimmed_end.starts_with('\t') {
                val.push(' ');
                val.push_str(trimmed_end.trim());
                continue;
            } else {
                break;
            }
        }
        if let Some((name, rest)) = trimmed_end.split_once(':') {
            if name.trim().eq_ignore_ascii_case(&target) {
                val.push_str(rest.trim());
                collecting = true;
            }
        }
    }

    if collecting && !val.is_empty() {
        Some(val)
    } else {
        None
    }
}

fn build_synthetic_report(
    message_id: Option<String>,
    content_sha256: String,
    raw: &[u8],
    verdict: Verdict,
    status: ScanStatus,
    skipped_engines: Vec<String>,
    error_reason: Option<String>,
) -> ScanReport {
    ScanReport {
        message_id,
        content_sha256,
        from_addr: extract_header_value(raw, "from").unwrap_or_default(),
        subject_summary: extract_header_value(raw, "subject").unwrap_or_default(),
        verdict,
        status,
        total_score: 0.0,
        findings: Vec::new(),
        attachments: Vec::new(),
        skipped_engines,
        error_reason,
        scanned_at: Utc::now(),
    }
}
