use crate::error::{CoreError, Result};
use crate::models::{
    AllowBlockEntry, AttachmentMeta, Finding, FolderWatermark, IncompleteScanRecord, ListEntryKind,
    ListScope, ScanLogRecord, ScanReport, ScanStatus, Verdict,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::Mutex;

/// Aggregated Bayesian corpus counts: `(total_spam_docs, total_ham_docs, token_counts)`.
pub type BayesTokenStats = (u64, u64, Vec<(String, u64, u64)>);

/// Thread-safe encrypted SQLCipher metadata store.
///
/// Privacy invariant: raw email bodies and attachment bytes are NEVER persisted here.
pub struct Database {
    conn: Mutex<Connection>,
}

impl Database {
    /// Opens or creates a SQLCipher-encrypted database at `path` using `hex_key`.
    pub fn open(path: &Path, hex_key: &str) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        apply_sqlcipher_key(&conn, hex_key)?;

        #[cfg(unix)]
        if path.exists() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }

        let db = Self {
            conn: Mutex::new(conn),
        };
        db.migrate()?;
        Ok(db)
    }

    /// Opens an encrypted in-memory SQLCipher database for unit/integration tests.
    pub fn open_in_memory(hex_key: &str) -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        apply_sqlcipher_key(&conn, hex_key)?;
        let db = Self {
            conn: Mutex::new(conn),
        };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS watermarks (
                account_id TEXT NOT NULL,
                folder TEXT NOT NULL,
                uidvalidity INTEGER NOT NULL,
                last_scanned_uid INTEGER NOT NULL,
                initialized_at TEXT NOT NULL,
                PRIMARY KEY (account_id, folder)
            );

            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id TEXT NOT NULL,
                folder TEXT NOT NULL,
                uid INTEGER NOT NULL,
                uidvalidity INTEGER NOT NULL,
                message_id TEXT,
                content_sha256 TEXT NOT NULL,
                from_addr TEXT NOT NULL,
                subject_summary TEXT NOT NULL,
                verdict TEXT NOT NULL,
                status TEXT NOT NULL,
                total_score REAL NOT NULL,
                findings_json TEXT NOT NULL,
                attachments_json TEXT NOT NULL,
                routed_to TEXT,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_scan_logs_created_at ON scan_logs(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_scan_logs_account_uid ON scan_logs(account_id, folder, uidvalidity, uid);

            CREATE TABLE IF NOT EXISTS incomplete_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id TEXT NOT NULL,
                folder TEXT NOT NULL,
                uid INTEGER NOT NULL,
                uidvalidity INTEGER NOT NULL,
                message_id TEXT,
                skipped_engines_json TEXT NOT NULL,
                error_reason TEXT NOT NULL,
                retry_count INTEGER NOT NULL DEFAULT 0,
                last_attempt_at TEXT NOT NULL,
                resolved INTEGER NOT NULL DEFAULT 0,
                UNIQUE(account_id, folder, uidvalidity, uid)
            );
            CREATE INDEX IF NOT EXISTS idx_incomplete_resolved ON incomplete_scans(resolved, last_attempt_at DESC);

            CREATE TABLE IF NOT EXISTS released_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id TEXT NOT NULL,
                message_id TEXT,
                content_sha256 TEXT NOT NULL,
                released_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_released_lookup ON released_messages(account_id, content_sha256);
            CREATE INDEX IF NOT EXISTS idx_released_msgid ON released_messages(account_id, message_id);

            CREATE TABLE IF NOT EXISTS allow_block_list (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entry_kind TEXT NOT NULL,
                scope TEXT NOT NULL,
                value TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(entry_kind, scope, value)
            );

            CREATE TABLE IF NOT EXISTS bayes_tokens (
                token TEXT PRIMARY KEY,
                spam_count INTEGER NOT NULL DEFAULT 0,
                ham_count INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS bayes_meta (
                key TEXT PRIMARY KEY,
                value INTEGER NOT NULL DEFAULT 0
            );
            INSERT OR IGNORE INTO bayes_meta (key, value) VALUES ('total_spam_docs', 0);
            INSERT OR IGNORE INTO bayes_meta (key, value) VALUES ('total_ham_docs', 0);

            CREATE TABLE IF NOT EXISTS quarantine_meta (
                account_id TEXT NOT NULL,
                quarantine_uid INTEGER NOT NULL,
                uidvalidity INTEGER NOT NULL,
                message_id TEXT,
                content_sha256 TEXT NOT NULL,
                report_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (account_id, uidvalidity, quarantine_uid)
            );
            "#,
        )?;
        Ok(())
    }

    pub fn get_watermark(&self, account_id: &str, folder: &str) -> Result<Option<FolderWatermark>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let row = conn
            .query_row(
                "SELECT account_id, folder, uidvalidity, last_scanned_uid, initialized_at
                 FROM watermarks WHERE account_id = ?1 AND folder = ?2",
                params![account_id, folder],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, u32>(2)?,
                        r.get::<_, u32>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;

        Ok(row.map(
            |(account_id, folder, uidvalidity, last_scanned_uid, ts)| FolderWatermark {
                account_id,
                folder,
                uidvalidity,
                last_scanned_uid,
                initialized_at: parse_ts(&ts),
            },
        ))
    }

    pub fn upsert_watermark(
        &self,
        account_id: &str,
        folder: &str,
        uidvalidity: u32,
        last_scanned_uid: u32,
    ) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO watermarks (account_id, folder, uidvalidity, last_scanned_uid, initialized_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(account_id, folder) DO UPDATE SET
               uidvalidity = excluded.uidvalidity,
               last_scanned_uid = excluded.last_scanned_uid",
            params![account_id, folder, uidvalidity, last_scanned_uid, now],
        )?;
        Ok(())
    }

    pub fn insert_scan_log(
        &self,
        account_id: &str,
        folder: &str,
        uid: u32,
        uidvalidity: u32,
        report: &ScanReport,
        routed_to: Option<&str>,
    ) -> Result<i64> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let findings_json = serde_json::to_string(&report.findings)?;
        let attachments_json = serde_json::to_string(&report.attachments)?;
        let verdict = serialize_verdict(report.verdict);
        let status = serialize_status(report.status);
        let created_at = report.scanned_at.to_rfc3339();
        conn.execute(
            "INSERT INTO scan_logs (
                account_id, folder, uid, uidvalidity, message_id, content_sha256,
                from_addr, subject_summary, verdict, status, total_score,
                findings_json, attachments_json, routed_to, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                account_id,
                folder,
                uid,
                uidvalidity,
                report.message_id,
                report.content_sha256,
                report.from_addr,
                report.subject_summary,
                verdict,
                status,
                report.total_score,
                findings_json,
                attachments_json,
                routed_to,
                created_at,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_scan_logs(
        &self,
        verdict_filter: Option<Verdict>,
        limit: usize,
    ) -> Result<Vec<ScanLogRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let mut results = Vec::new();
        let sql = if verdict_filter.is_some() {
            "SELECT id, account_id, folder, uid, uidvalidity, message_id, content_sha256,
                    from_addr, subject_summary, verdict, status, total_score,
                    findings_json, attachments_json, routed_to, created_at
             FROM scan_logs WHERE verdict = ?1 ORDER BY id DESC LIMIT ?2"
        } else {
            "SELECT id, account_id, folder, uid, uidvalidity, message_id, content_sha256,
                    from_addr, subject_summary, verdict, status, total_score,
                    findings_json, attachments_json, routed_to, created_at
             FROM scan_logs ORDER BY id DESC LIMIT ?1"
        };

        let mut stmt = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ScanLogRecord> {
            let verdict_str: String = r.get(9)?;
            let status_str: String = r.get(10)?;
            let findings_json: String = r.get(12)?;
            let attachments_json: String = r.get(13)?;
            let created_str: String = r.get(15)?;
            let findings: Vec<Finding> = serde_json::from_str(&findings_json).unwrap_or_default();
            let attachments: Vec<AttachmentMeta> =
                serde_json::from_str(&attachments_json).unwrap_or_default();
            Ok(ScanLogRecord {
                id: r.get(0)?,
                account_id: r.get(1)?,
                folder: r.get(2)?,
                uid: r.get(3)?,
                uidvalidity: r.get(4)?,
                message_id: r.get(5)?,
                content_sha256: r.get(6)?,
                from_addr: r.get(7)?,
                subject_summary: r.get(8)?,
                verdict: parse_verdict(&verdict_str),
                status: parse_status(&status_str),
                total_score: r.get(11)?,
                findings,
                attachments,
                routed_to: r.get(14)?,
                created_at: parse_ts(&created_str),
            })
        };

        if let Some(vf) = verdict_filter {
            let mut rows = stmt.query(params![serialize_verdict(vf), limit as i64])?;
            while let Some(row) = rows.next()? {
                results.push(map_row(row)?);
            }
        } else {
            let mut rows = stmt.query(params![limit as i64])?;
            while let Some(row) = rows.next()? {
                results.push(map_row(row)?);
            }
        }
        Ok(results)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_incomplete_scan(
        &self,
        account_id: &str,
        folder: &str,
        uid: u32,
        uidvalidity: u32,
        message_id: Option<&str>,
        skipped_engines: &[String],
        error_reason: &str,
    ) -> Result<i64> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let skipped_json = serde_json::to_string(skipped_engines)?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO incomplete_scans (
                account_id, folder, uid, uidvalidity, message_id,
                skipped_engines_json, error_reason, retry_count, last_attempt_at, resolved
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, 0)
             ON CONFLICT(account_id, folder, uidvalidity, uid) DO UPDATE SET
                skipped_engines_json = excluded.skipped_engines_json,
                error_reason = excluded.error_reason,
                retry_count = incomplete_scans.retry_count + 1,
                last_attempt_at = excluded.last_attempt_at,
                resolved = 0",
            params![
                account_id,
                folder,
                uid,
                uidvalidity,
                message_id,
                skipped_json,
                error_reason,
                now
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_incomplete_scans(
        &self,
        include_resolved: bool,
    ) -> Result<Vec<IncompleteScanRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let sql = if include_resolved {
            "SELECT id, account_id, folder, uid, uidvalidity, message_id,
                    skipped_engines_json, error_reason, retry_count, last_attempt_at, resolved
             FROM incomplete_scans ORDER BY id DESC"
        } else {
            "SELECT id, account_id, folder, uid, uidvalidity, message_id,
                    skipped_engines_json, error_reason, retry_count, last_attempt_at, resolved
             FROM incomplete_scans WHERE resolved = 0 ORDER BY id DESC"
        };
        let mut stmt = conn.prepare(sql)?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let skipped_json: String = r.get(6)?;
            let ts: String = r.get(9)?;
            let resolved_int: i64 = r.get(10)?;
            out.push(IncompleteScanRecord {
                id: r.get(0)?,
                account_id: r.get(1)?,
                folder: r.get(2)?,
                uid: r.get(3)?,
                uidvalidity: r.get(4)?,
                message_id: r.get(5)?,
                skipped_engines: serde_json::from_str(&skipped_json).unwrap_or_default(),
                error_reason: r.get(7)?,
                retry_count: r.get(8)?,
                last_attempt_at: parse_ts(&ts),
                resolved: resolved_int != 0,
            });
        }
        Ok(out)
    }

    pub fn mark_incomplete_resolved(&self, id: i64) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        conn.execute(
            "UPDATE incomplete_scans SET resolved = 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn mark_message_released(
        &self,
        account_id: &str,
        message_id: Option<&str>,
        content_sha256: &str,
    ) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO released_messages (account_id, message_id, content_sha256, released_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![account_id, message_id, content_sha256, now],
        )?;
        Ok(())
    }

    pub fn is_message_released(
        &self,
        account_id: &str,
        message_id: Option<&str>,
        content_sha256: &str,
    ) -> Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let by_hash: i64 = conn.query_row(
            "SELECT COUNT(*) FROM released_messages WHERE account_id = ?1 AND content_sha256 = ?2",
            params![account_id, content_sha256],
            |r| r.get(0),
        )?;
        if by_hash > 0 {
            return Ok(true);
        }
        if let Some(mid) = message_id {
            if !mid.is_empty() {
                let by_mid: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM released_messages WHERE account_id = ?1 AND message_id = ?2",
                    params![account_id, mid],
                    |r| r.get(0),
                )?;
                return Ok(by_mid > 0);
            }
        }
        Ok(false)
    }

    pub fn add_allow_block(
        &self,
        entry_kind: ListEntryKind,
        scope: ListScope,
        value: &str,
    ) -> Result<AllowBlockEntry> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let normalized = value.trim().to_ascii_lowercase();
        let now = Utc::now();
        let kind_str = match entry_kind {
            ListEntryKind::Allow => "allow",
            ListEntryKind::Block => "block",
        };
        let scope_str = match scope {
            ListScope::Sender => "sender",
            ListScope::Domain => "domain",
        };
        conn.execute(
            "INSERT INTO allow_block_list (entry_kind, scope, value, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(entry_kind, scope, value) DO NOTHING",
            params![kind_str, scope_str, normalized, now.to_rfc3339()],
        )?;
        let id: i64 = conn.query_row(
            "SELECT id FROM allow_block_list WHERE entry_kind = ?1 AND scope = ?2 AND value = ?3",
            params![kind_str, scope_str, normalized],
            |r| r.get(0),
        )?;
        Ok(AllowBlockEntry {
            id,
            entry_kind,
            scope,
            value: normalized,
            created_at: now,
        })
    }

    pub fn remove_allow_block(&self, id: i64) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        conn.execute("DELETE FROM allow_block_list WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn list_allow_block(&self) -> Result<Vec<AllowBlockEntry>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let mut stmt = conn.prepare(
            "SELECT id, entry_kind, scope, value, created_at FROM allow_block_list ORDER BY id DESC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let kind_str: String = r.get(1)?;
            let scope_str: String = r.get(2)?;
            let ts: String = r.get(4)?;
            out.push(AllowBlockEntry {
                id: r.get(0)?,
                entry_kind: if kind_str == "allow" {
                    ListEntryKind::Allow
                } else {
                    ListEntryKind::Block
                },
                scope: if scope_str == "sender" {
                    ListScope::Sender
                } else {
                    ListScope::Domain
                },
                value: r.get(3)?,
                created_at: parse_ts(&ts),
            });
        }
        Ok(out)
    }

    pub fn train_bayes_tokens(&self, tokens: &[String], is_spam: bool) -> Result<()> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let tx = conn.transaction()?;
        let meta_key = if is_spam {
            "total_spam_docs"
        } else {
            "total_ham_docs"
        };
        tx.execute(
            "UPDATE bayes_meta SET value = value + 1 WHERE key = ?1",
            params![meta_key],
        )?;
        for tok in tokens {
            if is_spam {
                tx.execute(
                    "INSERT INTO bayes_tokens (token, spam_count, ham_count) VALUES (?1, 1, 0)
                     ON CONFLICT(token) DO UPDATE SET spam_count = spam_count + 1",
                    params![tok],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO bayes_tokens (token, spam_count, ham_count) VALUES (?1, 0, 1)
                     ON CONFLICT(token) DO UPDATE SET ham_count = ham_count + 1",
                    params![tok],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn get_bayes_stats(&self, tokens: &[String]) -> Result<BayesTokenStats> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let total_spam: u64 = conn
            .query_row(
                "SELECT value FROM bayes_meta WHERE key = 'total_spam_docs'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let total_ham: u64 = conn
            .query_row(
                "SELECT value FROM bayes_meta WHERE key = 'total_ham_docs'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);

        let mut stmt =
            conn.prepare("SELECT spam_count, ham_count FROM bayes_tokens WHERE token = ?1")?;
        let mut counts = Vec::with_capacity(tokens.len());
        for tok in tokens {
            let row = stmt
                .query_row(params![tok], |r| {
                    Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?))
                })
                .optional()?;
            if let Some((s, h)) = row {
                counts.push((tok.clone(), s, h));
            }
        }
        Ok((total_spam, total_ham, counts))
    }

    pub fn save_quarantine_meta(
        &self,
        account_id: &str,
        quarantine_uid: u32,
        uidvalidity: u32,
        report: &ScanReport,
    ) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let report_json = serde_json::to_string(report)?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO quarantine_meta (
                account_id, quarantine_uid, uidvalidity, message_id, content_sha256, report_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(account_id, uidvalidity, quarantine_uid) DO UPDATE SET
                report_json = excluded.report_json,
                content_sha256 = excluded.content_sha256",
            params![
                account_id,
                quarantine_uid,
                uidvalidity,
                report.message_id,
                report.content_sha256,
                report_json,
                now
            ],
        )?;
        Ok(())
    }

    pub fn get_quarantine_report(
        &self,
        account_id: &str,
        uidvalidity: u32,
        quarantine_uid: u32,
    ) -> Result<Option<ScanReport>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT report_json FROM quarantine_meta
                 WHERE account_id = ?1 AND uidvalidity = ?2 AND quarantine_uid = ?3",
                params![account_id, uidvalidity, quarantine_uid],
                |r| r.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s).map_err(CoreError::from))
            .transpose()
    }

    pub fn find_latest_report_by_hash(
        &self,
        account_id: &str,
        content_sha256: &str,
    ) -> Result<Option<ScanReport>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let row = conn
            .query_row(
                "SELECT message_id, content_sha256, from_addr, subject_summary, verdict, status,
                        total_score, findings_json, attachments_json, created_at
                 FROM scan_logs
                 WHERE account_id = ?1 AND content_sha256 = ?2
                 ORDER BY id DESC LIMIT 1",
                params![account_id, content_sha256],
                |r| {
                    let verdict_str: String = r.get(4)?;
                    let status_str: String = r.get(5)?;
                    let findings_json: String = r.get(7)?;
                    let attachments_json: String = r.get(8)?;
                    let ts: String = r.get(9)?;
                    Ok(ScanReport {
                        message_id: r.get(0)?,
                        content_sha256: r.get(1)?,
                        from_addr: r.get(2)?,
                        subject_summary: r.get(3)?,
                        verdict: parse_verdict(&verdict_str),
                        status: parse_status(&status_str),
                        total_score: r.get(6)?,
                        findings: serde_json::from_str(&findings_json).unwrap_or_default(),
                        attachments: serde_json::from_str(&attachments_json).unwrap_or_default(),
                        skipped_engines: Vec::new(),
                        error_reason: None,
                        scanned_at: parse_ts(&ts),
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn counts_summary(&self) -> Result<(u64, u64, u64, usize)> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let total: u64 = conn.query_row("SELECT COUNT(*) FROM scan_logs", [], |r| r.get(0))?;
        let quarantined: u64 = conn.query_row(
            "SELECT COUNT(*) FROM scan_logs WHERE verdict IN ('phishing', 'malware')",
            [],
            |r| r.get(0),
        )?;
        let spam: u64 = conn.query_row(
            "SELECT COUNT(*) FROM scan_logs WHERE verdict = 'spam'",
            [],
            |r| r.get(0),
        )?;
        let incomplete: usize = conn.query_row(
            "SELECT COUNT(*) FROM incomplete_scans WHERE resolved = 0",
            [],
            |r| r.get(0),
        )?;
        Ok((total, quarantined, spam, incomplete))
    }

    pub fn prune_old_logs(&self, retention_days: u32) -> Result<usize> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Config("database mutex poisoned".into()))?;
        let cutoff = (Utc::now() - Duration::days(i64::from(retention_days))).to_rfc3339();
        let deleted = conn.execute(
            "DELETE FROM scan_logs WHERE created_at < ?1",
            params![cutoff],
        )?;
        Ok(deleted)
    }
}

fn apply_sqlcipher_key(conn: &Connection, hex_key: &str) -> Result<()> {
    let is_valid_hex = hex_key.len() == 64 && hex_key.bytes().all(|b| b.is_ascii_hexdigit());
    if is_valid_hex {
        conn.execute_batch(&format!("PRAGMA key = \"x'{hex_key}'\";"))?;
    } else {
        let escaped = hex_key.replace('\'', "''");
        conn.execute_batch(&format!("PRAGMA key = '{escaped}';"))?;
    }
    Ok(())
}

fn serialize_verdict(v: Verdict) -> &'static str {
    match v {
        Verdict::Clean => "clean",
        Verdict::Spam => "spam",
        Verdict::Phishing => "phishing",
        Verdict::Malware => "malware",
    }
}

fn parse_verdict(s: &str) -> Verdict {
    match s {
        "spam" => Verdict::Spam,
        "phishing" => Verdict::Phishing,
        "malware" => Verdict::Malware,
        _ => Verdict::Clean,
    }
}

fn serialize_status(s: ScanStatus) -> &'static str {
    match s {
        ScanStatus::Complete => "complete",
        ScanStatus::Incomplete => "incomplete",
    }
}

fn parse_status(s: &str) -> ScanStatus {
    match s {
        "incomplete" => ScanStatus::Incomplete,
        _ => ScanStatus::Complete,
    }
}

fn parse_ts(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::FindingCategory;
    use tempfile::tempdir;

    const TEST_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const WRONG_KEY: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    #[test]
    fn sqlcipher_encrypts_file_and_blocks_wrong_key() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("encrypted.sqlite");
        {
            let db = Database::open(&db_path, TEST_KEY).unwrap();
            db.upsert_watermark("acc1", "INBOX", 42, 100).unwrap();
        }

        // Opening with wrong key must fail when querying schema.
        let wrong_conn = Connection::open(&db_path).unwrap();
        wrong_conn
            .execute_batch(&format!("PRAGMA key = \"x'{WRONG_KEY}'\";"))
            .unwrap();
        let err = wrong_conn.query_row("SELECT count(*) FROM watermarks", [], |r| {
            r.get::<_, i64>(0)
        });
        assert!(err.is_err());

        // Opening with correct key succeeds.
        let db2 = Database::open(&db_path, TEST_KEY).unwrap();
        let wm = db2.get_watermark("acc1", "INBOX").unwrap().unwrap();
        assert_eq!(wm.uidvalidity, 42);
        assert_eq!(wm.last_scanned_uid, 100);
    }

    #[test]
    fn scan_logs_incomplete_release_and_bayes_roundtrip() {
        let db = Database::open_in_memory(TEST_KEY).unwrap();
        let report = ScanReport {
            message_id: Some("<msg-1@example.com>".into()),
            content_sha256: "deadbeef".into(),
            from_addr: "attacker@evil.example".into(),
            subject_summary: "Urgent invoice".into(),
            verdict: Verdict::Malware,
            status: ScanStatus::Incomplete,
            total_score: 12.5,
            findings: vec![Finding {
                engine: "yara".into(),
                rule_id: "EICAR".into(),
                category: FindingCategory::Yara,
                score: 10.0,
                description: "Test signature".into(),
                attachment_name: Some("invoice.zip".into()),
            }],
            attachments: vec![],
            skipped_engines: vec!["clamd".into()],
            error_reason: Some("clamd socket missing".into()),
            scanned_at: Utc::now(),
        };

        db.insert_scan_log("acc1", "INBOX", 55, 9, &report, Some("Quarantine"))
            .unwrap();
        db.record_incomplete_scan(
            "acc1",
            "INBOX",
            55,
            9,
            Some("<msg-1@example.com>"),
            &["clamd".into()],
            "clamd offline",
        )
        .unwrap();

        let logs = db.list_scan_logs(Some(Verdict::Malware), 10).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].routed_to.as_deref(), Some("Quarantine"));

        let inc = db.list_incomplete_scans(false).unwrap();
        assert_eq!(inc.len(), 1);
        db.mark_incomplete_resolved(inc[0].id).unwrap();
        assert!(db.list_incomplete_scans(false).unwrap().is_empty());

        assert!(!db
            .is_message_released("acc1", Some("<msg-1@example.com>"), "deadbeef")
            .unwrap());
        db.mark_message_released("acc1", Some("<msg-1@example.com>"), "deadbeef")
            .unwrap();
        assert!(db
            .is_message_released("acc1", Some("<msg-1@example.com>"), "deadbeef")
            .unwrap());

        db.train_bayes_tokens(&["viagra".into(), "urgent".into()], true)
            .unwrap();
        let (spam_docs, ham_docs, counts) = db
            .get_bayes_stats(&["viagra".into(), "hello".into()])
            .unwrap();
        assert_eq!(spam_docs, 1);
        assert_eq!(ham_docs, 0);
        assert_eq!(counts, vec![("viagra".into(), 1, 0)]);
    }
}
