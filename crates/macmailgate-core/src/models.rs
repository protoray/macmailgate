use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Overall classification verdict produced by the scanning pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Clean,
    Spam,
    Phishing,
    Malware,
}

impl Verdict {
    /// Returns the human-readable uppercase label used in banners and logs.
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Clean => "CLEAN",
            Verdict::Spam => "SPAM",
            Verdict::Phishing => "PHISHING",
            Verdict::Malware => "MALWARE",
        }
    }
}

/// Completeness status of a scan run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Complete,
    Incomplete,
}

/// Category of an individual scanner finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    Auth,
    Phishing,
    Spam,
    Bayesian,
    Attachment,
    Archive,
    Yara,
    ClamAv,
    ThreatIntel,
    Policy,
}

/// Individual signal emitted by a scanning stage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub engine: String,
    pub rule_id: String,
    pub category: FindingCategory,
    pub score: f64,
    pub description: String,
    pub attachment_name: Option<String>,
}

/// Metadata extracted about a single MIME attachment (raw bytes are never persisted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub filename: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub extension_mismatch: bool,
    pub has_macros: bool,
    pub archive_entries: Option<usize>,
}

/// Full output of scanning a single message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub message_id: Option<String>,
    pub content_sha256: String,
    pub from_addr: String,
    pub subject_summary: String,
    pub verdict: Verdict,
    pub status: ScanStatus,
    pub total_score: f64,
    pub findings: Vec<Finding>,
    pub attachments: Vec<AttachmentMeta>,
    pub skipped_engines: Vec<String>,
    pub error_reason: Option<String>,
    pub scanned_at: DateTime<Utc>,
}

/// Persisted metadata-only scan log record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanLogRecord {
    pub id: i64,
    pub account_id: String,
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
    pub message_id: Option<String>,
    pub content_sha256: String,
    pub from_addr: String,
    pub subject_summary: String,
    pub verdict: Verdict,
    pub status: ScanStatus,
    pub total_score: f64,
    pub findings: Vec<Finding>,
    pub attachments: Vec<AttachmentMeta>,
    pub routed_to: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Record for a fail-open message requiring re-scan once engines recover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncompleteScanRecord {
    pub id: i64,
    pub account_id: String,
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
    pub message_id: Option<String>,
    pub skipped_engines: Vec<String>,
    pub error_reason: String,
    pub retry_count: u32,
    pub last_attempt_at: DateTime<Utc>,
    pub resolved: bool,
}

/// Allowlist or blocklist entry type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListEntryKind {
    Allow,
    Block,
}

/// Scope of an allow/block entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListScope {
    Sender,
    Domain,
}

/// Persisted allowlist or blocklist entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowBlockEntry {
    pub id: i64,
    pub entry_kind: ListEntryKind,
    pub scope: ListScope,
    pub value: String,
    pub created_at: DateTime<Utc>,
}

/// Per-account per-folder IMAP UID watermark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderWatermark {
    pub account_id: String,
    pub folder: String,
    pub uidvalidity: u32,
    pub last_scanned_uid: u32,
    pub initialized_at: DateTime<Utc>,
}

/// Availability state of a scanning engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    Ready,
    Disabled,
    Unavailable,
    Degraded,
}

/// Health status reported for an individual scanner engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineHealth {
    pub name: String,
    pub state: EngineState,
    pub detail: String,
}

/// Summary status of the daemon for UI and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub running: bool,
    pub version: String,
    pub imaps_bind: String,
    pub starttls_bind: Option<String>,
    pub account_count: usize,
    pub incomplete_scan_count: usize,
    pub total_scanned: u64,
    pub total_quarantined: u64,
    pub total_spam: u64,
    pub ca_trusted: bool,
    pub engines: Vec<EngineHealth>,
}
