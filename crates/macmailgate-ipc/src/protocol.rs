use chrono::{DateTime, Utc};
use macmailgate_core::{
    AccountConfig, AllowBlockEntry, AuthKind, DaemonStatus, EngineHealth, IncompleteScanRecord,
    ListEntryKind, ListScope, ScanLogRecord, ScannerConfig, Verdict,
};
use serde::{Deserialize, Serialize};

/// Envelope sent by clients (`macmailgate` CLI or `macmailgate.app`) over the 0600 Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcEnvelope {
    pub id: String,
    pub request: IpcRequest,
}

/// Request variants supported by `macmailgated`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcRequest {
    GetStatus,
    ListAccounts,
    UpsertAccount {
        account: AccountConfig,
        local_password: Option<String>,
        upstream_password: Option<String>,
    },
    DeleteAccount {
        account_id: String,
    },
    StartOAuthFlow {
        account_id: String,
        auth_kind: AuthKind,
        client_id_override: Option<String>,
    },
    GenerateMobileConfig {
        account_id: String,
    },
    ExportCaCert,
    TrustLocalCa,
    ListScanLogs {
        verdict_filter: Option<Verdict>,
        limit: Option<usize>,
    },
    ListIncompleteScans {
        include_resolved: bool,
    },
    RescanIncomplete {
        incomplete_id: Option<i64>,
    },
    TriggerRetroScan {
        account_id: String,
        folder: String,
        limit: Option<usize>,
    },
    ReleaseQuarantinedMessage {
        account_id: String,
        quarantine_uid: u32,
        uidvalidity: Option<u32>,
    },
    ListAllowBlock,
    AddAllowBlock {
        entry_kind: ListEntryKind,
        scope: ListScope,
        value: String,
    },
    RemoveAllowBlock {
        id: i64,
    },
    GetEngineHealth,
    ReloadYaraRules,
    GetScannerConfig,
    UpdateScannerConfig {
        scanner: ScannerConfig,
        virustotal_api_key: Option<String>,
        safe_browsing_api_key: Option<String>,
    },
    TrainMessage {
        raw_base64: String,
        is_spam: bool,
    },
    SubscribeEvents,
}

/// Response returned by `macmailgated` matching `IpcEnvelope.id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcReply {
    pub id: String,
    pub ok: bool,
    pub response: Option<IpcResponse>,
    pub error: Option<String>,
}

/// Typed response payloads.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcResponse {
    Status(DaemonStatus),
    Accounts(Vec<AccountConfig>),
    AccountSaved {
        account_id: String,
    },
    AccountDeleted {
        account_id: String,
    },
    OAuthCompleted {
        account_id: String,
        expires_at: Option<DateTime<Utc>>,
    },
    MobileConfig {
        filename: String,
        xml_content: String,
    },
    CaCert {
        pem_content: String,
        path: String,
    },
    CaTrusted {
        trusted: bool,
    },
    ScanLogs(Vec<ScanLogRecord>),
    IncompleteScans(Vec<IncompleteScanRecord>),
    RescanSummary {
        attempted: usize,
        resolved: usize,
        moved_count: usize,
    },
    RetroScanSummary {
        scanned: usize,
        moved_count: usize,
        incomplete_count: usize,
    },
    MessageReleased {
        account_id: String,
        quarantine_uid: u32,
    },
    AllowBlockList(Vec<AllowBlockEntry>),
    AllowBlockAdded(AllowBlockEntry),
    AllowBlockRemoved {
        id: i64,
    },
    EngineHealth(Vec<EngineHealth>),
    YaraReloaded {
        rule_count: usize,
    },
    ScannerConfig(ScannerConfig),
    Trained {
        is_spam: bool,
        tokens: usize,
    },
    Subscribed,
}

/// Streaming push events sent to subscribed UI clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcEvent {
    ThreatDetected {
        account_id: String,
        folder: String,
        verdict: Verdict,
        from_addr: String,
        subject_summary: String,
        routed_to: String,
        total_score: f64,
    },
    ScanIncomplete {
        account_id: String,
        folder: String,
        uid: u32,
        from_addr: String,
        subject_summary: String,
        skipped_engines: Vec<String>,
        error_reason: String,
    },
    RescanResolved {
        incomplete_id: i64,
        verdict: Verdict,
        routed_to: Option<String>,
    },
    EngineHealthChanged {
        engines: Vec<EngineHealth>,
    },
}
