pub mod config;
pub mod db;
pub mod error;
pub mod keychain;
pub mod models;
pub mod tls;

pub use config::{
    default_app_support_dir, default_socket_path, AccountConfig, AppConfig, AuthKind, ProxyConfig,
    ScannerConfig, SensitivityPreset, StorageConfig, ThreatIntelConfig,
};
pub use db::Database;
pub use error::{CoreError, Result};
pub use keychain::{keys, MacOsKeychain, MemorySecretStore, SecretStore};
pub use models::{
    AllowBlockEntry, AttachmentMeta, DaemonStatus, EngineHealth, EngineState, Finding,
    FindingCategory, FolderWatermark, IncompleteScanRecord, ListEntryKind, ListScope,
    ScanLogRecord, ScanReport, ScanStatus, Verdict,
};
pub use tls::LocalTlsMaterial;
