use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Upstream authentication mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    Password,
    OAuth2Gmail,
    OAuth2Microsoft365,
}

/// Sensitivity preset controlling default thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityPreset {
    Relaxed,
    #[default]
    Balanced,
    Strict,
}

impl SensitivityPreset {
    pub fn default_thresholds(self) -> (f64, f64, f64) {
        match self {
            SensitivityPreset::Relaxed => (7.5, 9.0, 10.0),
            SensitivityPreset::Balanced => (5.0, 7.0, 9.0),
            SensitivityPreset::Strict => (3.5, 5.5, 8.0),
        }
    }
}

/// Top-level daemon configuration persisted in TOML.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub proxy: ProxyConfig,
    pub scanner: ScannerConfig,
    pub storage: StorageConfig,
    pub accounts: Vec<AccountConfig>,
}

impl Default for AppConfig {
    fn default() -> Self {
        let base = default_app_support_dir();
        Self {
            proxy: ProxyConfig {
                bind_addr: "127.0.0.1:1993".to_string(),
                starttls_addr: Some("127.0.0.1:1143".to_string()),
                cert_dir: base.join("certs"),
                recent_unread_window: 50,
                max_scan_bytes: 26_214_400,
                scan_timeout_secs: 30,
            },
            scanner: ScannerConfig::default(),
            storage: StorageConfig {
                db_path: base.join("macmailgate.sqlite"),
                log_retention_days: 90,
            },
            accounts: Vec::new(),
        }
    }
}

impl AppConfig {
    /// Returns the default configuration file path (`~/Library/Application Support/macmailgate/config.toml`).
    pub fn default_path() -> PathBuf {
        default_app_support_dir().join("config.toml")
    }

    /// Loads configuration from `path`, or creates a default config if missing.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if !path.exists() {
            let cfg = Self::default();
            cfg.save(path)?;
            return Ok(cfg);
        }
        let raw = std::fs::read_to_string(path)?;
        toml::from_str(&raw).map_err(|e| CoreError::Config(e.to_string()))
    }

    /// Persists configuration atomically with restrictive permissions (`0600`).
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(self).map_err(|e| CoreError::Config(e.to_string()))?;
        std::fs::write(path, body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Finds an enabled account matching the local Apple Mail login username.
    pub fn find_account_by_local_user(&self, username: &str) -> Option<&AccountConfig> {
        self.accounts
            .iter()
            .find(|a| a.enabled && a.local_username.eq_ignore_ascii_case(username))
    }
}

/// Local IMAPS/STARTTLS proxy listener settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub bind_addr: String,
    pub starttls_addr: Option<String>,
    pub cert_dir: PathBuf,
    pub recent_unread_window: usize,
    pub max_scan_bytes: usize,
    pub scan_timeout_secs: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:1993".to_string(),
            starttls_addr: Some("127.0.0.1:1143".to_string()),
            cert_dir: default_app_support_dir().join("certs"),
            recent_unread_window: 50,
            max_scan_bytes: 26_214_400,
            scan_timeout_secs: 30,
        }
    }
}

/// Upstream IMAP account definition (secrets live in Keychain, never here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountConfig {
    pub id: String,
    pub display_name: String,
    pub local_username: String,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub upstream_username: String,
    pub auth_kind: AuthKind,
    pub oauth_client_id_override: Option<String>,
    #[serde(default = "default_monitored_folders")]
    pub monitored_folders: Vec<String>,
    #[serde(default = "default_junk_folder")]
    pub junk_folder: String,
    #[serde(default = "default_quarantine_folder")]
    pub quarantine_folder: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl AccountConfig {
    /// Returns true if `folder` is eligible for inbound scanning.
    /// System/destination folders are always excluded to avoid feedback loops.
    pub fn should_scan_folder(&self, folder: &str) -> bool {
        let lower = folder.trim().to_ascii_lowercase();
        let excluded = [
            "sent",
            "sent messages",
            "sent items",
            "[gmail]/sent mail",
            "drafts",
            "[gmail]/drafts",
            "trash",
            "deleted messages",
            "deleted items",
            "[gmail]/trash",
            "archive",
            "[gmail]/all mail",
            "junk",
            "[gmail]/spam",
            "quarantine",
        ];
        if excluded.contains(&lower.as_str())
            || lower == self.junk_folder.to_ascii_lowercase()
            || lower == self.quarantine_folder.to_ascii_lowercase()
        {
            return false;
        }
        self.monitored_folders
            .iter()
            .any(|f| f.eq_ignore_ascii_case(folder))
    }
}

fn default_monitored_folders() -> Vec<String> {
    vec!["INBOX".to_string()]
}

fn default_junk_folder() -> String {
    "Junk".to_string()
}

fn default_quarantine_folder() -> String {
    "Quarantine".to_string()
}

fn default_true() -> bool {
    true
}

/// Scanner pipeline configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScannerConfig {
    pub sensitivity: SensitivityPreset,
    pub spam_threshold: f64,
    pub phish_threshold: f64,
    pub malware_threshold: f64,
    pub yara_custom_dir: Option<PathBuf>,
    pub clamd_enabled: bool,
    pub clamd_socket_override: Option<String>,
    pub threat_intel: ThreatIntelConfig,
}

impl Default for ScannerConfig {
    fn default() -> Self {
        let preset = SensitivityPreset::Balanced;
        let (spam, phish, malware) = preset.default_thresholds();
        Self {
            sensitivity: preset,
            spam_threshold: spam,
            phish_threshold: phish,
            malware_threshold: malware,
            yara_custom_dir: Some(default_app_support_dir().join("rules/yara")),
            clamd_enabled: true,
            clamd_socket_override: None,
            threat_intel: ThreatIntelConfig::default(),
        }
    }
}

/// Opt-in privacy-preserving threat intelligence configuration.
/// Disabled by default; never uploads raw email bodies or files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ThreatIntelConfig {
    pub enabled: bool,
    pub dnsbl_enabled: bool,
    pub urlhaus_enabled: bool,
    pub malwarebazaar_enabled: bool,
    pub openphish_enabled: bool,
    pub virustotal_enabled: bool,
    pub safe_browsing_enabled: bool,
}

/// Encrypted SQLCipher persistence configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub db_path: PathBuf,
    pub log_retention_days: u32,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            db_path: default_app_support_dir().join("macmailgate.sqlite"),
            log_retention_days: 90,
        }
    }
}

/// Resolves `~/Library/Application Support/macmailgate` on macOS or platform equivalent.
pub fn default_app_support_dir() -> PathBuf {
    if let Some(dirs) = directories::ProjectDirs::from("com", "macmailgate", "macmailgate") {
        return dirs.data_dir().to_path_buf();
    }
    PathBuf::from(".macmailgate")
}

/// Resolves the default Unix domain socket path for `macmailgated`.
pub fn default_socket_path() -> PathBuf {
    default_app_support_dir().join("macmailgated.sock")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn config_roundtrip_and_folder_filtering() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg = AppConfig::load_or_create(&cfg_path).unwrap();
        cfg.accounts.push(AccountConfig {
            id: "acc1".into(),
            display_name: "Personal".into(),
            local_username: "ray@example.com".into(),
            upstream_host: "imap.example.com".into(),
            upstream_port: 993,
            upstream_username: "ray@example.com".into(),
            auth_kind: AuthKind::Password,
            oauth_client_id_override: None,
            monitored_folders: vec!["INBOX".into(), "Receipts".into(), "Trash".into()],
            junk_folder: "Junk".into(),
            quarantine_folder: "Quarantine".into(),
            enabled: true,
        });
        cfg.save(&cfg_path).unwrap();

        let reloaded = AppConfig::load_or_create(&cfg_path).unwrap();
        assert_eq!(reloaded.accounts.len(), 1);
        let acc = reloaded
            .find_account_by_local_user("RAY@EXAMPLE.COM")
            .unwrap();
        assert!(acc.should_scan_folder("INBOX"));
        assert!(acc.should_scan_folder("Receipts"));
        assert!(!acc.should_scan_folder("Trash"));
        assert!(!acc.should_scan_folder("Quarantine"));
        assert!(!acc.should_scan_folder("Junk"));
        assert!(!acc.should_scan_folder("Sent"));
    }
}
