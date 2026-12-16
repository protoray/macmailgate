use crate::error::{CoreError, Result};
use rand::RngCore;
use std::collections::HashMap;
use std::process::Command;
use std::sync::RwLock;

const KEYCHAIN_SERVICE: &str = "com.macmailgate.daemon";

/// Secret storage abstraction for passwords, OAuth2 tokens, API keys, and the SQLCipher key.
pub trait SecretStore: Send + Sync {
    fn get_secret(&self, key: &str) -> Result<Option<String>>;
    fn set_secret(&self, key: &str, value: &str) -> Result<()>;
    fn delete_secret(&self, key: &str) -> Result<()>;

    /// Retrieves or generates a 256-bit hex-encoded master key for SQLCipher.
    fn get_or_create_db_key(&self) -> Result<String> {
        const DB_KEY_NAME: &str = "sqlcipher_master_key";
        if let Some(existing) = self.get_secret(DB_KEY_NAME)? {
            return Ok(existing);
        }
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let hex_key = hex::encode(bytes);
        self.set_secret(DB_KEY_NAME, &hex_key)?;
        Ok(hex_key)
    }
}

/// macOS Login Keychain implementation backed by `/usr/bin/security`.
#[derive(Debug, Default)]
pub struct MacOsKeychain {
    service: String,
}

impl MacOsKeychain {
    pub fn new() -> Self {
        Self {
            service: KEYCHAIN_SERVICE.to_string(),
        }
    }

    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }
}

impl SecretStore for MacOsKeychain {
    fn get_secret(&self, key: &str) -> Result<Option<String>> {
        let output = Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                &self.service,
                "-a",
                key,
                "-w",
            ])
            .output()
            .map_err(|e| CoreError::Keychain(format!("failed to invoke security CLI: {e}")))?;

        if output.status.success() {
            let val = String::from_utf8_lossy(&output.stdout)
                .trim_end_matches(['\r', '\n'])
                .to_string();
            return Ok(Some(val));
        }

        // Exit code 44 is errSecItemNotFound in `/usr/bin/security`.
        if output.status.code() == Some(44) {
            return Ok(None);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("could not be found") {
            return Ok(None);
        }
        Err(CoreError::Keychain(format!(
            "security find-generic-password failed: {}",
            stderr.trim()
        )))
    }

    fn set_secret(&self, key: &str, value: &str) -> Result<()> {
        let output = Command::new("/usr/bin/security")
            .args([
                "add-generic-password",
                "-U",
                "-s",
                &self.service,
                "-a",
                key,
                "-w",
                value,
            ])
            .output()
            .map_err(|e| CoreError::Keychain(format!("failed to invoke security CLI: {e}")))?;

        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(CoreError::Keychain(format!(
                "security add-generic-password failed: {}",
                stderr.trim()
            )))
        }
    }

    fn delete_secret(&self, key: &str) -> Result<()> {
        let output = Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", &self.service, "-a", key])
            .output()
            .map_err(|e| CoreError::Keychain(format!("failed to invoke security CLI: {e}")))?;

        if output.status.success() || output.status.code() == Some(44) {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("could not be found") {
                Ok(())
            } else {
                Err(CoreError::Keychain(format!(
                    "security delete-generic-password failed: {}",
                    stderr.trim()
                )))
            }
        }
    }
}

/// In-memory secret store for tests and isolated environments.
#[derive(Debug, Default)]
pub struct MemorySecretStore {
    entries: RwLock<HashMap<String, String>>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemorySecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<String>> {
        let guard = self
            .entries
            .read()
            .map_err(|_| CoreError::Keychain("poisoned lock".into()))?;
        Ok(guard.get(key).cloned())
    }

    fn set_secret(&self, key: &str, value: &str) -> Result<()> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::Keychain("poisoned lock".into()))?;
        guard.insert(key.to_string(), value.to_string());
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<()> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::Keychain("poisoned lock".into()))?;
        guard.remove(key);
        Ok(())
    }
}

/// Well-known secret key builders for Keychain entries.
pub mod keys {
    pub fn local_proxy_password(account_id: &str) -> String {
        format!("account:{account_id}:local_password")
    }

    pub fn upstream_password(account_id: &str) -> String {
        format!("account:{account_id}:upstream_password")
    }

    pub fn oauth_refresh_token(account_id: &str) -> String {
        format!("account:{account_id}:oauth_refresh_token")
    }

    pub fn oauth_access_token(account_id: &str) -> String {
        format!("account:{account_id}:oauth_access_token")
    }

    pub fn virustotal_api_key() -> &'static str {
        "threat_intel:virustotal_api_key"
    }

    pub fn safe_browsing_api_key() -> &'static str {
        "threat_intel:safe_browsing_api_key"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_secret_store_db_key_persists() {
        let store = MemorySecretStore::new();
        let k1 = store.get_or_create_db_key().unwrap();
        let k2 = store.get_or_create_db_key().unwrap();
        assert_eq!(k1.len(), 64);
        assert_eq!(k1, k2);
        store.set_secret("foo", "bar").unwrap();
        assert_eq!(store.get_secret("foo").unwrap().as_deref(), Some("bar"));
        store.delete_secret("foo").unwrap();
        assert_eq!(store.get_secret("foo").unwrap(), None);
    }
}
