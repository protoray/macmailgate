use crate::error::{CoreError, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::io::BufReader;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

/// Paths to the local CA and localhost server TLS material.
#[derive(Debug, Clone)]
pub struct LocalTlsMaterial {
    pub ca_cert_path: PathBuf,
    pub ca_key_path: PathBuf,
    pub server_cert_path: PathBuf,
    pub server_key_path: PathBuf,
}

impl LocalTlsMaterial {
    pub fn from_dir(cert_dir: &Path) -> Self {
        Self {
            ca_cert_path: cert_dir.join("macmailgate-local-ca.pem"),
            ca_key_path: cert_dir.join("macmailgate-local-ca.key"),
            server_cert_path: cert_dir.join("localhost-cert.pem"),
            server_key_path: cert_dir.join("localhost-key.pem"),
        }
    }

    /// Generates a per-user local CA and a `localhost`/`127.0.0.1` leaf certificate if missing.
    pub fn ensure_generated(cert_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(cert_dir)?;
        let mat = Self::from_dir(cert_dir);

        if mat.ca_cert_path.exists()
            && mat.ca_key_path.exists()
            && mat.server_cert_path.exists()
            && mat.server_key_path.exists()
        {
            return Ok(mat);
        }

        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "macmailgate Local Mail Proxy CA");
        ca_params
            .distinguished_name
            .push(DnType::OrganizationName, "macmailgate");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];

        let ca_key = KeyPair::generate().map_err(|e| CoreError::Tls(e.to_string()))?;
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| CoreError::Tls(e.to_string()))?;

        let mut leaf_params = CertificateParams::new(vec!["localhost".to_string()])
            .map_err(|e| CoreError::Tls(e.to_string()))?;
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        leaf_params
            .distinguished_name
            .push(DnType::OrganizationName, "macmailgate");
        leaf_params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        leaf_params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];

        let leaf_key = KeyPair::generate().map_err(|e| CoreError::Tls(e.to_string()))?;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .map_err(|e| CoreError::Tls(e.to_string()))?;

        write_file_mode(&mat.ca_cert_path, ca_cert.pem().as_bytes(), 0o644)?;
        write_file_mode(&mat.ca_key_path, ca_key.serialize_pem().as_bytes(), 0o600)?;
        let full_chain = format!("{}{}", leaf_cert.pem(), ca_cert.pem());
        write_file_mode(&mat.server_cert_path, full_chain.as_bytes(), 0o644)?;
        write_file_mode(
            &mat.server_key_path,
            leaf_key.serialize_pem().as_bytes(),
            0o600,
        )?;

        Ok(mat)
    }

    /// Loads a `rustls::ServerConfig` using the generated localhost leaf cert and private key.
    pub fn build_server_config(&self) -> Result<Arc<ServerConfig>> {
        let cert_file = std::fs::File::open(&self.server_cert_path)?;
        let mut cert_reader = BufReader::new(cert_file);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| CoreError::Tls(format!("failed to read server certs: {e}")))?;

        let key_file = std::fs::File::open(&self.server_key_path)?;
        let mut key_reader = BufReader::new(key_file);
        let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| CoreError::Tls(format!("failed to read server key: {e}")))?
            .ok_or_else(|| CoreError::Tls("no private key found in server key file".into()))?;

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| CoreError::Tls(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| CoreError::Tls(e.to_string()))?;

        Ok(Arc::new(cfg))
    }

    /// Installs the local CA certificate into the user's macOS Login Keychain as a trusted root.
    pub fn trust_in_macos_login_keychain(&self) -> Result<()> {
        let home = std::env::var("HOME")
            .map_err(|_| CoreError::Tls("HOME environment variable is not set".into()))?;
        let keychain_path = PathBuf::from(home).join("Library/Keychains/login.keychain-db");
        let output = Command::new("/usr/bin/security")
            .args([
                "add-trusted-cert",
                "-r",
                "trustRoot",
                "-k",
                &keychain_path.to_string_lossy(),
                &self.ca_cert_path.to_string_lossy(),
            ])
            .output()
            .map_err(|e| CoreError::Tls(format!("failed to invoke security CLI: {e}")))?;

        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(CoreError::Tls(format!(
                "security add-trusted-cert failed: {}",
                stderr.trim()
            )))
        }
    }

    /// Checks whether the local CA certificate is currently trusted in macOS Keychain.
    pub fn is_trusted_on_macos(&self) -> bool {
        if !self.ca_cert_path.exists() {
            return false;
        }
        let Ok(output) = Command::new("/usr/bin/security")
            .args([
                "verify-cert",
                "-c",
                &self.server_cert_path.to_string_lossy(),
                "-p",
                "ssl",
            ])
            .output()
        else {
            return false;
        };
        output.status.success()
    }
}

fn write_file_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generates_ca_and_builds_rustls_server_config() {
        let dir = tempdir().unwrap();
        let mat = LocalTlsMaterial::ensure_generated(dir.path()).unwrap();
        assert!(mat.ca_cert_path.exists());
        assert!(mat.server_cert_path.exists());
        assert!(mat.server_key_path.exists());

        let server_cfg = mat.build_server_config().unwrap();
        assert!(server_cfg.alpn_protocols.is_empty());

        // Calling again should reuse existing files.
        let ca_before = std::fs::read(&mat.ca_cert_path).unwrap();
        let mat2 = LocalTlsMaterial::ensure_generated(dir.path()).unwrap();
        let ca_after = std::fs::read(&mat2.ca_cert_path).unwrap();
        assert_eq!(ca_before, ca_after);
    }
}
