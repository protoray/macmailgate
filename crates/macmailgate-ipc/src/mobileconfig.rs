use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use macmailgate_core::AccountConfig;
use uuid::Uuid;

/// Returns a safe `.mobileconfig` filename for `account`.
pub fn mobileconfig_filename(account: &AccountConfig) -> String {
    let safe_id = sanitize_identifier(&account.id);
    format!("macmailgate-{safe_id}.mobileconfig")
}

/// Extracts the TCP port from a `host:port` bind address string, defaulting to `1993`.
pub fn parse_port_from_bind_addr(bind_addr: &str) -> u16 {
    bind_addr
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .unwrap_or(1993)
}

/// Generates an Apple `.mobileconfig` XML configuration profile containing:
/// 1. The per-user local CA certificate (`com.apple.security.root`).
/// 2. An Apple Mail IMAP account (`com.apple.mail.managed`) pointing to `127.0.0.1:<imaps_port>` with SSL.
pub fn generate_mobileconfig(
    account: &AccountConfig,
    ca_cert_pem: &str,
    imaps_port: u16,
) -> Result<String> {
    let ca_b64 = extract_cert_base64_der(ca_cert_pem)?;
    let safe_id = sanitize_identifier(&account.id);

    let root_uuid = Uuid::new_v4().to_string().to_uppercase();
    let ca_payload_uuid = Uuid::new_v4().to_string().to_uppercase();
    let mail_payload_uuid = Uuid::new_v4().to_string().to_uppercase();

    let email_address = if account.upstream_username.contains('@') {
        account.upstream_username.as_str()
    } else {
        account.local_username.as_str()
    };

    let display_name_esc = xml_escape(&account.display_name);
    let email_desc_esc = xml_escape(&format!("{} (macmailgate)", account.display_name));
    let email_addr_esc = xml_escape(email_address);
    let local_user_esc = xml_escape(&account.local_username);
    let profile_display_esc = xml_escape(&format!(
        "macmailgate Mail Profile ({})",
        account.display_name
    ));

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>PayloadCertificateFileName</key>
            <string>macmailgate-local-ca.cer</string>
            <key>PayloadContent</key>
            <data>
{ca_b64}
            </data>
            <key>PayloadDescription</key>
            <string>Installs the per-user macmailgate local IMAPS proxy Certificate Authority.</string>
            <key>PayloadDisplayName</key>
            <string>macmailgate Local Mail Proxy CA</string>
            <key>PayloadIdentifier</key>
            <string>com.macmailgate.ca.{safe_id}</string>
            <key>PayloadType</key>
            <string>com.apple.security.root</string>
            <key>PayloadUUID</key>
            <string>{ca_payload_uuid}</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
        </dict>
        <dict>
            <key>EmailAccountDescription</key>
            <string>{email_desc_esc}</string>
            <key>EmailAccountName</key>
            <string>{display_name_esc}</string>
            <key>EmailAccountType</key>
            <string>EmailTypeIMAP</string>
            <key>EmailAddress</key>
            <string>{email_addr_esc}</string>
            <key>IncomingMailServerAuthentication</key>
            <string>EmailAuthPassword</string>
            <key>IncomingMailServerHostName</key>
            <string>127.0.0.1</string>
            <key>IncomingMailServerPortNumber</key>
            <integer>{imaps_port}</integer>
            <key>IncomingMailServerUseSSL</key>
            <true/>
            <key>IncomingMailServerUsername</key>
            <string>{local_user_esc}</string>
            <key>PayloadDescription</key>
            <string>Configures Apple Mail to connect via the local macmailgate scanning proxy.</string>
            <key>PayloadDisplayName</key>
            <string>{display_name_esc}</string>
            <key>PayloadIdentifier</key>
            <string>com.macmailgate.mail.{safe_id}</string>
            <key>PayloadType</key>
            <string>com.apple.mail.managed</string>
            <key>PayloadUUID</key>
            <string>{mail_payload_uuid}</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>PreventAppSheet</key>
            <false/>
            <key>PreventMove</key>
            <false/>
            <key>SMIMEEnabled</key>
            <false/>
            <key>disableMailRecentsSyncing</key>
            <false/>
        </dict>
    </array>
    <key>PayloadDisplayName</key>
    <string>{profile_display_esc}</string>
    <key>PayloadIdentifier</key>
    <string>com.macmailgate.profile.{safe_id}</string>
    <key>PayloadOrganization</key>
    <string>macmailgate</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>{root_uuid}</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
"#
    );

    Ok(xml)
}

fn extract_cert_base64_der(pem_or_b64: &str) -> Result<String> {
    let trimmed = pem_or_b64.trim();
    if trimmed.is_empty() {
        bail!("CA certificate content is empty");
    }

    let b64_compact: String = if trimmed.contains("-----BEGIN CERTIFICATE-----") {
        let mut inside = false;
        let mut out = String::new();
        for line in trimmed.lines() {
            let line = line.trim();
            if line == "-----BEGIN CERTIFICATE-----" {
                inside = true;
                continue;
            }
            if line == "-----END CERTIFICATE-----" {
                break;
            }
            if inside && !line.is_empty() {
                out.push_str(line);
            }
        }
        out
    } else {
        trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect()
    };

    if b64_compact.is_empty() {
        bail!("no certificate data found inside PEM");
    }

    let der = STANDARD
        .decode(&b64_compact)
        .context("invalid base64 certificate payload")?;
    Ok(STANDARD.encode(der))
}

fn sanitize_identifier(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "default".to_string()
    } else {
        cleaned
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use macmailgate_core::{AuthKind, LocalTlsMaterial};
    use tempfile::tempdir;

    fn sample_account() -> AccountConfig {
        AccountConfig {
            id: "work/1 & <test>".into(),
            display_name: "Work & Personal <Mail>".into(),
            local_username: "user@localhost".into(),
            upstream_host: "imap.example.com".into(),
            upstream_port: 993,
            upstream_username: "ray@example.com".into(),
            auth_kind: AuthKind::Password,
            oauth_client_id_override: None,
            monitored_folders: vec!["INBOX".into()],
            junk_folder: "Junk".into(),
            quarantine_folder: "Quarantine".into(),
            enabled: true,
        }
    }

    #[test]
    fn generates_valid_mobileconfig_with_ca_and_imap_payloads() {
        let dir = tempdir().unwrap();
        let tls = LocalTlsMaterial::ensure_generated(dir.path()).unwrap();
        let ca_pem = std::fs::read_to_string(&tls.ca_cert_path).unwrap();

        let account = sample_account();
        let filename = mobileconfig_filename(&account);
        assert_eq!(filename, "macmailgate-work-1----test-.mobileconfig");

        let xml = generate_mobileconfig(&account, &ca_pem, 1993).unwrap();
        assert!(xml.contains("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(xml.contains("<string>com.apple.security.root</string>"));
        assert!(xml.contains("<string>com.apple.mail.managed</string>"));
        assert!(xml.contains("<string>127.0.0.1</string>"));
        assert!(xml.contains("<integer>1993</integer>"));
        assert!(xml.contains("<true/>"));
        assert!(xml.contains("<string>user@localhost</string>"));
        assert!(xml.contains("<string>ray@example.com</string>"));
        assert!(xml.contains("Work &amp; Personal &lt;Mail&gt;"));
        assert!(!xml.contains("-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn rejects_empty_certificate() {
        let account = sample_account();
        assert!(generate_mobileconfig(&account, "   ", 1993).is_err());
    }
}
