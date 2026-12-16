---
layout: page
title: Setup Guide
permalink: /setup/
---

> **Disclosure — Made with LLM Assistance:** This project (`macmailgate`), including its source code, tests, YARA starter rules, and these GitHub Pages documentation pages, was created with the assistance of a Large Language Model (LLM).

# Setup Guide

This guide walks through building `macmailgate`, trusting the local TLS CA for Apple Mail, configuring accounts (including Gmail and Microsoft 365 OAuth2), and optionally enabling Homebrew ClamAV or opt-in threat intelligence.

## 1. Build `macmailgate`

### Requirements

- macOS with Xcode or Xcode Command Line Tools
- Rust toolchain (Edition 2021) installed via `rustup`

```bash
# Build the daemon and CLI
cargo build --workspace --release

# Build the SwiftUI companion app
DEVELOPER_DIR=/Library/Developer/CommandLineTools swift build --package-path macos
```

By default, `macmailgated` stores configuration and state in:

- `~/Library/Application Support/macmailgate/config.toml` (`0600`)
- `~/Library/Application Support/macmailgate/macmailgate.sqlite` (SQLCipher encrypted, `0600`)
- `~/Library/Application Support/macmailgate/macmailgated.sock` (`0600`)
- `~/Library/Application Support/macmailgate/certs/`
- `~/Library/Application Support/macmailgate/rules/yara/`

---

## 2. Local TLS CA Trust & Apple Mail `.mobileconfig`

Apple Mail requires a valid TLS certificate when connecting to the local IMAPS proxy (`127.0.0.1:1993`) or STARTTLS (`127.0.0.1:1143`).

1. **Generate Local CA & Server Certificate**: On startup (or via certificate setup), `macmailgated` generates:
   - `macmailgate-local-ca.pem` / `macmailgate-local-ca.key` (`0600`)
   - `localhost-cert.pem` / `localhost-key.pem` (`0600`) with SANs for `localhost`, `127.0.0.1`, and `::1`.
2. **Trust the Local CA**:
   - Use **Trust Local CA** in `macmailgate.app` (or the IPC `TrustLocalCa` / `ExportCaCert` action), which invokes `/usr/bin/security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db .../macmailgate-local-ca.pem`.
   - You will be prompted by macOS to authorize adding the root certificate to your **Login Keychain** (system-wide root is not modified).
3. **Configure Apple Mail via `.mobileconfig`**:
   - Generate an Apple Mail configuration profile via `macmailgate.app` or the CLI (`GenerateMobileConfig` IPC).
   - Double-click the generated `.mobileconfig` file and install it in **System Settings -> Privacy & Security -> Profiles** (or **General -> Device Management** on newer macOS releases).
   - The profile configures Apple Mail to connect to `127.0.0.1` on port `1993` over SSL/TLS using your configured `local_username` and local password.

---

## 3. Account Authentication (Password & OAuth2)

`macmailgate` supports three `AuthKind` modes per account:

- **`password`**: Standard IMAP username/password (or app-specific password for iCloud / Fastmail / Yahoo). Passwords are stored exclusively in the macOS Login Keychain (`com.macmailgate.daemon`), never in `config.toml`.
- **`oauth2_gmail`**: Launches a local OAuth2 flow (`StartOAuthFlow`) for Google Workspace / Gmail (`imap.gmail.com:993`) using XOAUTH2. Tokens are saved in macOS Keychain. You can optionally set `oauth_client_id_override` per account if using your own Google Cloud OAuth client ID.
- **`oauth2_microsoft365`**: Launches an OAuth2 flow for Microsoft 365 / Outlook (`outlook.office365.com:993`) using XOAUTH2, with optional `oauth_client_id_override`.

### Folder Configuration (`config.toml`)

Each account lets you configure:

- `monitored_folders`: Defaults to `["INBOX"]`.
- `junk_folder`: Defaults to `"Junk"` (note: for Gmail you may prefer `"[Gmail]/Spam"`).
- `quarantine_folder`: Defaults to `"Quarantine"`.

System destination folders (`Sent`, `Drafts`, `Trash`, `Archive`, `Junk`, `Quarantine`, and Gmail equivalents) are automatically excluded from scanning.

---

## 4. Custom YARA Rules

`macmailgate` embeds the MIT-licensed starter rules from [`rules/yara/starter.yar`](https://github.com/protoray/macmailgate/blob/main/rules/yara/starter.yar) and also loads `.yar` / `.yara` files from:

```text
~/Library/Application Support/macmailgate/rules/yara/
```

Rules must be compatible with **`yara-x`**. After adding or editing rules in that directory, trigger a hot reload from `macmailgate.app` or the CLI (`ReloadYaraRules`) without restarting `macmailgated`.

---

## 5. Optional Homebrew ClamAV (`clamd`)

ClamAV is **completely optional** and is **not** bundled or linked into `macmailgate`. If you want full AV signature scanning alongside `yara-x`:

1. Install ClamAV with Homebrew:

   ```bash
   brew install clamav
   ```

2. Copy and configure `freshclam.conf` and `clamd.conf` in Homebrew's `etc/clamav/` directory (for example `/opt/homebrew/etc/clamav/` on Apple Silicon) with a local Unix socket (`LocalSocket`), then run `freshclam` to download signatures and start `clamd` (e.g., via `brew services start clamav` or running `clamd`).
3. Ensure `scanner.clamd_enabled = true` in `config.toml` (set `scanner.clamd_socket_override` if your `LocalSocket` path is non-default).
4. If `clamd` is stopped while `clamd_enabled = true`, `macmailgated` fails open, records `ScanStatus::Incomplete`, and lets you rescan once `clamd` is back online.

---

## 6. Optional Opt-In Threat Intelligence

Remote threat intelligence lookups are **disabled by default** (`threat_intel.enabled = false`).

When you explicitly opt in via `config.toml` or `macmailgate.app`:

- **Zero-body policy**: Raw emails and raw attachments are **never** uploaded. Only extracted indicators (attachment SHA-256 hashes, sender/URL domains, or URLs) are queried.
- Individual feeds can be toggled independently:
  - `dnsbl_enabled`
  - `urlhaus_enabled`
  - `malwarebazaar_enabled`
  - `openphish_enabled`
  - `virustotal_enabled` (requires API key stored in macOS Keychain)
  - `safe_browsing_enabled` (requires API key stored in macOS Keychain)
