---
layout: page
title: Security & Privacy
permalink: /security/
---

> **Disclosure — Made with LLM Assistance:** This project (`macmailgate`), including its source code, tests, YARA starter rules, and these GitHub Pages documentation pages, was created with the assistance of a Large Language Model (LLM).

# Security & Privacy Model

`macmailgate` is engineered around a **local-first, least-privilege** model tailored for single-user macOS workstations running Apple Mail.

## 1. Network & IPC Isolation

- **Loopback-Only Proxy**: `macmailgated` binds only to `127.0.0.1` (`127.0.0.1:1993` IMAPS, optional `127.0.0.1:1143` STARTTLS). It never listens on `0.0.0.0` or external interfaces.
- **Per-User Local CA**: Each installation generates its own local CA (`macmailgate-local-ca.pem` / `macmailgate-local-ca.key`) and `localhost` leaf certificate. Private keys are written with `0600` file permissions, and trust is scoped to the user's **Login Keychain** rather than the system root.
- **Authenticated Unix Socket IPC**: Control commands between `macmailgate` CLI / `macmailgate.app` and `macmailgated` travel over `~/Library/Application Support/macmailgate/macmailgated.sock`, protected with `0600` POSIX permissions.

## 2. Credential & Key Management (macOS Keychain + SQLCipher)

- **macOS Login Keychain (`com.macmailgate.daemon`)**:
  - Upstream IMAP passwords
  - Local Apple Mail proxy passwords
  - Gmail / Microsoft 365 OAuth2 tokens
  - Optional VirusTotal / Google Safe Browsing API keys
  - The 256-bit hex-encoded master key (`sqlcipher_master_key`) for SQLCipher
- **`config.toml` (`0600`)**: Contains non-secret routing, folder, and scanner settings only. Secrets are never written to TOML.
- **`macmailgate.sqlite` (`0600`, SQLCipher)**: Encrypted at rest using `rusqlite` with `bundled-sqlcipher-vendored-openssl` and the Keychain-backed master key.

## 3. Privacy Invariant (Zero Body / Attachment Persistence)

`macmailgate` enforces a strict data-minimization boundary:

- **What is NEVER stored on disk**: Raw email bodies (plain text or HTML) and raw attachment bytes are processed strictly in memory and are **never** written to `macmailgate.sqlite` or log files.
- **What IS stored in SQLCipher**:
  - Folder `UID` / `UIDVALIDITY` watermarks
  - Metadata-only scan logs (`message_id`, `content_sha256`, `from_addr`, `subject_summary`, `verdict`, `status`, `total_score`, `findings`, `attachments` metadata + SHA-256 hashes, `routed_to`, `created_at`)
  - Incomplete-scan retry records
  - Allowlist / blocklist entries and local Bayesian token counts
- **Retention**: Scan logs are pruned according to `storage.log_retention_days` (default `90` days).

## 4. Quarantine Defanging

Messages classified as `Phishing` or `Malware` are moved to the account's `Quarantine` folder in **defanged** form:

- Dangerous/active attachments are stripped and replaced with safe metadata summaries (filename, MIME type, size, and SHA-256 hash).
- Risky HTML and clickable links are neutralized so Apple Mail cannot execute scripts, auto-load remote tracking pixels, or present misleading clickable phishing URLs.
- A clear verdict & findings banner is attached so you can inspect why the message was quarantined.
- Confirmed false positives can be explicitly released via `ReleaseQuarantinedMessage` in the CLI or `macmailgate.app`.

## 5. Fail-Open Availability

To prevent silent mail loss during transient failures (such as a `clamd` restart or scanner timeout):

- Affected messages are marked `ScanStatus::Incomplete` instead of being discarded.
- They are queued in `incomplete_scans` with `skipped_engines` and `error_reason`.
- When engines recover or when you trigger a rescan (`RescanIncomplete`), `macmailgated` re-evaluates the queued messages.

## 6. Vulnerability Disclosure

If you discover a security issue in `macmailgate`, please follow the private reporting instructions in [SECURITY.md](https://github.com/protoray/macmailgate/blob/main/SECURITY.md) rather than filing a public issue.
