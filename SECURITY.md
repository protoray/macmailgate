# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories**:

- **GitHub Security Advisories**: [https://github.com/protoray/macmailgate/security/advisories/new](https://github.com/protoray/macmailgate/security/advisories/new)

You should receive an acknowledgment within 72 hours. Once confirmed, we will coordinate a fix and public disclosure timeline with you.

---

## Threat Model & Architecture Guarantees

`macmailgate` is designed as a **local-first macOS IMAPS security proxy** (`127.0.0.1:1993` IMAPS, optional `127.0.0.1:1143` STARTTLS) and mail scanning daemon (`macmailgated`) for Apple Mail.

### 1. Local-First Execution & Loopback Binding

- The proxy listens strictly on loopback (`127.0.0.1`) and never exposes IMAP ports to the local network or internet.
- Local TLS uses a per-user generated Certificate Authority (`macmailgate-local-ca.pem` / `macmailgate-local-ca.key` in `~/Library/Application Support/macmailgate/certs/`) and a `localhost` / `127.0.0.1` leaf certificate. Private keys are written with `0600` permissions.
- The Unix domain socket (`~/Library/Application Support/macmailgate/macmailgated.sock`) used by `macmailgate` CLI and `macmailgate.app` is created with `0600` permissions so only the owning user can communicate with `macmailgated`.
- Optional remote Threat Intelligence lookups (DNSBL, URLhaus, MalwareBazaar, OpenPhish, VirusTotal, Google Safe Browsing) are **disabled by default** (`threat_intel.enabled = false`). When opted in, only indicators (hashes, domains, URLs) are queried—raw email bodies and attachments are **never** uploaded.

### 2. Fail-Open & Incomplete-Scan Rescan Semantics

Mail availability is critical: `macmailgate` never silently drops or deletes messages when a scanner stage times out, errors, or an optional daemon (like `clamd`) is unavailable.

- If an engine fails or times out, the message scan is marked `status = "incomplete"` (`ScanStatus::Incomplete`) with `skipped_engines` and `error_reason` recorded.
- The message remains accessible (fail-open delivery), and an `IncompleteScanRecord` is persisted in the encrypted database (`incomplete_scans` table).
- Once engines recover—or when triggered manually via IPC/CLI/UI (`RescanIncomplete`)—`macmailgated` re-fetches and re-scans incomplete messages and updates verdicts/routing accordingly.

### 3. Keychain & SQLCipher Storage Model

- **Secrets:** Upstream IMAP passwords, OAuth2 refresh/access tokens, optional threat-intel API keys, and the 256-bit SQLCipher master key (`sqlcipher_master_key`) are stored in the **macOS Login Keychain** under service `com.macmailgate.daemon` (never in `config.toml` or SQLite).
- **Encrypted Metadata Store:** Operational state (folder watermarks, allow/block lists, Bayesian token statistics, scan logs, and incomplete-scan queues) is stored in `~/Library/Application Support/macmailgate/macmailgate.sqlite` encrypted via **SQLCipher** (`rusqlite` with `bundled-sqlcipher-vendored-openssl`) with `0600` file permissions.
- **Privacy Invariant:** Raw email bodies and raw attachment bytes are **never** persisted to disk or SQLCipher. Only metadata (message ID, sender, subject summary, content SHA-256, attachment metadata/hashes, findings, and verdict) is logged, subject to configurable retention (`log_retention_days`, default 90 days).

### 4. Quarantine Defanging Design

When a message receives a `Malware` (or high-risk) verdict and is routed to the `Quarantine` folder:

- The message is **defanged** before storage in `Quarantine` so Apple Mail cannot accidentally execute or auto-render dangerous content:
  - Active/malicious attachments are stripped or neutralized and replaced with safe metadata summaries/hashes.
  - Dangerous HTML/script payloads and clickable phishing links are neutralized (`hxxp://` / plain-text wrapping) while preserving an analyst-readable summary banner and finding breakdown.
- Users can review quarantine entries in the app/CLI and explicitly release false positives via `ReleaseQuarantinedMessage`.
- Destination folders (`Sent`, `Drafts`, `Trash`, `Archive`, `Junk`, `Quarantine`, and Gmail equivalents) are explicitly excluded from inbound scanning (`AccountConfig::should_scan_folder`) to prevent feedback loops.
