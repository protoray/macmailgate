# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-14

### Added

- **Local IMAPS & STARTTLS Proxy (`macmailgate-imap`, `macmailgated`)**:
  - Loopback IMAPS (`127.0.0.1:1993`) and optional STARTTLS (`127.0.0.1:1143`) listeners using `tokio-rustls` (`ring` crypto provider).
  - Automatic per-user local CA and `localhost` leaf certificate generation with macOS Login Keychain trust integration and `.mobileconfig` profile generation for Apple Mail.
  - Upstream password and OAuth2 (Gmail & Microsoft 365) authentication support.
  - Folder-filtering safeguards excluding Sent, Drafts, Trash, Archive, Junk, and Quarantine folders from inbound scanning to avoid loops.
  - Recent unread window & UID/UIDVALIDITY watermark tracking plus retro-scan support.
- **Multi-Engine Scanning Pipeline (`macmailgate-scanner`)**:
  - Header authentication verification (SPF/DKIM/DMARC `Authentication-Results` analysis).
  - Phishing heuristics (lookalike domains, display-name spoofing, urgent credential lure signals, suspicious links).
  - Heuristic spam scoring and local trainable Naive Bayes classifier (`TrainMessage`).
  - Attachment inspection & archive inspection (extension mismatch detection, macro indicators, nested archive entry counting, SHA-256 hashing).
  - Embedded `yara-x` rule engine with starter rules (`rules/yara/starter.yar`) and custom directory hot-reload (`ReloadYaraRules`).
  - Optional external ClamAV `clamd` integration over local Unix socket using `INSTREAM`.
  - Optional opt-in privacy-preserving threat intelligence lookups (DNSBL, URLhaus, MalwareBazaar, OpenPhish, VirusTotal, Google Safe Browsing), disabled by default.
  - Quarantine message defanging and fail-open `Incomplete` scan tracking with automatic/manual rescan (`RescanIncomplete`).
- **Encrypted Storage & Keychain Integration (`macmailgate-core`)**:
  - SQLCipher-encrypted metadata store (`macmailgate.sqlite`) storing only metadata and hashes (never raw email bodies or attachment bytes).
  - macOS Login Keychain storage (`com.macmailgate.daemon`) for credentials, OAuth2 tokens, API keys, and the SQLCipher master key.
- **Daemon IPC, CLI & Native macOS App (`macmailgate-ipc`, `macmailgate-cli`, `macos/`)**:
  - Typed JSON-over-Unix-socket (`0600`) IPC protocol (`macmailgated.sock`).
  - `macmailgate` CLI for daemon management, account setup, Apple Mail `.mobileconfig` export, scan logs, incomplete rescans, retro-scans, quarantine release, and Bayesian training.
  - SwiftUI macOS menu bar & management app (`macmailgate.app`).
- **Project Documentation, Starter Rules & CI**:
  - MIT license, Contributor Covenant v2.1, security policy, third-party license inventory, GitHub Actions CI/Pages workflows, and Jekyll documentation site (`docs/`).
