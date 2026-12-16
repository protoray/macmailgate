---
layout: page
title: Architecture
permalink: /architecture/
---

> **Disclosure — Made with LLM Assistance:** This project (`macmailgate`), including its source code, tests, YARA starter rules, and these GitHub Pages documentation pages, was created with the assistance of a Large Language Model (LLM).

# Architecture & Data Flow

`macmailgate` separates background mail proxying/scanning (`macmailgated`) from user interaction (`macmailgate` CLI and the SwiftUI `macmailgate.app` companion) over a locked-down Unix domain socket.

## System Diagram

```mermaid
flowchart TD
    AppleMail["Apple Mail (IMAPS 127.0.0.1:1993 / STARTTLS 127.0.0.1:1143)"]
    Daemon["macmailgated Daemon (tokio-rustls + IMAP Proxy)"]
    Upstream["Upstream IMAP Provider (Gmail / Microsoft 365 / Standard IMAP)"]
    Pipeline["macmailgate-scanner Pipeline"]
    Yara["yara-x Engine (Starter + Custom Rules)"]
    Bayes["Local Naive Bayes + Heuristics + Auth + Archive"]
    Clamd["Optional User ClamAV clamd (Unix Socket INSTREAM)"]
    TI["Optional Opt-In Threat Intel (Hash / Domain / URL Only)"]
    DB["SQLCipher DB (macmailgate.sqlite, 0600, Metadata Only)"]
    Keychain["macOS Login Keychain (com.macmailgate.daemon)"]
    IPC["Unix Domain Socket (macmailgated.sock, 0600)"]
    UI["macmailgate.app (SwiftUI) & macmailgate CLI"]

    AppleMail <-->|"Local TLS (Trusted Local CA)"| Daemon
    Daemon <-->|"TLS Upstream IMAP (Password / OAuth2)"| Upstream
    Daemon -->|"Raw Message Bytes (In-Memory)"| Pipeline
    Pipeline --> Yara
    Pipeline --> Bayes
    Pipeline -.->|"If clamd_enabled = true"| Clamd
    Pipeline -.->|"If threat_intel.enabled = true"| TI
    Pipeline -->|"Verdict + Findings + Defanged Message"| Daemon
    Daemon -->|"Logs, Watermarks, Incomplete Queue"| DB
    Daemon <-->|"Credentials, OAuth2, DB Key, API Keys"| Keychain
    UI <-->|"Typed JSON IPC"| IPC
    IPC <--> Daemon
```

## Workspace Crates & macOS App

| Component | Responsibility |
| --- | --- |
| `macmailgate-core` | TOML config (`AppConfig`), macOS Keychain (`MacOsKeychain`), SQLCipher persistence (`Database`), and per-user local CA / TLS (`LocalTlsMaterial`). |
| `macmailgate-scanner` | Multi-engine scanning pipeline, MIME & archive inspection, `yara-x` compilation/hot-reload, optional `clamd` `INSTREAM` client, optional opt-in threat intel, and quarantine defanging. |
| `macmailgate-imap` | Loopback IMAPS (`127.0.0.1:1993`) and STARTTLS (`127.0.0.1:1143`) listeners, upstream IMAP client, OAuth2 token lifecycle, folder filtering, and UID/UIDVALIDITY watermark management. |
| `macmailgate-ipc` | Typed JSON request/reply/event protocol (`IpcEnvelope`, `IpcRequest`, `IpcResponse`) over `macmailgated.sock`. |
| `macmailgated` | Daemon entrypoint managing proxy listeners, periodic/rescan tasks, and IPC server. |
| `macmailgate-cli` (`macmailgate`) | CLI client for configuration, `.mobileconfig` generation, log inspection, rescans, quarantine release, and Bayesian training. |
| `macos/` (`macmailgate.app`) | Native SwiftUI menu bar & settings app communicating with `macmailgated` over `macmailgated.sock`. |

## Scanning Pipeline & Sensitivity Presets

Every eligible message (up to `max_scan_bytes`, default `26,214,400` bytes / 25 MiB, within `scan_timeout_secs`, default `30`s) is evaluated across stages and scored against the configured `SensitivityPreset`:

| Preset | Spam Threshold | Phishing Threshold | Malware Threshold |
| --- | --- | --- | --- |
| `relaxed` | `7.5` | `9.0` | `10.0` |
| `balanced` (default) | `5.0` | `7.0` | `9.0` |
| `strict` | `3.5` | `5.5` | `8.0` |

### Verdicts & Folder Routing

- **`Clean`**: Left in the monitored folder (e.g., `INBOX`).
- **`Spam`**: Moved to the account's `junk_folder` (default `Junk`).
- **`Phishing` / `Malware`**: Defanged and moved to the account's `quarantine_folder` (default `Quarantine`).
- **Feedback-Loop Protection**: `AccountConfig::should_scan_folder` automatically excludes `Sent`, `Drafts`, `Trash`, `Archive`, `Junk`, `Quarantine`, and Gmail folder equivalents (`[Gmail]/Sent Mail`, `[Gmail]/Spam`, `[Gmail]/Trash`, `[Gmail]/All Mail`, `[Gmail]/Drafts`).

## Fail-Open & Incomplete Rescan Semantics

If a scanning stage fails or times out (for instance, if `clamd_enabled = true` and `clamd` is not running):

1. `macmailgated` does **not** drop or block the email (`ScanStatus::Incomplete`).
2. `skipped_engines` and `error_reason` are stored in the `incomplete_scans` table in SQLCipher.
3. Once engines recover—or when triggered via `RescanIncomplete` in the CLI or macOS app—`macmailgated` re-scans those messages and applies updated verdicts.
