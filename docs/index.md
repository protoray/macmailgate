---
layout: home
title: Home
permalink: /
---

> **Disclosure — Made with LLM Assistance:** This project (`macmailgate`), including its source code, tests, YARA starter rules, and these GitHub Pages documentation pages, was created with the assistance of a Large Language Model (LLM). Always review security configurations and rules before production use.

# macmailgate

**macmailgate** is a local-first macOS IMAPS security proxy and full-suite mail scanner designed for **Apple Mail**. It protects your inbox from spam, phishing, malicious attachments, and HTML smuggling without uploading raw emails or attachments to third-party cloud scanning services.

## How It Works

1. **Local TLS Proxy**: `macmailgated` listens on `127.0.0.1:1993` (IMAPS) and optionally `127.0.0.1:1143` (STARTTLS) using a per-user local Certificate Authority (`macmailgate-local-ca.pem`) trusted in your macOS Login Keychain.
2. **Upstream Sync & Watermarks**: When Apple Mail connects, `macmailgated` syncs with your upstream IMAP server (Password or OAuth2 for Gmail / Microsoft 365), inspects new inbound messages up to `recent_unread_window` (default `50`), and tracks `UID` / `UIDVALIDITY` watermarks.
3. **Multi-Stage Local Scanning**: Messages pass through header authentication checks, phishing heuristics, spam scoring + local Naive Bayes, attachment/archive inspection, `yara-x` rules, optional external ClamAV (`clamd`), and optional opt-in threat intelligence.
4. **Routing & Defanging**: Clean messages stay in `INBOX`. `Spam` moves to `Junk`. `Phishing` and `Malware` move to `Quarantine` after being defanged so Apple Mail cannot execute or render dangerous payloads.

## Explore the Documentation

- **[Setup Guide](setup.md)**: Configure Apple Mail, trust the local TLS CA, generate `.mobileconfig` profiles, set up Gmail/M365 OAuth2, and optionally enable Homebrew ClamAV or threat intel.
- **[Architecture](architecture.md)**: Component diagram, scanning pipeline, fail-open rescan semantics, and IPC protocol.
- **[Security & Privacy](security.md)**: Threat model, macOS Keychain + SQLCipher storage, privacy invariants, and quarantine defanging.

## License

`macmailgate` is open-source software licensed under the **MIT License**. See [THIRD_PARTY_LICENSES.md](https://github.com/protoray/macmailgate/blob/main/THIRD_PARTY_LICENSES.md) for dependency details and external `clamd` boundary notes.
