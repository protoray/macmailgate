# macmailgate

> **Built with LLM Assistance:** `macmailgate`—including its Rust crates, Swift macOS companion app, YARA starter rules, tests, documentation, and GitHub Pages site—was created with the assistance of a Large Language Model (LLM). Please review configurations and security settings before deploying in sensitive environments.

**macmailgate** is an open-source, local-first macOS IMAPS security proxy and multi-engine mail scanner built specifically for **Apple Mail**. It sits on `127.0.0.1` between Apple Mail and your upstream IMAP servers (Gmail, Microsoft 365, Fastmail, iCloud, or standard IMAP) to scan inbound messages locally without uploading email bodies or attachments to third-party servers.

---

## Key Features

- **Local IMAPS & STARTTLS Proxy (`127.0.0.1:1993` / `127.0.0.1:1143`)**: Pure-Rust `tokio-rustls` (`ring`) proxy with an auto-generated per-user local Certificate Authority (`macmailgate-local-ca.pem`), one-click macOS Login Keychain CA trust, and Apple Mail `.mobileconfig` profile generation.
- **Multi-Engine Scanning Pipeline**:
  - **Authentication & Header Analysis**: Inspects SPF, DKIM, and DMARC signals.
  - **Phishing & Heuristic Spam Detection**: Detects lookalike domains, display-name spoofing, credential lures, and spam indicators.
  - **Local Bayesian Classifier**: Trainable Naive Bayes model (`TrainMessage`) stored encrypted locally.
  - **Attachment & Archive Inspection**: Extension mismatch checks, macro indicators, nested archive inspection, and SHA-256 hashing.
  - **YARA (`yara-x`)**: Built-in starter rules ([`rules/yara/starter.yar`](rules/yara/starter.yar)) plus hot-reloadable custom rules in `~/Library/Application Support/macmailgate/rules/yara/`.
  - **Optional Local ClamAV (`clamd`)**: Communicates over a local Unix socket using `INSTREAM` with a separately user-installed ClamAV daemon (never bundled or linked).
  - **Optional Opt-In Threat Intelligence**: Disabled by default. When enabled, queries only indicators (hashes, domains, URLs) via DNSBL, URLhaus, MalwareBazaar, OpenPhish, VirusTotal, or Google Safe Browsing—never raw message bodies or files.
- **Quarantine Defanging & Safe Routing**:
  - Clean mail stays in `INBOX`; `Spam` routes to `Junk`; `Phishing` and `Malware` route to `Quarantine` with dangerous attachments/HTML/links defanged and an explanatory verdict summary prepended.
  - Destination folders (`Sent`, `Drafts`, `Trash`, `Archive`, `Junk`, `Quarantine`) are automatically excluded from inbound scanning to prevent feedback loops.
- **Fail-Open Availability + Incomplete Rescan**:
  - If an engine times out or `clamd` is unavailable, mail remains accessible (`ScanStatus::Incomplete`) and is queued in SQLCipher for automatic or manual rescan (`RescanIncomplete`).
- **Privacy-First Storage**:
  - Secrets (upstream passwords, OAuth2 tokens, optional API keys, and the SQLCipher master key) live in the **macOS Login Keychain** (`com.macmailgate.daemon`).
  - Operational metadata, watermarks, Bayesian token counts, and scan logs live in an **encrypted SQLCipher database** (`macmailgate.sqlite`, `0600`)—raw email bodies and attachment bytes are **never** stored on disk.
- **Native macOS App & CLI**:
  - SwiftUI menu bar & management app (`macos/`) and `macmailgate` CLI communicating with `macmailgated` over a `0600` Unix domain socket (`macmailgated.sock`).

---

## Architecture Overview

```mermaid
flowchart LR
    Mail["Apple Mail (IMAPS / STARTTLS)"] -->|"127.0.0.1:1993 / 1143 (Local TLS CA)"| Proxy["macmailgated IMAPS Proxy"]
    Proxy -->|"Fetch Inbound Unread / Watermark"| Upstream["Upstream IMAP (Gmail / M365 / IMAP)"]
    Proxy -->|"MIME Parse + Pipeline"| Scanner["macmailgate-scanner"]
    Scanner -->|"Auth, Phish, Bayes, Archive, yara-x"| LocalEngines["Local Engines"]
    Scanner -.->|"Optional INSTREAM Socket"| Clamd["User ClamAV clamd"]
    Scanner -.->|"Opt-in Hash/URL Only"| ThreatIntel["Threat Intel APIs"]
    Scanner -->|"Clean / Junk / Defanged Quarantine"| Proxy
    Proxy -->|"Metadata + Hashes Only"| SQLCipher["SQLCipher DB (0600)"]
    Proxy -->|"Passwords / OAuth2 / DB Key"| Keychain["macOS Login Keychain"]
    App["macmailgate.app (SwiftUI) & macmailgate CLI"] -->|"JSON over Unix Socket (0600)"| Proxy
```

---

## Repository Layout

| Path | Description |
| --- | --- |
| `crates/macmailgate-core` | Configuration (`config.toml`), Keychain store, SQLCipher metadata DB, local TLS CA |
| `crates/macmailgate-scanner` | Scanning pipeline, Bayes, phishing/attachment/archive analyzers, `yara-x`, `clamd`, threat intel, defanging |
| `crates/macmailgate-imap` | Local IMAPS/STARTTLS proxy, upstream IMAP client, OAuth2 helpers, folder routing |
| `crates/macmailgate-ipc` | Typed JSON IPC protocol over `macmailgated.sock` |
| `crates/macmailgated` | Background daemon (`macmailgated`) |
| `crates/macmailgate-cli` | Command-line interface (`macmailgate`) |
| `macos/` | Native SwiftUI macOS menu bar & management app (`macmailgate.app`) |
| `rules/yara/starter.yar` | MIT-licensed starter YARA rules (`yara-x` compatible) |
| `docs/` | GitHub Pages documentation site |

---

## Quick Start (Build & Test)

### Prerequisites

- macOS with Xcode or Xcode Command Line Tools
- Rust toolchain (Edition 2021) via [rustup.rs](https://rustup.rs/)
- Optional: Homebrew ClamAV (`brew install clamav`)

### Build & Run Tests

```bash
# Build and test all Rust crates
cargo build --workspace
cargo test --workspace

# Build and test the Swift macOS app
DEVELOPER_DIR=/Library/Developer/CommandLineTools swift build --package-path macos
DEVELOPER_DIR=/Library/Developer/CommandLineTools swift test --package-path macos
```

*(If full Xcode is selected via `xcode-select`, you can omit `DEVELOPER_DIR=...`.)*

### Apple Mail & Daemon Setup

See the full setup guide in [docs/setup.md](docs/setup.md) for:
1. Generating and trusting the local CA certificate in your macOS Login Keychain (`macmailgate-local-ca.pem`).
2. Configuring upstream accounts (Password, OAuth2 for Gmail, or OAuth2 for Microsoft 365) and exporting an Apple Mail `.mobileconfig` profile.
3. Optional Homebrew `clamd` socket setup and opt-in threat intelligence configuration.

---

## Documentation

- [Documentation Home](docs/index.md)
- [Setup Guide (Apple Mail, OAuth2, ClamAV, Threat Intel)](docs/setup.md)
- [Architecture & Data Flow](docs/architecture.md)
- [Security, Privacy & Threat Model](docs/security.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Third-Party Licenses](THIRD_PARTY_LICENSES.md)

---

## License

Licensed under the **MIT License**. See [LICENSE](LICENSE) for full text.
