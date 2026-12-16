# Contributing to macmailgate

Thank you for your interest in contributing to **macmailgate**! We welcome bug reports, documentation improvements, YARA rule enhancements, and code contributions.

> **Note on LLM-Assisted Development:** Parts of `macmailgate` were created with the assistance of an LLM. All contributions—whether human-written or LLM-assisted—must pass tests, linting, and code review, and must comply with the licensing terms below.

## Prerequisites

- **macOS** (Apple Silicon or Intel) with Xcode or Xcode Command Line Tools installed
- **Rust toolchain** (stable, edition 2021) via [rustup](https://rustup.rs/)
- **Swift toolchain** (included with Xcode / macOS Command Line Tools)
- Optional for local integration testing:
  - Homebrew ClamAV (`brew install clamav`) if testing `clamd` socket scanning

## Building from Source

### Rust Workspace

The Rust workspace contains six crates: `macmailgate-core`, `macmailgate-scanner`, `macmailgate-imap`, `macmailgate-ipc`, `macmailgated`, and `macmailgate-cli`.

```bash
# Build all Rust crates
cargo build --workspace

# Build release binaries
cargo build --workspace --release
```

### macOS App (`macos/`)

The native macOS menu bar and settings companion app (`macmailgate.app`) is built as a Swift Package in `macos/`:

```bash
swift build --package-path macos
```

If you are using Xcode Command Line Tools without full Xcode selected, set `DEVELOPER_DIR`:

```bash
DEVELOPER_DIR=/Library/Developer/CommandLineTools swift build --package-path macos
```

## Running Tests & Quality Checks

Before opening a pull request, run the full verification suite locally (matching `.github/workflows/ci.yml`):

```bash
# Rust formatting, linting, and tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Swift package build and tests
swift build --package-path macos
swift test --package-path macos
```

If using Command Line Tools only:

```bash
DEVELOPER_DIR=/Library/Developer/CommandLineTools swift test --package-path macos
```

## Contribution Terms (MIT & DCO)

All contributions to `macmailgate` are licensed under the **MIT License** (see [LICENSE](LICENSE)).

By submitting a pull request, you certify the **Developer Certificate of Origin (DCO)**:
1. The contribution was created in whole or in part by you and you have the right to submit it under the MIT License; or
2. The contribution is based upon previous work covered by an appropriate open source license that permits submission under the MIT License; and
3. You understand and agree that this project and your contribution are public and permanently recorded.

Please sign off your commits when possible:

```bash
git commit -s -m "feat(scanner): add heuristic check"
```

## Coding & Security Standards

- **Privacy invariant:** Never persist raw email bodies or raw attachment bytes to disk or SQLCipher (`macmailgate.sqlite`). Logs store metadata and SHA-256 hashes only.
- **No silent secret leaks:** Passwords, OAuth2 tokens, optional threat-intel API keys, and the SQLCipher master key must live in macOS Keychain (`com.macmailgate.daemon`), never in `config.toml` or logs.
- **Fail-open availability:** Scanning failures must not drop or corrupt mail; mark failures as `Incomplete` and enqueue for rescan.
- **Zero warnings:** Both `cargo clippy -- -D warnings` and Swift builds should remain warning-free.

## Pull Request Checklist

- [ ] Code compiles cleanly (`cargo build --workspace` and `swift build --package-path macos`).
- [ ] All tests pass (`cargo test --workspace` and `swift test --package-path macos`).
- [ ] Formatting and lint checks pass (`cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`).
- [ ] New functionality includes unit or integration tests.
- [ ] Documentation (`README.md`, `docs/`, `CHANGELOG.md`) is updated if behavior or CLI/IPC interfaces changed.
- [ ] No secrets, tokens, or raw email samples containing PII are committed.
