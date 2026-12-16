## Summary

Describe the changes in this pull request and link any related issues.

## Components Touched

- [ ] `macmailgate-core` (config, Keychain, SQLCipher, TLS)
- [ ] `macmailgate-scanner` (headers, phishing, Bayes, attachments/archives, YARA, clamd, threat intel, defanging)
- [ ] `macmailgate-imap` (IMAPS/STARTTLS proxy, OAuth2, folder routing, watermarks)
- [ ] `macmailgate-ipc` / `macmailgated` / `macmailgate-cli`
- [ ] `macos/` (SwiftUI app)
- [ ] `rules/yara/` / `docs/` / `.github/`

## Verification Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes
- [ ] `swift build --package-path macos` passes
- [ ] `swift test --package-path macos` passes
- [ ] No raw email bodies, attachments, or Keychain secrets are persisted to disk or logs
- [ ] Documentation updated (`README.md`, `docs/`, `CHANGELOG.md`) if applicable
- [ ] Contributions are licensed under MIT / DCO (see `CONTRIBUTING.md`)
