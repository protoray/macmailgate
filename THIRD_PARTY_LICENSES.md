# Third-Party Licenses & External Integrations

`macmailgate` itself is licensed under the **MIT License** (see [LICENSE](LICENSE)).

## Optional External Daemons (Not Linked or Bundled)

- **ClamAV (`clamd`)**: GPL-2.0-only (with LLVM exception for certain components).
  - `macmailgate` does **not** link against `libclamav` and does **not** bundle or redistribute ClamAV binaries or virus databases.
  - When enabled by the user (`clamd_enabled = true`), `macmailgated` communicates exclusively with a separately user-installed local `clamd` daemon (for example via Homebrew `brew install clamav`) over a local Unix domain socket using the `INSTREAM` protocol.

## Rust Crate Dependencies

`macmailgate` relies on permissive open-source Rust crates defined in `Cargo.toml`:

| Crate | Purpose | License |
| --- | --- | --- |
| `anyhow` | Ergonomic error handling | MIT OR Apache-2.0 |
| `async-trait` | Async trait support | MIT OR Apache-2.0 |
| `base64` | Base64 encoding/decoding | MIT OR Apache-2.0 |
| `bytes` | Byte buffer utilities | MIT |
| `chrono` | Date and time handling | MIT OR Apache-2.0 |
| `clap` | CLI argument parsing | MIT OR Apache-2.0 |
| `directories` | macOS Application Support path resolution | MIT OR Apache-2.0 |
| `hex` | Hexadecimal encoding/decoding | MIT OR Apache-2.0 |
| `libc` | POSIX/Unix system bindings | MIT OR Apache-2.0 |
| `rand` | Cryptographic & PRNG utilities | MIT OR Apache-2.0 |
| `rcgen` | Local CA & TLS certificate generation | MIT OR Apache-2.0 |
| `rusqlite` | SQLite/SQLCipher database bindings (with `bundled-sqlcipher-vendored-openssl`) | MIT (rusqlite), BSD-3-Clause (SQLCipher), Apache-2.0 (OpenSSL 3.x) |
| `rustls` | Pure-Rust TLS implementation | Apache-2.0 OR ISC OR MIT |
| `rustls-pemfile` | PEM certificate/key parsing | Apache-2.0 OR ISC OR MIT |
| `ring` (via `rustls`) | Cryptographic primitives | ISC / OpenSSL / MIT (permissive) |
| `serde` / `serde_json` | Serialization framework & JSON | MIT OR Apache-2.0 |
| `sha2` | SHA-256 digest computation | MIT OR Apache-2.0 |
| `tempfile` | Temporary files for tests | MIT OR Apache-2.0 |
| `thiserror` | Derive macro for error types | MIT OR Apache-2.0 |
| `tokio` | Async runtime | MIT |
| `tokio-rustls` | Async TLS streams for Tokio | MIT OR Apache-2.0 |
| `toml` | Configuration file parsing | MIT OR Apache-2.0 |
| `tracing` / `tracing-subscriber` | Structured diagnostics & logging | MIT |
| `uuid` | UUID v4 generation | Apache-2.0 OR MIT |
| `yara-x` | Pure-Rust YARA rule compilation & scanning | BSD-3-Clause |
| `zeroize` | Secure memory zeroing for secrets | Apache-2.0 OR MIT |

> Additional transitive dependencies (MIME parsing, archive inspection, HTTP client for opt-in OAuth2 / threat intel, etc.) are licensed under permissive OSI-approved licenses (primarily MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, or Unicode-3.0). You can inspect the exact dependency license tree locally using `cargo tree` or `cargo-license`.
