use async_trait::async_trait;
use macmailgate_core::{AccountConfig, EngineHealth, ScanReport};
use std::collections::BTreeMap;

/// Single MIME part within a defanged quarantine message view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefangedPart {
    /// IMAP section identifier (e.g. `"1"`, `"2"`).
    pub part_id: String,
    /// MIME type (e.g. `"text"`).
    pub content_type: String,
    /// MIME subtype (e.g. `"plain"`, `"html"`).
    pub subtype: String,
    /// Optional charset parameter (e.g. `"UTF-8"`).
    pub charset: Option<String>,
    /// Optional filename for summary parts.
    pub filename: Option<String>,
    /// Safe part body bytes (never raw dangerous attachments).
    pub raw_bytes: Vec<u8>,
}

/// Complete defanged representation of a quarantined message served to Apple Mail.
///
/// All `RFC822.SIZE`, `BODYSTRUCTURE`, `BODY[]`, `BODY[HEADER]`, `BODY[TEXT]`, and
/// `BODY[N]` responses are computed from this structure so Apple Mail sees a coherent,
/// self-consistent email with zero raw malware bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefangedView {
    pub raw_defanged_bytes: Vec<u8>,
    pub rfc822_size: usize,
    pub bodystructure: String,
    pub header_bytes: Vec<u8>,
    pub text_bytes: Vec<u8>,
    pub parts: Vec<DefangedPart>,
    /// Exact IMAP section map (e.g. `"1"`, `"1.1"`, `"1.2"`, `"1.MIME"`, `"2"`).
    pub raw_sections: BTreeMap<String, Vec<u8>>,
}

impl DefangedView {
    /// Builds a coherent [`DefangedView`] from a complete RFC 822 defanged message.
    ///
    /// Automatically splits headers/body, calculates `rfc822_size`, and derives a
    /// valid single-part `BODYSTRUCTURE` when callers pass a flat `text/plain` or
    /// `text/html` defanged message.
    pub fn from_raw_rfc822(raw_defanged_bytes: Vec<u8>) -> Self {
        let (header_bytes, text_bytes) = split_rfc822_headers_and_body(&raw_defanged_bytes);
        let rfc822_size = raw_defanged_bytes.len();
        let line_count = text_bytes.iter().filter(|&&b| b == b'\n').count().max(1);
        let is_html = header_bytes
            .windows(b"text/html".len())
            .any(|w| w.eq_ignore_ascii_case(b"text/html"));
        let subtype = if is_html { "HTML" } else { "PLAIN" };
        let bodystructure = format!(
            "(\"TEXT\" \"{subtype}\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {} {line_count} NIL NIL NIL NIL)",
            text_bytes.len()
        );
        let part = DefangedPart {
            part_id: "1".to_string(),
            content_type: "text".to_string(),
            subtype: subtype.to_ascii_lowercase(),
            charset: Some("UTF-8".to_string()),
            filename: None,
            raw_bytes: text_bytes.clone(),
        };
        let mut raw_sections = BTreeMap::new();
        raw_sections.insert("1".to_string(), text_bytes.clone());
        Self {
            raw_defanged_bytes,
            rfc822_size,
            bodystructure,
            header_bytes,
            text_bytes,
            parts: vec![part],
            raw_sections,
        }
    }
}

/// Splits an RFC 822 message into `(header_bytes_with_crlf_sep, body_bytes)`.
pub fn split_rfc822_headers_and_body(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        let hdr_end = pos + 2; // include trailing CRLF of last header
        let body_start = pos + 4;
        return (raw[..hdr_end].to_vec(), raw[body_start..].to_vec());
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        let hdr_end = pos + 1;
        let body_start = pos + 2;
        return (raw[..hdr_end].to_vec(), raw[body_start..].to_vec());
    }
    (raw.to_vec(), Vec::new())
}

/// Scanner boundary used by `macmailgate-imap` so proxy, gate, feedback, and quarantine
/// modules stay decoupled from `macmailgate-scanner` internals.
#[async_trait]
pub trait MessageScanner: Send + Sync {
    async fn scan(&self, account: &AccountConfig, raw: &[u8]) -> ScanReport;
    async fn train(&self, raw: &[u8], is_spam: bool) -> anyhow::Result<usize>;
    fn defang(&self, raw: &[u8], report: &ScanReport) -> DefangedView;
    async fn engine_health(&self) -> Vec<EngineHealth>;
    async fn reload_yara(&self) -> anyhow::Result<usize>;
}
