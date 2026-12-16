use crate::error::Result;
use flate2::read::GzDecoder;
use macmailgate_core::{AttachmentMeta, Finding, FindingCategory};
use mail_parser::{HeaderName, MessageParser, PartKind};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{Cursor, Read};
use tar::Archive as TarArchive;
use zip::ZipArchive;

/// Maximum recursive archive nesting depth allowed before flagging a bomb guard.
pub const MAX_ARCHIVE_DEPTH: usize = 3;
/// Maximum total uncompressed bytes across archive inspection (50 MiB).
pub const MAX_ARCHIVE_UNCOMPRESSED_BYTES: usize = 50 * 1024 * 1024;
/// Maximum number of entries across archive inspection.
pub const MAX_ARCHIVE_ENTRIES: usize = 100;

const DANGEROUS_ACTIVE_EXTENSIONS: &[&str] = &[
    "app", "dmg", "pkg", "command", "scr", "vbs", "vbe", "js", "jse", "hta", "iso", "exe", "bat",
    "cmd", "ps1", "jar", "lnk", "msi", "com", "pif", "cpl",
];

const BENIGN_LEADING_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png",
    "gif", "bmp", "webp", "svg", "tif", "tiff", "mp3", "mp4", "mov", "avi", "wav", "html", "htm",
    "xml", "json", "eml",
];

/// Parsed email mailbox address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxInfo {
    pub name: Option<String>,
    pub address: String,
}

/// Extracted binary buffer from an archive entry (never persisted to disk/DB).
#[derive(Debug, Clone)]
pub struct ArchiveEntryData {
    pub path: String,
    pub data: Vec<u8>,
}

/// Extracted attachment plus raw bytes for in-memory scanning.
#[derive(Debug, Clone)]
pub struct ExtractedAttachment {
    pub filename: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub data: Vec<u8>,
    pub extension_mismatch: bool,
    pub has_macros: bool,
    pub archive_entries: Option<usize>,
    pub archive_limit_exceeded: bool,
    pub findings: Vec<Finding>,
}

impl ExtractedAttachment {
    /// Converts to metadata-only `AttachmentMeta` (raw bytes stripped).
    pub fn to_meta(&self) -> AttachmentMeta {
        AttachmentMeta {
            filename: self.filename.clone(),
            content_type: self.content_type.clone(),
            size_bytes: self.size_bytes,
            sha256: self.sha256.clone(),
            extension_mismatch: self.extension_mismatch,
            has_macros: self.has_macros,
            archive_entries: self.archive_entries,
        }
    }
}

/// Structured representation of a parsed RFC 5322 message.
#[derive(Debug, Clone)]
pub struct ParsedEmail {
    pub message_id: Option<String>,
    pub content_sha256: String,
    pub from_display: Option<String>,
    pub from_addr: String,
    pub reply_to: Vec<MailboxInfo>,
    pub return_path: Option<String>,
    pub subject: String,
    pub date_present: bool,
    pub headers: Vec<(String, String)>,
    pub authentication_results: Vec<String>,
    pub text_body: String,
    pub html_body: String,
    pub attachments: Vec<ExtractedAttachment>,
    pub archive_buffers: Vec<ArchiveEntryData>,
    pub findings: Vec<Finding>,
}

/// Computes lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Extracts the domain portion of an email address (lowercase, angle brackets stripped).
pub fn extract_domain(addr: &str) -> Option<String> {
    let trimmed = addr.trim().trim_matches(|c| c == '<' || c == '>');
    let (_, domain) = trimmed.rsplit_once('@')?;
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

/// Parses raw RFC 5322 bytes into a `ParsedEmail`, inspecting all attachments and archives.
pub fn parse_email(raw: &[u8]) -> Result<ParsedEmail> {
    let content_sha256 = sha256_hex(raw);
    let parser = MessageParser::default();
    let msg = parser.parse(raw).unwrap_or_default();

    let message_id = msg
        .message_id()
        .map(|s| s.trim().trim_matches(|c| c == '<' || c == '>').to_string())
        .filter(|s| !s.is_empty());

    let (from_display, from_addr) = msg
        .from()
        .and_then(|list| list.first())
        .map(|mb| {
            (
                mb.name()
                    .map(|n| n.trim().to_string())
                    .filter(|n| !n.is_empty()),
                mb.address()
                    .map(|a| a.trim().to_ascii_lowercase())
                    .unwrap_or_default(),
            )
        })
        .unwrap_or((None, String::new()));

    let reply_to = msg
        .reply_to()
        .map(|list| {
            list.mailboxes()
                .filter_map(|mb| {
                    mb.address().map(|a| MailboxInfo {
                        name: mb
                            .name()
                            .map(|n| n.trim().to_string())
                            .filter(|n| !n.is_empty()),
                        address: a.trim().to_ascii_lowercase(),
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let return_path = msg
        .return_path()
        .and_then(|rp| rp.last())
        .map(|s| {
            s.trim()
                .trim_matches(|c| c == '<' || c == '>')
                .to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty());

    let subject = msg.subject().unwrap_or_default().to_string();
    let date_present = msg.date().is_some();

    let mut headers = Vec::new();
    let mut authentication_results = Vec::new();
    for h in msg.headers().iter() {
        let name = h.raw_name().trim().to_string();
        let val = decode_header_raw(h.raw_value());
        if name.eq_ignore_ascii_case("authentication-results")
            || name.eq_ignore_ascii_case("arc-authentication-results")
        {
            authentication_results.push(val.clone());
        }
        headers.push((name, val));
    }

    let text_body = msg
        .text_bodies()
        .map(|s| s.into_owned())
        .collect::<Vec<_>>()
        .join("\n");

    let html_body = msg
        .html_bodies()
        .map(|s| s.into_owned())
        .collect::<Vec<_>>()
        .join("\n");

    // Collect attachments + any inline binary parts without duplicates.
    let mut seen_part_ids = HashSet::new();
    let mut attachments = Vec::new();
    let mut archive_buffers = Vec::new();
    let mut findings = Vec::new();

    for part in msg.attachments() {
        if !seen_part_ids.insert(part.id()) {
            continue;
        }
        process_part(part, &mut attachments, &mut archive_buffers, &mut findings);
    }

    for part in msg.parts() {
        if !seen_part_ids.contains(&part.id())
            && matches!(part.kind(), PartKind::Binary | PartKind::InlineBinary)
        {
            seen_part_ids.insert(part.id());
            process_part(part, &mut attachments, &mut archive_buffers, &mut findings);
        }
    }

    // Also capture message/rfc822 headers if top-level headers lacked Return-Path raw text
    if return_path.is_none() {
        if let Some(h) = msg.headers().get(HeaderName::ReturnPath) {
            let raw_val = decode_header_raw(h.raw_value());
            if !raw_val.is_empty() && raw_val != "<>" {
                // Keep parsed return_path None if empty
            }
        }
    }

    Ok(ParsedEmail {
        message_id,
        content_sha256,
        from_display,
        from_addr,
        reply_to,
        return_path,
        subject,
        date_present,
        headers,
        authentication_results,
        text_body,
        html_body,
        attachments,
        archive_buffers,
        findings,
    })
}

fn decode_header_raw(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .replace("\r\n", " ")
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string()
}

fn process_part(
    part: mail_parser::MessagePart<'_>,
    attachments: &mut Vec<ExtractedAttachment>,
    archive_buffers: &mut Vec<ArchiveEntryData>,
    all_findings: &mut Vec<Finding>,
) {
    let data = part.decoded().into_owned();
    let content_type = part
        .content_type()
        .map(|ct| match ct.subtype() {
            Some(sub) => format!(
                "{}/{}",
                ct.ctype().to_ascii_lowercase(),
                sub.to_ascii_lowercase()
            ),
            None => ct.ctype().to_ascii_lowercase(),
        })
        .unwrap_or_else(|| "application/octet-stream".to_string());

    let filename = part
        .attachment_name()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("attachment_{}.bin", part.id()));

    let size_bytes = data.len() as u64;
    let sha256 = sha256_hex(&data);

    let mut local_findings = Vec::new();
    let mut extension_mismatch = false;
    let mut has_macros = false;
    let mut archive_entries = None;
    let mut archive_limit_exceeded = false;

    inspect_payload_indicators(
        &filename,
        &data,
        &filename,
        &mut extension_mismatch,
        &mut has_macros,
        &mut local_findings,
    );

    if is_archive_candidate(&filename, &data) && !is_ooxml_extension(&filename) {
        let mut state = ArchiveWalkState::default();
        inspect_archive_recursive(&filename, &data, 1, &mut state, archive_buffers);
        archive_entries = Some(state.entries_seen);
        if state.limit_exceeded {
            archive_limit_exceeded = true;
            local_findings.push(Finding {
                engine: "mime".to_string(),
                rule_id: "ArchiveLimitExceeded".to_string(),
                category: FindingCategory::Archive,
                score: 10.0,
                description: format!(
                    "Archive '{filename}' exceeded safety limits ({})",
                    state
                        .limit_reason
                        .as_deref()
                        .unwrap_or("zip-bomb guard triggered")
                ),
                attachment_name: Some(filename.clone()),
            });
        }
        extension_mismatch |= state.any_extension_mismatch;
        has_macros |= state.any_macros;
        local_findings.extend(state.findings);
    }

    all_findings.extend(local_findings.clone());
    attachments.push(ExtractedAttachment {
        filename,
        content_type,
        size_bytes,
        sha256,
        data,
        extension_mismatch,
        has_macros,
        archive_entries,
        archive_limit_exceeded,
        findings: local_findings,
    });
}

fn inspect_payload_indicators(
    display_name: &str,
    data: &[u8],
    top_attachment_name: &str,
    extension_mismatch: &mut bool,
    has_macros: &mut bool,
    findings: &mut Vec<Finding>,
) {
    let lower_name = display_name.to_ascii_lowercase();
    let ext = last_extension(&lower_name);

    // 1. Double extension check
    if has_double_extension(&lower_name) {
        findings.push(Finding {
            engine: "mime".to_string(),
            rule_id: "DoubleExtension".to_string(),
            category: FindingCategory::Attachment,
            score: 6.5,
            description: format!("Suspicious double extension detected on '{display_name}'"),
            attachment_name: Some(top_attachment_name.to_string()),
        });
    }

    // 2. Dangerous active extension check
    if let Some(e) = ext {
        if DANGEROUS_ACTIVE_EXTENSIONS.contains(&e) {
            findings.push(Finding {
                engine: "mime".to_string(),
                rule_id: "DangerousExtension".to_string(),
                category: FindingCategory::Attachment,
                score: 7.5,
                description: format!(
                    "Dangerous executable/script extension '.{e}' on '{display_name}'"
                ),
                attachment_name: Some(top_attachment_name.to_string()),
            });
        }
    }

    // 3. Magic-byte vs extension mismatch
    if let Some(magic) = detect_magic(data) {
        if let Some(e) = ext {
            if is_magic_mismatch(magic, e) {
                *extension_mismatch = true;
                findings.push(Finding {
                    engine: "mime".to_string(),
                    rule_id: "MagicByteMismatch".to_string(),
                    category: FindingCategory::Attachment,
                    score: 10.0,
                    description: format!(
                        "File '{display_name}' has extension '.{e}' but magic signature is {}",
                        magic.label()
                    ),
                    attachment_name: Some(top_attachment_name.to_string()),
                });
            }
        } else if matches!(
            magic,
            MagicKind::Pe | MagicKind::Elf | MagicKind::MachO | MagicKind::ScriptShebang
        ) {
            *extension_mismatch = true;
            findings.push(Finding {
                engine: "mime".to_string(),
                rule_id: "ExecutableWithoutExtension".to_string(),
                category: FindingCategory::Attachment,
                score: 6.0,
                description: format!(
                    "Extensionless file '{display_name}' has {} magic bytes",
                    magic.label()
                ),
                attachment_name: Some(top_attachment_name.to_string()),
            });
        }
    }

    // 4. Office macro detection
    if detect_office_macros(data, ext) {
        *has_macros = true;
        findings.push(Finding {
            engine: "mime".to_string(),
            rule_id: "OfficeMacroIndicator".to_string(),
            category: FindingCategory::Attachment,
            score: 6.5,
            description: format!("Office VBA macro indicator found in '{display_name}'"),
            attachment_name: Some(top_attachment_name.to_string()),
        });
    }

    // 5. PDF active content detection
    if ext == Some("pdf") || detect_magic(data) == Some(MagicKind::Pdf) {
        let active_tokens = detect_pdf_active_content(data);
        if !active_tokens.is_empty() {
            findings.push(Finding {
                engine: "mime".to_string(),
                rule_id: "PdfActiveContent".to_string(),
                category: FindingCategory::Attachment,
                score: 6.0,
                description: format!(
                    "PDF '{display_name}' contains active content markers: {}",
                    active_tokens.join(", ")
                ),
                attachment_name: Some(top_attachment_name.to_string()),
            });
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MagicKind {
    Pe,
    Elf,
    MachO,
    JavaOrFatMachO,
    Zip,
    Gzip,
    Pdf,
    ScriptShebang,
}

impl MagicKind {
    fn label(self) -> &'static str {
        match self {
            MagicKind::Pe => "Windows PE (MZ)",
            MagicKind::Elf => "ELF executable",
            MagicKind::MachO => "Mach-O executable",
            MagicKind::JavaOrFatMachO => "Mach-O Universal / Java class (CAFEBABE)",
            MagicKind::Zip => "ZIP archive",
            MagicKind::Gzip => "GZIP archive",
            MagicKind::Pdf => "PDF document",
            MagicKind::ScriptShebang => "Script shebang (#!)",
        }
    }
}

fn detect_magic(data: &[u8]) -> Option<MagicKind> {
    if data.len() >= 2 && &data[..2] == b"MZ" {
        return Some(MagicKind::Pe);
    }
    if data.len() >= 4 && &data[..4] == b"\x7fELF" {
        return Some(MagicKind::Elf);
    }
    if data.len() >= 4 {
        let head = &data[..4];
        if head == [0xFE, 0xED, 0xFA, 0xCE]
            || head == [0xFE, 0xED, 0xFA, 0xCF]
            || head == [0xCE, 0xFA, 0xED, 0xFE]
            || head == [0xCF, 0xFA, 0xED, 0xFE]
        {
            return Some(MagicKind::MachO);
        }
        if head == [0xCA, 0xFE, 0xBA, 0xBE] {
            return Some(MagicKind::JavaOrFatMachO);
        }
        if head == [0x50, 0x4B, 0x03, 0x04] || head == [0x50, 0x4B, 0x05, 0x06] {
            return Some(MagicKind::Zip);
        }
        if head == b"%PDF" {
            return Some(MagicKind::Pdf);
        }
    }
    if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        return Some(MagicKind::Gzip);
    }
    if data.len() >= 2 && &data[..2] == b"#!" {
        return Some(MagicKind::ScriptShebang);
    }
    None
}

fn is_magic_mismatch(magic: MagicKind, ext: &str) -> bool {
    match magic {
        MagicKind::Pe => !matches!(
            ext,
            "exe" | "dll" | "sys" | "scr" | "drv" | "cpl" | "ocx" | "efi" | "com" | "mui"
        ),
        MagicKind::Elf => !matches!(ext, "elf" | "so" | "o" | "bin" | "out" | "axf"),
        MagicKind::MachO => !matches!(ext, "dylib" | "bundle" | "so" | "o" | "macho" | "bin"),
        MagicKind::JavaOrFatMachO => {
            !matches!(ext, "class" | "dylib" | "bundle" | "so" | "macho" | "bin")
        }
        MagicKind::Zip => !matches!(
            ext,
            "zip"
                | "jar"
                | "war"
                | "ear"
                | "apk"
                | "ipa"
                | "docx"
                | "docm"
                | "xlsx"
                | "xlsm"
                | "pptx"
                | "pptm"
                | "odt"
                | "ods"
                | "odp"
                | "epub"
                | "vsix"
                | "xpi"
        ),
        MagicKind::Gzip => !matches!(ext, "gz" | "tgz" | "svgz"),
        MagicKind::Pdf => ext != "pdf",
        MagicKind::ScriptShebang => !matches!(
            ext,
            "sh" | "bash" | "zsh" | "py" | "pl" | "rb" | "command" | "cgi" | "php"
        ),
    }
}

fn last_extension(lower_name: &str) -> Option<&str> {
    let base = lower_name.rsplit(['/', '\\']).next().unwrap_or(lower_name);
    let (_, ext) = base.rsplit_once('.')?;
    if ext.is_empty() {
        None
    } else {
        Some(ext)
    }
}

fn has_double_extension(lower_name: &str) -> bool {
    let base = lower_name.rsplit(['/', '\\']).next().unwrap_or(lower_name);
    let parts: Vec<&str> = base.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let final_ext = parts[parts.len() - 1];
    let prev_ext = parts[parts.len() - 2];
    BENIGN_LEADING_EXTENSIONS.contains(&prev_ext)
        && (DANGEROUS_ACTIVE_EXTENSIONS.contains(&final_ext)
            || matches!(final_ext, "zip" | "gz" | "tar" | "rar" | "7z"))
}

fn is_ooxml_extension(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    matches!(
        last_extension(&lower),
        Some("docx" | "docm" | "xlsx" | "xlsm" | "pptx" | "pptm" | "odt" | "ods" | "odp")
    )
}

fn detect_office_macros(data: &[u8], ext: Option<&str>) -> bool {
    // 1. OOXML ZIP container with vbaProject.bin
    if data.len() >= 4 && &data[..4] == b"PK\x03\x04" {
        if let Ok(mut archive) = ZipArchive::new(Cursor::new(data)) {
            for i in 0..archive.len().min(MAX_ARCHIVE_ENTRIES) {
                if let Ok(entry) = archive.by_index(i) {
                    if let Ok(name) = entry.name() {
                        if name.to_ascii_lowercase().ends_with("vbaproject.bin") {
                            return true;
                        }
                    }
                }
            }
        }
    }

    // 2. Legacy OLE2 Compound Document (\xD0\xCF\x11\xE0...) with VBA stream markers
    if data.len() >= 8
        && &data[..4] == b"\xD0\xCF\x11\xE0"
        && (contains_subslice(data, b"_VBA_PROJECT")
            || contains_subslice(data, b"VBA")
            || contains_subslice(data, b"Macros"))
    {
        return true;
    }

    // 3. Macro-enabled Office extensions
    matches!(ext, Some("docm" | "xlsm" | "pptm"))
}

fn detect_pdf_active_content(data: &[u8]) -> Vec<&'static str> {
    let markers = [
        ("/JavaScript", b"/JavaScript".as_slice()),
        ("/JS", b"/JS".as_slice()),
        ("/OpenAction", b"/OpenAction".as_slice()),
        ("/Launch", b"/Launch".as_slice()),
        ("/EmbeddedFile", b"/EmbeddedFile".as_slice()),
    ];
    let mut found = Vec::new();
    for (label, needle) in markers {
        if contains_pdf_token(data, needle) {
            found.push(label);
        }
    }
    found
}

fn contains_pdf_token(haystack: &[u8], needle: &[u8]) -> bool {
    let mut pos = 0;
    while let Some(idx) = find_subslice(&haystack[pos..], needle) {
        let abs = pos + idx;
        let end = abs + needle.len();
        let next_is_boundary = haystack
            .get(end)
            .map(|b| !b.is_ascii_alphanumeric())
            .unwrap_or(true);
        if next_is_boundary {
            return true;
        }
        pos = abs + 1;
    }
    false
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice(haystack, needle).is_some()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn is_archive_candidate(filename: &str, data: &[u8]) -> bool {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        return true;
    }
    if matches!(last_extension(&lower), Some("zip" | "gz" | "tar")) {
        return true;
    }
    matches!(detect_magic(data), Some(MagicKind::Zip | MagicKind::Gzip)) || is_tar_magic(data)
}

fn is_tar_magic(data: &[u8]) -> bool {
    data.len() > 262 && &data[257..262] == b"ustar"
}

#[derive(Default)]
struct ArchiveWalkState {
    entries_seen: usize,
    uncompressed_total: usize,
    limit_exceeded: bool,
    limit_reason: Option<String>,
    any_extension_mismatch: bool,
    any_macros: bool,
    findings: Vec<Finding>,
}

impl ArchiveWalkState {
    fn trigger_limit(&mut self, reason: impl Into<String>) {
        if !self.limit_exceeded {
            self.limit_exceeded = true;
            self.limit_reason = Some(reason.into());
        }
    }

    fn remaining_bytes(&self) -> usize {
        MAX_ARCHIVE_UNCOMPRESSED_BYTES.saturating_sub(self.uncompressed_total)
    }

    fn record_bytes(&mut self, len: usize) -> bool {
        self.uncompressed_total = self.uncompressed_total.saturating_add(len);
        if self.uncompressed_total > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
            self.trigger_limit(format!(
                "uncompressed size exceeded {} MiB",
                MAX_ARCHIVE_UNCOMPRESSED_BYTES / (1024 * 1024)
            ));
            return false;
        }
        true
    }

    fn record_entry(&mut self) -> bool {
        self.entries_seen += 1;
        if self.entries_seen > MAX_ARCHIVE_ENTRIES {
            self.trigger_limit(format!("entry count exceeded {MAX_ARCHIVE_ENTRIES}"));
            return false;
        }
        true
    }
}

fn read_bounded<R: Read>(reader: R, max_bytes: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut limited = reader.take((max_bytes.saturating_add(1)) as u64);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf)?;
    let exceeded = buf.len() > max_bytes;
    if exceeded {
        buf.truncate(max_bytes);
    }
    Ok((buf, exceeded))
}

fn inspect_archive_recursive(
    archive_name: &str,
    data: &[u8],
    depth: usize,
    state: &mut ArchiveWalkState,
    archive_buffers: &mut Vec<ArchiveEntryData>,
) {
    if state.limit_exceeded {
        return;
    }
    if depth > MAX_ARCHIVE_DEPTH {
        state.trigger_limit(format!("nesting depth exceeded {MAX_ARCHIVE_DEPTH}"));
        return;
    }

    let lower = archive_name.to_ascii_lowercase();

    // 1. ZIP
    if detect_magic(data) == Some(MagicKind::Zip) || lower.ends_with(".zip") {
        if let Ok(mut zip) = ZipArchive::new(Cursor::new(data)) {
            if zip.len() > MAX_ARCHIVE_ENTRIES
                || state.entries_seen + zip.len() > MAX_ARCHIVE_ENTRIES
            {
                state.entries_seen = state.entries_seen.saturating_add(zip.len());
                state.trigger_limit(format!("entry count exceeded {MAX_ARCHIVE_ENTRIES}"));
                return;
            }
            for idx in 0..zip.len() {
                if state.limit_exceeded {
                    return;
                }
                let Ok(file) = zip.by_index(idx) else {
                    continue;
                };
                if file.is_dir() {
                    continue;
                }
                let entry_name = file
                    .name()
                    .map(|n| n.into_owned())
                    .unwrap_or_else(|_| format!("zip_entry_{idx}.bin"));
                let declared_size = file.size();
                if declared_size > state.remaining_bytes() as u64 {
                    state.trigger_limit(format!(
                        "uncompressed size exceeded {} MiB",
                        MAX_ARCHIVE_UNCOMPRESSED_BYTES / (1024 * 1024)
                    ));
                    return;
                }
                if !state.record_entry() {
                    return;
                }
                let rem = state.remaining_bytes();
                let Ok((entry_bytes, exceeded)) = read_bounded(file, rem) else {
                    continue;
                };
                if exceeded || !state.record_bytes(entry_bytes.len()) {
                    state.trigger_limit(format!(
                        "uncompressed size exceeded {} MiB",
                        MAX_ARCHIVE_UNCOMPRESSED_BYTES / (1024 * 1024)
                    ));
                    return;
                }
                inspect_archive_entry(
                    archive_name,
                    &entry_name,
                    entry_bytes,
                    depth,
                    state,
                    archive_buffers,
                );
            }
            return;
        }
    }

    // 2. GZIP / .tar.gz / .tgz
    if detect_magic(data) == Some(MagicKind::Gzip)
        || lower.ends_with(".gz")
        || lower.ends_with(".tgz")
    {
        let rem = state.remaining_bytes();
        let decoder = GzDecoder::new(Cursor::new(data));
        if let Ok((decompressed, exceeded)) = read_bounded(decoder, rem) {
            if exceeded || !state.record_bytes(decompressed.len()) {
                state.trigger_limit(format!(
                    "uncompressed size exceeded {} MiB",
                    MAX_ARCHIVE_UNCOMPRESSED_BYTES / (1024 * 1024)
                ));
                return;
            }
            if is_tar_magic(&decompressed) || lower.ends_with(".tar.gz") || lower.ends_with(".tgz")
            {
                inspect_tar_bytes(archive_name, &decompressed, depth, state, archive_buffers);
            } else {
                if !state.record_entry() {
                    return;
                }
                let inner_name = archive_name
                    .strip_suffix(".gz")
                    .or_else(|| archive_name.strip_suffix(".GZ"))
                    .unwrap_or("payload.bin");
                inspect_archive_entry(
                    archive_name,
                    inner_name,
                    decompressed,
                    depth,
                    state,
                    archive_buffers,
                );
            }
        }
        return;
    }

    // 3. Plain TAR
    if is_tar_magic(data) || lower.ends_with(".tar") {
        inspect_tar_bytes(archive_name, data, depth, state, archive_buffers);
    }
}

fn inspect_tar_bytes(
    archive_name: &str,
    data: &[u8],
    depth: usize,
    state: &mut ArchiveWalkState,
    archive_buffers: &mut Vec<ArchiveEntryData>,
) {
    let mut tar = TarArchive::new(Cursor::new(data));
    let Ok(entries) = tar.entries() else {
        return;
    };
    for entry_res in entries {
        if state.limit_exceeded {
            return;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let entry_name = entry
            .path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "tar_entry.bin".to_string());
        if !state.record_entry() {
            return;
        }
        let rem = state.remaining_bytes();
        let Ok((entry_bytes, exceeded)) = read_bounded(entry, rem) else {
            continue;
        };
        if exceeded || !state.record_bytes(entry_bytes.len()) {
            state.trigger_limit(format!(
                "uncompressed size exceeded {} MiB",
                MAX_ARCHIVE_UNCOMPRESSED_BYTES / (1024 * 1024)
            ));
            return;
        }
        inspect_archive_entry(
            archive_name,
            &entry_name,
            entry_bytes,
            depth,
            state,
            archive_buffers,
        );
    }
}

fn inspect_archive_entry(
    parent_archive: &str,
    entry_name: &str,
    entry_bytes: Vec<u8>,
    depth: usize,
    state: &mut ArchiveWalkState,
    archive_buffers: &mut Vec<ArchiveEntryData>,
) {
    let full_path = format!("{parent_archive}!/{entry_name}");
    let mut ext_mismatch = false;
    let mut has_macros = false;
    inspect_payload_indicators(
        entry_name,
        &entry_bytes,
        &full_path,
        &mut ext_mismatch,
        &mut has_macros,
        &mut state.findings,
    );
    state.any_extension_mismatch |= ext_mismatch;
    state.any_macros |= has_macros;

    if is_archive_candidate(entry_name, &entry_bytes) && !is_ooxml_extension(entry_name) {
        inspect_archive_recursive(&full_path, &entry_bytes, depth + 1, state, archive_buffers);
    }

    archive_buffers.push(ArchiveEntryData {
        path: full_path,
        data: entry_bytes,
    });
}
