use crate::mime::{parse_email, ExtractedAttachment};
use macmailgate_core::{AttachmentMeta, ScanReport};
use mail_parser::MessageParser;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Result of defanging a quarantined RFC 5322 message, including exact IMAP metadata.
#[derive(Debug, Clone)]
pub struct DefangedMessage {
    pub raw_rfc822: Vec<u8>,
    pub rfc822_size: usize,
    pub header_bytes: Vec<u8>,
    pub text_bytes: Vec<u8>,
    pub bodystructure: String,
    pub parts: BTreeMap<String, Vec<u8>>,
}

impl DefangedMessage {
    /// Looks up a MIME section as requested by IMAP `BODY[section]` (e.g., `"1"`, `"1.1"`,
    /// `"1.2"`, `"1.MIME"`, `"2"`, `"HEADER"`, `"TEXT"`, `""`).
    pub fn body_part(&self, section: &str) -> Option<&[u8]> {
        let key = section.trim().to_ascii_uppercase();
        if key.is_empty() {
            return Some(&self.raw_rfc822);
        }
        if key == "HEADER" {
            return Some(&self.header_bytes);
        }
        if key == "TEXT" {
            return Some(&self.text_bytes);
        }
        self.parts.get(&key).map(|v| v.as_slice())
    }
}

fn re_script_block() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<script\b[^>]*>.*?</script>").unwrap())
}

fn re_iframe_block() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<iframe\b[^>]*>.*?</iframe>").unwrap())
}

fn re_object_block() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<object\b[^>]*>.*?</object>").unwrap())
}

fn re_form_block() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<form\b[^>]*>.*?</form>").unwrap())
}

fn re_stray_dangerous_tags() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)</?(?:script|iframe|object|embed|form)\b[^>]*>").unwrap())
}

fn re_event_handler() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?is)\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)"#).unwrap())
}

fn re_anchor_tag() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?is)<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a>"#)
            .unwrap()
    })
}

fn re_remote_img() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?is)<img\b[^>]*\bsrc\s*=\s*(?:"\s*(https?://[^"]*)"|'\s*(https?://[^']*)'|(https?://[^\s>]+))[^>]*>"#,
        )
        .unwrap()
    })
}

fn re_bare_url() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(https?)://").unwrap())
}

fn re_html_tags() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<[^>]+>").unwrap())
}

/// Defangs a raw RFC 5322 email for safe Quarantine viewing in Apple Mail.
pub fn defang_message(raw_rfc822: &[u8], report: &ScanReport) -> DefangedMessage {
    let parsed = parse_email(raw_rfc822).ok();
    let msg_headers = MessageParser::default().parse(raw_rfc822);

    let seed = if report.content_sha256.len() >= 16 {
        &report.content_sha256[..16]
    } else {
        "0000000000000000"
    };
    let mix_boundary = format!("macmailgate_mix_{seed}");
    let alt_boundary = format!("macmailgate_alt_{seed}");

    // Collect attachment metadata (preferring report.attachments, falling back to parsed attachments)
    let attachments: Vec<AttachmentMeta> = if !report.attachments.is_empty() {
        report.attachments.clone()
    } else if let Some(ref p) = parsed {
        p.attachments
            .iter()
            .map(ExtractedAttachment::to_meta)
            .collect()
    } else {
        Vec::new()
    };

    // Build sanitized text/plain and text/html bodies
    let orig_text = parsed
        .as_ref()
        .map(|p| {
            if !p.text_body.trim().is_empty() {
                p.text_body.clone()
            } else {
                re_html_tags().replace_all(&p.html_body, " ").into_owned()
            }
        })
        .unwrap_or_default();

    let orig_html = parsed
        .as_ref()
        .map(|p| {
            if !p.html_body.trim().is_empty() {
                p.html_body.clone()
            } else {
                format!("<pre>{}</pre>", escape_html(&p.text_body))
            }
        })
        .unwrap_or_else(|| "<p>(empty message body)</p>".to_string());

    let defanged_text_body = format!(
        "{}\r\n\r\n{}",
        build_plain_banner(report, &attachments),
        normalize_crlf(&defang_urls_in_text(&orig_text))
    );

    let sanitized_html = sanitize_html(&orig_html);
    let defanged_html_body = format!(
        "<!DOCTYPE html><html><body style=\"font-family:-apple-system,BlinkMacSystemFont,sans-serif;\">\r\n{}\r\n<hr style=\"margin:16px 0;border:none;border-top:1px solid #d1d5db;\">\r\n<div class=\"macmailgate-original-body\">\r\n{}\r\n</div>\r\n</body></html>",
        build_html_banner(report, &attachments),
        normalize_crlf(&sanitized_html)
    );

    // Build top-level RFC 5322 headers
    let mut header_lines = Vec::new();
    let preserve_headers = [
        "From",
        "To",
        "Cc",
        "Date",
        "Message-ID",
        "In-Reply-To",
        "References",
    ];
    if let Some(ref msg) = msg_headers {
        for h_name in preserve_headers {
            for h in msg.headers().iter() {
                if h.raw_name().eq_ignore_ascii_case(h_name) {
                    let val = String::from_utf8_lossy(h.raw_value())
                        .replace("\r\n", " ")
                        .replace(['\r', '\n'], " ")
                        .trim()
                        .to_string();
                    if !val.is_empty() {
                        header_lines.push(format!("{h_name}: {val}"));
                    }
                }
            }
        }
    } else if !report.from_addr.is_empty() {
        header_lines.push(format!("From: {}", report.from_addr));
    }

    let orig_subj = parsed
        .as_ref()
        .map(|p| p.subject.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&report.subject_summary);
    let tag = format!("[QUARANTINE: {}]", report.verdict.label());
    let new_subj = if orig_subj.to_ascii_uppercase().contains("[QUARANTINE:") {
        orig_subj.to_string()
    } else if orig_subj.is_empty() {
        tag
    } else {
        format!("{tag} {orig_subj}")
    };
    header_lines.push(format!("Subject: {}", sanitize_header_val(&new_subj)));
    header_lines.push("MIME-Version: 1.0".to_string());
    header_lines.push(format!("X-MacMailGate-Verdict: {}", report.verdict.label()));
    header_lines.push(format!("X-MacMailGate-Score: {:.2}", report.total_score));
    header_lines.push("X-MacMailGate-Defanged: true".to_string());

    let mut parts_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    // Build text/plain & text/html sub-parts
    let plain_mime_hdr =
        "Content-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
            .as_bytes()
            .to_vec();
    let plain_body = defanged_text_body.into_bytes();

    let html_mime_hdr =
        "Content-Type: text/html; charset=\"utf-8\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
            .as_bytes()
            .to_vec();
    let html_body = defanged_html_body.into_bytes();

    let mut alt_body = Vec::new();
    alt_body.extend_from_slice(format!("--{alt_boundary}\r\n").as_bytes());
    alt_body.extend_from_slice(&plain_mime_hdr);
    alt_body.extend_from_slice(&plain_body);
    alt_body.extend_from_slice(format!("\r\n--{alt_boundary}\r\n").as_bytes());
    alt_body.extend_from_slice(&html_mime_hdr);
    alt_body.extend_from_slice(&html_body);
    alt_body.extend_from_slice(format!("\r\n--{alt_boundary}--\r\n").as_bytes());

    let plain_bs = format_text_bodystructure("PLAIN", None, &plain_body, None);
    let html_bs = format_text_bodystructure("HTML", None, &html_body, None);
    let alt_bs = format!(
        "({plain_bs}{html_bs} \"ALTERNATIVE\" (\"BOUNDARY\" \"{alt_boundary}\") NIL NIL NIL)"
    );

    let (root_ct, text_bytes, bodystructure) = if attachments.is_empty() {
        parts_map.insert("1.MIME".to_string(), plain_mime_hdr);
        parts_map.insert("1".to_string(), plain_body);
        parts_map.insert("2.MIME".to_string(), html_mime_hdr);
        parts_map.insert("2".to_string(), html_body);

        (
            format!("Content-Type: multipart/alternative; boundary=\"{alt_boundary}\""),
            alt_body,
            alt_bs,
        )
    } else {
        let alt_mime_hdr =
            format!("Content-Type: multipart/alternative; boundary=\"{alt_boundary}\"\r\n\r\n")
                .into_bytes();
        parts_map.insert("1.MIME".to_string(), alt_mime_hdr.clone());
        parts_map.insert("1".to_string(), alt_body.clone());
        parts_map.insert("1.1.MIME".to_string(), plain_mime_hdr);
        parts_map.insert("1.1".to_string(), plain_body);
        parts_map.insert("1.2.MIME".to_string(), html_mime_hdr);
        parts_map.insert("1.2".to_string(), html_body);

        let mut mixed_body = Vec::new();
        mixed_body.extend_from_slice(format!("--{mix_boundary}\r\n").as_bytes());
        mixed_body.extend_from_slice(&alt_mime_hdr);
        mixed_body.extend_from_slice(&alt_body);

        let mut att_bs_list = String::new();
        for (idx, att) in attachments.iter().enumerate() {
            let part_num = idx + 2;
            let safe_removed_name = format!("{}.removed.txt", sanitize_filename(&att.filename));
            let reason = attachment_removal_reason(att, report);
            let placeholder_text = normalize_crlf(&format!(
                "QUARANTINED ATTACHMENT REMOVED BY MacMailGate\n\
                 ========================================\n\
                 Original Filename: {}\n\
                 Declared MIME Type: {}\n\
                 Original Size: {} bytes\n\
                 SHA-256: {}\n\
                 Removal Reason: {}\n\n\
                 All raw attachment bytes were stripped prior to delivery to Quarantine.\n",
                att.filename, att.content_type, att.size_bytes, att.sha256, reason
            ));
            let placeholder_bytes = placeholder_text.into_bytes();
            let att_mime_hdr = format!(
                "Content-Type: text/plain; charset=\"utf-8\"; name=\"{safe_removed_name}\"\r\n\
                 Content-Disposition: attachment; filename=\"{safe_removed_name}\"\r\n\
                 Content-Transfer-Encoding: 8bit\r\n\r\n"
            )
            .into_bytes();

            parts_map.insert(format!("{part_num}.MIME"), att_mime_hdr.clone());
            parts_map.insert(format!("{part_num}"), placeholder_bytes.clone());

            att_bs_list.push_str(&format_text_bodystructure(
                "PLAIN",
                Some(&safe_removed_name),
                &placeholder_bytes,
                Some(&safe_removed_name),
            ));

            mixed_body.extend_from_slice(format!("\r\n--{mix_boundary}\r\n").as_bytes());
            mixed_body.extend_from_slice(&att_mime_hdr);
            mixed_body.extend_from_slice(&placeholder_bytes);
        }
        mixed_body.extend_from_slice(format!("\r\n--{mix_boundary}--\r\n").as_bytes());

        let mixed_bs = format!(
            "({alt_bs}{att_bs_list} \"MIXED\" (\"BOUNDARY\" \"{mix_boundary}\") NIL NIL NIL)"
        );

        (
            format!("Content-Type: multipart/mixed; boundary=\"{mix_boundary}\""),
            mixed_body,
            mixed_bs,
        )
    };

    header_lines.push(root_ct);
    let header_str = format!("{}\r\n\r\n", header_lines.join("\r\n"));
    let header_bytes = header_str.into_bytes();

    let mut raw_rfc822 = Vec::with_capacity(header_bytes.len() + text_bytes.len());
    raw_rfc822.extend_from_slice(&header_bytes);
    raw_rfc822.extend_from_slice(&text_bytes);
    let rfc822_size = raw_rfc822.len();

    DefangedMessage {
        raw_rfc822,
        rfc822_size,
        header_bytes,
        text_bytes,
        bodystructure,
        parts: parts_map,
    }
}

fn format_text_bodystructure(
    subtype: &str,
    param_name: Option<&str>,
    body: &[u8],
    disposition_filename: Option<&str>,
) -> String {
    let params = match param_name {
        Some(name) => format!(
            "(\"CHARSET\" \"utf-8\" \"NAME\" \"{}\")",
            escape_imap_str(name)
        ),
        None => "(\"CHARSET\" \"utf-8\")".to_string(),
    };
    let octets = body.len();
    let lines = body.iter().filter(|&&b| b == b'\n').count();
    let disp = match disposition_filename {
        Some(name) => format!(
            "(\"ATTACHMENT\" (\"FILENAME\" \"{}\"))",
            escape_imap_str(name)
        ),
        None => "NIL".to_string(),
    };
    format!(
        "(\"TEXT\" \"{subtype}\" {params} NIL NIL \"8BIT\" {octets} {lines} NIL {disp} NIL NIL)"
    )
}

fn escape_imap_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "attachment".to_string()
    } else {
        cleaned
    }
}

fn sanitize_header_val(s: &str) -> String {
    s.replace(['\r', '\n'], " ").trim().to_string()
}

fn attachment_removal_reason(att: &AttachmentMeta, report: &ScanReport) -> String {
    let matching: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.attachment_name.as_deref() == Some(&att.filename))
        .map(|f| format!("[{}] {}", f.rule_id, f.description))
        .collect();
    if !matching.is_empty() {
        return matching.join("; ");
    }
    let mut notes = Vec::new();
    if att.extension_mismatch {
        notes.push("file extension does not match magic bytes".to_string());
    }
    if att.has_macros {
        notes.push("contains Office VBA macros".to_string());
    }
    if notes.is_empty() {
        format!(
            "quarantined under {} verdict (all attachments stripped for safety)",
            report.verdict.label()
        )
    } else {
        notes.join("; ")
    }
}

fn build_plain_banner(report: &ScanReport, attachments: &[AttachmentMeta]) -> String {
    let mut lines = vec![
        "================================================================".to_string(),
        "QUARANTINE SUMMARY (Defanged by macmailgate)".to_string(),
        format!(
            "Verdict: {} | Score: {:.2}",
            report.verdict.label(),
            report.total_score
        ),
        format!("From: {}", report.from_addr),
        format!("SHA-256: {}", report.content_sha256),
        "----------------------------------------------------------------".to_string(),
        "Findings:".to_string(),
    ];
    if report.findings.is_empty() {
        lines.push("  - None".to_string());
    } else {
        for f in &report.findings {
            let att_note = f
                .attachment_name
                .as_deref()
                .map(|a| format!(" [attachment: {a}]"))
                .unwrap_or_default();
            lines.push(format!(
                "  - [{} / {}] (+{:.1}){} {}",
                f.engine, f.rule_id, f.score, att_note, f.description
            ));
        }
    }
    if !attachments.is_empty() {
        lines.push("Stripped Attachments:".to_string());
        for att in attachments {
            lines.push(format!(
                "  - {} ({}, {} bytes, sha256={}) -> replaced with .removed.txt",
                att.filename, att.content_type, att.size_bytes, att.sha256
            ));
        }
    }
    lines.push("================================================================".to_string());
    normalize_crlf(&lines.join("\n"))
}

fn build_html_banner(report: &ScanReport, attachments: &[AttachmentMeta]) -> String {
    let findings_html = if report.findings.is_empty() {
        "<li>None</li>".to_string()
    } else {
        report
            .findings
            .iter()
            .map(|f| {
                let att_note = f
                    .attachment_name
                    .as_deref()
                    .map(|a| format!(" <em>[attachment: {}]</em>", escape_html(a)))
                    .unwrap_or_default();
                format!(
                    "<li><strong>[{} / {}]</strong> (+{:.1}){} {}</li>",
                    escape_html(&f.engine),
                    escape_html(&f.rule_id),
                    f.score,
                    att_note,
                    escape_html(&f.description)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let att_html = if attachments.is_empty() {
        String::new()
    } else {
        let items = attachments
            .iter()
            .map(|a| {
                format!(
                    "<li><code>{}</code> ({}, {} bytes, sha256=<code>{}</code>) — stripped &amp; replaced</li>",
                    escape_html(&a.filename),
                    escape_html(&a.content_type),
                    a.size_bytes,
                    escape_html(&a.sha256)
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        format!("<p style=\"margin:8px 0 4px;\"><strong>Stripped Attachments:</strong></p><ul>{items}</ul>")
    };

    normalize_crlf(&format!(
        "<div style=\"border:2px solid #dc2626;background:#fef2f2;color:#7f1d1d;padding:12px 16px;border-radius:6px;margin-bottom:16px;\">\n\
         <h2 style=\"margin:0 0 8px;font-size:15px;\">QUARANTINE SUMMARY — Verdict: {verdict} (Score: {score:.2})</h2>\n\
         <p style=\"margin:0 0 8px;font-size:13px;\">This message was quarantined and defanged by <strong>macmailgate</strong>. Scripts, forms, remote images, links, and all attachments were neutralized.</p>\n\
         <p style=\"margin:0 0 4px;font-size:13px;\"><strong>Findings:</strong></p>\n\
         <ul style=\"margin:4px 0 8px;padding-left:20px;font-size:13px;\">{findings_html}</ul>\n\
         {att_html}\n\
         </div>",
        verdict = escape_html(report.verdict.label()),
        score = report.total_score,
    ))
}

/// Strips dangerous active HTML elements/handlers, neutralizes `<a href>` links, and
/// replaces remote `<img src="http...">` elements with safe blocked placeholders.
pub fn sanitize_html(html: &str) -> String {
    let mut s = re_script_block().replace_all(html, "").into_owned();
    s = re_iframe_block().replace_all(&s, "").into_owned();
    s = re_object_block().replace_all(&s, "").into_owned();
    s = re_form_block().replace_all(&s, "").into_owned();
    s = re_stray_dangerous_tags().replace_all(&s, "").into_owned();
    s = re_event_handler().replace_all(&s, "").into_owned();

    // Replace <img src="http(s)://..."> with safe placeholder
    s = re_remote_img()
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            let url = caps
                .get(1)
                .or_else(|| caps.get(2))
                .or_else(|| caps.get(3))
                .map(|m| m.as_str())
                .unwrap_or("");
            let defanged = defang_urls_in_text(url);
            format!(
                "<span class=\"macmailgate-blocked-image\" style=\"display:inline-block;padding:2px 6px;border:1px solid #d97706;background:#fef3c7;color:#92400e;font-size:12px;\">[REMOTE IMAGE BLOCKED: {}]</span>",
                escape_html(&defanged)
            )
        })
        .into_owned();

    // Neutralize <a href="...">anchor</a> into non-clickable text spans
    s = re_anchor_tag()
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            let href = caps
                .get(1)
                .or_else(|| caps.get(2))
                .or_else(|| caps.get(3))
                .map(|m| m.as_str().trim())
                .unwrap_or("");
            let anchor_inner = caps.get(4).map(|m| m.as_str()).unwrap_or("");
            let defanged_href = defang_scheme(href);
            format!(
                "<span class=\"macmailgate-defanged-link\" style=\"color:#b91c1c;text-decoration:underline;\">{anchor_inner} [DEFANGED LINK: {}]</span>",
                escape_html(&defanged_href)
            )
        })
        .into_owned();

    // Defang any remaining bare http:// / https:// URLs in text
    defang_urls_in_text(&s)
}

fn defang_scheme(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.starts_with("https://") {
        format!("hxxps://{}", &raw.trim()[8..])
    } else if lower.starts_with("http://") {
        format!("hxxp://{}", &raw.trim()[7..])
    } else if lower.starts_with("javascript:") {
        format!("javascript-blocked:{}", &raw.trim()[11..])
    } else if lower.starts_with("data:") {
        format!("data-blocked:{}", &raw.trim()[5..])
    } else if lower.starts_with("blob:") {
        format!("blob-blocked:{}", &raw.trim()[5..])
    } else {
        raw.to_string()
    }
}

fn defang_urls_in_text(text: &str) -> String {
    re_bare_url()
        .replace_all(text, |caps: &regex::Captures<'_>| {
            let scheme = &caps[1];
            if scheme.eq_ignore_ascii_case("https") {
                "hxxps://".to_string()
            } else {
                "hxxp://".to_string()
            }
        })
        .into_owned()
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn normalize_crlf(s: &str) -> String {
    let unix = s.replace("\r\n", "\n").replace('\r', "\n");
    unix.replace('\n', "\r\n")
}
