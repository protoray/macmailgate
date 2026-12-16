use crate::codec::{
    parse_imap_values, parse_server_response, serialize_fetch_response, FetchAttr, ImapValue,
    RawImapLine, ServerResponse, UntaggedResponse,
};
use crate::error::{ImapError, Result};
use crate::scanner::{DefangedView, MessageScanner};
use crate::upstream::{MessageEnvelopeMeta, UpstreamClient};
use chrono::Utc;
use lru::LruCache;
use macmailgate_core::{Database, ScanReport, ScanStatus, Verdict};
use sha2::{Digest, Sha256};
use std::num::NonZeroUsize;
use tokio::sync::Mutex;

/// Bounded LRU cache of defanged quarantine message views keyed by `(account_id, uidvalidity, uid)`.
pub struct QuarantineViewCache {
    inner: Mutex<LruCache<(String, u32, u32), DefangedView>>,
}

impl QuarantineViewCache {
    pub fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).unwrap();
        Self {
            inner: Mutex::new(LruCache::new(cap)),
        }
    }

    pub async fn get_cached(
        &self,
        account_id: &str,
        uidvalidity: u32,
        uid: u32,
    ) -> Option<DefangedView> {
        let mut guard = self.inner.lock().await;
        guard
            .get(&(account_id.to_string(), uidvalidity, uid))
            .cloned()
    }

    pub async fn put(&self, account_id: &str, uidvalidity: u32, uid: u32, view: DefangedView) {
        let mut guard = self.inner.lock().await;
        guard.put((account_id.to_string(), uidvalidity, uid), view);
    }

    pub async fn invalidate(&self, account_id: &str, uidvalidity: u32, uid: u32) {
        let mut guard = self.inner.lock().await;
        guard.pop(&(account_id.to_string(), uidvalidity, uid));
    }

    /// Returns a cached [`DefangedView`] or fetches the untouched original from upstream,
    /// looks up its metadata report in SQLCipher, and defangs it in memory.
    pub async fn get_or_defang(
        &self,
        account_id: &str,
        uidvalidity: u32,
        uid: u32,
        upstream: &mut UpstreamClient,
        db: &Database,
        scanner: &dyn MessageScanner,
    ) -> Result<DefangedView> {
        if let Some(cached) = self.get_cached(account_id, uidvalidity, uid).await {
            return Ok(cached);
        }

        let raw = upstream.uid_fetch_raw(uid).await?.ok_or_else(|| {
            ImapError::Protocol(format!("quarantined UID {uid} no longer exists"))
        })?;

        let sha256 = hex::encode(Sha256::digest(&raw));
        let report = match db.get_quarantine_report(account_id, uidvalidity, uid)? {
            Some(r) => r,
            None => match db.find_latest_report_by_hash(account_id, &sha256)? {
                Some(r) => r,
                None => ScanReport {
                    message_id: None,
                    content_sha256: sha256,
                    from_addr: String::new(),
                    subject_summary: "(Quarantined message)".to_string(),
                    verdict: Verdict::Malware,
                    status: ScanStatus::Complete,
                    total_score: 0.0,
                    findings: Vec::new(),
                    attachments: Vec::new(),
                    skipped_engines: Vec::new(),
                    error_reason: None,
                    scanned_at: Utc::now(),
                },
            },
        };

        let view = scanner.defang(&raw, &report);
        self.put(account_id, uidvalidity, uid, view.clone()).await;
        Ok(view)
    }
}

impl Default for QuarantineViewCache {
    fn default() -> Self {
        Self::new(256)
    }
}

/// Handles `FETCH` / `UID FETCH` while the `Quarantine` folder is selected, synthesizing
/// every response item from the defanged copy so raw attachment bytes are never sent to Apple Mail.
#[allow(clippy::too_many_arguments)]
pub async fn handle_quarantine_fetch(
    account_id: &str,
    uidvalidity: u32,
    is_uid: bool,
    seq_or_uid_set: &str,
    requested_items_val: &ImapValue,
    upstream: &mut UpstreamClient,
    db: &Database,
    scanner: &dyn MessageScanner,
    cache: &QuarantineViewCache,
) -> Result<Vec<Vec<u8>>> {
    let requested = expand_requested_items(requested_items_val);
    let metas = fetch_envelope_metadata(upstream, is_uid, seq_or_uid_set).await?;

    let mut responses = Vec::with_capacity(metas.len());
    for meta in metas {
        let view = cache
            .get_or_defang(account_id, uidvalidity, meta.uid, upstream, db, scanner)
            .await?;

        let mut attrs = Vec::new();
        let mut saw_uid = false;
        for req in &requested {
            let attr = build_fetch_attr_from_view(req, &meta, &view)?;
            if matches!(attr, FetchAttr::Uid(_)) {
                saw_uid = true;
            }
            attrs.push(attr);
        }
        if is_uid && !saw_uid {
            attrs.insert(0, FetchAttr::Uid(meta.uid));
        }

        responses.push(serialize_fetch_response(meta.seq, &attrs));
    }

    Ok(responses)
}

async fn fetch_envelope_metadata(
    upstream: &mut UpstreamClient,
    is_uid: bool,
    seq_or_uid_set: &str,
) -> Result<Vec<MessageEnvelopeMeta>> {
    if is_uid {
        return upstream.uid_fetch_metadata(seq_or_uid_set).await;
    }

    let cmd = format!("QMETA FETCH {seq_or_uid_set} (UID FLAGS INTERNALDATE ENVELOPE)");
    let raw_line = RawImapLine::from_text(cmd.as_bytes());
    let (untagged, _) = upstream.forward_command("QMETA", &raw_line).await?;
    let mut out = Vec::new();
    for line in untagged {
        if let ServerResponse::Untagged(UntaggedResponse::Fetch { seq, items }) =
            parse_server_response(&line)?
        {
            let mut uid = 0u32;
            let mut flags = Vec::new();
            let mut internal_date = None;
            let mut envelope = None;
            for item in items {
                match item {
                    FetchAttr::Uid(u) => uid = u,
                    FetchAttr::Flags(f) => flags = f,
                    FetchAttr::InternalDate(d) => internal_date = Some(d),
                    FetchAttr::Envelope(e) => envelope = Some(e),
                    _ => {}
                }
            }
            if uid != 0 {
                out.push(MessageEnvelopeMeta {
                    seq,
                    uid,
                    flags,
                    internal_date,
                    rfc822_size: None,
                    envelope,
                });
            }
        }
    }
    Ok(out)
}

fn expand_requested_items(val: &ImapValue) -> Vec<String> {
    let raw_tokens: Vec<String> = match val {
        ImapValue::List(items) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => val
            .as_str()
            .map(|s| vec![s.to_string()])
            .unwrap_or_default(),
    };

    let mut expanded = Vec::new();
    for tok in raw_tokens {
        match tok.to_ascii_uppercase().as_str() {
            "FAST" => {
                expanded.extend(["FLAGS", "INTERNALDATE", "RFC822.SIZE"].map(str::to_string));
            }
            "ALL" => {
                expanded.extend(
                    ["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE"].map(str::to_string),
                );
            }
            "FULL" => {
                expanded.extend(
                    ["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY"]
                        .map(str::to_string),
                );
            }
            _ => expanded.push(tok),
        }
    }
    expanded
}

fn build_fetch_attr_from_view(
    req_token: &str,
    meta: &MessageEnvelopeMeta,
    view: &DefangedView,
) -> Result<FetchAttr> {
    let upper = req_token.to_ascii_uppercase();
    match upper.as_str() {
        "UID" => Ok(FetchAttr::Uid(meta.uid)),
        "FLAGS" => Ok(FetchAttr::Flags(meta.flags.clone())),
        "INTERNALDATE" => Ok(FetchAttr::InternalDate(
            meta.internal_date
                .clone()
                .unwrap_or_else(|| "01-Jan-1970 00:00:00 +0000".to_string()),
        )),
        "RFC822.SIZE" => Ok(FetchAttr::Rfc822Size(view.rfc822_size as u64)),
        "ENVELOPE" => Ok(FetchAttr::Envelope(
            meta.envelope.clone().unwrap_or(ImapValue::Nil),
        )),
        "BODYSTRUCTURE" => Ok(FetchAttr::BodyStructure(parse_bodystructure_value(
            &view.bodystructure,
        ))),
        "BODY" => Ok(FetchAttr::Body(parse_bodystructure_value(
            &view.bodystructure,
        ))),
        "RFC822" => Ok(FetchAttr::BodySection {
            section: "RFC822".to_string(),
            origin: None,
            data: Some(view.raw_defanged_bytes.clone()),
        }),
        "RFC822.HEADER" => Ok(FetchAttr::BodySection {
            section: "RFC822.HEADER".to_string(),
            origin: None,
            data: Some(view.header_bytes.clone()),
        }),
        "RFC822.TEXT" => Ok(FetchAttr::BodySection {
            section: "RFC822.TEXT".to_string(),
            origin: None,
            data: Some(view.text_bytes.clone()),
        }),
        _ if upper.starts_with("BODY[") || upper.starts_with("BODY.PEEK[") => {
            let (resp_section, inner_spec, partial) = parse_body_section_request(req_token);
            let full_slice = resolve_body_section_bytes(view, &inner_spec);
            let (origin, sliced) = if let Some((off, len)) = partial {
                let start = (off as usize).min(full_slice.len());
                let end = start.saturating_add(len as usize).min(full_slice.len());
                (Some(off), full_slice[start..end].to_vec())
            } else {
                (None, full_slice)
            };
            Ok(FetchAttr::BodySection {
                section: resp_section,
                origin,
                data: Some(sliced),
            })
        }
        _ => Ok(FetchAttr::Other {
            name: upper,
            value: ImapValue::Nil,
        }),
    }
}

fn parse_bodystructure_value(expr: &str) -> ImapValue {
    let raw = RawImapLine::from_text(expr.as_bytes());
    parse_imap_values(&raw)
        .ok()
        .and_then(|mut v| if v.len() == 1 { v.pop() } else { None })
        .unwrap_or(ImapValue::Nil)
}

/// Parses `BODY.PEEK[HEADER.FIELDS (FROM)]<0.1024>` into:
/// `("BODY[HEADER.FIELDS (FROM)]", "HEADER.FIELDS (FROM)", Some((0, 1024)))`.
fn parse_body_section_request(token: &str) -> (String, String, Option<(u32, u32)>) {
    let normalized = if token.len() >= 10 && token[..10].eq_ignore_ascii_case("BODY.PEEK[") {
        format!("BODY[{}", &token[10..])
    } else {
        token.to_string()
    };

    let mut partial = None;
    let base = if let Some(lt) = normalized.rfind('<') {
        if normalized.ends_with('>') && lt > normalized.rfind(']').unwrap_or(0) {
            let range_str = &normalized[lt + 1..normalized.len() - 1];
            if let Some((off_s, len_s)) = range_str.split_once('.') {
                if let (Ok(off), Ok(len)) = (off_s.parse::<u32>(), len_s.parse::<u32>()) {
                    partial = Some((off, len));
                }
            }
            &normalized[..lt]
        } else {
            normalized.as_str()
        }
    } else {
        normalized.as_str()
    };

    let inner = if let (Some(l), Some(r)) = (base.find('['), base.rfind(']')) {
        base[l + 1..r].trim().to_string()
    } else {
        String::new()
    };

    (base.to_string(), inner, partial)
}

fn resolve_body_section_bytes(view: &DefangedView, inner_spec: &str) -> Vec<u8> {
    let trimmed = inner_spec.trim();
    if trimmed.is_empty() {
        return view.raw_defanged_bytes.clone();
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper == "HEADER" {
        return view.header_bytes.clone();
    }
    if upper == "TEXT" {
        return view.text_bytes.clone();
    }
    if let Some(fields_spec) = upper.strip_prefix("HEADER.FIELDS.NOT") {
        let fields = extract_field_names(fields_spec);
        return filter_header_fields(&view.header_bytes, &fields, true);
    }
    if let Some(fields_spec) = upper.strip_prefix("HEADER.FIELDS") {
        let fields = extract_field_names(fields_spec);
        return filter_header_fields(&view.header_bytes, &fields, false);
    }

    // Exact pre-rendered section lookup (e.g. "1", "1.1", "1.2", "1.MIME", "2").
    if let Some(bytes) = view.raw_sections.get(&upper) {
        return bytes.clone();
    }

    // Part lookup: "1", "1.TEXT", "1.MIME", "2", etc.
    let part_key = trimmed.strip_suffix(".TEXT").unwrap_or(trimmed);
    if trimmed.to_ascii_uppercase().ends_with(".MIME") {
        let pid = &trimmed[..trimmed.len() - 5];
        if let Some(part) = view.parts.iter().find(|p| p.part_id == pid) {
            let mut mime = format!("Content-Type: {}/{}", part.content_type, part.subtype);
            if let Some(cs) = &part.charset {
                mime.push_str(&format!("; charset=\"{cs}\""));
            }
            mime.push_str("\r\n\r\n");
            return mime.into_bytes();
        }
    }
    if let Some(part) = view.parts.iter().find(|p| p.part_id == part_key) {
        return part.raw_bytes.clone();
    }
    if part_key == "1" {
        return view.text_bytes.clone();
    }
    Vec::new()
}

fn extract_field_names(spec: &str) -> Vec<String> {
    let s = spec.trim();
    let inner = s
        .strip_prefix('(')
        .and_then(|x| x.strip_suffix(')'))
        .unwrap_or(s);
    inner
        .split_whitespace()
        .map(|f| f.trim_matches('"').to_ascii_lowercase())
        .collect()
}

/// Filters RFC 822 header bytes, preserving folded header continuations.
fn filter_header_fields(header_bytes: &[u8], fields: &[String], invert: bool) -> Vec<u8> {
    let text = String::from_utf8_lossy(header_bytes);
    let mut out = String::new();
    let mut include_current = false;

    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if include_current {
                out.push_str(line);
            }
            continue;
        }
        if let Some((name, _)) = trimmed.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let matched = fields.iter().any(|f| f == &lower);
            include_current = if invert { !matched } else { matched };
            if include_current {
                out.push_str(line);
            }
        } else {
            include_current = false;
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_consistent_bodystructure_and_filters_headers() {
        let raw = b"From: evil@bad.example\r\nSubject: Quarantined\r\nDate: Mon, 1 Dec 2026 10:00:00 +0000\r\nX-Extra: ignore\r\n\r\n[MM-SPAM DEFANGED]\r\n".to_vec();
        let view = DefangedView::from_raw_rfc822(raw.clone());
        assert_eq!(view.rfc822_size, raw.len());
        assert!(view.bodystructure.contains("\"TEXT\" \"PLAIN\""));

        let filtered = resolve_body_section_bytes(&view, "HEADER.FIELDS (FROM SUBJECT)");
        let filtered_str = String::from_utf8(filtered).unwrap();
        assert!(filtered_str.contains("From: evil@bad.example"));
        assert!(filtered_str.contains("Subject: Quarantined"));
        assert!(!filtered_str.contains("X-Extra"));

        let bs = parse_bodystructure_value(&view.bodystructure);
        assert!(bs.as_list().is_some());
    }

    #[test]
    fn body_peek_and_partial_range_parsing() {
        let (sec, inner, partial) =
            parse_body_section_request("BODY.PEEK[HEADER.FIELDS (FROM)]<0.128>");
        assert_eq!(sec, "BODY[HEADER.FIELDS (FROM)]");
        assert_eq!(inner, "HEADER.FIELDS (FROM)");
        assert_eq!(partial, Some((0, 128)));
    }
}
