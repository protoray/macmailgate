pub mod auth;
pub mod bayesian;
pub mod clamd;
pub mod defang;
pub mod error;
pub mod mime;
pub mod phishing;
pub mod rules;
pub mod threat_intel;
pub mod yara_engine;

pub use clamd::{ClamdClient, ClamdEndpoint, ClamdScanOutcome, DEFAULT_CLAMD_SOCKETS};
pub use defang::{defang_message, sanitize_html, DefangedMessage};
pub use error::{Result, ScannerError};
pub use mime::{
    extract_domain, parse_email, sha256_hex, ArchiveEntryData, ExtractedAttachment, MailboxInfo,
    ParsedEmail, MAX_ARCHIVE_DEPTH, MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_UNCOMPRESSED_BYTES,
};
pub use phishing::PhishingAnalysis;
pub use rules::ListVerdict;
pub use threat_intel::{HttpThreatIntelClient, ThreatHit, ThreatIntelClient};
pub use yara_engine::{YaraEngine, STARTER_YARA_RULES};

use chrono::Utc;
use macmailgate_core::{
    Database, EngineHealth, EngineState, Finding, FindingCategory, ScanReport, ScanStatus,
    ScannerConfig, SecretStore, Verdict,
};
use mail_parser::MessageParser;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Multi-engine email security scanning pipeline coordinating MIME/archive inspection,
/// authentication & phishing heuristics, allow/block + declarative rules, Bayesian classifier,
/// YARA-X, ClamAV (`clamd`), and opt-in privacy-preserving threat intelligence.
pub struct ScannerPipeline {
    config: RwLock<ScannerConfig>,
    max_scan_bytes: usize,
    scan_timeout: Duration,
    yara: Arc<YaraEngine>,
    clamd: RwLock<ClamdClient>,
    threat_intel: Arc<dyn ThreatIntelClient>,
    secrets: Option<Arc<dyn SecretStore>>,
    db: Option<Arc<Database>>,
}

impl ScannerPipeline {
    /// Constructs a new `ScannerPipeline`.
    pub fn new(
        config: ScannerConfig,
        max_scan_bytes: usize,
        scan_timeout: Duration,
        db: Option<Arc<Database>>,
        secrets: Option<Arc<dyn SecretStore>>,
    ) -> Result<Self> {
        let yara = Arc::new(YaraEngine::new(config.yara_custom_dir.clone())?);
        let clamd = ClamdClient::new(config.clamd_enabled, config.clamd_socket_override.clone());
        Ok(Self {
            config: RwLock::new(config),
            max_scan_bytes,
            scan_timeout,
            yara,
            clamd: RwLock::new(clamd),
            threat_intel: Arc::new(HttpThreatIntelClient::new()),
            secrets,
            db,
        })
    }

    /// Replaces the threat intelligence client (primarily for testing or custom transports).
    pub fn with_threat_intel_client(mut self, client: Arc<dyn ThreatIntelClient>) -> Self {
        self.threat_intel = client;
        self
    }

    /// Overrides the ClamAV socket I/O timeout.
    pub fn with_clamd_timeout(self, timeout: Duration) -> Self {
        if let Ok(mut guard) = self.clamd.write() {
            *guard = guard.clone().with_timeout(timeout);
        }
        self
    }

    /// Dynamically updates scanner thresholds, clamd settings, and threat-intel toggles.
    pub fn update_config(&self, new_config: ScannerConfig) {
        let new_clamd = ClamdClient::new(
            new_config.clamd_enabled,
            new_config.clamd_socket_override.clone(),
        );
        if let Ok(mut guard) = self.clamd.write() {
            *guard = new_clamd;
        }
        if let Ok(mut cfg) = self.config.write() {
            *cfg = new_config;
        }
    }

    /// Hot-reloads bundled and custom YARA rules, returning the total loaded rule count.
    pub fn reload_yara(&self) -> Result<usize> {
        self.yara.reload()
    }

    /// Returns health status across all pipeline engines.
    pub async fn engine_health(&self) -> Vec<EngineHealth> {
        let cfg = self.current_config();
        let clamd = self.current_clamd();
        let clamd_health = clamd.health().await;

        let ti_health = if cfg.threat_intel.enabled {
            EngineHealth {
                name: "threat_intel".to_string(),
                state: EngineState::Ready,
                detail: "Opt-in indicator lookups enabled (never sends raw bodies/files)"
                    .to_string(),
            }
        } else {
            EngineHealth {
                name: "threat_intel".to_string(),
                state: EngineState::Disabled,
                detail: "Disabled by default (privacy opt-in)".to_string(),
            }
        };

        let bayes_health = match &self.db {
            Some(_) => EngineHealth {
                name: "bayesian".to_string(),
                state: EngineState::Ready,
                detail: "SQLCipher-backed Robinson-Fisher classifier ready".to_string(),
            },
            None => EngineHealth {
                name: "bayesian".to_string(),
                state: EngineState::Disabled,
                detail: "No database attached".to_string(),
            },
        };

        vec![
            EngineHealth {
                name: "mime".to_string(),
                state: EngineState::Ready,
                detail: "RFC 5322 & recursive archive inspector ready".to_string(),
            },
            EngineHealth {
                name: "auth".to_string(),
                state: EngineState::Ready,
                detail: "SPF/DKIM/DMARC/homograph evaluator ready".to_string(),
            },
            EngineHealth {
                name: "phishing".to_string(),
                state: EngineState::Ready,
                detail: "URL & HTML smuggling analyzer ready".to_string(),
            },
            bayes_health,
            self.yara.health(),
            clamd_health,
            ti_health,
        ]
    }

    /// Convenience wrapper scanning a message without an account ID context.
    pub async fn scan_message(&self, raw_rfc822: &[u8]) -> ScanReport {
        self.scan(None, raw_rfc822).await
    }

    /// Runs the full scanning pipeline on `raw_rfc822`, applying `max_scan_bytes`,
    /// `scan_timeout`, and fail-open `Incomplete` tracking when an engine fails or times out.
    pub async fn scan(&self, account_id: Option<&str>, raw_rfc822: &[u8]) -> ScanReport {
        let content_sha256 = sha256_hex(raw_rfc822);

        // 1. Oversized message guard (fail-open, Incomplete)
        if raw_rfc822.len() > self.max_scan_bytes {
            let (message_id, from_addr, subject_summary) = extract_header_summary(raw_rfc822);
            return ScanReport {
                message_id,
                content_sha256,
                from_addr,
                subject_summary,
                verdict: Verdict::Clean,
                status: ScanStatus::Incomplete,
                total_score: 0.0,
                findings: Vec::new(),
                attachments: Vec::new(),
                skipped_engines: vec!["all".to_string()],
                error_reason: Some(format!(
                    "message size ({} bytes) exceeds max_scan_bytes ({})",
                    raw_rfc822.len(),
                    self.max_scan_bytes
                )),
                scanned_at: Utc::now(),
            };
        }

        // 2. Overall pipeline timeout guard (fail-open, Incomplete)
        match tokio::time::timeout(
            self.scan_timeout,
            self.run_stages(account_id, raw_rfc822, &content_sha256),
        )
        .await
        {
            Ok(report) => report,
            Err(_) => {
                let (message_id, from_addr, subject_summary) = extract_header_summary(raw_rfc822);
                ScanReport {
                    message_id,
                    content_sha256,
                    from_addr,
                    subject_summary,
                    verdict: Verdict::Clean,
                    status: ScanStatus::Incomplete,
                    total_score: 0.0,
                    findings: Vec::new(),
                    attachments: Vec::new(),
                    skipped_engines: vec!["timeout".to_string()],
                    error_reason: Some(format!(
                        "scan timed out after {}s",
                        self.scan_timeout.as_secs()
                    )),
                    scanned_at: Utc::now(),
                }
            }
        }
    }

    async fn run_stages(
        &self,
        account_id: Option<&str>,
        raw_rfc822: &[u8],
        content_sha256: &str,
    ) -> ScanReport {
        let cfg = self.current_config();
        let mut skipped_engines: Vec<String> = Vec::new();
        let mut error_reasons: Vec<String> = Vec::new();

        // Stage 1: MIME & recursive archive parsing
        let parsed = match parse_email(raw_rfc822) {
            Ok(p) => p,
            Err(err) => {
                let (message_id, from_addr, subject_summary) = extract_header_summary(raw_rfc822);
                return ScanReport {
                    message_id,
                    content_sha256: content_sha256.to_string(),
                    from_addr,
                    subject_summary,
                    verdict: Verdict::Clean,
                    status: ScanStatus::Incomplete,
                    total_score: 0.0,
                    findings: Vec::new(),
                    attachments: Vec::new(),
                    skipped_engines: vec!["mime".to_string()],
                    error_reason: Some(format!("MIME parse failed: {err}")),
                    scanned_at: Utc::now(),
                };
            }
        };

        let attachments_meta: Vec<_> = parsed
            .attachments
            .iter()
            .map(ExtractedAttachment::to_meta)
            .collect();
        let subject_summary = summarize_subject(&parsed.subject);

        // Released message bypass (explicit user release from Quarantine)
        if let (Some(acc_id), Some(db)) = (account_id, &self.db) {
            match db.is_message_released(acc_id, parsed.message_id.as_deref(), content_sha256) {
                Ok(true) => {
                    return ScanReport {
                        message_id: parsed.message_id,
                        content_sha256: content_sha256.to_string(),
                        from_addr: parsed.from_addr,
                        subject_summary,
                        verdict: Verdict::Clean,
                        status: ScanStatus::Complete,
                        total_score: 0.0,
                        findings: Vec::new(),
                        attachments: attachments_meta,
                        skipped_engines: Vec::new(),
                        error_reason: None,
                        scanned_at: Utc::now(),
                    };
                }
                Ok(false) => {}
                Err(e) => {
                    skipped_engines.push("released_check".to_string());
                    error_reasons.push(format!("released_messages lookup failed: {e}"));
                }
            }
        }

        let mut findings = Vec::new();
        findings.extend(parsed.findings.clone());

        // Stage 2: Authentication & header spoofing
        findings.extend(auth::evaluate_auth(&parsed));

        // Stage 3: Phishing & URL extraction
        let phish = phishing::analyze_phishing(&parsed);
        findings.extend(phish.findings);

        // Stage 4: Allow/Block list & declarative spam rules
        let mut list_verdict = ListVerdict::Neutral;
        if let Some(db) = &self.db {
            match db.list_allow_block() {
                Ok(entries) => {
                    let (lv, list_finding) = rules::evaluate_allow_block(&parsed, &entries);
                    list_verdict = lv;
                    if let Some(f) = list_finding {
                        findings.push(f);
                    }
                }
                Err(e) => {
                    skipped_engines.push("allow_block".to_string());
                    error_reasons.push(format!("allow/block DB read failed: {e}"));
                }
            }
        }
        findings.extend(rules::evaluate_declarative_rules(&parsed));

        // Stage 5: Bayesian classifier
        if let Some(db) = &self.db {
            match bayesian::classify_email(db, &parsed) {
                Ok(res) => {
                    if let Some(f) = res.finding {
                        findings.push(f);
                    }
                }
                Err(e) => {
                    skipped_engines.push("bayesian".to_string());
                    error_reasons.push(format!("bayesian classification failed: {e}"));
                }
            }
        }

        // Stage 6: YARA-X engine (raw + attachments + archive entries)
        match self.yara.scan_email(raw_rfc822, &parsed) {
            Ok(yara_findings) => findings.extend(yara_findings),
            Err(e) => {
                skipped_engines.push("yara".to_string());
                error_reasons.push(format!("YARA scan failed: {e}"));
            }
        }

        // Stage 7: ClamAV (`clamd`)
        let clamd = self.current_clamd();
        let (clam_findings, clam_unavail) = clamd.scan_email(raw_rfc822, &parsed).await;
        findings.extend(clam_findings);
        if let Some(reason) = clam_unavail {
            skipped_engines.push("clamav".to_string());
            error_reasons.push(format!("clamav unavailable: {reason}"));
        }

        // Stage 8: Opt-in privacy-preserving Threat Intelligence
        let (ti_findings, ti_errors) = threat_intel::evaluate_threat_intel(
            &self.threat_intel,
            &cfg.threat_intel,
            self.secrets.as_ref(),
            &parsed,
            &phish.extracted_urls,
            &phish.extracted_domains,
        )
        .await;
        findings.extend(ti_findings);
        if !ti_errors.is_empty() {
            skipped_engines.push("threat_intel".to_string());
            error_reasons.push(ti_errors.join("; "));
        }

        // Allowlist suppresses spam/phishing/auth/bayesian heuristics,
        // while explicit malware/attachment/archive/YARA/ClamAV signatures still apply.
        if list_verdict == ListVerdict::Allowlisted {
            findings.retain(|f| {
                matches!(
                    f.category,
                    FindingCategory::Yara
                        | FindingCategory::ClamAv
                        | FindingCategory::Attachment
                        | FindingCategory::Archive
                ) || matches!(
                    f.rule_id.as_str(),
                    "ThreatIntel:malwarebazaar" | "ThreatIntel:virustotal" | "ThreatIntel:urlhaus"
                )
            });
        }

        let total_score: f64 = findings.iter().map(|f| f.score).sum();
        let verdict = compute_verdict(&cfg, list_verdict, &findings, total_score);
        let status = if skipped_engines.is_empty() {
            ScanStatus::Complete
        } else {
            ScanStatus::Incomplete
        };
        let error_reason = if error_reasons.is_empty() {
            None
        } else {
            Some(error_reasons.join(" | "))
        };

        ScanReport {
            message_id: parsed.message_id,
            content_sha256: content_sha256.to_string(),
            from_addr: parsed.from_addr,
            subject_summary,
            verdict,
            status,
            total_score,
            findings,
            attachments: attachments_meta,
            skipped_engines,
            error_reason,
            scanned_at: Utc::now(),
        }
    }

    fn current_config(&self) -> ScannerConfig {
        self.config.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn current_clamd(&self) -> ClamdClient {
        self.clamd
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| ClamdClient::new(false, None))
    }
}

fn compute_verdict(
    cfg: &ScannerConfig,
    list_verdict: ListVerdict,
    findings: &[Finding],
    total_score: f64,
) -> Verdict {
    let has_explicit_malware_sig = findings.iter().any(|f| {
        matches!(f.category, FindingCategory::Yara | FindingCategory::ClamAv)
            || f.rule_id == "ArchiveLimitExceeded"
            || matches!(
                f.rule_id.as_str(),
                "ThreatIntel:malwarebazaar" | "ThreatIntel:virustotal" | "ThreatIntel:urlhaus"
            )
    });
    if has_explicit_malware_sig {
        return Verdict::Malware;
    }

    let has_attachment_or_archive = findings.iter().any(|f| {
        matches!(
            f.category,
            FindingCategory::Attachment | FindingCategory::Archive
        )
    });
    if total_score >= cfg.malware_threshold && has_attachment_or_archive {
        return Verdict::Malware;
    }

    let has_phish_or_auth = findings.iter().any(|f| {
        matches!(
            f.category,
            FindingCategory::Phishing | FindingCategory::Auth | FindingCategory::ThreatIntel
        )
    });
    if total_score >= cfg.phish_threshold && has_phish_or_auth {
        return Verdict::Phishing;
    }

    if total_score >= cfg.spam_threshold || list_verdict == ListVerdict::Blocklisted {
        return Verdict::Spam;
    }

    Verdict::Clean
}

fn summarize_subject(subject: &str) -> String {
    let trimmed = subject.trim();
    if trimmed.chars().count() <= 120 {
        trimmed.to_string()
    } else {
        let prefix: String = trimmed.chars().take(117).collect();
        format!("{prefix}...")
    }
}

fn extract_header_summary(raw_rfc822: &[u8]) -> (Option<String>, String, String) {
    let prefix_len = raw_rfc822.len().min(64 * 1024);
    let msg = MessageParser::default().parse_headers(&raw_rfc822[..prefix_len]);
    match msg {
        Some(m) => {
            let mid = m
                .message_id()
                .map(|s| s.trim().trim_matches(|c| c == '<' || c == '>').to_string())
                .filter(|s| !s.is_empty());
            let from = m
                .from()
                .and_then(|l| l.first())
                .and_then(|mb| mb.address())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let subj = summarize_subject(m.subject().unwrap_or_default());
            (mid, from, subj)
        }
        None => (None, String::new(), String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use macmailgate_core::{keys, ListEntryKind, ListScope, MemorySecretStore, ThreatIntelConfig};
    use std::io::Write;
    use std::net::IpAddr;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn base_config_no_clamd() -> ScannerConfig {
        ScannerConfig {
            clamd_enabled: false,
            yara_custom_dir: None,
            ..ScannerConfig::default()
        }
    }

    fn build_multipart_attachment_email(
        from: &str,
        subject: &str,
        body: &str,
        filename: &str,
        content_type: &str,
        payload: &[u8],
    ) -> Vec<u8> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(payload);
        format!(
            "From: {from}\r\n\
             To: victim@example.com\r\n\
             Date: Mon, 15 Dec 2025 10:00:00 +0000\r\n\
             Message-ID: <test-1@example.com>\r\n\
             Subject: {subject}\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"bnd123\"\r\n\
             \r\n\
             --bnd123\r\n\
             Content-Type: text/plain; charset=\"utf-8\"\r\n\
             \r\n\
             {body}\r\n\
             --bnd123\r\n\
             Content-Type: {content_type}; name=\"{filename}\"\r\n\
             Content-Disposition: attachment; filename=\"{filename}\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {b64}\r\n\
             --bnd123--\r\n"
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn yara_eicar_match_quarantines_as_malware() {
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let raw = build_multipart_attachment_email(
            "sender@example.com",
            "Invoice attached",
            "Please review.",
            "eicar.txt",
            "text/plain",
            eicar,
        );
        let pipeline = ScannerPipeline::new(
            base_config_no_clamd(),
            26_214_400,
            Duration::from_secs(10),
            None,
            None,
        )
        .unwrap();

        let report = pipeline.scan_message(&raw).await;
        assert_eq!(report.verdict, Verdict::Malware);
        assert_eq!(report.status, ScanStatus::Complete);
        assert!(report
            .findings
            .iter()
            .any(|f| f.engine == "yara" && f.rule_id == "EICAR_Test_File"));
    }

    #[tokio::test]
    async fn yara_reload_picks_up_custom_rules() {
        let dir = tempdir().unwrap();
        let mut cfg = base_config_no_clamd();
        cfg.yara_custom_dir = Some(dir.path().to_path_buf());

        let pipeline =
            ScannerPipeline::new(cfg, 26_214_400, Duration::from_secs(10), None, None).unwrap();
        let initial_count = pipeline.yara.rule_count();
        assert_eq!(initial_count, 5);

        std::fs::write(
            dir.path().join("custom.yar"),
            r#"rule Custom_Test_Sig { strings: $a = "MMS_CUSTOM_TRIGGER" condition: $a }"#,
        )
        .unwrap();

        let reloaded = pipeline.reload_yara().unwrap();
        assert_eq!(reloaded, 6);

        let raw = b"From: a@example.com\r\nSubject: Hi\r\nDate: Mon, 15 Dec 2025 10:00:00 +0000\r\nMessage-ID: <1@example.com>\r\n\r\nMMS_CUSTOM_TRIGGER\r\n";
        let report = pipeline.scan_message(raw).await;
        assert_eq!(report.verdict, Verdict::Malware);
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule_id == "Custom_Test_Sig"));
    }

    #[tokio::test]
    async fn zip_bomb_entry_count_and_nesting_depth_protection() {
        // 1. > 100 entries in a ZIP
        let mut buf = Vec::new();
        {
            let mut zip = ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opts = SimpleFileOptions::default();
            for i in 0..105 {
                zip.start_file(format!("f_{i}.txt"), opts).unwrap();
                zip.write_all(b"hi").unwrap();
            }
            zip.finish().unwrap();
        }
        let raw_many = build_multipart_attachment_email(
            "a@example.com",
            "Many files",
            "body",
            "many.zip",
            "application/zip",
            &buf,
        );
        let pipeline = ScannerPipeline::new(
            base_config_no_clamd(),
            26_214_400,
            Duration::from_secs(10),
            None,
            None,
        )
        .unwrap();
        let rep = pipeline.scan_message(&raw_many).await;
        assert_eq!(rep.verdict, Verdict::Malware);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "ArchiveLimitExceeded"));

        // 2. > 3 nesting depth (zip inside zip inside zip inside zip)
        let mut inner = b"payload".to_vec();
        for depth in 0..4 {
            let mut zbuf = Vec::new();
            {
                let mut zw = ZipWriter::new(std::io::Cursor::new(&mut zbuf));
                zw.start_file(format!("layer_{depth}.zip"), SimpleFileOptions::default())
                    .unwrap();
                zw.write_all(&inner).unwrap();
                zw.finish().unwrap();
            }
            inner = zbuf;
        }
        let raw_deep = build_multipart_attachment_email(
            "a@example.com",
            "Nested",
            "body",
            "deep.zip",
            "application/zip",
            &inner,
        );
        let rep_deep = pipeline.scan_message(&raw_deep).await;
        assert_eq!(rep_deep.verdict, Verdict::Malware);
        assert!(rep_deep
            .findings
            .iter()
            .any(|f| f.rule_id == "ArchiveLimitExceeded"));

        // 3. > 50 MiB uncompressed gzip bomb
        let mut gz_buf = Vec::new();
        {
            let mut enc = GzEncoder::new(&mut gz_buf, Compression::fast());
            let zeros = vec![b'A'; 1024 * 1024];
            for _ in 0..52 {
                enc.write_all(&zeros).unwrap();
            }
            enc.finish().unwrap();
        }
        let raw_gz = build_multipart_attachment_email(
            "a@example.com",
            "Big gz",
            "body",
            "bomb.txt.gz",
            "application/gzip",
            &gz_buf,
        );
        let rep_gz = pipeline.scan_message(&raw_gz).await;
        assert_eq!(rep_gz.verdict, Verdict::Malware);
        assert!(rep_gz
            .findings
            .iter()
            .any(|f| f.rule_id == "ArchiveLimitExceeded"));
    }

    #[tokio::test]
    async fn double_extension_magic_mismatch_macros_and_pdf_active_content() {
        let mut pe_bytes = b"MZ\x90\x00".to_vec();
        pe_bytes.extend_from_slice(b"dummy payload");

        let raw_double = build_multipart_attachment_email(
            "a@example.com",
            "Receipt",
            "See attached",
            "invoice.pdf.exe",
            "application/octet-stream",
            &pe_bytes,
        );
        let pipeline = ScannerPipeline::new(
            base_config_no_clamd(),
            26_214_400,
            Duration::from_secs(10),
            None,
            None,
        )
        .unwrap();
        let rep = pipeline.scan_message(&raw_double).await;
        assert_eq!(rep.verdict, Verdict::Malware);
        assert!(rep.findings.iter().any(|f| f.rule_id == "DoubleExtension"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "DangerousExtension"));

        // Spoofed extension (.pdf containing MZ PE magic bytes)
        let raw_mismatch = build_multipart_attachment_email(
            "a@example.com",
            "Receipt",
            "See attached",
            "invoice.pdf",
            "application/pdf",
            &pe_bytes,
        );
        let rep_mm = pipeline.scan_message(&raw_mismatch).await;
        assert_eq!(rep_mm.verdict, Verdict::Malware);
        assert!(rep_mm
            .findings
            .iter()
            .any(|f| f.rule_id == "MagicByteMismatch"));
        assert!(rep_mm.attachments[0].extension_mismatch);

        // Office OOXML with vbaProject.bin
        let mut docm = Vec::new();
        {
            let mut zw = ZipWriter::new(std::io::Cursor::new(&mut docm));
            zw.start_file("word/vbaProject.bin", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"VBA macro stream").unwrap();
            zw.finish().unwrap();
        }
        let parsed_doc = parse_email(&build_multipart_attachment_email(
            "a@example.com",
            "Doc",
            "hi",
            "report.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            &docm,
        ))
        .unwrap();
        assert!(parsed_doc.attachments[0].has_macros);
        assert!(parsed_doc
            .findings
            .iter()
            .any(|f| f.rule_id == "OfficeMacroIndicator"));

        // PDF active content
        let pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n";
        let parsed_pdf = parse_email(&build_multipart_attachment_email(
            "a@example.com",
            "Form",
            "hi",
            "form.pdf",
            "application/pdf",
            pdf_bytes,
        ))
        .unwrap();
        assert!(parsed_pdf
            .findings
            .iter()
            .any(|f| f.rule_id == "PdfActiveContent"));
    }

    #[tokio::test]
    async fn spoofed_auth_headers_brand_and_homograph_detection() {
        let raw = concat!(
            "From: \"PayPal Support <security@paypal.com>\" <scammer@xn--pypal-4ve.com>\r\n",
            "Reply-To: collector@evil-domain.org\r\n",
            "Return-Path: <bounce@other-evil.net>\r\n",
            "Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=other-evil.net; dkim=fail; dmarc=fail action=reject; arc=fail\r\n",
            "Date: Mon, 15 Dec 2025 10:00:00 +0000\r\n",
            "Message-ID: <phish1@example.com>\r\n",
            "Subject: Urgent: Verify your account immediately\r\n",
            "\r\n",
            "Your account will be suspended within 24 hours unless you verify your account.\r\n"
        );
        let pipeline = ScannerPipeline::new(
            base_config_no_clamd(),
            26_214_400,
            Duration::from_secs(10),
            None,
            None,
        )
        .unwrap();
        let rep = pipeline.scan_message(raw.as_bytes()).await;
        assert_eq!(rep.verdict, Verdict::Phishing);
        assert!(rep.findings.iter().any(|f| f.rule_id == "SpfFail"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "DkimFail"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "DmarcFail"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "ArcFail"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "ReplyToDomainMismatch"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "DisplayNameEmailSpoof"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "PunycodeDomain"));

        // Mixed-script homograph domain (Cyrillic 'а' U+0430 inside paypal.com)
        assert!(auth::is_mixed_script_or_confusable("p\u{0430}ypal.com"));
    }

    #[tokio::test]
    async fn phishing_anchor_mismatch_ip_url_and_html_smuggling() {
        let raw = concat!(
            "From: alerts@bank-notice.example\r\n",
            "Date: Mon, 15 Dec 2025 10:00:00 +0000\r\n",
            "Message-ID: <p2@example.com>\r\n",
            "Subject: Urgent security alert: action required\r\n",
            "Content-Type: text/html; charset=\"utf-8\"\r\n",
            "\r\n",
            "<html><body>\r\n",
            "<p>Please <a href=\"https://evil-collector.example/login\">https://www.chase.com/verify</a> immediately to avoid account suspended.</p>\r\n",
            "<p>Backup link: http://198.51.100.42/auth and https://bit.ly/3xyzabc</p>\r\n",
            "<form action=\"data:text/html;base64,PGh0bWw+\"><input type=\"password\"></form>\r\n",
            "</body></html>\r\n"
        );
        let pipeline = ScannerPipeline::new(
            base_config_no_clamd(),
            26_214_400,
            Duration::from_secs(10),
            None,
            None,
        )
        .unwrap();
        let rep = pipeline.scan_message(raw.as_bytes()).await;
        assert_eq!(rep.verdict, Verdict::Phishing);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "AnchorHrefMismatch"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "IpLiteralUrl"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "UrlShortener"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "HtmlSmugglingForm"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "CredentialUrgencyPhishing"));
    }

    #[tokio::test]
    async fn bayesian_train_and_classify_works() {
        let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let db = Arc::new(Database::open_in_memory(key).unwrap());

        let spam_sample = b"From: promo@bad-deals.example\r\nSubject: Claim your lottery jackpot prize\r\n\r\nCongratulations winner claim your bitcoin prize money free transfer jackpot\r\n";
        let ham_sample = b"From: alice@engineering.example\r\nSubject: Quarterly architecture review notes\r\n\r\nPlease find the architecture review agenda and latency benchmarks attached for Thursday.\r\n";

        for _ in 0..5 {
            bayesian::train_raw(&db, spam_sample, true).unwrap();
            bayesian::train_raw(&db, ham_sample, false).unwrap();
        }

        let test_spam = parse_email(
            b"From: promo@bad-deals.example\r\nSubject: Claim jackpot prize\r\n\r\nBitcoin prize jackpot claim congratulations\r\n",
        )
        .unwrap();
        let spam_res = bayesian::classify_email(&db, &test_spam).unwrap();
        assert!(
            spam_res.spam_probability > 0.85,
            "expected high spam probability, got {}",
            spam_res.spam_probability
        );
        assert!(spam_res.finding.is_some());

        let test_ham = parse_email(
            b"From: alice@engineering.example\r\nSubject: Architecture review benchmarks\r\n\r\nLatency benchmarks and Thursday agenda review.\r\n",
        )
        .unwrap();
        let ham_res = bayesian::classify_email(&db, &test_ham).unwrap();
        assert!(
            ham_res.spam_probability < 0.25,
            "expected low spam probability, got {}",
            ham_res.spam_probability
        );
        assert!(ham_res.finding.is_none());
    }

    async fn serve_mock_clamd_connection(
        mut stream: UnixStream,
        infected_sig: Option<&'static str>,
    ) {
        let mut cmd_buf = Vec::new();
        let mut b = [0u8; 1];
        while stream.read_exact(&mut b).await.is_ok() {
            if b[0] == 0 {
                break;
            }
            cmd_buf.push(b[0]);
        }
        let cmd = String::from_utf8_lossy(&cmd_buf);
        if cmd == "zPING" {
            let _ = stream.write_all(b"PONG\0").await;
        } else if cmd == "zINSTREAM" {
            let mut payload = Vec::new();
            loop {
                let mut len_bytes = [0u8; 4];
                if stream.read_exact(&mut len_bytes).await.is_err() {
                    break;
                }
                let len = u32::from_be_bytes(len_bytes) as usize;
                if len == 0 {
                    break;
                }
                let mut chunk = vec![0u8; len];
                if stream.read_exact(&mut chunk).await.is_err() {
                    break;
                }
                payload.extend_from_slice(&chunk);
            }
            if let Some(s) = infected_sig {
                let reply = format!("stream: {s} FOUND\0");
                let _ = stream.write_all(reply.as_bytes()).await;
            } else {
                let _ = stream.write_all(b"stream: OK\0").await;
            }
        }
    }

    #[tokio::test]
    async fn mock_unix_socket_clamd_found_and_ok() {
        let client = ClamdClient::new(true, None);

        // 1. zPING -> PONG over UnixStream
        let (mut c_ping, s_ping) = UnixStream::pair().unwrap();
        let h_ping = tokio::spawn(serve_mock_clamd_connection(s_ping, None));
        let health = client.ping_stream(&mut c_ping, "mock-unix").await;
        h_ping.await.unwrap();
        assert_eq!(health.state, EngineState::Ready, "{}", health.detail);

        // 2. zINSTREAM -> OK over UnixStream
        let (mut c_ok, s_ok) = UnixStream::pair().unwrap();
        let h_ok = tokio::spawn(serve_mock_clamd_connection(s_ok, None));
        let ok_res = client.scan_stream(&mut c_ok, b"hello clean payload").await;
        h_ok.await.unwrap();
        assert_eq!(ok_res, ClamdScanOutcome::Clean);

        // 3. zINSTREAM -> FOUND over UnixStream
        let (mut c_bad, s_bad) = UnixStream::pair().unwrap();
        let h_bad = tokio::spawn(serve_mock_clamd_connection(
            s_bad,
            Some("Win.Test.EICAR_HDB-1"),
        ));
        let bad_res = client.scan_stream(&mut c_bad, b"malicious payload").await;
        h_bad.await.unwrap();
        assert_eq!(
            bad_res,
            ClamdScanOutcome::Infected("Win.Test.EICAR_HDB-1".to_string())
        );
    }

    #[tokio::test]
    async fn fail_open_incomplete_when_clamd_unavailable_or_oversized() {
        let dir = tempdir().unwrap();
        let missing_sock = dir.path().join("does_not_exist.sock");
        let mut cfg = base_config_no_clamd();
        cfg.clamd_enabled = true;
        cfg.clamd_socket_override = Some(missing_sock.to_string_lossy().into_owned());

        let pipeline = ScannerPipeline::new(cfg, 1024, Duration::from_secs(5), None, None).unwrap();

        let msg = b"From: a@example.com\r\nDate: Mon, 15 Dec 2025 10:00:00 +0000\r\nMessage-ID: <inc1@example.com>\r\nSubject: Hi\r\n\r\nHello.\r\n";
        let rep = pipeline.scan_message(msg).await;
        assert_eq!(rep.verdict, Verdict::Clean);
        assert_eq!(rep.status, ScanStatus::Incomplete);
        assert!(rep.skipped_engines.contains(&"clamav".to_string()));
        assert!(rep.error_reason.is_some());

        // Oversized message guard (> max_scan_bytes = 1024)
        let big = format!(
            "From: a@example.com\r\nSubject: Huge\r\n\r\n{}\r\n",
            "X".repeat(2048)
        );
        let big_rep = pipeline.scan_message(big.as_bytes()).await;
        assert_eq!(big_rep.verdict, Verdict::Clean);
        assert_eq!(big_rep.status, ScanStatus::Incomplete);
        assert!(big_rep.skipped_engines.contains(&"all".to_string()));
    }

    struct MockThreatIntel {
        hit_url: String,
        hit_sha256: String,
    }

    #[async_trait::async_trait]
    impl ThreatIntelClient for MockThreatIntel {
        async fn check_domain_dnsbl(&self, domain: &str) -> Result<Option<ThreatHit>> {
            if domain == "evil-dnsbl.example" {
                Ok(Some(ThreatHit {
                    provider: "dbl.spamhaus.org".into(),
                    indicator: domain.into(),
                    detail: "Mock DNSBL hit".into(),
                    is_malware: false,
                    score: 5.0,
                    attachment_name: None,
                }))
            } else {
                Ok(None)
            }
        }

        async fn check_ip_dnsbl(&self, _ip: IpAddr) -> Result<Option<ThreatHit>> {
            Ok(None)
        }

        async fn check_url_urlhaus(&self, url: &str) -> Result<Option<ThreatHit>> {
            if url == self.hit_url {
                Ok(Some(ThreatHit {
                    provider: "urlhaus".into(),
                    indicator: url.into(),
                    detail: "Mock URLhaus malware URL".into(),
                    is_malware: true,
                    score: 9.0,
                    attachment_name: None,
                }))
            } else {
                Ok(None)
            }
        }

        async fn check_url_openphish(&self, _url: &str) -> Result<Option<ThreatHit>> {
            Ok(None)
        }

        async fn check_hash_malwarebazaar(&self, sha256: &str) -> Result<Option<ThreatHit>> {
            if sha256 == self.hit_sha256 {
                Ok(Some(ThreatHit {
                    provider: "malwarebazaar".into(),
                    indicator: sha256.into(),
                    detail: "Mock MalwareBazaar SHA256 hit".into(),
                    is_malware: true,
                    score: 10.0,
                    attachment_name: None,
                }))
            } else {
                Ok(None)
            }
        }

        async fn check_hash_virustotal(
            &self,
            sha256: &str,
            api_key: &str,
        ) -> Result<Option<ThreatHit>> {
            if api_key == "vt-secret" && sha256 == self.hit_sha256 {
                Ok(Some(ThreatHit {
                    provider: "virustotal".into(),
                    indicator: sha256.into(),
                    detail: "Mock VT hit".into(),
                    is_malware: true,
                    score: 10.0,
                    attachment_name: None,
                }))
            } else {
                Ok(None)
            }
        }

        async fn check_urls_safe_browsing(
            &self,
            _urls: &[String],
            _api_key: &str,
        ) -> Result<Vec<ThreatHit>> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn mock_threat_intel_respects_opt_in_and_detects_indicators() {
        let payload = b"benign-looking binary content";
        let payload_sha = sha256_hex(payload);
        let mock = Arc::new(MockThreatIntel {
            hit_url: "https://evil-dnsbl.example/dropper".into(),
            hit_sha256: payload_sha,
        });

        let raw = build_multipart_attachment_email(
            "sender@example.com",
            "Link",
            "Download from https://evil-dnsbl.example/dropper",
            "update.bin",
            "application/octet-stream",
            payload,
        );

        // Disabled by default -> no threat intel hits
        let disabled_pipeline = ScannerPipeline::new(
            base_config_no_clamd(),
            26_214_400,
            Duration::from_secs(10),
            None,
            None,
        )
        .unwrap()
        .with_threat_intel_client(mock.clone());
        let rep_disabled = disabled_pipeline.scan_message(&raw).await;
        assert_eq!(rep_disabled.verdict, Verdict::Clean);

        // Enabled opt-in + VT API key in SecretStore
        let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
        secrets
            .set_secret(keys::virustotal_api_key(), "vt-secret")
            .unwrap();
        let mut cfg = base_config_no_clamd();
        cfg.threat_intel = ThreatIntelConfig {
            enabled: true,
            dnsbl_enabled: true,
            urlhaus_enabled: true,
            malwarebazaar_enabled: true,
            openphish_enabled: true,
            virustotal_enabled: true,
            safe_browsing_enabled: true,
        };
        let enabled_pipeline = ScannerPipeline::new(
            cfg,
            26_214_400,
            Duration::from_secs(10),
            None,
            Some(secrets),
        )
        .unwrap()
        .with_threat_intel_client(mock);

        let rep = enabled_pipeline.scan_message(&raw).await;
        assert_eq!(rep.verdict, Verdict::Malware);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "ThreatIntel:urlhaus"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "ThreatIntel:malwarebazaar"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "ThreatIntel:virustotal"));
    }

    #[tokio::test]
    async fn allowlist_suppresses_spam_but_not_malware_and_release_bypasses() {
        let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let db = Arc::new(Database::open_in_memory(key).unwrap());
        db.add_allow_block(ListEntryKind::Allow, ListScope::Domain, "trusted.example")
            .unwrap();

        let pipeline = ScannerPipeline::new(
            base_config_no_clamd(),
            26_214_400,
            Duration::from_secs(10),
            Some(db.clone()),
            None,
        )
        .unwrap();

        // Allowlisted sender with spammy phrasing -> Clean
        let spammy_from_trusted = b"From: friend@trusted.example\r\nSubject: CLAIM YOUR PRIZE 100% FREE!!!\r\n\r\nCongratulations you won, claim your prize!\r\n";
        let rep1 = pipeline.scan(Some("acc1"), spammy_from_trusted).await;
        assert_eq!(rep1.verdict, Verdict::Clean);

        // Allowlisted sender with EICAR malware -> STILL Malware!
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let malware_from_trusted = build_multipart_attachment_email(
            "friend@trusted.example",
            "Files",
            "Attached.",
            "test.txt",
            "text/plain",
            eicar,
        );
        let rep2 = pipeline.scan(Some("acc1"), &malware_from_trusted).await;
        assert_eq!(rep2.verdict, Verdict::Malware);

        // Explicitly released message -> Clean!
        db.mark_message_released("acc1", rep2.message_id.as_deref(), &rep2.content_sha256)
            .unwrap();
        let rep3 = pipeline.scan(Some("acc1"), &malware_from_trusted).await;
        assert_eq!(rep3.verdict, Verdict::Clean);
    }

    #[tokio::test]
    async fn defang_strips_all_attachments_sanitizes_html_and_matches_bodystructure() {
        let secret_payload = b"SUPER_SECRET_RAW_MALWARE_BYTES_MUST_NOT_SURVIVE";
        let b64 = base64::engine::general_purpose::STANDARD.encode(secret_payload);
        let raw = format!(
            "From: Attacker <bad@evil.example>\r\n\
             To: victim@example.com\r\n\
             Date: Mon, 15 Dec 2025 10:00:00 +0000\r\n\
             Message-ID: <defang-1@evil.example>\r\n\
             Subject: Verify now\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"orig_mix\"\r\n\
             \r\n\
             --orig_mix\r\n\
             Content-Type: text/html; charset=\"utf-8\"\r\n\
             \r\n\
             <html><body>\r\n\
             <script>alert('xss')</script>\r\n\
             <iframe src=\"https://evil.example/frame\"></iframe>\r\n\
             <form action=\"https://evil.example/steal\"><input name=\"pw\"></form>\r\n\
             <img src=\"https://tracker.evil.example/pixel.png\">\r\n\
             <p>Visit <a href=\"https://evil.example/login\">Bank Login</a></p>\r\n\
             </body></html>\r\n\
             --orig_mix\r\n\
             Content-Type: application/octet-stream; name=\"evil.pdf.exe\"\r\n\
             Content-Disposition: attachment; filename=\"evil.pdf.exe\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {b64}\r\n\
             --orig_mix--\r\n"
        )
        .into_bytes();

        let pipeline = ScannerPipeline::new(
            base_config_no_clamd(),
            26_214_400,
            Duration::from_secs(10),
            None,
            None,
        )
        .unwrap();
        let report = pipeline.scan_message(&raw).await;
        assert_eq!(report.verdict, Verdict::Malware);

        let defanged = defang_message(&raw, &report);

        // Exact size & header+text consistency
        assert_eq!(defanged.rfc822_size, defanged.raw_rfc822.len());
        assert_eq!(
            defanged.header_bytes.len() + defanged.text_bytes.len(),
            defanged.rfc822_size
        );
        assert_eq!(
            defanged.body_part("").unwrap(),
            defanged.raw_rfc822.as_slice()
        );
        assert_eq!(
            defanged.body_part("HEADER").unwrap(),
            defanged.header_bytes.as_slice()
        );
        assert_eq!(
            defanged.body_part("TEXT").unwrap(),
            defanged.text_bytes.as_slice()
        );

        let raw_str = String::from_utf8_lossy(&defanged.raw_rfc822);
        // Zero raw attachment bytes or base64 survive
        assert!(!raw_str.contains("SUPER_SECRET_RAW_MALWARE_BYTES_MUST_NOT_SURVIVE"));
        assert!(!raw_str.contains(&b64));

        // Quarantine banner & sanitized HTML checks
        assert!(raw_str.contains("QUARANTINE SUMMARY"));
        assert!(!raw_str.contains("<script"));
        assert!(!raw_str.contains("<iframe"));
        assert!(!raw_str.contains("<form"));
        assert!(!raw_str.contains("<a href="));
        assert!(!raw_str.contains("<img "));
        assert!(raw_str.contains("hxxps://evil.example/login"));
        assert!(raw_str.contains("[REMOTE IMAGE BLOCKED:"));

        // Part sections 1, 1.1, 1.2, 2 must exist and match BODYSTRUCTURE octet counts
        let p1_1 = defanged.body_part("1.1").unwrap();
        let p1_2 = defanged.body_part("1.2").unwrap();
        let p2 = defanged.body_part("2").unwrap();
        assert!(defanged.body_part("1").is_some());
        assert!(defanged.body_part("1.1.MIME").is_some());
        assert!(defanged.body_part("2.MIME").is_some());

        assert!(defanged
            .bodystructure
            .contains(&format!("\"8BIT\" {} ", p1_1.len())));
        assert!(defanged
            .bodystructure
            .contains(&format!("\"8BIT\" {} ", p1_2.len())));
        assert!(defanged
            .bodystructure
            .contains(&format!("\"8BIT\" {} ", p2.len())));
        assert!(defanged.bodystructure.contains("evil.pdf.exe.removed.txt"));
        assert!(defanged.bodystructure.contains("\"MIXED\""));

        // Defanged message re-parses cleanly with mail-parser and contains only safe .removed.txt attachment
        let reparsed = parse_email(&defanged.raw_rfc822).unwrap();
        assert_eq!(reparsed.attachments.len(), 1);
        assert_eq!(reparsed.attachments[0].filename, "evil.pdf.exe.removed.txt");
        assert_eq!(reparsed.attachments[0].content_type, "text/plain");
    }

    #[tokio::test]
    async fn clamd_endpoint_override_parsing_and_engine_health() {
        assert_eq!(
            ClamdEndpoint::from_override("/opt/homebrew/var/run/clamav/clamd.sock"),
            ClamdEndpoint::Unix(std::path::PathBuf::from(
                "/opt/homebrew/var/run/clamav/clamd.sock"
            ))
        );
        assert_eq!(
            ClamdEndpoint::from_override("tcp://127.0.0.1:3310"),
            ClamdEndpoint::Tcp("127.0.0.1:3310".into())
        );
        assert_eq!(
            ClamdEndpoint::from_override("127.0.0.1:3310"),
            ClamdEndpoint::Tcp("127.0.0.1:3310".into())
        );

        let pipeline = ScannerPipeline::new(
            base_config_no_clamd(),
            26_214_400,
            Duration::from_secs(10),
            None,
            None,
        )
        .unwrap();
        let health = pipeline.engine_health().await;
        assert!(health
            .iter()
            .any(|h| h.name == "yara" && h.state == EngineState::Ready));
        assert!(health
            .iter()
            .any(|h| h.name == "clamav" && h.state == EngineState::Disabled));
        assert!(health
            .iter()
            .any(|h| h.name == "threat_intel" && h.state == EngineState::Disabled));
    }
}
