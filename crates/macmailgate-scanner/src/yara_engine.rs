use crate::error::{Result, ScannerError};
use crate::mime::ParsedEmail;
use macmailgate_core::{EngineHealth, EngineState, Finding, FindingCategory};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tracing::warn;
use yara_x::{Compiler, MetaValue, Rules, Scanner, SourceCode};

/// Bundled starter YARA rules compiled into the binary.
pub const STARTER_YARA_RULES: &str = include_str!("../../../rules/yara/starter.yar");

struct CompiledState {
    rules: Arc<Rules>,
    rule_count: usize,
    custom_errors: Vec<String>,
}

/// Thread-safe YARA-X scanning engine supporting bundled and custom rules with hot reload.
pub struct YaraEngine {
    custom_dir: Option<PathBuf>,
    state: RwLock<CompiledState>,
}

impl YaraEngine {
    /// Initializes the YARA engine with bundled starter rules and optional custom `.yar`/`.yara` rules.
    pub fn new(custom_dir: Option<PathBuf>) -> Result<Self> {
        let state = compile_all(custom_dir.as_deref(), true)?;
        Ok(Self {
            custom_dir,
            state: RwLock::new(state),
        })
    }

    /// Recompiles bundled + custom rules atomically, returning total loaded rule count.
    /// Keeps existing compiled rules intact if compilation fails.
    pub fn reload(&self) -> Result<usize> {
        let new_state = compile_all(self.custom_dir.as_deref(), false)?;
        let count = new_state.rule_count;
        let mut guard = self
            .state
            .write()
            .map_err(|_| ScannerError::Yara("YARA state lock poisoned".into()))?;
        *guard = new_state;
        Ok(count)
    }

    /// Returns the number of currently loaded YARA rules.
    pub fn rule_count(&self) -> usize {
        self.state.read().map(|g| g.rule_count).unwrap_or(0)
    }

    /// Reports current YARA engine health.
    pub fn health(&self) -> EngineHealth {
        match self.state.read() {
            Ok(guard) => {
                if guard.custom_errors.is_empty() {
                    EngineHealth {
                        name: "yara".to_string(),
                        state: EngineState::Ready,
                        detail: format!("{} rules loaded", guard.rule_count),
                    }
                } else {
                    EngineHealth {
                        name: "yara".to_string(),
                        state: EngineState::Degraded,
                        detail: format!(
                            "{} rules loaded; custom rule errors: {}",
                            guard.rule_count,
                            guard.custom_errors.join("; ")
                        ),
                    }
                }
            }
            Err(_) => EngineHealth {
                name: "yara".to_string(),
                state: EngineState::Unavailable,
                detail: "YARA state lock poisoned".to_string(),
            },
        }
    }

    /// Scans raw bytes directly (useful for standalone buffer checks).
    pub fn scan_bytes(&self, data: &[u8], attachment_name: Option<&str>) -> Result<Vec<Finding>> {
        let rules = {
            let guard = self
                .state
                .read()
                .map_err(|_| ScannerError::Yara("YARA state lock poisoned".into()))?;
            Arc::clone(&guard.rules)
        };
        run_scan(&rules, data, attachment_name)
    }

    /// Scans the full raw RFC 5322 message plus all extracted attachments and archive buffers.
    pub fn scan_email(&self, raw_rfc822: &[u8], parsed: &ParsedEmail) -> Result<Vec<Finding>> {
        let rules = {
            let guard = self
                .state
                .read()
                .map_err(|_| ScannerError::Yara("YARA state lock poisoned".into()))?;
            Arc::clone(&guard.rules)
        };

        let mut findings = Vec::new();
        let mut seen: HashSet<(String, Option<String>)> = HashSet::new();

        // 1. Scan full raw message
        for f in run_scan(&rules, raw_rfc822, None)? {
            if seen.insert((f.rule_id.clone(), f.attachment_name.clone())) {
                findings.push(f);
            }
        }

        // 2. Scan each decoded attachment buffer
        for att in &parsed.attachments {
            for f in run_scan(&rules, &att.data, Some(&att.filename))? {
                if seen.insert((f.rule_id.clone(), f.attachment_name.clone())) {
                    findings.push(f);
                }
            }
        }

        // 3. Scan each extracted archive entry buffer
        for entry in &parsed.archive_buffers {
            for f in run_scan(&rules, &entry.data, Some(&entry.path))? {
                if seen.insert((f.rule_id.clone(), f.attachment_name.clone())) {
                    findings.push(f);
                }
            }
        }

        Ok(findings)
    }
}

fn compile_all(custom_dir: Option<&Path>, tolerate_custom_errors: bool) -> Result<CompiledState> {
    let mut compiler = Compiler::new();
    let starter = SourceCode::from(STARTER_YARA_RULES).with_origin("starter.yar");
    compiler
        .add_source(starter)
        .map_err(|e| ScannerError::Yara(format!("failed to compile starter.yar: {e}")))?;

    let mut custom_errors = Vec::new();

    if let Some(dir) = custom_dir {
        if dir.exists() && dir.is_dir() {
            let mut paths = Vec::new();
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                            if ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara") {
                                paths.push(path);
                            }
                        }
                    }
                }
            }
            paths.sort();

            for path in paths {
                let src = match std::fs::read_to_string(&path) {
                    Ok(s) => s,
                    Err(e) => {
                        let msg = format!("{}: {e}", path.display());
                        if !tolerate_custom_errors {
                            return Err(ScannerError::Yara(msg));
                        }
                        warn!("skipping unreadable YARA file: {msg}");
                        custom_errors.push(msg);
                        continue;
                    }
                };
                let origin = path.display().to_string();
                if let Err(e) =
                    compiler.add_source(SourceCode::from(src.as_str()).with_origin(origin))
                {
                    let msg = format!("{}: {e}", path.display());
                    if !tolerate_custom_errors {
                        return Err(ScannerError::Yara(msg));
                    }
                    warn!("skipping invalid custom YARA file: {msg}");
                    custom_errors.push(msg);
                }
            }
        }
    }

    let rules = compiler.build();
    let rule_count = rules.iter().count();

    Ok(CompiledState {
        rules: Arc::new(rules),
        rule_count,
        custom_errors,
    })
}

fn run_scan(rules: &Rules, data: &[u8], attachment_name: Option<&str>) -> Result<Vec<Finding>> {
    let mut scanner = Scanner::new(rules);
    let results = scanner
        .scan(data)
        .map_err(|e| ScannerError::Yara(format!("YARA scan failed: {e}")))?;

    let mut out = Vec::new();
    for rule in results.matching_rules() {
        let rule_id = rule.identifier().to_string();
        let mut meta_desc: Option<String> = None;
        for (key, val) in rule.metadata() {
            if key == "description" {
                if let MetaValue::String(s) = val {
                    meta_desc = Some(s.to_string());
                    break;
                }
            }
        }
        let description = match (meta_desc, attachment_name) {
            (Some(d), Some(att)) => format!("YARA '{rule_id}' matched '{att}': {d}"),
            (Some(d), None) => format!("YARA '{rule_id}': {d}"),
            (None, Some(att)) => format!("YARA rule '{rule_id}' matched '{att}'"),
            (None, None) => format!("YARA rule '{rule_id}' matched message payload"),
        };

        out.push(Finding {
            engine: "yara".to_string(),
            rule_id,
            category: FindingCategory::Yara,
            score: 10.0,
            description,
            attachment_name: attachment_name.map(ToString::to_string),
        });
    }
    Ok(out)
}
