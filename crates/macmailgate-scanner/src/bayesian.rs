use crate::error::Result;
use crate::mime::{extract_domain, parse_email, ParsedEmail};
use macmailgate_core::{Database, Finding, FindingCategory};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

const MAX_TOKENS_PER_EMAIL: usize = 256;
const MAX_INFORMATIVE_TOKENS: usize = 15;
const ROBINSON_S: f64 = 1.0;
const ROBINSON_X: f64 = 0.5;

/// Result of Bayesian classification.
#[derive(Debug, Clone)]
pub struct BayesClassification {
    pub spam_probability: f64,
    pub tokens_evaluated: usize,
    pub trained_spam_docs: u64,
    pub trained_ham_docs: u64,
    pub finding: Option<Finding>,
}

fn re_html_tags() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<[^>]+>").unwrap())
}

/// Extracts normalized, domain-prefixed tokens from message headers and body.
pub fn tokenize_email(email: &ParsedEmail) -> Vec<String> {
    let mut tokens = BTreeSet::new();

    if let Some(dom) = extract_domain(&email.from_addr) {
        tokens.insert(format!("fromdom:{dom}"));
    }

    collect_words(&email.subject, "subj", &mut tokens);

    let body_source = if !email.text_body.trim().is_empty() {
        email.text_body.clone()
    } else {
        re_html_tags()
            .replace_all(&email.html_body, " ")
            .into_owned()
    };
    collect_words(&body_source, "body", &mut tokens);

    tokens.into_iter().take(MAX_TOKENS_PER_EMAIL).collect()
}

fn collect_words(text: &str, prefix: &str, out: &mut BTreeSet<String>) {
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '-' || ch == '_' || ch == '\'' {
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
        } else if !current.is_empty() {
            push_word(&current, prefix, out);
            current.clear();
            if out.len() >= MAX_TOKENS_PER_EMAIL {
                return;
            }
        }
    }
    if !current.is_empty() && out.len() < MAX_TOKENS_PER_EMAIL {
        push_word(&current, prefix, out);
    }
}

fn push_word(word: &str, prefix: &str, out: &mut BTreeSet<String>) {
    let trimmed = word.trim_matches(|c| c == '-' || c == '_' || c == '\'');
    if (3..=32).contains(&trimmed.len()) && !trimmed.chars().all(|c| c.is_ascii_digit()) {
        out.insert(format!("{prefix}:{trimmed}"));
    }
}

/// Trains the Bayesian classifier from a parsed email, returning the number of tokens trained.
pub fn train_email(db: &Database, email: &ParsedEmail, is_spam: bool) -> Result<usize> {
    let tokens = tokenize_email(email);
    let count = tokens.len();
    db.train_bayes_tokens(&tokens, is_spam)?;
    Ok(count)
}

/// Trains the Bayesian classifier from raw RFC 5322 bytes, returning the number of tokens trained.
pub fn train_raw(db: &Database, raw_rfc822: &[u8], is_spam: bool) -> Result<usize> {
    let parsed = parse_email(raw_rfc822)?;
    train_email(db, &parsed, is_spam)
}

/// Computes Robinson-Fisher Naive Bayes spam probability for `email`.
pub fn classify_email(db: &Database, email: &ParsedEmail) -> Result<BayesClassification> {
    let tokens = tokenize_email(email);
    let (total_spam, total_ham, stats) = db.get_bayes_stats(&tokens)?;

    if total_spam == 0 || total_ham == 0 || stats.is_empty() {
        return Ok(BayesClassification {
            spam_probability: 0.5,
            tokens_evaluated: 0,
            trained_spam_docs: total_spam,
            trained_ham_docs: total_ham,
            finding: None,
        });
    }

    let total_spam_f = total_spam as f64;
    let total_ham_f = total_ham as f64;

    let mut scored: Vec<f64> = stats
        .iter()
        .filter_map(|(_tok, spam_cnt, ham_cnt)| {
            let n = (*spam_cnt + *ham_cnt) as f64;
            if n == 0.0 {
                return None;
            }
            let p_spam = (*spam_cnt as f64) / total_spam_f;
            let p_ham = (*ham_cnt as f64) / total_ham_f;
            let denom = p_spam + p_ham;
            if denom == 0.0 {
                return None;
            }
            let badness = p_spam / denom;
            let f = (ROBINSON_S * ROBINSON_X + n * badness) / (ROBINSON_S + n);
            Some(f.clamp(0.01, 0.99))
        })
        .collect();

    if scored.is_empty() {
        return Ok(BayesClassification {
            spam_probability: 0.5,
            tokens_evaluated: 0,
            trained_spam_docs: total_spam,
            trained_ham_docs: total_ham,
            finding: None,
        });
    }

    scored.sort_by(|a, b| {
        let da = (a - 0.5).abs();
        let db = (b - 0.5).abs();
        db.partial_cmp(&da).unwrap_or(std::cmp::Ordering::Equal)
    });
    scored.truncate(MAX_INFORMATIVE_TOKENS);

    let n = scored.len();
    let mut sum_ln_one_minus_f = 0.0;
    let mut sum_ln_f = 0.0;
    for &f in &scored {
        sum_ln_one_minus_f += -(1.0 - f).ln();
        sum_ln_f += -f.ln();
    }

    let s_comp = 1.0 - chi2_upper_tail_even(n, sum_ln_one_minus_f);
    let h_comp = 1.0 - chi2_upper_tail_even(n, sum_ln_f);
    let combined = ((1.0 + s_comp - h_comp) / 2.0).clamp(0.0, 1.0);

    let finding = if combined >= 0.92 {
        Some(Finding {
            engine: "bayesian".to_string(),
            rule_id: "BayesHighSpamProb".to_string(),
            category: FindingCategory::Bayesian,
            score: 4.5,
            description: format!(
                "Bayesian classifier predicts spam (p={combined:.3}, {n} informative tokens)"
            ),
            attachment_name: None,
        })
    } else if combined >= 0.78 {
        Some(Finding {
            engine: "bayesian".to_string(),
            rule_id: "BayesModerateSpamProb".to_string(),
            category: FindingCategory::Bayesian,
            score: 2.5,
            description: format!(
                "Bayesian classifier predicts likely spam (p={combined:.3}, {n} informative tokens)"
            ),
            attachment_name: None,
        })
    } else {
        None
    };

    Ok(BayesClassification {
        spam_probability: combined,
        tokens_evaluated: n,
        trained_spam_docs: total_spam,
        trained_ham_docs: total_ham,
        finding,
    })
}

/// Computes upper-tail Chi-square probability `Q(n, m) = e^{-m} * sum_{k=0}^{n-1} m^k / k!`
/// for `df = 2 * n` degrees of freedom (`m = chi2 / 2`).
fn chi2_upper_tail_even(n: usize, m: f64) -> f64 {
    if n == 0 {
        return 1.0;
    }
    if m <= 0.0 {
        return 1.0;
    }
    let mut term = (-m).exp();
    let mut sum = term;
    for k in 1..n {
        term *= m / (k as f64);
        sum += term;
        if term < 1e-16 && sum > 0.0 {
            break;
        }
    }
    sum.clamp(0.0, 1.0)
}
