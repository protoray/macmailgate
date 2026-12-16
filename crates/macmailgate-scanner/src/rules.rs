use crate::mime::{extract_domain, ParsedEmail};
use macmailgate_core::{AllowBlockEntry, Finding, FindingCategory, ListEntryKind, ListScope};

/// Outcome of evaluating allowlist and blocklist rules against a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListVerdict {
    Neutral,
    Allowlisted,
    Blocklisted,
}

/// Evaluates `AllowBlockEntry` rules against the message's `From` address and domain.
/// Blocklist takes precedence over allowlist if both exist for the same sender/domain.
pub fn evaluate_allow_block(
    email: &ParsedEmail,
    entries: &[AllowBlockEntry],
) -> (ListVerdict, Option<Finding>) {
    let from_addr = email.from_addr.trim().to_ascii_lowercase();
    let from_domain = extract_domain(&from_addr);

    let matches_entry = |entry: &AllowBlockEntry| -> bool {
        let val = entry.value.trim().to_ascii_lowercase();
        if val.is_empty() {
            return false;
        }
        match entry.scope {
            ListScope::Sender => !from_addr.is_empty() && from_addr == val,
            ListScope::Domain => from_domain
                .as_deref()
                .is_some_and(|dom| dom == val || dom.ends_with(&format!(".{val}"))),
        }
    };

    if let Some(entry) = entries
        .iter()
        .find(|e| e.entry_kind == ListEntryKind::Block && matches_entry(e))
    {
        return (
            ListVerdict::Blocklisted,
            Some(Finding {
                engine: "rules".to_string(),
                rule_id: "BlocklistMatch".to_string(),
                category: FindingCategory::Policy,
                score: 8.0,
                description: format!(
                    "Sender '{}' matched blocklist ({:?}: {})",
                    email.from_addr, entry.scope, entry.value
                ),
                attachment_name: None,
            }),
        );
    }

    if entries
        .iter()
        .any(|e| e.entry_kind == ListEntryKind::Allow && matches_entry(e))
    {
        return (ListVerdict::Allowlisted, None);
    }

    (ListVerdict::Neutral, None)
}

struct DeclarativeSpamPhrase {
    rule_id: &'static str,
    phrase: &'static str,
    score: f64,
    description: &'static str,
}

const SPAM_PHRASE_RULES: &[DeclarativeSpamPhrase] = &[
    DeclarativeSpamPhrase {
        rule_id: "SpamPrizeClaim",
        phrase: "claim your prize",
        score: 2.5,
        description: "Contains prize-claim spam phrasing",
    },
    DeclarativeSpamPhrase {
        rule_id: "SpamWinnerNotice",
        phrase: "congratulations you won",
        score: 2.5,
        description: "Contains lottery/winner spam phrasing",
    },
    DeclarativeSpamPhrase {
        rule_id: "SpamCryptoGiveaway",
        phrase: "double your bitcoin",
        score: 3.0,
        description: "Contains crypto giveaway scam phrasing",
    },
    DeclarativeSpamPhrase {
        rule_id: "SpamGuaranteedFree",
        phrase: "100% free",
        score: 1.5,
        description: "Contains aggressive promotional '100% free' phrasing",
    },
    DeclarativeSpamPhrase {
        rule_id: "SpamWireUrgency",
        phrase: "wire transfer immediately",
        score: 3.0,
        description: "Contains urgent wire transfer solicitation",
    },
    DeclarativeSpamPhrase {
        rule_id: "SpamRiskFree",
        phrase: "risk-free offer",
        score: 1.5,
        description: "Contains 'risk-free offer' marketing spam phrasing",
    },
];

/// Evaluates declarative header and content heuristic spam rules.
pub fn evaluate_declarative_rules(email: &ParsedEmail) -> Vec<Finding> {
    let mut findings = Vec::new();

    if email.message_id.is_none() {
        findings.push(Finding {
            engine: "rules".to_string(),
            rule_id: "MissingMessageId".to_string(),
            category: FindingCategory::Spam,
            score: 1.5,
            description: "Message lacks a Message-ID header".to_string(),
            attachment_name: None,
        });
    }

    if !email.date_present {
        findings.push(Finding {
            engine: "rules".to_string(),
            rule_id: "MissingDate".to_string(),
            category: FindingCategory::Spam,
            score: 1.5,
            description: "Message lacks a valid Date header".to_string(),
            attachment_name: None,
        });
    }

    // Header rules
    let mut has_bulk_precedence = false;
    let mut has_list_unsubscribe = false;
    let mut has_high_priority = false;
    let mut has_upstream_spam_flag = false;

    for (name, val) in &email.headers {
        let lname = name.to_ascii_lowercase();
        let lval = val.to_ascii_lowercase();
        if lname == "precedence" && (lval.contains("bulk") || lval.contains("junk")) {
            has_bulk_precedence = true;
        }
        if lname == "list-unsubscribe" {
            has_list_unsubscribe = true;
        }
        if (lname == "x-priority" && lval.starts_with('1'))
            || (lname == "x-msmail-priority" && lval.contains("high"))
            || (lname == "importance" && lval.contains("high"))
        {
            has_high_priority = true;
        }
        if (lname == "x-spam-flag" && lval.contains("yes"))
            || (lname == "x-spam-status" && lval.starts_with("yes"))
        {
            has_upstream_spam_flag = true;
        }
    }

    if has_upstream_spam_flag {
        findings.push(Finding {
            engine: "rules".to_string(),
            rule_id: "UpstreamSpamHeader".to_string(),
            category: FindingCategory::Spam,
            score: 3.5,
            description: "Upstream MTA marked message with X-Spam-Flag/Status: Yes".to_string(),
            attachment_name: None,
        });
    }

    if has_bulk_precedence && !has_list_unsubscribe {
        findings.push(Finding {
            engine: "rules".to_string(),
            rule_id: "BulkWithoutUnsubscribe".to_string(),
            category: FindingCategory::Spam,
            score: 2.0,
            description: "Precedence: bulk/junk header without List-Unsubscribe".to_string(),
            attachment_name: None,
        });
    }

    if has_high_priority && has_bulk_precedence {
        findings.push(Finding {
            engine: "rules".to_string(),
            rule_id: "SuspiciousBulkPriority".to_string(),
            category: FindingCategory::Spam,
            score: 1.5,
            description: "Bulk message marked with high priority headers".to_string(),
            attachment_name: None,
        });
    }

    // Subject formatting rules
    let alpha_chars: Vec<char> = email
        .subject
        .chars()
        .filter(|c| c.is_alphabetic())
        .collect();
    if alpha_chars.len() >= 12 {
        let upper_count = alpha_chars.iter().filter(|c| c.is_uppercase()).count();
        if (upper_count as f64) / (alpha_chars.len() as f64) > 0.70 {
            findings.push(Finding {
                engine: "rules".to_string(),
                rule_id: "ExcessiveUppercaseSubject".to_string(),
                category: FindingCategory::Spam,
                score: 1.5,
                description: "Subject line is predominantly uppercase".to_string(),
                attachment_name: None,
            });
        }
    }

    let exclamations = email.subject.chars().filter(|&c| c == '!').count();
    if exclamations >= 3 {
        findings.push(Finding {
            engine: "rules".to_string(),
            rule_id: "ExcessiveExclamationSubject".to_string(),
            category: FindingCategory::Spam,
            score: 1.2,
            description: format!("Subject contains {exclamations} exclamation marks"),
            attachment_name: None,
        });
    }

    // Declarative phrase matching on subject + body
    let lower_combined = format!("{}\n{}", email.subject, email.text_body).to_ascii_lowercase();
    for rule in SPAM_PHRASE_RULES {
        if lower_combined.contains(rule.phrase) {
            findings.push(Finding {
                engine: "rules".to_string(),
                rule_id: rule.rule_id.to_string(),
                category: FindingCategory::Spam,
                score: rule.score,
                description: rule.description.to_string(),
                attachment_name: None,
            });
        }
    }

    findings
}
