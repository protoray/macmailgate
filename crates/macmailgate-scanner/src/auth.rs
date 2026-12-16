use crate::mime::{extract_domain, ParsedEmail};
use macmailgate_core::{Finding, FindingCategory};
use regex::Regex;
use std::sync::OnceLock;

/// Known high-value brands commonly targeted by display-name spoofing.
const PROTECTED_BRANDS: &[(&str, &[&str])] = &[
    ("paypal", &["paypal.com", "paypal.co.uk", "paypal.de"]),
    ("apple", &["apple.com", "icloud.com", "me.com", "mac.com"]),
    ("icloud", &["icloud.com", "apple.com"]),
    (
        "microsoft",
        &[
            "microsoft.com",
            "office.com",
            "outlook.com",
            "live.com",
            "microsoftonline.com",
        ],
    ),
    (
        "google",
        &["google.com", "gmail.com", "accounts.google.com"],
    ),
    (
        "amazon",
        &["amazon.com", "amazon.co.uk", "amazon.de", "aws.amazon.com"],
    ),
    ("bank of america", &["bankofamerica.com", "bofa.com"]),
    ("chase", &["chase.com", "jpmorganchase.com", "jpmorgan.com"]),
    ("wells fargo", &["wellsfargo.com"]),
    ("citibank", &["citi.com", "citibank.com"]),
    ("netflix", &["netflix.com"]),
    ("dhl", &["dhl.com", "dhl.de"]),
    ("fedex", &["fedex.com"]),
    ("ups", &["ups.com"]),
    ("usps", &["usps.com"]),
    ("irs", &["irs.gov"]),
    ("docusign", &["docusign.com", "docusign.net"]),
    ("dropbox", &["dropbox.com", "dropboxmail.com"]),
    ("stripe", &["stripe.com"]),
    ("coinbase", &["coinbase.com"]),
    ("binance", &["binance.com"]),
    ("github", &["github.com"]),
    ("linkedin", &["linkedin.com"]),
];

fn re_spf_fail() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bspf=(fail|softfail)\b").unwrap())
}

fn re_dkim_fail() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bdkim=fail\b").unwrap())
}

fn re_dmarc_fail() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bdmarc=(fail|quarantine|reject)\b").unwrap())
}

fn re_arc_fail() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\barc=fail\b").unwrap())
}

fn re_embedded_email() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)[a-z0-9._%+\-]+@([a-z0-9.\-]+\.[a-z]{2,})").unwrap())
}

fn re_embedded_domain() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.(?:com|net|org|io|co|gov|edu|bank|app|cloud|co\.uk))\b").unwrap()
    })
}

/// Evaluates email authentication headers, header domain alignment, display-name spoofing,
/// and homograph/punycode domains.
pub fn evaluate_auth(email: &ParsedEmail) -> Vec<Finding> {
    let mut findings = Vec::new();

    check_authentication_results(email, &mut findings);
    check_domain_alignment(email, &mut findings);
    check_display_name_spoofing(email, &mut findings);
    check_punycode_and_homographs(email, &mut findings);

    findings
}

fn check_authentication_results(email: &ParsedEmail, findings: &mut Vec<Finding>) {
    let mut spf_flagged = false;
    let mut dkim_flagged = false;
    let mut dmarc_flagged = false;
    let mut arc_flagged = false;

    for header_val in &email.authentication_results {
        if !spf_flagged {
            if let Some(cap) = re_spf_fail().captures(header_val) {
                spf_flagged = true;
                let status = cap.get(1).map(|m| m.as_str()).unwrap_or("fail");
                let score = if status.eq_ignore_ascii_case("fail") {
                    2.5
                } else {
                    1.5
                };
                findings.push(Finding {
                    engine: "auth".to_string(),
                    rule_id: format!("Spf{}", capitalize(status)),
                    category: FindingCategory::Auth,
                    score,
                    description: format!("Authentication-Results reports spf={status}"),
                    attachment_name: None,
                });
            }
        }

        if !dkim_flagged && re_dkim_fail().is_match(header_val) {
            dkim_flagged = true;
            findings.push(Finding {
                engine: "auth".to_string(),
                rule_id: "DkimFail".to_string(),
                category: FindingCategory::Auth,
                score: 2.5,
                description: "Authentication-Results reports dkim=fail".to_string(),
                attachment_name: None,
            });
        }

        if !dmarc_flagged {
            if let Some(cap) = re_dmarc_fail().captures(header_val) {
                dmarc_flagged = true;
                let status = cap.get(1).map(|m| m.as_str()).unwrap_or("fail");
                findings.push(Finding {
                    engine: "auth".to_string(),
                    rule_id: "DmarcFail".to_string(),
                    category: FindingCategory::Auth,
                    score: 3.5,
                    description: format!("Authentication-Results reports dmarc={status}"),
                    attachment_name: None,
                });
            }
        }

        if !arc_flagged && re_arc_fail().is_match(header_val) {
            arc_flagged = true;
            findings.push(Finding {
                engine: "auth".to_string(),
                rule_id: "ArcFail".to_string(),
                category: FindingCategory::Auth,
                score: 2.0,
                description: "Authentication-Results reports arc=fail".to_string(),
                attachment_name: None,
            });
        }
    }
}

fn check_domain_alignment(email: &ParsedEmail, findings: &mut Vec<Finding>) {
    let Some(from_domain) = extract_domain(&email.from_addr) else {
        return;
    };
    let from_org = org_domain(&from_domain);

    // From vs Reply-To
    for rt in &email.reply_to {
        if let Some(rt_domain) = extract_domain(&rt.address) {
            if org_domain(&rt_domain) != from_org {
                findings.push(Finding {
                    engine: "auth".to_string(),
                    rule_id: "ReplyToDomainMismatch".to_string(),
                    category: FindingCategory::Auth,
                    score: 2.5,
                    description: format!(
                        "From domain '{from_domain}' does not match Reply-To domain '{rt_domain}'"
                    ),
                    attachment_name: None,
                });
                break;
            }
        }
    }

    // From vs Return-Path
    if let Some(rp) = &email.return_path {
        if let Some(rp_domain) = extract_domain(rp) {
            if org_domain(&rp_domain) != from_org {
                findings.push(Finding {
                    engine: "auth".to_string(),
                    rule_id: "ReturnPathDomainMismatch".to_string(),
                    category: FindingCategory::Auth,
                    score: 1.5,
                    description: format!(
                        "From domain '{from_domain}' does not match Return-Path domain '{rp_domain}'"
                    ),
                    attachment_name: None,
                });
            }
        }
    }
}

fn check_display_name_spoofing(email: &ParsedEmail, findings: &mut Vec<Finding>) {
    let Some(display) = email.from_display.as_deref() else {
        return;
    };
    let Some(from_domain) = extract_domain(&email.from_addr) else {
        return;
    };
    let from_org = org_domain(&from_domain);

    // 1. Display name embeds an email address from another domain
    let mut email_spoof_flagged = false;
    for cap in re_embedded_email().captures_iter(display) {
        if let Some(dom_match) = cap.get(1) {
            let embedded_dom = dom_match.as_str().to_ascii_lowercase();
            if org_domain(&embedded_dom) != from_org {
                email_spoof_flagged = true;
                findings.push(Finding {
                    engine: "auth".to_string(),
                    rule_id: "DisplayNameEmailSpoof".to_string(),
                    category: FindingCategory::Phishing,
                    score: 4.5,
                    description: format!(
                        "From display name '{display}' embeds address at '{embedded_dom}' while actual sender is '{}'",
                        email.from_addr
                    ),
                    attachment_name: None,
                });
                break;
            }
        }
    }

    // 2. Display name embeds a different domain name directly
    if !email_spoof_flagged {
        if let Some(cap) = re_embedded_domain().captures(display) {
            if let Some(dom_match) = cap.get(1) {
                let embedded_dom = dom_match.as_str().to_ascii_lowercase();
                if org_domain(&embedded_dom) != from_org {
                    findings.push(Finding {
                        engine: "auth".to_string(),
                        rule_id: "DisplayNameDomainSpoof".to_string(),
                        category: FindingCategory::Phishing,
                        score: 3.5,
                        description: format!(
                            "From display name '{display}' references domain '{embedded_dom}' differing from sender '{from_domain}'"
                        ),
                        attachment_name: None,
                    });
                }
            }
        }
    }

    // 3. Brand impersonation in display name
    let lower_display = display.to_ascii_lowercase();
    for (brand, allowed_domains) in PROTECTED_BRANDS {
        if contains_brand_word(&lower_display, brand) {
            let matches_brand = allowed_domains
                .iter()
                .any(|d| from_domain == *d || from_domain.ends_with(&format!(".{d}")));
            if !matches_brand {
                findings.push(Finding {
                    engine: "auth".to_string(),
                    rule_id: "DisplayNameBrandSpoof".to_string(),
                    category: FindingCategory::Phishing,
                    score: 4.0,
                    description: format!(
                        "From display name '{display}' references brand '{brand}' but sender domain is '{from_domain}'"
                    ),
                    attachment_name: None,
                });
                break;
            }
        }
    }
}

fn check_punycode_and_homographs(email: &ParsedEmail, findings: &mut Vec<Finding>) {
    let mut domains_to_check: Vec<String> = Vec::new();

    if let Some(d) = extract_domain(&email.from_addr) {
        domains_to_check.push(d);
    }
    for rt in &email.reply_to {
        if let Some(d) = extract_domain(&rt.address) {
            domains_to_check.push(d);
        }
    }
    if let Some(rp) = &email.return_path {
        if let Some(d) = extract_domain(rp) {
            domains_to_check.push(d);
        }
    }

    let mut punycode_flagged = false;
    let mut homograph_flagged = false;

    for dom in domains_to_check {
        if !punycode_flagged && dom.split('.').any(|lbl| lbl.starts_with("xn--")) {
            punycode_flagged = true;
            findings.push(Finding {
                engine: "auth".to_string(),
                rule_id: "PunycodeDomain".to_string(),
                category: FindingCategory::Phishing,
                score: 3.0,
                description: format!("Internationalized punycode domain detected: '{dom}'"),
                attachment_name: None,
            });
        }

        if !homograph_flagged && is_mixed_script_or_confusable(&dom) {
            homograph_flagged = true;
            findings.push(Finding {
                engine: "auth".to_string(),
                rule_id: "MixedScriptHomograph".to_string(),
                category: FindingCategory::Phishing,
                score: 4.5,
                description: format!("Mixed-script Unicode homograph domain detected: '{dom}'"),
                attachment_name: None,
            });
        }
    }
}

/// Checks whether a domain contains mixed scripts (e.g., Latin + Cyrillic/Greek) or
/// non-ASCII lookalike characters alongside ASCII.
pub fn is_mixed_script_or_confusable(domain: &str) -> bool {
    let mut has_latin = false;
    let mut has_cyrillic = false;
    let mut has_greek = false;
    let mut has_other_non_ascii = false;

    for ch in domain.chars() {
        if ch.is_ascii_alphabetic() || ('\u{00C0}'..='\u{024F}').contains(&ch) {
            has_latin = true;
        } else if ('\u{0400}'..='\u{04FF}').contains(&ch) || ('\u{0500}'..='\u{052F}').contains(&ch)
        {
            has_cyrillic = true;
        } else if ('\u{0370}'..='\u{03FF}').contains(&ch) {
            has_greek = true;
        } else if !ch.is_ascii() {
            has_other_non_ascii = true;
        }
    }

    let script_count = usize::from(has_latin)
        + usize::from(has_cyrillic)
        + usize::from(has_greek)
        + usize::from(has_other_non_ascii);
    if script_count > 1 {
        return true;
    }
    // Pure Cyrillic/Greek domains in email headers that also contain ASCII digits or are non-ASCII
    // can still be checked if mixed with Latin; single non-Latin script in domain without ASCII letters
    // is handled above if mixed with Latin TLD (like `.com` which sets `has_latin = true`!).
    false
}

/// Extracts approximate organizational domain (e.g., `mail.paypal.com` -> `paypal.com`).
pub fn org_domain(domain: &str) -> String {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = dom.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return labels.join(".");
    }
    let last = labels[labels.len() - 1];
    let second_last = labels[labels.len() - 2];
    if last.len() == 2
        && matches!(
            second_last,
            "co" | "com" | "net" | "org" | "gov" | "ac" | "edu"
        )
        && labels.len() >= 3
    {
        labels[labels.len() - 3..].join(".")
    } else {
        labels[labels.len() - 2..].join(".")
    }
}

fn contains_brand_word(haystack: &str, brand: &str) -> bool {
    let mut start = 0;
    while let Some(idx) = haystack[start..].find(brand) {
        let abs = start + idx;
        let left_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric());
        let right_idx = abs + brand.len();
        let right_ok = right_idx == haystack.len()
            || !haystack[right_idx..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric());
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => {
            first.to_uppercase().collect::<String>() + &chars.as_str().to_ascii_lowercase()
        }
        None => String::new(),
    }
}
