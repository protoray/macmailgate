use crate::auth::{is_mixed_script_or_confusable, org_domain};
use crate::mime::ParsedEmail;
use macmailgate_core::{Finding, FindingCategory};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;
use url::{Host, Url};

const URL_SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "t.ly",
    "rebrand.ly",
    "lnkd.in",
    "s.id",
    "v.gd",
    "bl.ink",
    "clck.ru",
    "bit.do",
    "soo.gd",
];

const CREDENTIAL_TERMS: &[&str] = &[
    "verify your account",
    "confirm your account",
    "confirm your identity",
    "update your payment",
    "billing information",
    "reset your password",
    "enter your password",
    "sign in to",
    "log in to",
    "login to",
    "security alert",
    "unusual sign-in",
    "unusual activity",
    "validate your",
    "bank account",
    "credit card",
    "social security",
    "one-time passcode",
    "2fa",
    "mfa",
];

const URGENCY_TERMS: &[&str] = &[
    "urgent",
    "immediately",
    "within 24 hours",
    "within 48 hours",
    "account suspended",
    "will be suspended",
    "will be locked",
    "account locked",
    "action required",
    "final notice",
    "expire",
    "deactivated",
    "unauthorized",
    "limited access",
    "act now",
    "right away",
];

/// Output of phishing and URL extraction stage.
#[derive(Debug, Clone, Default)]
pub struct PhishingAnalysis {
    pub findings: Vec<Finding>,
    pub extracted_urls: Vec<String>,
    pub extracted_domains: Vec<String>,
}

fn re_http_url() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\bhttps?://[^\s<>"'\)\]]+"#).unwrap())
}

fn re_anchor() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?is)<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a>"#)
            .unwrap()
    })
}

fn re_html_tags() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<[^>]+>").unwrap())
}

fn re_domain_in_text() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+)\b")
            .unwrap()
    })
}

fn re_form_smuggling() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?is)<form\b[^>]*\baction\s*=\s*(?:"\s*(?:data:|blob:|javascript:)|'\s*(?:data:|blob:|javascript:)|(?:data:|blob:|javascript:))"#)
            .unwrap()
    })
}

fn re_data_blob_attr() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?is)\b(?:href|src|action)\s*=\s*(?:"\s*(data:|blob:)|'\s*(data:|blob:)|(data:|blob:))"#)
            .unwrap()
    })
}

/// Evaluates phishing signals and extracts URLs/domains from plain-text and HTML bodies.
pub fn analyze_phishing(email: &ParsedEmail) -> PhishingAnalysis {
    let mut findings = Vec::new();
    let mut urls_set = BTreeSet::new();
    let mut domains_set = BTreeSet::new();

    // 1. Plain-text URLs
    for m in re_http_url().find_iter(&email.text_body) {
        let cleaned = clean_trailing_punct(m.as_str());
        urls_set.insert(cleaned.to_string());
    }

    // 2. HTML <a href="...">anchor</a> extraction + anchor mismatch check
    let mut anchor_mismatch_flagged = false;
    for cap in re_anchor().captures_iter(&email.html_body) {
        let href = cap
            .get(1)
            .or_else(|| cap.get(2))
            .or_else(|| cap.get(3))
            .map(|m| m.as_str().trim())
            .unwrap_or_default();
        let raw_anchor = cap.get(4).map(|m| m.as_str()).unwrap_or_default();
        let anchor_text = re_html_tags()
            .replace_all(raw_anchor, "")
            .trim()
            .to_string();

        if href.starts_with("http://")
            || href.starts_with("https://")
            || href.to_ascii_lowercase().starts_with("http://")
            || href.to_ascii_lowercase().starts_with("https://")
        {
            let cleaned = clean_trailing_punct(href);
            urls_set.insert(cleaned.to_string());

            if !anchor_mismatch_flagged {
                if let Some(href_dom) = url_domain(cleaned) {
                    if let Some(anchor_dom) = extract_anchor_domain(&anchor_text) {
                        if org_domain(&anchor_dom) != org_domain(&href_dom) {
                            anchor_mismatch_flagged = true;
                            findings.push(Finding {
                                engine: "phishing".to_string(),
                                rule_id: "AnchorHrefMismatch".to_string(),
                                category: FindingCategory::Phishing,
                                score: 5.5,
                                description: format!(
                                    "Link anchor text displays domain '{anchor_dom}' but href points to '{href_dom}'"
                                ),
                                attachment_name: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // Also catch bare HTTP URLs inside HTML outside <a>
    for m in re_http_url().find_iter(&email.html_body) {
        let cleaned = clean_trailing_punct(m.as_str());
        urls_set.insert(cleaned.to_string());
    }

    // 3. Inspect all extracted URLs for IP literals, shorteners, punycode/homographs
    let mut ip_literal_flagged = false;
    let mut shortener_flagged = false;
    let mut url_homograph_flagged = false;

    for raw_url in &urls_set {
        if let Ok(parsed) = Url::parse(raw_url) {
            match parsed.host() {
                Some(Host::Ipv4(ip)) => {
                    if !ip_literal_flagged {
                        ip_literal_flagged = true;
                        findings.push(Finding {
                            engine: "phishing".to_string(),
                            rule_id: "IpLiteralUrl".to_string(),
                            category: FindingCategory::Phishing,
                            score: 4.0,
                            description: format!(
                                "IP-literal URL detected in message body: http(s)://{ip}/..."
                            ),
                            attachment_name: None,
                        });
                    }
                }
                Some(Host::Ipv6(ip)) => {
                    if !ip_literal_flagged {
                        ip_literal_flagged = true;
                        findings.push(Finding {
                            engine: "phishing".to_string(),
                            rule_id: "IpLiteralUrl".to_string(),
                            category: FindingCategory::Phishing,
                            score: 4.0,
                            description: format!(
                                "IPv6-literal URL detected in message body: [{ip}]"
                            ),
                            attachment_name: None,
                        });
                    }
                }
                Some(Host::Domain(dom)) => {
                    let dom_lower = dom.trim_end_matches('.').to_ascii_lowercase();
                    domains_set.insert(dom_lower.clone());

                    if !shortener_flagged
                        && URL_SHORTENERS
                            .iter()
                            .any(|s| dom_lower == *s || dom_lower.ends_with(&format!(".{s}")))
                    {
                        shortener_flagged = true;
                        findings.push(Finding {
                            engine: "phishing".to_string(),
                            rule_id: "UrlShortener".to_string(),
                            category: FindingCategory::Phishing,
                            score: 2.0,
                            description: format!("URL shortener domain detected: '{dom_lower}'"),
                            attachment_name: None,
                        });
                    }

                    if !url_homograph_flagged
                        && (dom_lower.split('.').any(|l| l.starts_with("xn--"))
                            || is_mixed_script_or_confusable(&dom_lower))
                    {
                        url_homograph_flagged = true;
                        findings.push(Finding {
                            engine: "phishing".to_string(),
                            rule_id: "HomographUrlDomain".to_string(),
                            category: FindingCategory::Phishing,
                            score: 4.0,
                            description: format!(
                                "Suspicious punycode or mixed-script URL domain: '{dom_lower}'"
                            ),
                            attachment_name: None,
                        });
                    }
                }
                None => {}
            }
        }
    }

    // 4. data:/blob: HTML smuggling forms & attributes
    if !email.html_body.is_empty() {
        let has_smuggling_form = re_form_smuggling().is_match(&email.html_body);
        let has_data_blob = re_data_blob_attr().is_match(&email.html_body);
        let lower_html = email.html_body.to_ascii_lowercase();
        let has_blob_js = lower_html.contains("createobjecturl")
            && (lower_html.contains("blob(") || lower_html.contains("atob("));

        if has_smuggling_form || has_blob_js {
            findings.push(Finding {
                engine: "phishing".to_string(),
                rule_id: "HtmlSmugglingForm".to_string(),
                category: FindingCategory::Phishing,
                score: 7.5,
                description: "HTML smuggling indicator (data:/blob: form action or client-side Blob assembly)".to_string(),
                attachment_name: None,
            });
        } else if has_data_blob {
            findings.push(Finding {
                engine: "phishing".to_string(),
                rule_id: "DataOrBlobUri".to_string(),
                category: FindingCategory::Phishing,
                score: 5.5,
                description: "Suspicious data: or blob: URI in HTML attribute".to_string(),
                attachment_name: None,
            });
        }
    }

    // 5. Credential-harvesting + urgency language
    let stripped_html = re_html_tags().replace_all(&email.html_body, " ");
    let combined_text =
        format!("{}\n{}\n{}", email.subject, email.text_body, stripped_html).to_ascii_lowercase();

    let cred_hits: Vec<&str> = CREDENTIAL_TERMS
        .iter()
        .copied()
        .filter(|t| combined_text.contains(t))
        .collect();
    let urgency_hits: Vec<&str> = URGENCY_TERMS
        .iter()
        .copied()
        .filter(|t| combined_text.contains(t))
        .collect();

    if !cred_hits.is_empty() && !urgency_hits.is_empty() {
        findings.push(Finding {
            engine: "phishing".to_string(),
            rule_id: "CredentialUrgencyPhishing".to_string(),
            category: FindingCategory::Phishing,
            score: 4.5,
            description: format!(
                "Credential-harvesting ({}) combined with urgency language ({})",
                cred_hits[0], urgency_hits[0]
            ),
            attachment_name: None,
        });
    } else if cred_hits.len() >= 2 {
        findings.push(Finding {
            engine: "phishing".to_string(),
            rule_id: "CredentialHarvestingLanguage".to_string(),
            category: FindingCategory::Phishing,
            score: 2.5,
            description: format!(
                "Multiple credential-harvesting phrases detected: {}",
                cred_hits[..2].join(", ")
            ),
            attachment_name: None,
        });
    }

    PhishingAnalysis {
        findings,
        extracted_urls: urls_set.into_iter().collect(),
        extracted_domains: domains_set.into_iter().collect(),
    }
}

fn clean_trailing_punct(s: &str) -> &str {
    s.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']'])
}

fn url_domain(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url).ok()?;
    match parsed.host()? {
        Host::Domain(d) => Some(d.trim_end_matches('.').to_ascii_lowercase()),
        Host::Ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

fn extract_anchor_domain(anchor_text: &str) -> Option<String> {
    let trimmed = anchor_text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.to_ascii_lowercase().starts_with("http://")
        || trimmed.to_ascii_lowercase().starts_with("https://")
    {
        return url_domain(trimmed);
    }
    if let Some(cap) = re_domain_in_text().captures(trimmed) {
        let candidate = cap.get(1)?.as_str().to_ascii_lowercase();
        let tld = candidate.rsplit('.').next()?;
        if tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()) {
            return Some(candidate);
        }
    }
    None
}
