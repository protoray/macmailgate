use crate::error::{Result, ScannerError};
use crate::mime::{extract_domain, ParsedEmail};
use async_trait::async_trait;
use hickory_resolver::TokioResolver;
use macmailgate_core::{keys, Finding, FindingCategory, SecretStore, ThreatIntelConfig};
use reqwest::header::CONTENT_TYPE;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{OnceCell, RwLock};
use url::{Host, Url};

const OPENPHISH_FEED_URL: &str = "https://openphish.com/feed.txt";
const OPENPHISH_CACHE_TTL: Duration = Duration::from_secs(3600);
const MAX_URLS_TO_QUERY: usize = 10;
const MAX_DOMAINS_TO_QUERY: usize = 10;

/// Positive match returned by a threat intelligence lookup.
#[derive(Debug, Clone, PartialEq)]
pub struct ThreatHit {
    pub provider: String,
    pub indicator: String,
    pub detail: String,
    pub is_malware: bool,
    pub score: f64,
    pub attachment_name: Option<String>,
}

/// Async threat intelligence client abstraction (mockable for tests).
///
/// Privacy invariant: implementations MUST ONLY transmit indicators (domains, IPs, URLs,
/// or SHA-256 hashes) — never raw email bodies or raw attachment bytes.
#[async_trait]
pub trait ThreatIntelClient: Send + Sync {
    async fn check_domain_dnsbl(&self, domain: &str) -> Result<Option<ThreatHit>>;
    async fn check_ip_dnsbl(&self, ip: IpAddr) -> Result<Option<ThreatHit>>;
    async fn check_url_urlhaus(&self, url: &str) -> Result<Option<ThreatHit>>;
    async fn check_url_openphish(&self, url: &str) -> Result<Option<ThreatHit>>;
    async fn check_hash_malwarebazaar(&self, sha256: &str) -> Result<Option<ThreatHit>>;
    async fn check_hash_virustotal(&self, sha256: &str, api_key: &str)
        -> Result<Option<ThreatHit>>;
    async fn check_urls_safe_browsing(
        &self,
        urls: &[String],
        api_key: &str,
    ) -> Result<Vec<ThreatHit>>;
}

/// Production HTTP + DNSBL threat intelligence client.
pub struct HttpThreatIntelClient {
    http: reqwest::Client,
    resolver: OnceCell<TokioResolver>,
    openphish_cache: RwLock<Option<(Instant, HashSet<String>)>>,
}

impl Default for HttpThreatIntelClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpThreatIntelClient {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .user_agent("macmailgate/0.1")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            resolver: OnceCell::new(),
            openphish_cache: RwLock::new(None),
        }
    }

    async fn get_resolver(&self) -> Result<&TokioResolver> {
        self.resolver
            .get_or_try_init(|| async {
                let builder = TokioResolver::builder_tokio().map_err(|e| {
                    ScannerError::ThreatIntel(format!("failed to init DNS resolver: {e}"))
                })?;
                builder.build().map_err(|e| {
                    ScannerError::ThreatIntel(format!("failed to build DNS resolver: {e}"))
                })
            })
            .await
    }

    async fn load_openphish_feed(&self) -> Result<HashSet<String>> {
        {
            let guard = self.openphish_cache.read().await;
            if let Some((fetched_at, ref set)) = *guard {
                if fetched_at.elapsed() < OPENPHISH_CACHE_TTL {
                    return Ok(set.clone());
                }
            }
        }

        let resp = self
            .http
            .get(OPENPHISH_FEED_URL)
            .send()
            .await
            .map_err(|e| ScannerError::ThreatIntel(format!("OpenPhish fetch failed: {e}")))?;
        let text = resp
            .text()
            .await
            .map_err(|e| ScannerError::ThreatIntel(format!("OpenPhish body error: {e}")))?;

        let set: HashSet<String> = text
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();

        let mut guard = self.openphish_cache.write().await;
        *guard = Some((Instant::now(), set.clone()));
        Ok(set)
    }
}

#[async_trait]
impl ThreatIntelClient for HttpThreatIntelClient {
    async fn check_domain_dnsbl(&self, domain: &str) -> Result<Option<ThreatHit>> {
        let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if dom.is_empty() {
            return Ok(None);
        }
        let resolver = self.get_resolver().await?;
        for zone in ["multi.surbl.org", "dbl.spamhaus.org"] {
            let query = format!("{dom}.{zone}.");
            if let Ok(lookup) = resolver.lookup_ip(query).await {
                for ip in lookup.iter() {
                    if let IpAddr::V4(v4) = ip {
                        if is_valid_dnsbl_hit(v4) {
                            return Ok(Some(ThreatHit {
                                provider: zone.to_string(),
                                indicator: dom,
                                detail: format!("Domain listed on {zone} ({v4})"),
                                is_malware: false,
                                score: 5.0,
                                attachment_name: None,
                            }));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    async fn check_ip_dnsbl(&self, ip: IpAddr) -> Result<Option<ThreatHit>> {
        let IpAddr::V4(v4) = ip else {
            return Ok(None);
        };
        let octets = v4.octets();
        let reversed = format!(
            "{}.{}.{}.{}.zen.spamhaus.org.",
            octets[3], octets[2], octets[1], octets[0]
        );
        let resolver = self.get_resolver().await?;
        if let Ok(lookup) = resolver.lookup_ip(reversed).await {
            for res_ip in lookup.iter() {
                if let IpAddr::V4(res_v4) = res_ip {
                    if is_valid_dnsbl_hit(res_v4) {
                        return Ok(Some(ThreatHit {
                            provider: "zen.spamhaus.org".to_string(),
                            indicator: ip.to_string(),
                            detail: format!("IP {ip} listed on zen.spamhaus.org ({res_v4})"),
                            is_malware: false,
                            score: 5.5,
                            attachment_name: None,
                        }));
                    }
                }
            }
        }
        Ok(None)
    }

    async fn check_url_urlhaus(&self, target_url: &str) -> Result<Option<ThreatHit>> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("url", target_url)
            .finish();

        let resp = self
            .http
            .post("https://urlhaus-api.abuse.ch/v1/url/")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| ScannerError::ThreatIntel(format!("URLhaus request failed: {e}")))?;

        let val: Value = resp
            .json()
            .await
            .map_err(|e| ScannerError::ThreatIntel(format!("URLhaus JSON error: {e}")))?;

        if val.get("query_status").and_then(|v| v.as_str()) == Some("ok") {
            let threat = val
                .get("threat")
                .and_then(|v| v.as_str())
                .unwrap_or("malware_download");
            return Ok(Some(ThreatHit {
                provider: "urlhaus".to_string(),
                indicator: target_url.to_string(),
                detail: format!("URLhaus listed URL ({threat})"),
                is_malware: true,
                score: 9.0,
                attachment_name: None,
            }));
        }
        Ok(None)
    }

    async fn check_url_openphish(&self, target_url: &str) -> Result<Option<ThreatHit>> {
        let feed = self.load_openphish_feed().await?;
        if feed.contains(target_url) {
            return Ok(Some(ThreatHit {
                provider: "openphish".to_string(),
                indicator: target_url.to_string(),
                detail: "URL matched OpenPhish active phishing feed".to_string(),
                is_malware: false,
                score: 8.0,
                attachment_name: None,
            }));
        }
        Ok(None)
    }

    async fn check_hash_malwarebazaar(&self, sha256: &str) -> Result<Option<ThreatHit>> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("query", "get_info")
            .append_pair("hash", sha256)
            .finish();

        let resp = self
            .http
            .post("https://mb-api.abuse.ch/api/v1/")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| ScannerError::ThreatIntel(format!("MalwareBazaar request failed: {e}")))?;

        let val: Value = resp
            .json()
            .await
            .map_err(|e| ScannerError::ThreatIntel(format!("MalwareBazaar JSON error: {e}")))?;

        if val.get("query_status").and_then(|v| v.as_str()) == Some("ok") {
            let sig = val
                .get("data")
                .and_then(|d| d.get(0))
                .and_then(|item| item.get("signature"))
                .and_then(|s| s.as_str())
                .unwrap_or("known_malware");
            return Ok(Some(ThreatHit {
                provider: "malwarebazaar".to_string(),
                indicator: sha256.to_string(),
                detail: format!("MalwareBazaar SHA-256 match ({sig})"),
                is_malware: true,
                score: 10.0,
                attachment_name: None,
            }));
        }
        Ok(None)
    }

    async fn check_hash_virustotal(
        &self,
        sha256: &str,
        api_key: &str,
    ) -> Result<Option<ThreatHit>> {
        let endpoint = format!("https://www.virustotal.com/api/v3/files/{sha256}");
        let resp = self
            .http
            .get(endpoint)
            .header("x-apikey", api_key)
            .send()
            .await
            .map_err(|e| ScannerError::ThreatIntel(format!("VirusTotal request failed: {e}")))?;

        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(ScannerError::ThreatIntel(format!(
                "VirusTotal HTTP {}",
                resp.status()
            )));
        }

        let val: Value = resp
            .json()
            .await
            .map_err(|e| ScannerError::ThreatIntel(format!("VirusTotal JSON error: {e}")))?;

        let malicious = val
            .pointer("/data/attributes/last_analysis_stats/malicious")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if malicious > 0 {
            return Ok(Some(ThreatHit {
                provider: "virustotal".to_string(),
                indicator: sha256.to_string(),
                detail: format!("VirusTotal flagged hash ({malicious} engines)"),
                is_malware: true,
                score: 10.0,
                attachment_name: None,
            }));
        }
        Ok(None)
    }

    async fn check_urls_safe_browsing(
        &self,
        urls: &[String],
        api_key: &str,
    ) -> Result<Vec<ThreatHit>> {
        if urls.is_empty() {
            return Ok(Vec::new());
        }
        let endpoint =
            format!("https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}");
        let entries: Vec<Value> = urls.iter().map(|u| json!({ "url": u })).collect();
        let payload = json!({
            "client": { "clientId": "macmailgate", "clientVersion": "0.1.0" },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION"
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": entries
            }
        });

        let resp = self
            .http
            .post(endpoint)
            .json(&payload)
            .send()
            .await
            .map_err(|e| ScannerError::ThreatIntel(format!("Safe Browsing request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(ScannerError::ThreatIntel(format!(
                "Safe Browsing HTTP {}",
                resp.status()
            )));
        }

        let val: Value = resp
            .json()
            .await
            .map_err(|e| ScannerError::ThreatIntel(format!("Safe Browsing JSON error: {e}")))?;

        let mut hits = Vec::new();
        if let Some(matches) = val.get("matches").and_then(|m| m.as_array()) {
            for m in matches {
                let threat_type = m
                    .get("threatType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("SOCIAL_ENGINEERING");
                let matched_url = m
                    .pointer("/threat/url")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let is_malware = threat_type == "MALWARE";
                hits.push(ThreatHit {
                    provider: "safe_browsing".to_string(),
                    indicator: matched_url,
                    detail: format!("Google Safe Browsing flagged URL ({threat_type})"),
                    is_malware,
                    score: if is_malware { 9.5 } else { 8.0 },
                    attachment_name: None,
                });
            }
        }
        Ok(hits)
    }
}

fn is_valid_dnsbl_hit(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 127.0.0.x or 127.0.1.x excluding Spamhaus error codes (127.0.1.255, 127.255.255.*)
    octets[0] == 127 && octets[1] == 0 && (octets[2] == 0 || (octets[2] == 1 && octets[3] < 250))
}

/// Runs configured opt-in threat intelligence checks, returning `(findings, error_reasons)`.
/// Returns immediately with empty results when `config.enabled == false`.
pub async fn evaluate_threat_intel(
    client: &Arc<dyn ThreatIntelClient>,
    config: &ThreatIntelConfig,
    secrets: Option<&Arc<dyn SecretStore>>,
    email: &ParsedEmail,
    extracted_urls: &[String],
    extracted_domains: &[String],
) -> (Vec<Finding>, Vec<String>) {
    if !config.enabled {
        return (Vec::new(), Vec::new());
    }

    let mut findings = Vec::new();
    let mut errors = Vec::new();

    // Build deduplicated domain list including sender domain
    let mut domains: Vec<String> = Vec::new();
    if let Some(sender_dom) = extract_domain(&email.from_addr) {
        domains.push(sender_dom);
    }
    for d in extracted_domains {
        if !domains.contains(d) {
            domains.push(d.clone());
        }
    }
    domains.truncate(MAX_DOMAINS_TO_QUERY);

    let urls: Vec<String> = extracted_urls
        .iter()
        .take(MAX_URLS_TO_QUERY)
        .cloned()
        .collect();

    // 1. DNSBL / SURBL checks
    if config.dnsbl_enabled {
        for dom in &domains {
            match client.check_domain_dnsbl(dom).await {
                Ok(Some(hit)) => findings.push(hit_to_finding(hit, None)),
                Ok(None) => {}
                Err(e) => errors.push(format!("dnsbl({dom}): {e}")),
            }
        }
        for u in &urls {
            if let Ok(parsed) = Url::parse(u) {
                let ip_opt = match parsed.host() {
                    Some(Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
                    Some(Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
                    _ => None,
                };
                if let Some(ip) = ip_opt {
                    match client.check_ip_dnsbl(ip).await {
                        Ok(Some(hit)) => findings.push(hit_to_finding(hit, None)),
                        Ok(None) => {}
                        Err(e) => errors.push(format!("dnsbl({ip}): {e}")),
                    }
                }
            }
        }
    }

    // 2. URLhaus URL checks
    if config.urlhaus_enabled {
        for u in &urls {
            match client.check_url_urlhaus(u).await {
                Ok(Some(hit)) => findings.push(hit_to_finding(hit, None)),
                Ok(None) => {}
                Err(e) => errors.push(format!("urlhaus: {e}")),
            }
        }
    }

    // 3. OpenPhish URL checks
    if config.openphish_enabled {
        for u in &urls {
            match client.check_url_openphish(u).await {
                Ok(Some(hit)) => findings.push(hit_to_finding(hit, None)),
                Ok(None) => {}
                Err(e) => errors.push(format!("openphish: {e}")),
            }
        }
    }

    // 4. MalwareBazaar attachment SHA-256 checks
    if config.malwarebazaar_enabled {
        for att in &email.attachments {
            match client.check_hash_malwarebazaar(&att.sha256).await {
                Ok(Some(hit)) => findings.push(hit_to_finding(hit, Some(att.filename.clone()))),
                Ok(None) => {}
                Err(e) => errors.push(format!("malwarebazaar: {e}")),
            }
        }
    }

    // 5. VirusTotal BYO API key SHA-256 lookup
    if config.virustotal_enabled {
        if let Some(store) = secrets {
            match store.get_secret(keys::virustotal_api_key()) {
                Ok(Some(api_key)) if !api_key.trim().is_empty() => {
                    for att in &email.attachments {
                        match client
                            .check_hash_virustotal(&att.sha256, api_key.trim())
                            .await
                        {
                            Ok(Some(hit)) => {
                                findings.push(hit_to_finding(hit, Some(att.filename.clone())))
                            }
                            Ok(None) => {}
                            Err(e) => errors.push(format!("virustotal: {e}")),
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => errors.push(format!("virustotal keychain error: {e}")),
            }
        }
    }

    // 6. Google Safe Browsing BYO API key URL lookup
    if config.safe_browsing_enabled && !urls.is_empty() {
        if let Some(store) = secrets {
            match store.get_secret(keys::safe_browsing_api_key()) {
                Ok(Some(api_key)) if !api_key.trim().is_empty() => {
                    match client.check_urls_safe_browsing(&urls, api_key.trim()).await {
                        Ok(hits) => {
                            for hit in hits {
                                findings.push(hit_to_finding(hit, None));
                            }
                        }
                        Err(e) => errors.push(format!("safe_browsing: {e}")),
                    }
                }
                Ok(_) => {}
                Err(e) => errors.push(format!("safe_browsing keychain error: {e}")),
            }
        }
    }

    (findings, errors)
}

fn hit_to_finding(hit: ThreatHit, attachment_name: Option<String>) -> Finding {
    Finding {
        engine: "threat_intel".to_string(),
        rule_id: format!("ThreatIntel:{}", hit.provider),
        category: FindingCategory::ThreatIntel,
        score: hit.score,
        description: hit.detail,
        attachment_name: hit.attachment_name.or(attachment_name),
    }
}
