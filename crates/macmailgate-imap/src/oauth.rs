use crate::error::{ImapError, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::{DateTime, Duration, Utc};
use macmailgate_core::{keys, AccountConfig, AuthKind, SecretStore};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration as StdDuration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use url::{form_urlencoded, Url};

pub const GMAIL_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const GMAIL_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GMAIL_IMAP_SCOPE: &str = "https://mail.google.com/";

pub const M365_AUTH_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize";
pub const M365_TOKEN_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
pub const M365_IMAP_SCOPE: &str = "https://outlook.office.com/IMAP.AccessAsUser.All offline_access";

const BUNDLED_GMAIL_CLIENT_ID: Option<&str> = option_env!("MACMAILGATE_GMAIL_CLIENT_ID");
const BUNDLED_M365_CLIENT_ID: Option<&str> = option_env!("MACMAILGATE_M365_CLIENT_ID");

/// Provider-specific OAuth2 endpoints and scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthProviderEndpoints {
    pub auth_url: &'static str,
    pub token_url: &'static str,
    pub scope: &'static str,
    pub is_gmail: bool,
}

impl OAuthProviderEndpoints {
    pub fn for_auth_kind(auth_kind: AuthKind) -> Result<Self> {
        match auth_kind {
            AuthKind::OAuth2Gmail => Ok(Self {
                auth_url: GMAIL_AUTH_URL,
                token_url: GMAIL_TOKEN_URL,
                scope: GMAIL_IMAP_SCOPE,
                is_gmail: true,
            }),
            AuthKind::OAuth2Microsoft365 => Ok(Self {
                auth_url: M365_AUTH_URL,
                token_url: M365_TOKEN_URL,
                scope: M365_IMAP_SCOPE,
                is_gmail: false,
            }),
            AuthKind::Password => Err(ImapError::OAuth(
                "account auth_kind is password, not OAuth2".into(),
            )),
        }
    }
}

/// PKCE verifier + S256 challenge pair (RFC 7636).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
}

/// Generates a cryptographically random PKCE verifier and `S256` challenge.
pub fn generate_pkce_pair() -> PkcePair {
    let mut entropy = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut entropy);
    let verifier = URL_SAFE_NO_PAD.encode(entropy);
    let challenge = compute_s256_challenge(&verifier);
    PkcePair {
        verifier,
        challenge,
    }
}

/// Computes the `S256` PKCE code challenge for `verifier`.
pub fn compute_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Resolves the OAuth2 Client ID from per-account override, runtime env, or compile-time env.
pub fn resolve_client_id(auth_kind: AuthKind, override_id: Option<&str>) -> Result<String> {
    if let Some(custom) = override_id.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(custom.to_string());
    }
    match auth_kind {
        AuthKind::OAuth2Gmail => {
            if let Ok(val) = std::env::var("MACMAILGATE_GMAIL_CLIENT_ID") {
                if !val.trim().is_empty() {
                    return Ok(val);
                }
            }
            if let Some(bundled) = BUNDLED_GMAIL_CLIENT_ID.filter(|s| !s.trim().is_empty()) {
                return Ok(bundled.to_string());
            }
            Err(ImapError::OAuth(
                "no Gmail OAuth2 client_id configured (set oauth_client_id_override or MACMAILGATE_GMAIL_CLIENT_ID)".into(),
            ))
        }
        AuthKind::OAuth2Microsoft365 => {
            if let Ok(val) = std::env::var("MACMAILGATE_M365_CLIENT_ID") {
                if !val.trim().is_empty() {
                    return Ok(val);
                }
            }
            if let Some(bundled) = BUNDLED_M365_CLIENT_ID.filter(|s| !s.trim().is_empty()) {
                return Ok(bundled.to_string());
            }
            Err(ImapError::OAuth(
                "no Microsoft 365 OAuth2 client_id configured (set oauth_client_id_override or MACMAILGATE_M365_CLIENT_ID)".into(),
            ))
        }
        AuthKind::Password => Err(ImapError::OAuth(
            "password accounts do not use an OAuth2 client_id".into(),
        )),
    }
}

/// Stored OAuth2 token payload persisted in [`SecretStore`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredOAuthToken {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
}

/// Pending loopback OAuth2 authorization session.
pub struct LoopbackAuthSession {
    pub auth_url: String,
    pub redirect_uri: String,
    pub state: String,
    pub pkce: PkcePair,
    listener: TcpListener,
}

impl LoopbackAuthSession {
    /// Binds an ephemeral `127.0.0.1` loopback listener and constructs the provider authorize URL.
    pub async fn bind(
        auth_kind: AuthKind,
        client_id: &str,
        login_hint: Option<&str>,
    ) -> Result<Self> {
        let endpoints = OAuthProviderEndpoints::for_auth_kind(auth_kind)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");

        let pkce = generate_pkce_pair();
        let mut state_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut state_bytes);
        let state = URL_SAFE_NO_PAD.encode(state_bytes);

        let mut url = Url::parse(endpoints.auth_url)
            .map_err(|e| ImapError::OAuth(format!("invalid auth URL: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("client_id", client_id)
                .append_pair("redirect_uri", &redirect_uri)
                .append_pair("response_type", "code")
                .append_pair("scope", endpoints.scope)
                .append_pair("state", &state)
                .append_pair("code_challenge", &pkce.challenge)
                .append_pair("code_challenge_method", "S256");
            if endpoints.is_gmail {
                pairs
                    .append_pair("access_type", "offline")
                    .append_pair("prompt", "consent");
            }
            if let Some(hint) = login_hint.filter(|s| !s.is_empty()) {
                pairs.append_pair("login_hint", hint);
            }
        }

        Ok(Self {
            auth_url: url.to_string(),
            redirect_uri,
            state,
            pkce,
            listener,
        })
    }

    /// Waits for a single HTTP callback on `/callback` up to `timeout` and returns the authorization code.
    pub async fn wait_for_callback(self, timeout: StdDuration) -> Result<String> {
        tokio::time::timeout(timeout, async move {
            loop {
                let (stream, _) = self.listener.accept().await?;
                if let Some(code) = Self::handle_http_stream(stream, &self.state).await? {
                    return Ok(code);
                }
            }
        })
        .await
        .map_err(|_| ImapError::OAuth("timed out waiting for OAuth2 browser callback".into()))?
    }

    async fn handle_http_stream<S>(stream: S, expected_state: &str) -> Result<Option<String>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (reader_half, mut writer_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(reader_half);
        let mut request_line = String::new();
        reader.read_line(&mut request_line).await?;

        // Drain remaining HTTP request headers.
        let mut header_line = String::new();
        loop {
            header_line.clear();
            let n = reader.read_line(&mut header_line).await?;
            if n == 0 || header_line.trim().is_empty() {
                break;
            }
        }

        let target = request_line.split_whitespace().nth(1).unwrap_or("/");
        if !target.starts_with("/callback") {
            let resp =
                "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
            let _ = writer_half.write_all(resp.as_bytes()).await;
            return Ok(None);
        }

        let parsed = Url::parse(&format!("http://127.0.0.1{target}"))
            .map_err(|e| ImapError::OAuth(format!("invalid callback URI: {e}")))?;

        let mut code: Option<String> = None;
        let mut state: Option<String> = None;
        let mut error: Option<String> = None;
        let mut error_desc: Option<String> = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => state = Some(v.into_owned()),
                "error" => error = Some(v.into_owned()),
                "error_description" => error_desc = Some(v.into_owned()),
                _ => {}
            }
        }

        if let Some(err) = error {
            let body = format!(
                "<html><body><h2>Authorization failed</h2><p>{}: {}</p></body></html>",
                err,
                error_desc.as_deref().unwrap_or("")
            );
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = writer_half.write_all(resp.as_bytes()).await;
            return Err(ImapError::OAuth(format!(
                "OAuth2 authorization denied: {err} ({})",
                error_desc.unwrap_or_default()
            )));
        }

        if state.as_deref() != Some(expected_state) {
            let resp = "HTTP/1.1 400 Bad Request\r\nContent-Length: 14\r\nConnection: close\r\n\r\nState mismatch";
            let _ = writer_half.write_all(resp.as_bytes()).await;
            return Err(ImapError::OAuth("OAuth2 state mismatch".into()));
        }

        let Some(auth_code) = code.filter(|c| !c.is_empty()) else {
            let resp = "HTTP/1.1 400 Bad Request\r\nContent-Length: 12\r\nConnection: close\r\n\r\nMissing code";
            let _ = writer_half.write_all(resp.as_bytes()).await;
            return Err(ImapError::OAuth(
                "OAuth2 callback missing authorization code".into(),
            ));
        };

        let body = "<html><body><h2>macmailgate authorization complete</h2><p>You can close this window and return to macmailgate.</p></body></html>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = writer_half.write_all(resp.as_bytes()).await;
        let _ = writer_half.flush().await;
        Ok(Some(auth_code))
    }
}

/// Runs the interactive browser PKCE OAuth2 flow for an account and persists tokens in [`SecretStore`].
pub async fn run_interactive_pkce_flow(
    account_id: &str,
    auth_kind: AuthKind,
    client_id_override: Option<&str>,
    login_hint: Option<&str>,
    secrets: &dyn SecretStore,
    http: &reqwest::Client,
) -> Result<StoredOAuthToken> {
    let client_id = resolve_client_id(auth_kind, client_id_override)?;
    let session = LoopbackAuthSession::bind(auth_kind, &client_id, login_hint).await?;
    let auth_url = session.auth_url.clone();
    let redirect_uri = session.redirect_uri.clone();
    let verifier = session.pkce.verifier.clone();

    #[cfg(target_os = "macos")]
    {
        let status = tokio::process::Command::new("/usr/bin/open")
            .arg(&auth_url)
            .status()
            .await
            .map_err(|e| ImapError::OAuth(format!("failed to launch browser via open: {e}")))?;
        if !status.success() {
            return Err(ImapError::OAuth(
                "macOS open command failed to launch OAuth2 URL".into(),
            ));
        }
    }

    let code = session
        .wait_for_callback(StdDuration::from_secs(300))
        .await?;

    let token =
        exchange_code_for_tokens(auth_kind, &client_id, &code, &redirect_uri, &verifier, http)
            .await?;
    store_oauth_tokens(account_id, &token, secrets)?;
    Ok(token)
}

/// Exchanges an authorization code + PKCE verifier at the provider token endpoint.
pub async fn exchange_code_for_tokens(
    auth_kind: AuthKind,
    client_id: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
    http: &reqwest::Client,
) -> Result<StoredOAuthToken> {
    let endpoints = OAuthProviderEndpoints::for_auth_kind(auth_kind)?;
    exchange_code_at_url(
        endpoints.token_url,
        client_id,
        code,
        redirect_uri,
        code_verifier,
        http,
    )
    .await
}

/// Exchanges an authorization code against an explicit `token_url` (also used in tests).
pub async fn exchange_code_at_url(
    token_url: &str,
    client_id: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
    http: &reqwest::Client,
) -> Result<StoredOAuthToken> {
    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", client_id)
        .append_pair("code", code)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_verifier", code_verifier)
        .finish();

    let resp = http
        .post(token_url)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(body)
        .send()
        .await
        .map_err(|e| ImapError::OAuth(format!("token exchange request failed: {e}")))?;

    parse_token_response(resp, None).await
}

/// Refreshes an OAuth2 access token using a stored refresh token.
pub async fn refresh_access_token(
    auth_kind: AuthKind,
    client_id: &str,
    refresh_token: &str,
    http: &reqwest::Client,
) -> Result<StoredOAuthToken> {
    let endpoints = OAuthProviderEndpoints::for_auth_kind(auth_kind)?;
    refresh_access_token_at_url(endpoints.token_url, client_id, refresh_token, http).await
}

/// Refreshes an OAuth2 access token against an explicit `token_url`.
pub async fn refresh_access_token_at_url(
    token_url: &str,
    client_id: &str,
    refresh_token: &str,
    http: &reqwest::Client,
) -> Result<StoredOAuthToken> {
    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", client_id)
        .append_pair("refresh_token", refresh_token)
        .finish();

    let resp = http
        .post(token_url)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(body)
        .send()
        .await
        .map_err(|e| ImapError::OAuth(format!("token refresh request failed: {e}")))?;

    parse_token_response(resp, Some(refresh_token.to_string())).await
}

async fn parse_token_response(
    resp: reqwest::Response,
    existing_refresh: Option<String>,
) -> Result<StoredOAuthToken> {
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(ImapError::OAuth(format!(
            "OAuth2 token endpoint returned {status}: {text}"
        )));
    }
    let parsed: TokenEndpointResponse = resp
        .json()
        .await
        .map_err(|e| ImapError::OAuth(format!("invalid OAuth2 token JSON: {e}")))?;
    let expires_at = parsed
        .expires_in
        .map(|secs| Utc::now() + Duration::seconds(secs));
    Ok(StoredOAuthToken {
        access_token: parsed.access_token,
        refresh_token: parsed.refresh_token.or(existing_refresh),
        expires_at,
    })
}

/// Persists OAuth2 access and refresh tokens in [`SecretStore`].
pub fn store_oauth_tokens(
    account_id: &str,
    token: &StoredOAuthToken,
    secrets: &dyn SecretStore,
) -> Result<()> {
    let json = serde_json::to_string(token)
        .map_err(|e| ImapError::OAuth(format!("failed to serialize OAuth2 token: {e}")))?;
    secrets.set_secret(&keys::oauth_access_token(account_id), &json)?;
    if let Some(ref rt) = token.refresh_token {
        secrets.set_secret(&keys::oauth_refresh_token(account_id), rt)?;
    }
    Ok(())
}

/// Loads a stored OAuth2 token from [`SecretStore`], supporting either JSON or legacy raw token strings.
pub fn load_stored_oauth_token(
    account_id: &str,
    secrets: &dyn SecretStore,
) -> Result<Option<StoredOAuthToken>> {
    let access_raw = secrets.get_secret(&keys::oauth_access_token(account_id))?;
    let refresh_raw = secrets.get_secret(&keys::oauth_refresh_token(account_id))?;

    if let Some(raw) = access_raw {
        if let Ok(mut parsed) = serde_json::from_str::<StoredOAuthToken>(&raw) {
            if parsed.refresh_token.is_none() {
                parsed.refresh_token = refresh_raw;
            }
            return Ok(Some(parsed));
        }
        return Ok(Some(StoredOAuthToken {
            access_token: raw,
            refresh_token: refresh_raw,
            expires_at: None,
        }));
    }

    if let Some(rt) = refresh_raw {
        return Ok(Some(StoredOAuthToken {
            access_token: String::new(),
            refresh_token: Some(rt),
            expires_at: Some(Utc::now() - Duration::seconds(1)),
        }));
    }

    Ok(None)
}

/// Returns a valid non-expired OAuth2 access token, refreshing automatically when needed.
pub async fn get_valid_access_token(
    account: &AccountConfig,
    secrets: &dyn SecretStore,
    http: &reqwest::Client,
) -> Result<String> {
    let stored = load_stored_oauth_token(&account.id, secrets)?.ok_or_else(|| {
        ImapError::OAuth(format!("no OAuth2 token stored for account {}", account.id))
    })?;

    let is_fresh = !stored.access_token.is_empty()
        && stored
            .expires_at
            .map(|exp| exp > Utc::now() + Duration::seconds(60))
            .unwrap_or(true);

    if is_fresh {
        return Ok(stored.access_token);
    }

    let refresh_token = stored.refresh_token.ok_or_else(|| {
        ImapError::OAuth(format!(
            "OAuth2 access token expired and no refresh token is stored for {}",
            account.id
        ))
    })?;
    let client_id = resolve_client_id(
        account.auth_kind,
        account.oauth_client_id_override.as_deref(),
    )?;
    let refreshed =
        refresh_access_token(account.auth_kind, &client_id, &refresh_token, http).await?;
    store_oauth_tokens(&account.id, &refreshed, secrets)?;
    Ok(refreshed.access_token)
}

/// Formats the SASL `XOAUTH2` initial client response encoded in base64:
/// `base64("user=<user>\x01auth=Bearer <token>\x01\x01")`.
pub fn format_xoauth2_sasl(user: &str, access_token: &str) -> String {
    let raw = format!("user={user}\x01auth=Bearer {access_token}\x01\x01");
    STANDARD.encode(raw.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use macmailgate_core::MemorySecretStore;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn pkce_s256_challenge_matches_sha256_base64url() {
        let pair = generate_pkce_pair();
        assert!(pair.verifier.len() >= 43);
        assert_eq!(pair.challenge, compute_s256_challenge(&pair.verifier));
        // RFC 7636 Appendix B test vector:
        let rfc_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let rfc_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(compute_s256_challenge(rfc_verifier), rfc_challenge);
    }

    #[test]
    fn xoauth2_format_is_exact() {
        let b64 = format_xoauth2_sasl("user@gmail.com", "ya29.token");
        let decoded = String::from_utf8(STANDARD.decode(b64).unwrap()).unwrap();
        assert_eq!(
            decoded,
            "user=user@gmail.com\x01auth=Bearer ya29.token\x01\x01"
        );
    }

    #[tokio::test]
    async fn loopback_callback_handler_receives_code_and_validates_state() {
        use tokio::io::AsyncReadExt;

        let (server_stream, mut client_stream) = tokio::io::duplex(8192);
        let state = "csrf-state-123";
        let waiter = tokio::spawn(async move {
            LoopbackAuthSession::handle_http_stream(server_stream, state)
                .await
                .unwrap()
        });

        let req = format!(
            "GET /callback?code=auth-code-xyz&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        );
        client_stream.write_all(req.as_bytes()).await.unwrap();

        let code = waiter.await.unwrap();
        assert_eq!(code.as_deref(), Some("auth-code-xyz"));

        let mut resp = Vec::new();
        client_stream.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
    }

    #[tokio::test]
    async fn stored_fresh_token_returns_without_network_refresh() {
        let secrets = MemorySecretStore::new();
        let acc = AccountConfig {
            id: "acc-oauth".into(),
            display_name: "Gmail".into(),
            local_username: "me@gmail.com".into(),
            upstream_host: "imap.gmail.com".into(),
            upstream_port: 993,
            upstream_username: "me@gmail.com".into(),
            auth_kind: AuthKind::OAuth2Gmail,
            oauth_client_id_override: Some("cid".into()),
            monitored_folders: vec!["INBOX".into()],
            junk_folder: "[Gmail]/Spam".into(),
            quarantine_folder: "Quarantine".into(),
            enabled: true,
        };
        let tok = StoredOAuthToken {
            access_token: "fresh-access-123".into(),
            refresh_token: Some("refresh-xyz".into()),
            expires_at: Some(Utc::now() + Duration::minutes(30)),
        };
        store_oauth_tokens(&acc.id, &tok, &secrets).unwrap();
        let http = reqwest::Client::new();
        let valid = get_valid_access_token(&acc, &secrets, &http).await.unwrap();
        assert_eq!(valid, "fresh-access-123");
    }
}
