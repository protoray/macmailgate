pub mod codec;
pub mod error;
pub mod feedback;
pub mod gate;
pub mod idle_watcher;
pub mod oauth;
pub mod proxy;
pub mod quarantine_view;
pub mod scanner;
pub mod upstream;

pub use error::{ImapError, Result};
pub use gate::{MailGate, RescanOutcome, RetroScanOutcome, ScanFolderOutcome};
pub use idle_watcher::{run_account_idle_watcher, TransportResolver};
pub use oauth::{
    format_xoauth2_sasl, generate_pkce_pair, get_valid_access_token, load_stored_oauth_token,
    refresh_access_token, resolve_client_id, run_interactive_pkce_flow, store_oauth_tokens,
    LoopbackAuthSession, OAuthProviderEndpoints, PkcePair, StoredOAuthToken,
};
pub use proxy::{ListenerMode, ProxyServer};
pub use quarantine_view::QuarantineViewCache;
pub use scanner::{DefangedPart, DefangedView, MessageScanner};
pub use upstream::{
    build_default_client_tls_config, AsyncReadWrite, CustomStreamFactory, IdleOutcome, ListEntry,
    MailboxState, MoveResult, StatusResult, UpstreamClient, UpstreamTransport,
};
