use crate::codec::{
    parse_server_response, FetchAttr, RawImapLine, ServerResponse, UntaggedResponse,
};
use crate::error::Result;
use crate::gate::extract_message_id;
use crate::scanner::MessageScanner;
use crate::upstream::UpstreamClient;
use macmailgate_core::{AccountConfig, Database};
use sha2::{Digest, Sha256};
use tracing::{debug, warn};

/// Intercepts client `MOVE` / `UID MOVE` / `COPY` / `UID COPY` commands to perform
/// Bayesian feedback training and false-positive release allowlisting BEFORE the
/// untouched original message is moved upstream.
#[allow(clippy::too_many_arguments)]
pub async fn handle_move_or_copy(
    account: &AccountConfig,
    selected_folder: &str,
    is_uid: bool,
    seq_or_uid_set: &str,
    dest_folder: &str,
    upstream: &mut UpstreamClient,
    db: &Database,
    scanner: &dyn MessageScanner,
) -> Result<()> {
    let from_monitored = selected_folder.eq_ignore_ascii_case("INBOX")
        || account.should_scan_folder(selected_folder);
    let from_quarantine_or_junk = selected_folder.eq_ignore_ascii_case(&account.junk_folder)
        || selected_folder.eq_ignore_ascii_case(&account.quarantine_folder);

    let is_to_junk = from_monitored && dest_folder.eq_ignore_ascii_case(&account.junk_folder);
    let is_release_to_inbox = from_quarantine_or_junk && dest_folder.eq_ignore_ascii_case("INBOX");

    if !is_to_junk && !is_release_to_inbox {
        return Ok(());
    }

    let uids = resolve_target_uids(upstream, is_uid, seq_or_uid_set).await?;
    for uid in uids {
        let Some(raw) = upstream.uid_fetch_raw(uid).await? else {
            continue;
        };

        if is_to_junk {
            if let Err(err) = scanner.train(&raw, true).await {
                warn!(account_id = %account.id, uid, error = %err, "spam training failed on move to Junk");
            } else {
                debug!(account_id = %account.id, uid, "trained Bayesian spam from INBOX -> Junk move");
            }
        } else if is_release_to_inbox {
            let sha256 = hex::encode(Sha256::digest(&raw));
            let msg_id = extract_message_id(&raw);
            db.mark_message_released(&account.id, msg_id.as_deref(), &sha256)?;
            if let Err(err) = scanner.train(&raw, false).await {
                warn!(account_id = %account.id, uid, error = %err, "ham training failed on release to INBOX");
            } else {
                debug!(
                    account_id = %account.id,
                    uid,
                    "marked released and trained Bayesian ham from {} -> INBOX",
                    selected_folder
                );
            }
        }
    }

    Ok(())
}

async fn resolve_target_uids(
    upstream: &mut UpstreamClient,
    is_uid: bool,
    seq_or_uid_set: &str,
) -> Result<Vec<u32>> {
    let cmd = if is_uid {
        format!("FB1 UID FETCH {seq_or_uid_set} (UID)")
    } else {
        format!("FB1 FETCH {seq_or_uid_set} (UID)")
    };
    let raw = RawImapLine::from_text(cmd.as_bytes());
    let (untagged, _) = upstream.forward_command("FB1", &raw).await?;
    let mut uids = Vec::new();
    for line in untagged {
        if let ServerResponse::Untagged(UntaggedResponse::Fetch { items, .. }) =
            parse_server_response(&line)?
        {
            for item in items {
                if let FetchAttr::Uid(u) = item {
                    uids.push(u);
                }
            }
        }
    }
    uids.sort_unstable();
    uids.dedup();
    Ok(uids)
}
