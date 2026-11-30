//! Discord HTTP interactions (slash commands). Discord signs each request
//! with the application's Ed25519 key: the signature covers the timestamp
//! header followed by the raw body. Discord tests the endpoint with a
//! signed PING when the URL is saved, and also sends requests with a bad
//! signature, which must get 401.

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};

/// The largest clock difference that Mercury accepts, in seconds. A
/// replayed request older than this is refused.
pub const MAX_SKEW_SECS: i64 = 300;

/// Interaction types (https://discord.com/developers/docs/interactions/receiving-and-responding).
pub const PING: u64 = 1;
pub const APPLICATION_COMMAND: u64 = 2;

/// Reply types.
const PONG: u64 = 1;
const CHANNEL_MESSAGE: u64 = 4;
/// Message flag: only the person who used the command sees the reply.
const EPHEMERAL: u64 = 1 << 6;

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    NoKey,
    BadKey,
    BadSignature,
    Stale,
}

/// Check the `X-Signature-Ed25519` and `X-Signature-Timestamp` headers of
/// a request against the application public key (hex).
pub fn verify(
    public_key_hex: &str,
    signature_hex: Option<&str>,
    timestamp: Option<&str>,
    body: &[u8],
    now_unix: i64,
) -> Result<(), VerifyError> {
    let key = public_key_hex.trim();
    if key.is_empty() {
        return Err(VerifyError::NoKey);
    }
    let key: [u8; 32] = hex::decode(key)
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or(VerifyError::BadKey)?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| VerifyError::BadKey)?;
    let (Some(sig), Some(ts)) = (signature_hex, timestamp) else {
        return Err(VerifyError::BadSignature);
    };
    let sig: [u8; 64] = hex::decode(sig.trim())
        .ok()
        .and_then(|s| s.try_into().ok())
        .ok_or(VerifyError::BadSignature)?;
    let mut msg = Vec::with_capacity(ts.len() + body.len());
    msg.extend_from_slice(ts.as_bytes());
    msg.extend_from_slice(body);
    key.verify_strict(&msg, &Signature::from_bytes(&sig))
        .map_err(|_| VerifyError::BadSignature)?;
    // Checked after the signature, so that an unsigned request learns
    // nothing about the clock.
    let ts: i64 = ts.trim().parse().map_err(|_| VerifyError::BadSignature)?;
    if (now_unix - ts).abs() > MAX_SKEW_SECS {
        return Err(VerifyError::Stale);
    }
    Ok(())
}

/// The global commands of Mercury, for
/// `PUT /applications/{id}/commands` (a bulk overwrite).
pub fn commands() -> Value {
    json!([{
        "name": "catalyst",
        "description": "Catalyst Community information from Mercury",
        "type": 1,
        "options": [{
            "type": 1,
            "name": "channels",
            "description": "List the channels that Mercury uses and what it sends there"
        }]
    }])
}

pub fn pong() -> Value {
    json!({ "type": PONG })
}

/// A reply that only the person who used the command sees. Mentions are
/// off: a channel mention renders, but nobody gets a ping.
pub fn ephemeral(content: &str) -> Value {
    json!({
        "type": CHANNEL_MESSAGE,
        "data": {
            "content": crate::cut(content, 2000),
            "flags": EPHEMERAL,
            "allowed_mentions": { "parse": [] }
        }
    })
}

/// The command path of an application command, for example
/// `["catalyst", "channels"]`.
pub fn command_path(interaction: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut node = interaction.get("data");
    while let Some(n) = node {
        match n.get("name").and_then(Value::as_str) {
            Some(name) => out.push(name.to_string()),
            None => break,
        }
        // Follow a subcommand or a subcommand group (option type 1 or 2).
        node = n
            .get("options")
            .and_then(Value::as_array)
            .and_then(|o| o.first())
            .filter(|o| matches!(o.get("type").and_then(Value::as_u64), Some(1 | 2)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn signed(body: &[u8], ts: &str) -> String {
        let mut m = ts.as_bytes().to_vec();
        m.extend_from_slice(body);
        hex::encode(key().sign(&m).to_bytes())
    }

    #[test]
    fn verifies_discord_signatures() {
        let pk = hex::encode(key().verifying_key().to_bytes());
        let body = br#"{"type":1}"#;
        let sig = signed(body, "1000");
        assert_eq!(verify(&pk, Some(&sig), Some("1000"), body, 1010), Ok(()));
        // Changed body, changed timestamp, no headers, no key.
        assert_eq!(
            verify(&pk, Some(&sig), Some("1000"), br#"{"type":2}"#, 1010),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            verify(&pk, Some(&sig), Some("1001"), body, 1010),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            verify(&pk, None, None, body, 1010),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            verify("", Some(&sig), Some("1000"), body, 1010),
            Err(VerifyError::NoKey)
        );
        // An old, correctly signed request.
        assert_eq!(
            verify(
                &pk,
                Some(&sig),
                Some("1000"),
                body,
                1000 + MAX_SKEW_SECS + 1
            ),
            Err(VerifyError::Stale)
        );
    }

    #[test]
    fn command_path_follows_subcommands() {
        let i = json!({"type": 2, "data": {"name": "catalyst", "options": [{"type": 1, "name": "channels"}]}});
        assert_eq!(command_path(&i), ["catalyst", "channels"]);
        let i = json!({"type": 2, "data": {"name": "catalyst"}});
        assert_eq!(command_path(&i), ["catalyst"]);
    }
}
