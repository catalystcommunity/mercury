//! VCSStar as an event source: webhook signature verification and the
//! conversion of a delivery into a Mercury [`Event`].
//!
//! A VCSStar HTTPS hook endpoint (content type JSON) sends outbox events:
//! `{lane, seq, kind, at, actor, repo, org, subject, payload}`. The actor is
//! a LinkKeys identity (`user_id`, `domain`). A pull request event carries
//! the number, refs, and the comment or review ID, but not the title or the
//! text. The message therefore names the pull request by its number and
//! links to it when the VCSStar web origin is known.
//!
//! Pull request kinds get the same names as the GitHub source, so one
//! pattern (for example `pull_request.*`) reads the same for both:
//!
//! | VCSStar | Mercury |
//! |---|---|
//! | `pr_opened` | `pull_request.opened` |
//! | `pr_closed` | `pull_request.closed` |
//! | `pr_merged` | `pull_request.merged` |
//! | `pr_reopened` | `pull_request.reopened` |
//! | `pr_updated` | `pull_request.edited` |
//! | `pr_head_moved` | `pull_request.synchronize` |
//! | `pr_retargeted` | `pull_request.retargeted` |
//! | `pr_review` | `pull_request_review.submitted` |
//! | `pr_comment` | `pull_request_comment.created` |
//! | `pr_comment_edited` | `pull_request_comment.edited` |
//! | `pr_comment_deleted` | `pull_request_comment.deleted` |
//! | `release_created` | `release.created` |
//! | `release_updated` | `release.updated` |
//!
//! Other kinds keep the VCSStar name (for example `push`, `status_set`).

use hmac::{Hmac, Mac};
use mercury_core::{Author, Event, ExternalAccount, Message};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;

pub const SOURCE: &str = "vcsstar";
/// The provider of the actor account: VCSStar actors are LinkKeys
/// identities, `user_id@domain`.
pub const ACTOR_PROVIDER: &str = "linkkeys";

const GREEN: u32 = 0x2da44e;
const RED: u32 = 0xcf222e;
const PURPLE: u32 = 0x8250df;
const BLUE: u32 = 0x0969da;
const GOLD: u32 = 0xbf8700;
const GRAY: u32 = 0x6e7781;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WebhookError {
    #[error("no webhook secret is configured")]
    NoSecret,
    #[error("missing or malformed X-Vcsstar-Signature-256")]
    BadSignatureHeader,
    #[error("signature does not match")]
    SignatureMismatch,
    #[error("payload is not a VCSStar JSON event: {0}")]
    BadPayload(String),
}

/// Check `X-Vcsstar-Signature-256` (`sha256=<hex>`, or `hmac-sha256=<hex>`)
/// over the raw body. An empty secret always fails.
pub fn verify_signature(
    secret: &[u8],
    header: Option<&str>,
    body: &[u8],
) -> Result<(), WebhookError> {
    if secret.is_empty() {
        return Err(WebhookError::NoSecret);
    }
    let hex_sig = header
        .and_then(|h| {
            h.strip_prefix("sha256=")
                .or_else(|| h.strip_prefix("hmac-sha256="))
        })
        .ok_or(WebhookError::BadSignatureHeader)?;
    let given = hex::decode(hex_sig.trim()).map_err(|_| WebhookError::BadSignatureHeader)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| WebhookError::NoSecret)?;
    mac.update(body);
    let want = mac.finalize().into_bytes();
    if want.as_slice().ct_eq(&given).into() {
        Ok(())
    } else {
        Err(WebhookError::SignatureMismatch)
    }
}

/// The domain of the shadow identities that VCSStar gives to GitHub
/// accounts with no link.
pub const GITHUB_SHADOW_DOMAIN: &str = "github.com";

/// True when the event comes from an import of a GitHub change by a GitHub
/// account with no VCSStar link (the actor is a shadow identity).
pub fn mirrored_from_github(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| {
            v.pointer("/actor/domain")
                .and_then(Value::as_str)
                .map(|d| d.eq_ignore_ascii_case(GITHUB_SHADOW_DOMAIN))
        })
        .unwrap_or(false)
}

/// The de-duplication key of an event: `<lane>:<seq>`. It is the same for
/// a retry and for a delivery of one event to two endpoints.
pub fn delivery_key(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let lane = v.get("lane")?.as_str()?;
    let seq = v.get("seq")?.as_u64()?;
    Some(format!("{lane}:{seq}"))
}

/// The Mercury kind of a VCSStar kind.
pub fn kind(vcsstar_kind: &str) -> String {
    let k = match vcsstar_kind {
        "pr_opened" => "pull_request.opened",
        "pr_closed" => "pull_request.closed",
        "pr_merged" => "pull_request.merged",
        "pr_reopened" => "pull_request.reopened",
        "pr_updated" => "pull_request.edited",
        "pr_head_moved" => "pull_request.synchronize",
        "pr_retargeted" => "pull_request.retargeted",
        "pr_review" => "pull_request_review.submitted",
        "pr_comment" => "pull_request_comment.created",
        "pr_comment_edited" => "pull_request_comment.edited",
        "pr_comment_deleted" => "pull_request_comment.deleted",
        "release_created" => "release.created",
        "release_updated" => "release.updated",
        other => other,
    };
    k.to_string()
}

fn s<'a>(v: &'a Value, ptr: &str) -> Option<&'a str> {
    v.pointer(ptr)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Convert one verified delivery. `web_base` is the VCSStar web origin (for
/// example `https://vcs.example.org`); with it, the message links to the
/// pull request or the repository.
pub fn normalize(
    delivery_id: Option<&str>,
    body: &[u8],
    web_base: Option<&str>,
) -> Result<Event, WebhookError> {
    let v: Value =
        serde_json::from_slice(body).map_err(|e| WebhookError::BadPayload(e.to_string()))?;
    let raw_kind = s(&v, "/kind")
        .ok_or_else(|| WebhookError::BadPayload("no kind".into()))?
        .to_string();
    let kind = kind(&raw_kind);
    let repo = match (s(&v, "/repo/org"), s(&v, "/repo/name")) {
        (Some(o), Some(n)) => Some(format!("{o}/{n}")),
        _ => None,
    };
    let scope = repo.clone().or_else(|| s(&v, "/org").map(str::to_string));
    let actor = match (s(&v, "/actor/user_id"), s(&v, "/actor/domain")) {
        (Some(id), Some(domain)) => Some(ExternalAccount {
            provider: ACTOR_PROVIDER.into(),
            external_id: format!("{id}@{domain}"),
        }),
        _ => None,
    };
    Ok(Event {
        id: Event::new_id(),
        source: SOURCE.into(),
        participants: Vec::new(),
        message: message(&kind, &v, repo.as_deref(), web_base),
        kind,
        scope,
        actor,
        received_at: time::OffsetDateTime::now_utc(),
        source_delivery_id: delivery_id.map(str::to_string),
    })
}

fn message(kind: &str, v: &Value, repo: Option<&str>, web_base: Option<&str>) -> Message {
    let base = web_base.map(|b| b.trim_end_matches('/'));
    let who = s(v, "/actor/handle")
        .or_else(|| s(v, "/actor/display_name"))
        .unwrap_or("someone")
        .to_string();
    let target = repo
        .map(str::to_string)
        .or_else(|| s(v, "/org").map(str::to_string))
        .unwrap_or_else(|| "VCSStar".into());
    let repo_url = match (base, repo) {
        (Some(b), Some(r)) => Some(format!("{b}/{r}")),
        _ => None,
    };
    let mut m = Message {
        author: Some(Author {
            name: who.clone(),
            url: None,
            icon_url: None,
        }),
        footer: Some(match repo {
            Some(r) => format!("{r} · VCSStar"),
            None => "VCSStar".into(),
        }),
        url: repo_url.clone(),
        ..Default::default()
    };
    let (family, action) = kind.split_once('.').unwrap_or((kind, ""));
    match family {
        "pull_request" | "pull_request_review" | "pull_request_comment" => {
            let num = v
                .pointer("/payload/number")
                .and_then(Value::as_u64)
                .or_else(|| s(v, "/subject").and_then(|n| n.parse().ok()))
                .unwrap_or(0);
            m.title = format!("{target}#{num}");
            m.url = repo_url.map(|u| format!("{u}/pulls/{num}"));
            let (verb, color) = match (family, action) {
                ("pull_request_review", _) => ("reviewed the pull request", BLUE),
                ("pull_request_comment", "edited") => {
                    ("edited a comment on the pull request", BLUE)
                }
                ("pull_request_comment", "deleted") => {
                    ("deleted a comment on the pull request", GRAY)
                }
                ("pull_request_comment", _) => ("commented on the pull request", BLUE),
                (_, "opened") => ("opened a pull request", GREEN),
                (_, "merged") => ("merged the pull request", PURPLE),
                (_, "closed") => ("closed the pull request without a merge", RED),
                (_, "reopened") => ("reopened the pull request", GREEN),
                (_, "synchronize") => ("pushed new commits", BLUE),
                (_, "retargeted") => ("changed the base branch", BLUE),
                _ => ("changed the pull request", GRAY),
            };
            m.color = Some(color);
            m.body = format!("**{who}** {verb}");
            if let Some(base_ref) = s(v, "/payload/base_ref") {
                if matches!(action, "opened" | "retargeted") {
                    m.body.push_str(&format!(
                        " into `{}`",
                        base_ref.trim_start_matches("refs/heads/")
                    ));
                }
            }
        }
        "push" => {
            let branch = s(v, "/payload/ref")
                .unwrap_or("")
                .trim_start_matches("refs/heads/")
                .to_string();
            let commits = v
                .pointer("/payload/commits")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            m.title = format!("{target}: {} commit(s) to {branch}", commits.len());
            m.color = Some(BLUE);
            let mut lines = vec![format!("**{who}** pushed to `{branch}`")];
            for c in commits.iter().take(5) {
                let id: String = c["id"].as_str().unwrap_or("").chars().take(7).collect();
                lines.push(format!(
                    "`{id}` {}",
                    c["message_head"].as_str().unwrap_or("")
                ));
            }
            if commits.len() > 5 {
                lines.push(format!("… and {} more", commits.len() - 5));
            }
            if v.pointer("/payload/forced") == Some(&Value::Bool(true)) {
                lines.push("**This was a force push.**".into());
            }
            m.body = lines.join("\n");
        }
        "release" => {
            let tag = s(v, "/payload/tag").unwrap_or("?");
            let name = s(v, "/payload/name").unwrap_or(tag);
            m.title = format!("{target}: release {name}");
            m.color = Some(GOLD);
            m.body = format!("**{who}** {action} release `{tag}`");
        }
        _ => {
            m.title = format!("{target}: {kind}");
            m.color = Some(GRAY);
            m.body = format!("**{who}** caused `{kind}`");
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &[u8], body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
        mac.update(body);
        hex::encode(mac.finalize().into_bytes())
    }

    fn pr_event(kind: &str) -> String {
        format!(
            r#"{{"lane":"repo:acme/widgets","seq":42,"kind":"{kind}","at":1764460800000,
            "actor":{{"user_id":"u-1","domain":"example.org","handle":"alice","display_name":"Alice"}},
            "repo":{{"org":"acme","name":"widgets","instance":null}},"org":"acme","subject":"7",
            "payload":{{"type":"pull_request","number":7,"base_ref":"refs/heads/main","state":"open",
            "comment_id":"c-1","review_id":null}}}}"#
        )
    }

    #[test]
    fn signature() {
        let body = br#"{"kind":"push"}"#;
        let hex = sign(b"s3cret", body);
        let good = format!("sha256={hex}");
        assert_eq!(verify_signature(b"s3cret", Some(&good), body), Ok(()));
        let alt = format!("hmac-sha256={hex}");
        assert_eq!(verify_signature(b"s3cret", Some(&alt), body), Ok(()));
        assert_eq!(
            verify_signature(b"other", Some(&good), body),
            Err(WebhookError::SignatureMismatch)
        );
        assert_eq!(
            verify_signature(b"", Some(&good), body),
            Err(WebhookError::NoSecret)
        );
        assert_eq!(
            verify_signature(b"s3cret", Some(&hex), body),
            Err(WebhookError::BadSignatureHeader)
        );
    }

    #[test]
    fn comment_and_review() {
        let body = pr_event("pr_comment");
        assert_eq!(
            delivery_key(body.as_bytes()).as_deref(),
            Some("repo:acme/widgets:42")
        );
        let e = normalize(
            Some("d-1"),
            body.as_bytes(),
            Some("https://vcs.example.org/"),
        )
        .unwrap();
        assert_eq!(e.source, SOURCE);
        assert_eq!(e.kind, "pull_request_comment.created");
        assert_eq!(e.scope.as_deref(), Some("acme/widgets"));
        assert_eq!(e.actor.unwrap().external_id, "u-1@example.org");
        assert_eq!(e.message.title, "acme/widgets#7");
        assert_eq!(
            e.message.url.as_deref(),
            Some("https://vcs.example.org/acme/widgets/pulls/7")
        );
        assert_eq!(e.message.body, "**alice** commented on the pull request");

        let e = normalize(None, pr_event("pr_review").as_bytes(), None).unwrap();
        assert_eq!(e.kind, "pull_request_review.submitted");
        assert_eq!(e.message.url, None);
        assert_eq!(e.message.body, "**alice** reviewed the pull request");

        let e = normalize(None, pr_event("pr_opened").as_bytes(), None).unwrap();
        assert_eq!(e.kind, "pull_request.opened");
        assert_eq!(
            e.message.body,
            "**alice** opened a pull request into `main`"
        );
    }

    #[test]
    fn github_shadow_actor() {
        assert!(!mirrored_from_github(pr_event("pr_comment").as_bytes()));
        let shadow = pr_event("pr_comment").replace("example.org", "github.com");
        assert!(mirrored_from_github(shadow.as_bytes()));
    }

    #[test]
    fn other_kinds() {
        let body = br#"{"lane":"org:acme","seq":1,"kind":"member_changed","org":"acme",
            "payload":{"type":"membership"}}"#;
        let e = normalize(None, body, None).unwrap();
        assert_eq!(e.kind, "member_changed");
        assert_eq!(e.scope.as_deref(), Some("acme"));
        assert_eq!(e.message.body, "**someone** caused `member_changed`");
        assert!(normalize(None, b"{}", None).is_err());
        assert!(normalize(None, b"\xa1", None).is_err());
    }
}
