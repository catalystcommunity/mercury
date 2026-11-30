//! GitHub as an event source: webhook signature verification and the
//! conversion of a delivery into a Mercury [`Event`].
//!
//! The org webhook (or a GitHub App) sends every repository event of the
//! organization to one endpoint. This crate reads the payload as JSON
//! values, so an unknown event type still becomes an event with a generic
//! message, and a rule can still select it.

mod format;

use hmac::{Hmac, Mac};
use mercury_core::{Event, ExternalAccount, Participant};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;

pub const SOURCE: &str = "github";
pub const PROVIDER: &str = "github";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WebhookError {
    #[error("no webhook secret is configured")]
    NoSecret,
    #[error("missing or malformed X-Hub-Signature-256")]
    BadSignatureHeader,
    #[error("signature does not match")]
    SignatureMismatch,
    #[error("payload is not JSON: {0}")]
    BadPayload(String),
}

/// Check `X-Hub-Signature-256` (`sha256=<hex>`) over the raw body. An empty
/// secret always fails: an unsigned endpoint is never accepted.
pub fn verify_signature(
    secret: &[u8],
    header: Option<&str>,
    body: &[u8],
) -> Result<(), WebhookError> {
    if secret.is_empty() {
        return Err(WebhookError::NoSecret);
    }
    let hex_sig = header
        .and_then(|h| h.strip_prefix("sha256="))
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

/// Convert one verified delivery. `event_name` is `X-GitHub-Event`,
/// `delivery_id` is `X-GitHub-Delivery`.
pub fn normalize(
    event_name: &str,
    delivery_id: Option<&str>,
    body: &[u8],
) -> Result<Event, WebhookError> {
    let v: Value =
        serde_json::from_slice(body).map_err(|e| WebhookError::BadPayload(e.to_string()))?;
    let action = v.get("action").and_then(Value::as_str);
    let kind = match (event_name, action) {
        // A closed pull request that merged is its own kind, so a rule can
        // select merges only.
        ("pull_request", Some("closed"))
            if v.pointer("/pull_request/merged") == Some(&Value::Bool(true)) =>
        {
            "pull_request.merged".to_string()
        }
        // A finished run that failed is its own kind, so a rule can select
        // failures only.
        ("workflow_run", Some("completed"))
            if matches!(
                v.pointer("/workflow_run/conclusion")
                    .and_then(Value::as_str),
                Some("failure" | "timed_out" | "startup_failure")
            ) =>
        {
            "workflow_run.failed".to_string()
        }
        (name, Some(action)) => format!("{name}.{action}"),
        (name, None) => name.to_string(),
    };
    let scope = v
        .pointer("/repository/full_name")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            v.pointer("/organization/login")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    let actor = v.get("sender").and_then(account);
    Ok(Event {
        id: Event::new_id(),
        source: SOURCE.into(),
        participants: participants(event_name, &v),
        message: format::message(event_name, &kind, &v),
        kind,
        scope,
        actor,
        received_at: time::OffsetDateTime::now_utc(),
        source_delivery_id: delivery_id.map(str::to_string),
    })
}

/// True when the delivery is about an item that VCSStar wrote to GitHub as
/// a mirror: the body of the most specific object (comment, then review,
/// then pull request or issue) has a `<!-- vcsstar` marker. A GitHub
/// comment on a pull request that came from VCSStar is not a mirror.
pub fn mirrored_from_vcsstar(body: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let object = ["/comment", "/review", "/pull_request", "/issue"]
        .iter()
        .find_map(|p| v.pointer(p));
    object
        .and_then(|o| o.get("body"))
        .and_then(Value::as_str)
        .is_some_and(|b| b.contains("<!-- vcsstar"))
}

/// A GitHub user object to an account. The numeric ID is stable; the login
/// can change.
pub(crate) fn account(user: &Value) -> Option<ExternalAccount> {
    let id = user.get("id")?.as_u64()?;
    Some(ExternalAccount {
        provider: PROVIDER.into(),
        external_id: id.to_string(),
    })
}

fn participant(user: &Value, role: &str) -> Option<Participant> {
    Some(Participant {
        account: account(user)?,
        login: user
            .get("login")
            .and_then(Value::as_str)
            .unwrap_or("?")
            .to_string(),
        role: role.to_string(),
    })
}

fn participants(event_name: &str, v: &Value) -> Vec<Participant> {
    let mut out = Vec::new();
    let mut add = |user: Option<&Value>, role: &str| {
        if let Some(p) = user.and_then(|u| participant(u, role)) {
            if !out
                .iter()
                .any(|o: &Participant| o.account == p.account && o.role == p.role)
            {
                out.push(p);
            }
        }
    };
    let item = v.get("pull_request").or_else(|| v.get("issue"));
    if let Some(item) = item {
        add(item.get("user"), "author");
        for a in item
            .get("assignees")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            add(Some(a), "assignee");
        }
    }
    if let Some(pr) = v.get("pull_request") {
        for r in pr
            .get("requested_reviewers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            add(Some(r), "reviewer");
        }
    }
    // The person this one action concerns.
    add(v.get("requested_reviewer"), "requested_reviewer");
    add(v.get("assignee"), "assigned");
    if event_name == "pull_request_review" {
        add(v.pointer("/review/user"), "review_author");
    }
    if event_name == "issue_comment" || event_name == "pull_request_review_comment" {
        add(v.pointer("/comment/user"), "commenter");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &[u8], body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn signature() {
        let body = br#"{"zen":"hi"}"#;
        let good = sign(b"s3cret", body);
        assert_eq!(verify_signature(b"s3cret", Some(&good), body), Ok(()));
        assert_eq!(
            verify_signature(b"other", Some(&good), body),
            Err(WebhookError::SignatureMismatch)
        );
        assert_eq!(
            verify_signature(b"", Some(&good), body),
            Err(WebhookError::NoSecret)
        );
        assert_eq!(
            verify_signature(b"s3cret", None, body),
            Err(WebhookError::BadSignatureHeader)
        );
        assert_eq!(
            verify_signature(b"s3cret", Some("sha1=abc"), body),
            Err(WebhookError::BadSignatureHeader)
        );
    }

    #[test]
    fn review_requested() {
        let body = br#"{
          "action": "review_requested",
          "pull_request": {
            "number": 7, "title": "Add router", "html_url": "https://github.com/catalystcommunity/mercury/pull/7",
            "user": {"id": 1, "login": "alice"},
            "requested_reviewers": [{"id": 2, "login": "bob"}],
            "assignees": [], "merged": false, "draft": false,
            "base": {"ref": "main"}, "head": {"ref": "router"}
          },
          "requested_reviewer": {"id": 2, "login": "bob"},
          "repository": {"full_name": "catalystcommunity/mercury", "html_url": "https://github.com/catalystcommunity/mercury"},
          "sender": {"id": 1, "login": "alice", "avatar_url": "https://avatars.example/1"}
        }"#;
        let e = normalize("pull_request", Some("d-1"), body).unwrap();
        assert_eq!(e.kind, "pull_request.review_requested");
        assert_eq!(e.scope.as_deref(), Some("catalystcommunity/mercury"));
        assert_eq!(e.actor.as_ref().unwrap().external_id, "1");
        let roles: Vec<_> = e
            .participants
            .iter()
            .map(|p| (p.login.as_str(), p.role.as_str()))
            .collect();
        assert_eq!(
            roles,
            vec![
                ("alice", "author"),
                ("bob", "reviewer"),
                ("bob", "requested_reviewer")
            ]
        );
        assert!(e.message.title.contains("#7"), "{}", e.message.title);
        assert!(e.message.body.contains("bob"), "{}", e.message.body);
    }

    #[test]
    fn merged_is_its_own_kind() {
        let body = br#"{"action":"closed","pull_request":{"number":1,"title":"t","merged":true,"user":{"id":1,"login":"a"}},
            "repository":{"full_name":"o/r"},"sender":{"id":1,"login":"a"}}"#;
        assert_eq!(
            normalize("pull_request", None, body).unwrap().kind,
            "pull_request.merged"
        );
    }

    #[test]
    fn failed_run_is_its_own_kind() {
        let run = |c: &str| {
            format!(
                r#"{{"action":"completed","workflow_run":{{"name":"ci","conclusion":"{c}","html_url":"https://github.com/o/r/actions/runs/1","head_branch":"main"}},
                "repository":{{"full_name":"o/r"}},"sender":{{"id":1,"login":"a"}}}}"#
            )
        };
        let kind = |c: &str| {
            normalize("workflow_run", None, run(c).as_bytes())
                .unwrap()
                .kind
        };
        assert_eq!(kind("failure"), "workflow_run.failed");
        assert_eq!(kind("timed_out"), "workflow_run.failed");
        assert_eq!(kind("success"), "workflow_run.completed");
        assert_eq!(kind("cancelled"), "workflow_run.completed");
    }

    #[test]
    fn comments_and_reviews() {
        let pr = r#""pull_request":{"number":3,"title":"Fix","html_url":"https://github.com/o/r/pull/3","user":{"id":1,"login":"alice"}}"#;
        let repo = r#""repository":{"full_name":"o/r"},"sender":{"id":2,"login":"bob"}"#;

        let body = format!(
            r#"{{"action":"created",{pr},"comment":{{"body":"Use a const here.","path":"src/lib.rs","html_url":"https://github.com/o/r/pull/3#discussion_r1","user":{{"id":2,"login":"bob"}}}},{repo}}}"#
        );
        let e = normalize("pull_request_review_comment", None, body.as_bytes()).unwrap();
        assert_eq!(e.kind, "pull_request_review_comment.created");
        assert_eq!(e.message.title, "o/r#3: Fix");
        assert!(e.message.body.contains("**bob** commented on `src/lib.rs`"));
        assert!(e.message.body.contains("> Use a const here."));
        assert!(e.message.url.as_deref().unwrap().ends_with("discussion_r1"));
        let roles: Vec<_> = e.participants.iter().map(|p| p.role.as_str()).collect();
        assert_eq!(roles, vec!["author", "commenter"]);

        let body = format!(
            r#"{{"action":"created","issue":{{"number":3,"title":"Fix","pull_request":{{}},"user":{{"id":1,"login":"alice"}}}},"comment":{{"body":"LGTM","user":{{"id":2,"login":"bob"}}}},{repo}}}"#
        );
        let e = normalize("issue_comment", None, body.as_bytes()).unwrap();
        assert_eq!(e.kind, "issue_comment.created");
        assert!(e
            .message
            .body
            .contains("**bob** commented on the pull request\n> LGTM"));

        let body = format!(
            r#"{{"action":"deleted","issue":{{"number":4,"title":"Bug","user":{{"id":1,"login":"alice"}}}},"comment":{{"body":"secret text","user":{{"id":2,"login":"bob"}}}},{repo}}}"#
        );
        let e = normalize("issue_comment", None, body.as_bytes()).unwrap();
        assert_eq!(e.message.body, "**bob** deleted a comment on the issue");

        let body = format!(
            r#"{{"action":"submitted",{pr},"review":{{"state":"approved","body":"","user":{{"id":2,"login":"bob"}}}},{repo}}}"#
        );
        let e = normalize("pull_request_review", None, body.as_bytes()).unwrap();
        assert_eq!(e.kind, "pull_request_review.submitted");
        assert_eq!(e.message.body, "**bob** approved the pull request");
    }

    #[test]
    fn vcsstar_mirror_marker() {
        let mirrored =
            br#"{"comment":{"body":"LGTM\n\n<!-- vcsstar:comment:c-1 -->"},"issue":{"body":"x"}}"#;
        assert!(mirrored_from_vcsstar(mirrored));
        let synced = br#"{"review":{"body":"ok <!-- vcsstar-sync:o/r:k -->"}}"#;
        assert!(mirrored_from_vcsstar(synced));
        // A native GitHub comment on a pull request that came from VCSStar.
        let native = br#"{"comment":{"body":"LGTM"},"issue":{"body":"<!-- vcsstar:pr:1 -->"}}"#;
        assert!(!mirrored_from_vcsstar(native));
        assert!(!mirrored_from_vcsstar(br#"{"zen":"hi"}"#));
    }

    #[test]
    fn push_and_unknown() {
        let body = br#"{"ref":"refs/heads/main","compare":"https://github.com/o/r/compare/a...b",
            "commits":[{"id":"abcdef1234567","message":"Fix the thing\n\nlong body","author":{"name":"A"}}],
            "repository":{"full_name":"o/r"},"pusher":{"name":"a"},"sender":{"id":1,"login":"a"}}"#;
        let e = normalize("push", None, body).unwrap();
        assert_eq!(e.kind, "push");
        assert!(e.message.body.contains("Fix the thing"));
        assert!(!e.message.body.contains("long body"));

        let e = normalize("star", None, br#"{"action":"created","repository":{"full_name":"o/r"},"sender":{"id":1,"login":"a"}}"#).unwrap();
        assert_eq!(e.kind, "star.created");
        assert!(!e.message.title.is_empty());
    }
}
