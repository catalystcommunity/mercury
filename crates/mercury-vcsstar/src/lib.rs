//! VCSStar as an event source: webhook signature verification and the
//! conversion of a delivery into a Mercury [`Event`].
//!
//! A VCSStar HTTPS hook endpoint (content type JSON) sends outbox events:
//! `{lane, seq, kind, at, actor, repo, org, subject, payload}`. The actor is
//! a LinkKeys identity (`user_id`, `domain`). A pull request event carries
//! the number and refs. Newer VCSStar versions also send the pull request
//! (`payload.pull_request`: title, description, draft, head branch), the
//! comment, and the review. The message uses these when they are present:
//! the title, an excerpt of the description when the pull request opens,
//! and the comment or review text. With no such data, the message names the
//! pull request by its number only. It links to the pull request when the
//! VCSStar web origin is known. Issue events (`payload.issue`) are the same.
//!
//! Pull request and issue kinds get the same names as the GitHub source, so
//! one pattern (for example `pull_request.*`) reads the same for both:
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
//! | `pr_ready_for_review` | `pull_request.ready_for_review` |
//! | `pr_converted_to_draft` | `pull_request.converted_to_draft` |
//! | `pr_review_requested` | `pull_request.review_requested` |
//! | `pr_review` | `pull_request_review.submitted` |
//! | `pr_comment` | `pull_request_comment.created` |
//! | `pr_comment_edited` | `pull_request_comment.edited` |
//! | `pr_comment_deleted` | `pull_request_comment.deleted` |
//! | `pr_labeled`, `pr_unlabeled` | `pull_request.labeled`, `.unlabeled` |
//! | `pr_assigned`, `pr_unassigned` | `pull_request.assigned`, `.unassigned` |
//! | `issue_opened` | `issues.opened` |
//! | `issue_closed` | `issues.closed` |
//! | `issue_reopened` | `issues.reopened` |
//! | `issue_updated` | `issues.edited` |
//! | `issue_labeled`, `issue_unlabeled` | `issues.labeled`, `.unlabeled` |
//! | `issue_assigned`, `issue_unassigned` | `issues.assigned`, `.unassigned` |
//! | `issue_comment` | `issue_comment.created` |
//! | `issue_comment_edited` | `issue_comment.edited` |
//! | `issue_comment_deleted` | `issue_comment.deleted` |
//! | `release_created` | `release.created` |
//! | `release_updated` | `release.updated` |
//! | `status_set` | `status.<state>`: `status.failure`, `status.error`, `status.success`, `status.pending` |
//!
//! Other kinds keep the VCSStar name (for example `push`, `tag_create`).

use hmac::{Hmac, Mac};
use mercury_core::{Author, Event, ExternalAccount, Field, Message};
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
        "pr_ready_for_review" => "pull_request.ready_for_review",
        "pr_converted_to_draft" => "pull_request.converted_to_draft",
        "pr_review_requested" => "pull_request.review_requested",
        "pr_review" => "pull_request_review.submitted",
        "pr_comment" => "pull_request_comment.created",
        "pr_comment_edited" => "pull_request_comment.edited",
        "pr_comment_deleted" => "pull_request_comment.deleted",
        "pr_labeled" => "pull_request.labeled",
        "pr_unlabeled" => "pull_request.unlabeled",
        "pr_assigned" => "pull_request.assigned",
        "pr_unassigned" => "pull_request.unassigned",
        "issue_opened" => "issues.opened",
        "issue_closed" => "issues.closed",
        "issue_reopened" => "issues.reopened",
        "issue_updated" => "issues.edited",
        "issue_labeled" => "issues.labeled",
        "issue_unlabeled" => "issues.unlabeled",
        "issue_assigned" => "issues.assigned",
        "issue_unassigned" => "issues.unassigned",
        "issue_comment" => "issue_comment.created",
        "issue_comment_edited" => "issue_comment.edited",
        "issue_comment_deleted" => "issue_comment.deleted",
        "release_created" => "release.created",
        "release_updated" => "release.updated",
        other => other,
    };
    k.to_string()
}

fn s<'a>(v: &'a Value, ptr: &str) -> Option<&'a str> {
    v.pointer(ptr)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
}

/// The most characters of a pull request or issue description in a
/// message.
pub const DESCRIPTION_MAX: usize = 800;
/// The most characters of a comment or review text in a message.
const EXCERPT_MAX: usize = 300;

/// Remove HTML comments (templates and VCSStar mirror markers).
fn strip_html_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        match rest[start..].find("-->") {
            Some(end) => rest = &rest[start + end + 3..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

/// A pull request description for a message: no HTML comments, at most one
/// empty line in a row, and at most `max` characters. A long text is cut at
/// a line end when one is near, then gets an ellipsis.
pub fn description(text: &str, max: usize) -> String {
    let clean = strip_html_comments(&text.replace("\r\n", "\n"));
    let mut lines: Vec<&str> = Vec::new();
    for line in clean.lines().map(str::trim_end) {
        if line.is_empty() && lines.last().is_none_or(|l| l.is_empty()) {
            continue;
        }
        lines.push(line);
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    let joined = lines.join("\n");
    if joined.chars().count() <= max {
        return joined;
    }
    let cut: String = joined.chars().take(max.saturating_sub(1)).collect();
    let cut = match cut.rfind('\n') {
        Some(i) if cut[..i].chars().count() >= max / 2 => cut[..i].trim_end().to_string(),
        _ => cut.trim_end().to_string(),
    };
    format!("{cut}\n…")
}

/// A short excerpt as a Markdown quote.
fn quote(text: &str, max: usize) -> String {
    let t = text.trim();
    let t = if t.chars().count() > max {
        let cut: String = t.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    } else {
        t.to_string()
    };
    format!("> {}", t.replace('\n', "\n> "))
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
    let kind = match (raw_kind.as_str(), s(&v, "/payload/state")) {
        ("status_set", Some(state)) => format!("status.{}", state.to_ascii_lowercase()),
        _ => kind(&raw_kind),
    };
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
            let pr = v.pointer("/payload/pull_request").unwrap_or(&Value::Null);
            let num = v
                .pointer("/payload/number")
                .and_then(Value::as_u64)
                .or_else(|| pr.get("number").and_then(Value::as_u64))
                .or_else(|| s(v, "/subject").and_then(|n| n.parse().ok()))
                .unwrap_or(0);
            m.title = match s(pr, "/title") {
                Some(t) => format!("{target}#{num}: {}", t.trim()),
                None => format!("{target}#{num}"),
            };
            m.url = repo_url.map(|u| format!("{u}/pulls/{num}"));
            let draft = pr.get("draft") == Some(&Value::Bool(true));
            let review_state = s(v, "/payload/review/state")
                .unwrap_or("")
                .to_ascii_lowercase();
            let place = match s(v, "/payload/comment/path") {
                Some(path) => format!("`{path}` in the pull request"),
                None => "the pull request".to_string(),
            };
            let (verb, color) = match (family, action) {
                ("pull_request_review", _) => match review_state.as_str() {
                    "approved" => ("approved the pull request".into(), GREEN),
                    "changes_requested" => ("requested changes".into(), RED),
                    _ => ("reviewed the pull request".into(), BLUE),
                },
                ("pull_request_comment", "edited") => {
                    (format!("edited a comment on {place}"), BLUE)
                }
                ("pull_request_comment", "deleted") => {
                    (format!("deleted a comment on {place}"), GRAY)
                }
                ("pull_request_comment", _) => (format!("commented on {place}"), BLUE),
                (_, "opened") if draft => ("opened a draft pull request".into(), GRAY),
                (_, "opened") => ("opened a pull request".into(), GREEN),
                (_, "merged") => ("merged the pull request".into(), PURPLE),
                (_, "closed") => ("closed the pull request without a merge".into(), RED),
                (_, "reopened") => ("reopened the pull request".into(), GREEN),
                (_, "ready_for_review") => {
                    ("marked the pull request ready for review".into(), GREEN)
                }
                (_, "converted_to_draft") => ("changed the pull request to a draft".into(), GRAY),
                (_, "review_requested") => ("requested a review".into(), BLUE),
                (_, "synchronize") => ("pushed new commits".into(), BLUE),
                (_, "retargeted") => ("changed the base branch".into(), BLUE),
                _ => ("changed the pull request".into(), GRAY),
            };
            m.color = Some(color);
            m.body = format!("**{who}** {verb}");
            if action == "review_requested" {
                if let Some(r) = s(v, "/payload/requested_reviewer/handle")
                    .or_else(|| s(v, "/payload/requested_reviewer/display_name"))
                {
                    m.body = format!("**{who}** requested a review from **{r}**");
                }
            }
            let base_ref = s(v, "/payload/base_ref")
                .or_else(|| s(pr, "/base_ref"))
                .map(|b| b.trim_start_matches("refs/heads/"));
            let head_ref = s(pr, "/head/ref").map(|h| h.trim_start_matches("refs/heads/"));
            let opening = matches!(action, "opened" | "reopened" | "ready_for_review");
            match (head_ref, base_ref) {
                (Some(head), Some(base)) if opening || action == "retargeted" => {
                    m.fields.push(Field {
                        name: "Branches".into(),
                        value: format!("`{head}` → `{base}`"),
                        inline: true,
                    });
                }
                (None, Some(base)) if matches!(action, "opened" | "retargeted") => {
                    m.body.push_str(&format!(" into `{base}`"));
                }
                _ => {}
            }
            let text = match family {
                "pull_request" if opening => {
                    s(pr, "/body").map(|b| description(b, DESCRIPTION_MAX))
                }
                "pull_request_review" => {
                    s(v, "/payload/review/body").map(|b| quote(b, EXCERPT_MAX))
                }
                "pull_request_comment" if action != "deleted" => {
                    s(v, "/payload/comment/body").map(|b| quote(b, EXCERPT_MAX))
                }
                _ => None,
            };
            if let Some(text) = text.filter(|t| !t.trim().is_empty() && t.trim() != ">") {
                let sep = if family == "pull_request" {
                    "\n\n"
                } else {
                    "\n"
                };
                m.body.push_str(sep);
                m.body.push_str(&text);
            }
        }
        "issues" | "issue_comment" => {
            let issue = v.pointer("/payload/issue").unwrap_or(&Value::Null);
            let num = v
                .pointer("/payload/number")
                .and_then(Value::as_u64)
                .or_else(|| issue.get("number").and_then(Value::as_u64))
                .or_else(|| s(v, "/subject").and_then(|n| n.parse().ok()))
                .unwrap_or(0);
            m.title = match s(issue, "/title") {
                Some(t) => format!("{target}#{num}: {}", t.trim()),
                None => format!("{target}#{num}"),
            };
            m.url = repo_url.map(|u| format!("{u}/issues/{num}"));
            let label = s(v, "/payload/label/name").unwrap_or("?");
            let assignee = s(v, "/payload/assignee/handle")
                .or_else(|| s(v, "/payload/assignee/display_name"))
                .unwrap_or("someone");
            let (text, color) = match (family, action) {
                ("issue_comment", "edited") => ("edited a comment on the issue".into(), BLUE),
                ("issue_comment", "deleted") => ("deleted a comment on the issue".into(), GRAY),
                ("issue_comment", _) => ("commented on the issue".into(), BLUE),
                (_, "opened") => ("opened an issue".into(), GREEN),
                (_, "closed") => ("closed the issue".into(), PURPLE),
                (_, "reopened") => ("reopened the issue".into(), GREEN),
                (_, "labeled") => (format!("added the label `{label}`"), GRAY),
                (_, "unlabeled") => (format!("removed the label `{label}`"), GRAY),
                (_, "assigned") => (format!("assigned **{assignee}**"), BLUE),
                (_, "unassigned") => (format!("unassigned **{assignee}**"), GRAY),
                _ => ("changed the issue".into(), GRAY),
            };
            m.color = Some(color);
            m.body = format!("**{who}** {text}");
            let extra = match (family, action) {
                ("issues", "opened" | "reopened") => s(issue, "/body")
                    .map(|b| description(b, DESCRIPTION_MAX))
                    .map(|d| format!("\n\n{d}")),
                ("issue_comment", "created" | "edited") => {
                    s(v, "/payload/comment/body").map(|b| format!("\n{}", quote(b, EXCERPT_MAX)))
                }
                _ => None,
            };
            if let Some(extra) = extra.filter(|e| !e.trim().is_empty()) {
                m.body.push_str(&extra);
            }
        }
        "status" => {
            let context = s(v, "/payload/context").unwrap_or("status");
            let sha: String = s(v, "/payload/sha").unwrap_or("").chars().take(7).collect();
            m.title = format!("{target}: {context} {action}");
            if let Some(u) = s(v, "/payload/target_url") {
                m.url = Some(u.to_string());
            }
            m.color = Some(match action {
                "success" => GREEN,
                "failure" | "error" => RED,
                _ => GRAY,
            });
            m.body = format!("`{context}` reported **{action}** for `{sha}`");
            if let Some(d) = s(v, "/payload/description") {
                m.body.push_str(&format!("\n{}", d.trim()));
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

    /// A pull request event as newer VCSStar versions send it.
    fn rich_pr_event(kind: &str, extra: &str) -> String {
        format!(
            r#"{{"lane":"repo:acme/widgets","seq":43,"kind":"{kind}","at":1764460800000,
            "actor":{{"user_id":"u-1","domain":"example.org","handle":"alice","display_name":"Alice"}},
            "repo":{{"org":"acme","name":"widgets","instance":null}},"org":"acme","subject":"7",
            "payload":{{"type":"pull_request","number":7,"base_ref":"refs/heads/main","state":"open",
            "pull_request":{{"number":7,"title":"Add the frobnicator","draft":false,
            "body":"<!-- template: describe the change -->\r\nThis adds a frobnicator.\r\n\r\n\r\n## Tests\r\n- unit\r\n",
            "base_ref":"refs/heads/main","head":{{"ref":"refs/heads/frob","repo":{{"org":"acme","name":"widgets"}}}}}}
            {extra}}}}}"#
        )
    }

    #[test]
    fn pull_request_with_description() {
        let e = normalize(None, rich_pr_event("pr_opened", "").as_bytes(), None).unwrap();
        assert_eq!(e.kind, "pull_request.opened");
        assert_eq!(e.message.title, "acme/widgets#7: Add the frobnicator");
        assert_eq!(
            e.message.body,
            "**alice** opened a pull request\n\nThis adds a frobnicator.\n\n## Tests\n- unit"
        );
        assert_eq!(e.message.fields.len(), 1);
        assert_eq!(e.message.fields[0].value, "`frob` → `main`");

        // The description is only for a pull request that opens.
        let e = normalize(None, rich_pr_event("pr_merged", "").as_bytes(), None).unwrap();
        assert_eq!(e.message.title, "acme/widgets#7: Add the frobnicator");
        assert_eq!(e.message.body, "**alice** merged the pull request");
        assert!(e.message.fields.is_empty());

        let draft = rich_pr_event("pr_opened", "").replace(r#""draft":false"#, r#""draft":true"#);
        let e = normalize(None, draft.as_bytes(), None).unwrap();
        assert!(e
            .message
            .body
            .starts_with("**alice** opened a draft pull request\n\n"));

        let e = normalize(
            None,
            rich_pr_event("pr_ready_for_review", "").as_bytes(),
            None,
        )
        .unwrap();
        assert_eq!(e.kind, "pull_request.ready_for_review");
        assert!(e.message.body.contains("This adds a frobnicator."));
    }

    #[test]
    fn comment_and_review_text() {
        let comment =
            r#","comment":{"id":"c-1","body":"Looks good.\nOne nit.","path":"src/lib.rs"}"#;
        let e = normalize(None, rich_pr_event("pr_comment", comment).as_bytes(), None).unwrap();
        assert_eq!(
            e.message.body,
            "**alice** commented on `src/lib.rs` in the pull request\n> Looks good.\n> One nit."
        );
        let e = normalize(
            None,
            rich_pr_event("pr_comment_deleted", comment).as_bytes(),
            None,
        )
        .unwrap();
        assert_eq!(
            e.message.body,
            "**alice** deleted a comment on `src/lib.rs` in the pull request"
        );

        let review =
            r#","review":{"id":"r-1","state":"changes_requested","body":"Please add tests."}"#;
        let e = normalize(None, rich_pr_event("pr_review", review).as_bytes(), None).unwrap();
        assert_eq!(e.message.color, Some(RED));
        assert_eq!(
            e.message.body,
            "**alice** requested changes\n> Please add tests."
        );
        let approve = r#","review":{"id":"r-2","state":"approved","body":""}"#;
        let e = normalize(None, rich_pr_event("pr_review", approve).as_bytes(), None).unwrap();
        assert_eq!(e.message.body, "**alice** approved the pull request");

        let req =
            r#","requested_reviewer":{"user_id":"u-2","domain":"example.org","handle":"bob"}"#;
        let e = normalize(
            None,
            rich_pr_event("pr_review_requested", req).as_bytes(),
            None,
        )
        .unwrap();
        assert_eq!(e.kind, "pull_request.review_requested");
        assert_eq!(e.message.body, "**alice** requested a review from **bob**");
    }

    #[test]
    fn issues() {
        let ev = |kind: &str, extra: &str| {
            format!(
                r#"{{"lane":"repo:acme/widgets","seq":50,"kind":"{kind}","at":1764460800000,
                "actor":{{"user_id":"u-1","domain":"example.org","handle":"alice"}},
                "repo":{{"org":"acme","name":"widgets"}},"org":"acme","subject":"12",
                "payload":{{"type":"issue","number":12,
                "issue":{{"number":12,"title":"Widgets fall over","body":"Steps:\n1. Push it."}}{extra}}}}}"#
            )
        };
        let e = normalize(
            None,
            ev("issue_opened", "").as_bytes(),
            Some("https://vcs.example.org"),
        )
        .unwrap();
        assert_eq!(e.kind, "issues.opened");
        assert_eq!(e.message.title, "acme/widgets#12: Widgets fall over");
        assert_eq!(
            e.message.url.as_deref(),
            Some("https://vcs.example.org/acme/widgets/issues/12")
        );
        assert_eq!(
            e.message.body,
            "**alice** opened an issue\n\nSteps:\n1. Push it."
        );

        let e = normalize(None, ev("issue_closed", "").as_bytes(), None).unwrap();
        assert_eq!(e.kind, "issues.closed");
        assert_eq!(e.message.body, "**alice** closed the issue");

        let c = r#","comment_id":"c-9","comment":{"id":"c-9","body":"Same here."}"#;
        let e = normalize(None, ev("issue_comment", c).as_bytes(), None).unwrap();
        assert_eq!(e.kind, "issue_comment.created");
        assert_eq!(
            e.message.body,
            "**alice** commented on the issue\n> Same here."
        );

        let l = r#","label":{"id":"l-1","name":"bug","color":"red"}"#;
        let e = normalize(None, ev("issue_labeled", l).as_bytes(), None).unwrap();
        assert_eq!(e.kind, "issues.labeled");
        assert_eq!(e.message.body, "**alice** added the label `bug`");
    }

    #[test]
    fn statuses() {
        let ev = |state: &str| {
            format!(
                r#"{{"lane":"repo:acme/widgets","seq":60,"kind":"status_set","at":1764460800000,
                "repo":{{"org":"acme","name":"widgets"}},"org":"acme",
                "payload":{{"type":"status","sha":"0123456789abcdef","context":"ci/test",
                "state":"{state}","target_url":"https://ci.example.org/run/5",
                "description":"2 tests failed"}}}}"#
            )
        };
        let e = normalize(None, ev("failure").as_bytes(), None).unwrap();
        assert_eq!(e.kind, "status.failure");
        assert_eq!(e.message.title, "acme/widgets: ci/test failure");
        assert_eq!(
            e.message.url.as_deref(),
            Some("https://ci.example.org/run/5")
        );
        assert_eq!(e.message.color, Some(RED));
        assert_eq!(
            e.message.body,
            "`ci/test` reported **failure** for `0123456`\n2 tests failed"
        );
        let e = normalize(None, ev("success").as_bytes(), None).unwrap();
        assert_eq!(e.kind, "status.success");
        assert_eq!(e.message.color, Some(GREEN));
        // With no state, the kind keeps the VCSStar name.
        let e = normalize(
            None,
            br#"{"kind":"status_set","org":"acme","payload":{"type":"status"}}"#,
            None,
        )
        .unwrap();
        assert_eq!(e.kind, "status_set");
    }

    #[test]
    fn description_limits() {
        assert_eq!(description("<!-- only a template -->", 100), "");
        assert_eq!(description("a <!-- x --> b", 100), "a  b");
        assert_eq!(description("open <!-- never closed", 100), "open");
        assert_eq!(description("a\n\n\n\nb\n\n", 100), "a\n\nb");

        // A long text is cut at a line end when one is in the second half.
        let text = format!("{}\n{}", "x".repeat(60), "y".repeat(60));
        assert_eq!(description(&text, 100), format!("{}\n…", "x".repeat(60)));
        // With no line end there, it is cut at the limit.
        let text = "z".repeat(200);
        let d = description(&text, 100);
        assert_eq!(d, format!("{}\n…", "z".repeat(99)));
        // Multi-byte text is cut on a character boundary.
        let d = description(&"é".repeat(200), 50);
        assert_eq!(d.chars().filter(|c| *c == 'é').count(), 49);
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
