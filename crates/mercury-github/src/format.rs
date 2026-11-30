//! Render GitHub payloads as platform-neutral messages.

use mercury_core::{Author, Field, Message};
use serde_json::Value;

const GREEN: u32 = 0x2da44e;
const RED: u32 = 0xcf222e;
const PURPLE: u32 = 0x8250df;
const BLUE: u32 = 0x0969da;
const GOLD: u32 = 0xbf8700;
const GRAY: u32 = 0x6e7781;

fn s<'a>(v: &'a Value, ptr: &str) -> Option<&'a str> {
    v.pointer(ptr).and_then(Value::as_str)
}

fn login(v: &Value, ptr: &str) -> String {
    s(v, &format!("{ptr}/login"))
        .unwrap_or("someone")
        .to_string()
}

/// The first line of a text, cut to `max` characters.
fn first_line(text: &str, max: usize) -> String {
    let line = text.lines().next().unwrap_or("").trim();
    if line.chars().count() > max {
        let cut: String = line.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    } else {
        line.to_string()
    }
}

/// A body excerpt for comments and reviews.
fn excerpt(text: &str, max: usize) -> String {
    let t = text.trim();
    if t.chars().count() > max {
        let cut: String = t.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    } else {
        t.to_string()
    }
}

fn author(v: &Value) -> Option<Author> {
    let sender = v.get("sender")?;
    Some(Author {
        name: sender.get("login")?.as_str()?.to_string(),
        url: sender
            .get("html_url")
            .and_then(Value::as_str)
            .map(str::to_string),
        icon_url: sender
            .get("avatar_url")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

/// The body of a comment event: who did what, and an excerpt of the text.
/// A deleted comment gets no excerpt.
fn comment_body(actor: &str, action: &str, place: &str, v: &Value) -> String {
    let verb = match action {
        "edited" => "edited a comment on",
        "deleted" => "deleted a comment on",
        _ => "commented on",
    };
    let mut body = format!("**{actor}** {verb} {place}");
    if action != "deleted" {
        if let Some(text) = s(v, "/comment/body").filter(|b| !b.trim().is_empty()) {
            body.push_str(&format!("\n> {}", excerpt(text, 300).replace('\n', "\n> ")));
        }
    }
    body
}

pub fn message(event_name: &str, kind: &str, v: &Value) -> Message {
    let repo = s(v, "/repository/full_name").unwrap_or("").to_string();
    let actor = login(v, "/sender");
    let mut m = Message {
        author: author(v),
        footer: (!repo.is_empty()).then(|| repo.clone()),
        ..Default::default()
    };
    let action = kind.split_once('.').map(|(_, a)| a).unwrap_or("");

    match event_name {
        "pull_request" => {
            let pr = &v["pull_request"];
            let num = pr["number"].as_u64().unwrap_or(0);
            let title = pr["title"].as_str().unwrap_or("");
            m.title = format!("{repo}#{num}: {title}");
            m.url = pr["html_url"].as_str().map(str::to_string);
            let (verb, color) = match action {
                "opened" if pr["draft"].as_bool() == Some(true) => {
                    ("opened a draft pull request", GRAY)
                }
                "opened" => ("opened a pull request", GREEN),
                "merged" => ("merged the pull request", PURPLE),
                "closed" => ("closed the pull request without a merge", RED),
                "reopened" => ("reopened the pull request", GREEN),
                "ready_for_review" => ("marked the pull request ready for review", GREEN),
                "review_requested" => ("requested a review", BLUE),
                "assigned" => ("assigned the pull request", BLUE),
                "synchronize" => ("pushed new commits", BLUE),
                _ => ("changed the pull request", GRAY),
            };
            m.color = Some(color);
            m.body = match action {
                "review_requested" => {
                    let who = v
                        .get("requested_reviewer")
                        .and_then(|r| r.get("login"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .or_else(|| s(v, "/requested_team/name").map(|t| format!("team {t}")))
                        .unwrap_or_else(|| "a reviewer".into());
                    format!("**{actor}** requested a review from **{who}**")
                }
                "assigned" => format!("**{actor}** assigned **{}**", login(v, "/assignee")),
                _ => format!("**{actor}** {verb}"),
            };
            if let (Some(base), Some(head)) = (s(pr, "/base/ref"), s(pr, "/head/ref")) {
                if matches!(action, "opened" | "ready_for_review") {
                    m.fields.push(Field {
                        name: "Branches".into(),
                        value: format!("`{head}` → `{base}`"),
                        inline: true,
                    });
                }
            }
        }
        "pull_request_review" => {
            let pr = &v["pull_request"];
            let num = pr["number"].as_u64().unwrap_or(0);
            m.title = format!("{repo}#{num}: {}", pr["title"].as_str().unwrap_or(""));
            m.url = s(v, "/review/html_url")
                .or(pr["html_url"].as_str())
                .map(str::to_string);
            let state = s(v, "/review/state").unwrap_or("").to_ascii_lowercase();
            let (verb, color) = match state.as_str() {
                "approved" => ("approved the pull request", GREEN),
                "changes_requested" => ("requested changes", RED),
                _ => ("reviewed the pull request", BLUE),
            };
            m.color = Some(color);
            m.body = format!("**{actor}** {verb}");
            if let Some(body) = s(v, "/review/body").filter(|b| !b.trim().is_empty()) {
                m.body
                    .push_str(&format!("\n> {}", excerpt(body, 300).replace('\n', "\n> ")));
            }
        }
        "issues" => {
            let issue = &v["issue"];
            let num = issue["number"].as_u64().unwrap_or(0);
            m.title = format!("{repo}#{num}: {}", issue["title"].as_str().unwrap_or(""));
            m.url = issue["html_url"].as_str().map(str::to_string);
            let (verb, color) = match action {
                "opened" => ("opened an issue", GREEN),
                "closed" => ("closed the issue", PURPLE),
                "reopened" => ("reopened the issue", GREEN),
                "assigned" => ("assigned the issue", BLUE),
                "labeled" => ("labeled the issue", GRAY),
                _ => ("changed the issue", GRAY),
            };
            m.color = Some(color);
            m.body = match action {
                "assigned" => format!("**{actor}** assigned **{}**", login(v, "/assignee")),
                "labeled" => format!(
                    "**{actor}** added the label `{}`",
                    s(v, "/label/name").unwrap_or("?")
                ),
                _ => format!("**{actor}** {verb}"),
            };
        }
        "issue_comment" => {
            let issue = &v["issue"];
            let num = issue["number"].as_u64().unwrap_or(0);
            let what = if issue.get("pull_request").is_some() {
                "pull request"
            } else {
                "issue"
            };
            m.title = format!("{repo}#{num}: {}", issue["title"].as_str().unwrap_or(""));
            m.url = s(v, "/comment/html_url").map(str::to_string);
            m.color = Some(BLUE);
            m.body = comment_body(&actor, action, &format!("the {what}"), v);
        }
        "pull_request_review_comment" => {
            let pr = &v["pull_request"];
            let num = pr["number"].as_u64().unwrap_or(0);
            m.title = format!("{repo}#{num}: {}", pr["title"].as_str().unwrap_or(""));
            m.url = s(v, "/comment/html_url")
                .or(pr["html_url"].as_str())
                .map(str::to_string);
            m.color = Some(BLUE);
            let place = match s(v, "/comment/path") {
                Some(path) => format!("`{path}`"),
                None => "the pull request".to_string(),
            };
            m.body = comment_body(&actor, action, &place, v);
        }
        "push" => {
            let branch = s(v, "/ref")
                .unwrap_or("")
                .trim_start_matches("refs/heads/")
                .to_string();
            let commits = v["commits"].as_array().cloned().unwrap_or_default();
            let pusher = s(v, "/pusher/name")
                .map(str::to_string)
                .unwrap_or(actor.clone());
            m.title = format!("{repo}: {} commit(s) to {branch}", commits.len());
            m.url = s(v, "/compare").map(str::to_string);
            m.color = Some(BLUE);
            let mut lines = vec![format!("**{pusher}** pushed to `{branch}`")];
            for c in commits.iter().take(5) {
                let id: String = c["id"].as_str().unwrap_or("").chars().take(7).collect();
                lines.push(format!(
                    "`{id}` {}",
                    first_line(c["message"].as_str().unwrap_or(""), 72)
                ));
            }
            if commits.len() > 5 {
                lines.push(format!("… and {} more", commits.len() - 5));
            }
            if v["forced"].as_bool() == Some(true) {
                lines.push("**This was a force push.**".into());
            }
            m.body = lines.join("\n");
        }
        "release" => {
            let tag = s(v, "/release/tag_name").unwrap_or("?");
            let name = s(v, "/release/name")
                .filter(|n| !n.is_empty())
                .unwrap_or(tag);
            m.title = format!("{repo}: release {name}");
            m.url = s(v, "/release/html_url").map(str::to_string);
            m.color = Some(GOLD);
            m.body = format!("**{actor}** {action} release `{tag}`");
        }
        "workflow_run" => {
            let run = &v["workflow_run"];
            let conclusion = run["conclusion"].as_str().unwrap_or("in progress");
            m.title = format!(
                "{repo}: {} {conclusion}",
                run["name"].as_str().unwrap_or("workflow")
            );
            m.url = run["html_url"].as_str().map(str::to_string);
            m.color = Some(match conclusion {
                "success" => GREEN,
                "failure" | "timed_out" => RED,
                _ => GRAY,
            });
            m.body = format!("Branch `{}`", run["head_branch"].as_str().unwrap_or("?"));
        }
        "ping" => {
            m.title = format!(
                "GitHub webhook ping{}",
                if repo.is_empty() {
                    String::new()
                } else {
                    format!(" for {repo}")
                }
            );
            m.body = s(v, "/zen").unwrap_or("").to_string();
            m.color = Some(GRAY);
        }
        _ => {
            let target = if repo.is_empty() {
                s(v, "/organization/login").unwrap_or("GitHub").to_string()
            } else {
                repo.clone()
            };
            m.title = format!("{target}: {kind}");
            m.url = s(v, "/repository/html_url").map(str::to_string);
            m.color = Some(GRAY);
            m.body = format!("**{actor}** caused `{kind}`");
        }
    }
    m
}
