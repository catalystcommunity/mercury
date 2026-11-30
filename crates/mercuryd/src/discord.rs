//! Discord interactions endpoint (`POST /discord/interactions`). Discord
//! signs each request; a request with a bad signature gets 401, which
//! Discord also tests when the URL is saved.
//!
//! `GET /discord/linked-roles`: the Linked Roles verification URL. It needs
//! a LinkKeys session (it sends the person to sign in first), then starts
//! the Discord link flow with the role connection scope.
//!
//! Commands:
//! - `/catalyst channels`: the channels that Mercury posts to, and what it
//!   sends there. Only the person who asked sees the reply.

use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use mercury_core::Target;
use mercury_discord::interactions::{self as ix, VerifyError};
use mercury_store::audit::AuditRecord;
use serde_json::{json, Value};

use crate::config;
use crate::state::AppRef;

pub async fn linked_roles(
    State(app): State<AppRef>,
    session: Result<crate::web::Session, crate::web::ApiError>,
) -> Response {
    match session {
        Ok(crate::web::Session(p)) => {
            crate::oauth::begin(&app, &p, "discord", Some(crate::oauth::LINKED_ROLES))
        }
        Err(_) => crate::web::redirect("/?return_to=%2Fdiscord%2Flinked-roles%2F"),
    }
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

pub async fn interactions(State(app): State<AppRef>, headers: HeaderMap, body: Bytes) -> Response {
    let key = config::get(&app.store, "discord.public_key").unwrap_or_default();
    let now = mercury_store::now().unix_timestamp();
    match ix::verify(
        &key,
        header(&headers, "x-signature-ed25519"),
        header(&headers, "x-signature-timestamp"),
        &body,
        now,
    ) {
        Ok(()) => {}
        Err(VerifyError::NoKey | VerifyError::BadKey) => {
            tracing::warn!(
                "discord interaction refused: setting discord.public_key is missing or not valid"
            );
            return (StatusCode::SERVICE_UNAVAILABLE, "not configured").into_response();
        }
        Err(_) => return (StatusCode::UNAUTHORIZED, "bad signature").into_response(),
    }
    let Ok(interaction) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, "bad json").into_response();
    };
    match interaction.get("type").and_then(Value::as_u64) {
        Some(ix::PING) => Json(ix::pong()).into_response(),
        Some(ix::APPLICATION_COMMAND) => {
            let path = ix::command_path(&interaction);
            audit_command(&app, &interaction, &path);
            if let Some(refusal) = place_refusal(&app, &interaction) {
                return Json(ix::ephemeral(&refusal)).into_response();
            }
            let reply = match path.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                ["catalyst", "channels"] => channels_reply(&app),
                _ => "Mercury does not know this command.".to_string(),
            };
            Json(ix::ephemeral(&reply)).into_response()
        }
        _ => Json(ix::ephemeral("Mercury does not support this interaction.")).into_response(),
    }
}

/// The reply when a command comes from a place where it does not work:
/// another server (setting `discord.guild_id`), a DM, or a channel that is
/// not in `discord.command_channels`.
fn place_refusal(app: &AppRef, interaction: &Value) -> Option<String> {
    let guild = interaction.get("guild_id").and_then(Value::as_str);
    let channel = interaction.get("channel_id").and_then(Value::as_str);
    if let Some(want) = config::get(&app.store, "discord.guild_id") {
        if guild != Some(want.as_str()) {
            return Some("Mercury commands work only in the Catalyst Community server.".into());
        }
    }
    let allowed = config::list(&app.store, "discord.command_channels");
    if !allowed.is_empty() && !channel.is_some_and(|c| allowed.iter().any(|a| a == c)) {
        let list: Vec<String> = allowed.iter().map(|c| format!("<#{c}>")).collect();
        return Some(format!("Use Mercury commands in {}.", list.join(", ")));
    }
    None
}

/// Record the command, the person, and the place. No message content.
fn audit_command(app: &AppRef, interaction: &Value, path: &[String]) {
    let user = interaction
        .pointer("/member/user/id")
        .or_else(|| interaction.pointer("/user/id"))
        .and_then(Value::as_str);
    app.audit(AuditRecord {
        at: mercury_store::now(),
        stage: "command".into(),
        source: mercury_discord::PROVIDER.into(),
        event_id: interaction
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string),
        event_kind: Some(format!("command.{}", path.join("."))),
        scope: interaction
            .get("guild_id")
            .and_then(Value::as_str)
            .map(str::to_string),
        detail: json!({
            "user": user,
            "channel": interaction.get("channel_id"),
        }),
    });
}

/// The text of `/catalyst channels`, from the enabled channel rules.
pub fn channels_reply(app: &AppRef) -> String {
    let rules = match app.store.rules() {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "read rules for /catalyst channels");
            return "Mercury could not read its configuration. Ask a Catalyst Community lead."
                .into();
        }
    };
    let mut by_channel: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in rules.iter().filter(|r| r.enabled) {
        if let Target::Channel {
            connector,
            channel_id,
        } = &r.target
        {
            if connector == mercury_discord::PROVIDER {
                by_channel
                    .entry(channel_id.clone())
                    .or_default()
                    .push(format!(
                        "{} (`{}` from `{}`)",
                        r.name, r.event_pattern, r.scope_pattern
                    ));
            }
        }
    }
    let mut out = String::new();
    if by_channel.is_empty() {
        out.push_str("Mercury posts to no channels now.\n");
    } else {
        out.push_str("**Channels that Mercury posts to**\n");
        for (channel, rules) in &by_channel {
            out.push_str(&format!("<#{channel}>\n"));
            for r in rules {
                out.push_str(&format!("- {r}\n"));
            }
        }
    }
    out.push_str("\nMercury does not read the messages in any channel.");
    let dms = rules.iter().any(|r| {
        r.enabled
            && matches!(
                r.target,
                Target::Participants { .. } | Target::Principal { .. }
            )
    });
    if dms {
        out.push_str(" It also sends direct messages about some events to the people that they name, if those people linked their Discord account.");
    }
    out.push('\n');
    out.push_str("For more information, ask a Catalyst Community lead.");
    if let Some(public) = config::public_url(&app.store) {
        out.push_str(&format!(" Privacy policy: <{public}/privacy.html>"));
    }
    out
}
