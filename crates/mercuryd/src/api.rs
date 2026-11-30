//! The JSON API for the web UI. `/api/admin/*` needs an admin session.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use mercury_core::{Address, Message, Target};
use mercury_store::audit::AuditLog;
use mercury_store::NewRule;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::config;
use crate::oauth;
use crate::state::AppRef;
use crate::web::{Admin, ApiError, ApiResult, Session};

pub async fn me(State(app): State<AppRef>, Session(p): Session) -> ApiResult<Json<Value>> {
    let accounts = app.store.linked_accounts(&p.id)?;
    let providers: Vec<Value> = oauth::PROVIDERS
        .iter()
        .map(|k| json!({"key": k, "available": oauth::provider(&app, k).is_some()}))
        .collect();
    Ok(Json(json!({
        "principal": p,
        "accounts": accounts,
        "link_providers": providers,
    })))
}

pub async fn unlink(
    State(app): State<AppRef>,
    Session(p): Session,
    Path(provider): Path<String>,
) -> ApiResult<StatusCode> {
    if app.store.unlink_account(&p.id, &provider)? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

pub async fn admin_status(State(app): State<AppRef>, Admin(_): Admin) -> Json<Value> {
    let s = &app.secrets;
    let rp = crate::auth::rp_config(&app);
    Json(json!({
        "public_url": config::public_url(&app.store),
        "linkkeys": {
            "rp_address": !rp.address.is_empty(),
            "rp_fingerprints": rp.fingerprints.len(),
            "rp_domain": !rp.rp_domain.is_empty(),
            "api_key": s.linkkeys_api_key.is_some(),
        },
        "github": {
            "webhook_secret": s.github_webhook_secret.is_some(),
            "oauth": oauth::provider(&app, "github").is_some(),
            "webhook_url": config::public_url(&app.store).map(|u| format!("{u}/hooks/github")),
        },
        "vcsstar": {
            "webhook_secret": s.vcsstar_webhook_secret.is_some(),
            "webhook_url": config::public_url(&app.store).map(|u| format!("{u}/hooks/vcsstar")),
        },
        "discord": {
            "bot_token": s.discord_bot_token.is_some(),
            "oauth": oauth::provider(&app, "discord").is_some(),
        },
        "token_key": app.sealer.is_some(),
        "connectors": app.connectors.keys().collect::<Vec<_>>(),
    }))
}

pub async fn admin_settings(State(app): State<AppRef>, Admin(_): Admin) -> ApiResult<Json<Value>> {
    let values: std::collections::HashMap<String, String> =
        app.store.settings()?.into_iter().collect();
    let list: Vec<Value> = config::SETTINGS
        .iter()
        .map(|(k, desc)| json!({"key": k, "description": desc, "value": values.get(*k)}))
        .collect();
    Ok(Json(json!({"settings": list})))
}

#[derive(Deserialize)]
pub struct PutSetting {
    key: String,
    value: Option<String>,
}

pub async fn admin_put_setting(
    State(app): State<AppRef>,
    Admin(p): Admin,
    Json(body): Json<PutSetting>,
) -> ApiResult<StatusCode> {
    if !config::is_known_setting(&body.key) {
        return Err(ApiError::bad_request(format!(
            "unknown setting {:?}",
            body.key
        )));
    }
    match body.value.as_deref().map(str::trim) {
        Some(v) if !v.is_empty() => app.store.set_setting(&body.key, v)?,
        _ => app.store.delete_setting(&body.key)?,
    }
    tracing::info!(key = body.key, by = p.id, "setting changed");
    Ok(StatusCode::NO_CONTENT)
}

pub async fn admin_principals(
    State(app): State<AppRef>,
    Admin(_): Admin,
) -> ApiResult<Json<Value>> {
    let mut out = Vec::new();
    for p in app.store.principals()? {
        let accounts = app.store.linked_accounts(&p.id)?;
        out.push(json!({"principal": p, "accounts": accounts}));
    }
    Ok(Json(json!({"principals": out})))
}

#[derive(Deserialize)]
pub struct SetAdmin {
    is_admin: bool,
}

pub async fn admin_set_admin(
    State(app): State<AppRef>,
    Admin(me): Admin,
    Path(id): Path<String>,
    Json(body): Json<SetAdmin>,
) -> ApiResult<StatusCode> {
    if id == me.id && !body.is_admin {
        return Err(ApiError::bad_request(
            "you cannot remove your own admin role",
        ));
    }
    app.store.set_admin(&id, body.is_admin)?;
    tracing::info!(
        principal = id,
        is_admin = body.is_admin,
        by = me.id,
        "admin role changed"
    );
    Ok(StatusCode::NO_CONTENT)
}

pub async fn admin_rules(State(app): State<AppRef>, Admin(_): Admin) -> ApiResult<Json<Value>> {
    Ok(Json(json!({"rules": app.store.rules()?})))
}

#[derive(Deserialize)]
pub struct RuleBody {
    name: String,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default = "star")]
    source: String,
    #[serde(default = "star")]
    event_pattern: String,
    #[serde(default = "star")]
    scope_pattern: String,
    target: Target,
}

fn yes() -> bool {
    true
}
fn star() -> String {
    "*".into()
}

fn validate_rule(app: &AppRef, b: RuleBody) -> ApiResult<NewRule> {
    if b.name.trim().is_empty() {
        return Err(ApiError::bad_request("a rule needs a name"));
    }
    for (label, v) in [
        ("source", &b.source),
        ("event_pattern", &b.event_pattern),
        ("scope_pattern", &b.scope_pattern),
    ] {
        if v.trim().is_empty() {
            return Err(ApiError::bad_request(format!(
                "{label} is empty (use * for any)"
            )));
        }
    }
    match &b.target {
        Target::Channel {
            connector,
            channel_id,
        } => {
            if !app.connectors.contains_key(connector) {
                return Err(ApiError::bad_request(format!("no connector {connector:?}")));
            }
            if channel_id.trim().is_empty() {
                return Err(ApiError::bad_request("channel_id is empty"));
            }
        }
        Target::Principal { principal_id } => {
            if app.store.principal(principal_id)?.is_none() {
                return Err(ApiError::bad_request("no principal with that ID"));
            }
        }
        Target::Participants { .. } => {}
    }
    Ok(NewRule {
        name: b.name.trim().into(),
        enabled: b.enabled,
        source: b.source.trim().into(),
        event_pattern: b.event_pattern.trim().into(),
        scope_pattern: b.scope_pattern.trim().into(),
        target: b.target,
    })
}

pub async fn admin_add_rule(
    State(app): State<AppRef>,
    Admin(_): Admin,
    Json(b): Json<RuleBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let rule = validate_rule(&app, b)?;
    let id = app.store.add_rule(&rule)?;
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

pub async fn admin_update_rule(
    State(app): State<AppRef>,
    Admin(_): Admin,
    Path(id): Path<i64>,
    Json(b): Json<RuleBody>,
) -> ApiResult<StatusCode> {
    let rule = validate_rule(&app, b)?;
    app.store.update_rule(id, &rule)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn admin_delete_rule(
    State(app): State<AppRef>,
    Admin(_): Admin,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    if app.store.delete_rule(id)? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

/// Send a test message to a rule target, to check a channel ID or a DM
/// link while the bot is set up.
pub async fn admin_test_message(
    State(app): State<AppRef>,
    Admin(p): Admin,
    Json(target): Json<Target>,
) -> ApiResult<Json<Value>> {
    let dir = app.store.directory();
    let (connector, address) = match &target {
        Target::Channel {
            connector,
            channel_id,
        } => (
            connector.clone(),
            Address::Channel {
                channel_id: channel_id.clone(),
            },
        ),
        Target::Principal { principal_id } => {
            use mercury_core::IdentityDirectory;
            let found = dir.dm_connectors(principal_id).into_iter().find_map(|c| {
                dir.account_for(principal_id, &c).map(|user_id| {
                    (
                        c,
                        Address::User {
                            user_id,
                            principal_id: principal_id.clone(),
                        },
                    )
                })
            });
            found.ok_or_else(|| {
                ApiError::bad_request("that principal has no account that can take a DM")
            })?
        }
        Target::Participants { .. } => {
            return Err(ApiError::bad_request(
                "a test needs a channel or a principal",
            ))
        }
    };
    let c = app
        .connectors
        .get(&connector)
        .ok_or_else(|| ApiError::bad_request(format!("no connector {connector:?}")))?;
    let msg = Message {
        title: "Mercury test message".into(),
        body: format!(
            "An admin ({}) sent this test from the Mercury admin page.",
            p.display_name.as_deref().unwrap_or(&p.id)
        ),
        color: Some(0x6e7781),
        ..Default::default()
    };
    c.send(&address, &msg)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(json!({"status": "sent"})))
}

pub async fn admin_audit_days(
    State(app): State<AppRef>,
    Admin(_): Admin,
) -> ApiResult<Json<Value>> {
    let days: Vec<String> = app
        .audit
        .days()
        .map_err(ApiError::internal)?
        .into_iter()
        .map(AuditLog::format_day)
        .collect();
    Ok(Json(
        json!({"days": days, "retention_days": mercury_store::audit::RETENTION_DAYS}),
    ))
}

#[derive(Deserialize)]
pub struct AuditQuery {
    day: Option<String>,
    stage: Option<String>,
    event_id: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
}

pub async fn admin_audit(
    State(app): State<AppRef>,
    Admin(_): Admin,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Value>> {
    let day = match q.day.as_deref() {
        Some(d) => {
            AuditLog::parse_day(d).ok_or_else(|| ApiError::bad_request("day must be YYYY-MM-DD"))?
        }
        None => mercury_store::now().date(),
    };
    let limit = q.limit.unwrap_or(200).min(2000);
    let needle =
        q.q.as_deref()
            .map(str::to_lowercase)
            .filter(|s| !s.is_empty());
    let records = app
        .audit
        .read_day(
            day,
            |r| {
                q.stage
                    .as_deref()
                    .is_none_or(|s| s.is_empty() || r.stage == s)
                    && q.event_id
                        .as_deref()
                        .is_none_or(|e| e.is_empty() || r.event_id.as_deref() == Some(e))
                    && needle.as_deref().is_none_or(|n| {
                        r.event_kind
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(n)
                            || r.scope.as_deref().unwrap_or("").to_lowercase().contains(n)
                    })
            },
            limit,
        )
        .map_err(ApiError::internal)?;
    Ok(Json(
        json!({"day": AuditLog::format_day(day), "records": records}),
    ))
}
