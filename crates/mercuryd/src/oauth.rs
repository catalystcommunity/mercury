//! Link an outside account (Discord, GitHub) to the signed-in LinkKeys
//! principal with an OAuth 2.0 authorization code flow.
//!
//! The link is only made while a LinkKeys session is active, and the flow
//! state is bound both to that principal and to the browser. The provider
//! tokens are sealed (AES-256-GCM) before they go in the database, so a
//! later feature can act for the person ("on behalf of").

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::Response;
use mercury_core::ExternalAccount;
use mercury_store::{random_token, token_hash, PendingFlow};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::config;
use crate::state::AppRef;
use crate::web::{back_to_ui, clear_cookie, cookie, redirect, set_cookie, Session, FLOW_COOKIE};

const FLOW_TTL: time::Duration = time::Duration::minutes(10);

/// Provider endpoints. Real values by default; tests replace them.
#[derive(Clone, Debug)]
pub struct Endpoints {
    pub discord_authorize: String,
    pub discord_token: String,
    pub discord_user: String,
    /// Discord REST base, for the role connection (user token).
    pub discord_api: String,
    pub github_authorize: String,
    pub github_token: String,
    pub github_user: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            discord_authorize: "https://discord.com/oauth2/authorize".into(),
            discord_token: "https://discord.com/api/oauth2/token".into(),
            discord_user: "https://discord.com/api/v10/users/@me".into(),
            discord_api: mercury_discord::API_BASE.into(),
            github_authorize: "https://github.com/login/oauth/authorize".into(),
            github_token: "https://github.com/login/oauth/access_token".into(),
            github_user: "https://api.github.com/user".into(),
        }
    }
}

/// One provider, resolved from settings and secrets.
pub struct Provider {
    pub key: &'static str,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: String,
    pub authorize: String,
    pub token: String,
    pub user: String,
}

/// Providers that can link. `None` when the provider is unknown or not
/// configured.
pub fn provider(app: &AppRef, key: &str) -> Option<Provider> {
    let e = &app.oauth_endpoints;
    let (key, client_id, secret, scopes, default_scopes, authorize, token, user) = match key {
        "discord" => (
            "discord",
            config::get(&app.store, "discord.client_id"),
            app.secrets.discord_client_secret.clone(),
            config::get(&app.store, "discord.oauth_scopes"),
            "identify",
            &e.discord_authorize,
            &e.discord_token,
            &e.discord_user,
        ),
        "github" => (
            "github",
            config::get(&app.store, "github.client_id"),
            app.secrets.github_client_secret.clone(),
            config::get(&app.store, "github.oauth_scopes"),
            "read:user",
            &e.github_authorize,
            &e.github_token,
            &e.github_user,
        ),
        _ => return None,
    };
    Some(Provider {
        key,
        client_id: client_id?,
        client_secret: secret?,
        scopes: scopes.unwrap_or_else(|| default_scopes.into()),
        authorize: authorize.clone(),
        token: token.clone(),
        user: user.clone(),
    })
}

pub const PROVIDERS: &[&str] = &["discord", "github"];

fn redirect_uri(public: &str, provider: &str) -> String {
    format!("{public}/auth/link/{provider}/callback")
}

/// The `return_to` mark of a link flow that also sets the Discord role
/// connection (Linked Roles).
pub const LINKED_ROLES: &str = "discord:linked-roles";

pub async fn start(
    State(app): State<AppRef>,
    session: Result<Session, crate::web::ApiError>,
    Path(key): Path<String>,
) -> Response {
    let Ok(Session(principal)) = session else {
        return back_to_ui("error", "Sign in with LinkKeys first");
    };
    begin(&app, &principal, &key, None)
}

/// Start a link flow for the signed-in principal. With `purpose`
/// [`LINKED_ROLES`], Discord also grants the role connection scope.
pub fn begin(
    app: &AppRef,
    principal: &mercury_store::Principal,
    key: &str,
    purpose: Option<&str>,
) -> Response {
    let Some(public) = config::public_url(&app.store) else {
        return back_to_ui("error", "Mercury has no public_url setting");
    };
    let Some(mut p) = provider(app, key) else {
        return back_to_ui(
            "error",
            &format!("Linking {key} accounts is not configured"),
        );
    };
    if purpose == Some(LINKED_ROLES) {
        let scope = mercury_discord::linked_roles::SCOPE;
        if !p.scopes.split_whitespace().any(|s| s == scope) {
            p.scopes = format!("{} {scope}", p.scopes);
        }
    }
    let state = random_token();
    let binding = random_token();
    let flow = PendingFlow {
        kind: format!("oauth:{}", p.key),
        binding_hash: token_hash(&binding),
        nonce: None,
        domain: None,
        principal_id: Some(principal.id.clone()),
        return_to: purpose.map(str::to_string),
        expires_at: mercury_store::now() + FLOW_TTL,
    };
    if let Err(e) = app.store.put_pending(&state, &flow) {
        tracing::error!(error = %e, "store pending link");
        return back_to_ui("error", "Linking failed");
    }
    let enc = mercury_linkkeys::urlencode;
    let url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&prompt=consent",
        p.authorize,
        enc(&p.client_id),
        enc(&redirect_uri(&public, p.key)),
        enc(&p.scopes),
        enc(&state),
    );
    let mut resp = redirect(&url);
    resp.headers_mut().append(
        header::SET_COOKIE,
        set_cookie(
            FLOW_COOKIE,
            &binding,
            FLOW_TTL.whole_seconds(),
            app.secure_cookies(),
        ),
    );
    resp
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

pub async fn callback(
    State(app): State<AppRef>,
    headers: HeaderMap,
    session: Result<Session, crate::web::ApiError>,
    Path(key): Path<String>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Ok(Session(principal)) = session else {
        return back_to_ui(
            "error",
            "Your Mercury session ended. Sign in and link again.",
        );
    };
    let Some(state) = q.state else {
        return back_to_ui("error", "The link reply has no state");
    };
    let flow = match app.store.take_pending(&state) {
        Ok(Some(f)) if f.kind == format!("oauth:{key}") => f,
        Ok(_) => return back_to_ui("error", "The link expired or was already used. Try again."),
        Err(e) => {
            tracing::error!(error = %e, "take pending link");
            return back_to_ui("error", "Linking failed");
        }
    };
    let bound = cookie(&headers, FLOW_COOKIE).map(|b| token_hash(&b) == flow.binding_hash);
    if bound != Some(true) || flow.principal_id.as_deref() != Some(principal.id.as_str()) {
        return back_to_ui(
            "error",
            "The link started in another browser or session. Try again.",
        );
    }
    if let Some(err) = q.error {
        return back_to_ui("error", &format!("{key} refused the link: {err}"));
    }
    let Some(code) = q.code else {
        return back_to_ui("error", "The link reply has no code");
    };
    let (Some(p), Some(public)) = (provider(&app, &key), config::public_url(&app.store)) else {
        return back_to_ui(
            "error",
            &format!("Linking {key} accounts is not configured"),
        );
    };

    let tokens = match exchange(&app, &p, &public, &code).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(provider = key, error = %e, "oauth code exchange failed");
            return back_to_ui("error", &format!("{key} did not accept the link"));
        }
    };
    let access = tokens
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let user = match fetch_user(&app, &p, &access).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(provider = key, error = %e, "oauth user fetch failed");
            return back_to_ui("error", &format!("Could not read your {key} account"));
        }
    };

    let scopes = tokens
        .get("scope")
        .and_then(Value::as_str)
        .map(str::to_string);
    let sealed = app.sealer.as_ref().map(|s| {
        let expires_at = tokens
            .get("expires_in")
            .and_then(Value::as_i64)
            .map(|secs| (mercury_store::now() + time::Duration::seconds(secs)).unix_timestamp());
        let plain = json!({
            "access_token": access,
            "refresh_token": tokens.get("refresh_token"),
            "expires_at": expires_at,
        });
        s.seal(
            plain.to_string().as_bytes(),
            &format!("{key}:{}", principal.id),
        )
    });
    if sealed.is_none() {
        tracing::warn!(
            "SECRET_MERCURY__TOKEN_KEY is not set: the link is kept, the provider token is not"
        );
    }
    let account = ExternalAccount {
        provider: p.key.into(),
        external_id: user.0,
    };
    let result = app.store.link_account(
        &principal.id,
        &account,
        Some(&user.1),
        scopes.as_deref(),
        sealed.as_deref(),
    );
    let secure = app.secure_cookies();
    let linked_roles = key == "discord" && flow.return_to.as_deref() == Some(LINKED_ROLES);
    let mut resp = match result {
        Ok(_) if linked_roles => match set_role_connection(&app, &p, &principal, &access).await {
            Ok(()) => back_to_ui(
                "notice",
                &format!(
                    "Linked Discord account {}. Discord now shows your verified LinkKeys identity. You can go back to Discord.",
                    user.1
                ),
            ),
            Err(e) => {
                tracing::warn!(error = %e, "discord role connection failed");
                back_to_ui(
                    "error",
                    &format!("Linked Discord account {}, but Discord did not take the role connection. Try again from Discord.", user.1),
                )
            }
        },
        Ok(_) => back_to_ui("notice", &format!("Linked {key} account {}", user.1)),
        Err(mercury_store::StoreError::Conflict(m)) => back_to_ui("error", &m),
        Err(e) => {
            tracing::error!(error = %e, "link account");
            back_to_ui("error", "Linking failed")
        }
    };
    resp.headers_mut()
        .append(header::SET_COOKIE, clear_cookie(FLOW_COOKIE, secure));
    resp
}

/// Set the Linked Roles connection of the person, with their token.
async fn set_role_connection(
    app: &AppRef,
    p: &Provider,
    principal: &mercury_store::Principal,
    access: &str,
) -> anyhow::Result<()> {
    let name = format!(
        "{}@{}",
        principal
            .handle
            .as_deref()
            .unwrap_or(&principal.identity.user_id),
        principal.identity.domain
    );
    let url = format!(
        "{}/users/@me/applications/{}/role-connection",
        app.oauth_endpoints.discord_api.trim_end_matches('/'),
        p.client_id
    );
    let resp = app
        .http
        .put(&url)
        .bearer_auth(access)
        .json(&mercury_discord::linked_roles::connection(&name))
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        let body: String = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect();
        anyhow::bail!("role-connection {status}: {body}");
    }
    Ok(())
}

async fn exchange(app: &AppRef, p: &Provider, public: &str, code: &str) -> anyhow::Result<Value> {
    let resp = app
        .http
        .post(&p.token)
        .header("Accept", "application/json")
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &redirect_uri(public, p.key)),
            ("client_id", &p.client_id),
            ("client_secret", &p.client_secret),
        ])
        .send()
        .await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() || v.get("access_token").and_then(Value::as_str).is_none() {
        // GitHub answers 200 with an `error` field.
        anyhow::bail!(
            "token endpoint {status}: {}",
            v.get("error")
                .and_then(Value::as_str)
                .unwrap_or("no access_token")
        );
    }
    Ok(v)
}

/// The stable account ID and the display name.
async fn fetch_user(app: &AppRef, p: &Provider, access: &str) -> anyhow::Result<(String, String)> {
    let resp = app
        .http
        .get(&p.user)
        .bearer_auth(access)
        .header("Accept", "application/json")
        .header("User-Agent", "mercury")
        .send()
        .await?
        .error_for_status()?;
    let v: Value = resp.json().await?;
    let id = match v.get("id") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => anyhow::bail!("user reply has no id"),
    };
    let name = v
        .get("login")
        .or_else(|| v.get("username"))
        .and_then(Value::as_str)
        .unwrap_or(&id)
        .to_string();
    Ok((id, name))
}
