//! HTTP plumbing: the router, errors, cookies, and the session extractors.

use std::path::Path;

use axum::extract::{DefaultBodyLimit, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use mercury_store::Principal;
use serde_json::json;
use tower_http::services::{ServeDir, ServeFile};

use crate::state::AppRef;
use crate::{api, auth, discord, oauth, webhooks};

pub const SESSION_COOKIE: &str = "mercury_session";
pub const FLOW_COOKIE: &str = "mercury_flow";
/// Each state-changing API request must carry this header. A cross-site
/// form cannot set it, and a cross-site script cannot send it without a
/// CORS preflight, which Mercury never allows.
pub const CSRF_HEADER: &str = "x-mercury-request";

/// Limit of the sign-in callback form. A sealed token is some kilobytes.
const MAX_CALLBACK_BODY: usize = 256 * 1024;

pub fn router(app: AppRef, ui_dir: Option<&Path>) -> Router {
    let api = Router::new()
        .route("/me", get(api::me))
        .route("/accounts/{provider}", delete(api::unlink))
        .route("/admin/status", get(api::admin_status))
        .route(
            "/admin/settings",
            get(api::admin_settings).put(api::admin_put_setting),
        )
        .route("/admin/principals", get(api::admin_principals))
        .route("/admin/principals/{id}/admin", put(api::admin_set_admin))
        .route(
            "/admin/rules",
            get(api::admin_rules).post(api::admin_add_rule),
        )
        .route(
            "/admin/rules/{id}",
            put(api::admin_update_rule).delete(api::admin_delete_rule),
        )
        .route("/admin/test-message", post(api::admin_test_message))
        .route("/admin/audit/days", get(api::admin_audit_days))
        .route("/admin/audit", get(api::admin_audit))
        .layer(middleware::from_fn(csrf_guard));

    let mut r = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .route("/hooks/github", post(webhooks::github))
        .route("/hooks/vcsstar", post(webhooks::vcsstar))
        // Both forms: the URL in the Discord portal may end with a slash.
        .route("/discord/interactions", post(discord::interactions))
        .route("/discord/interactions/", post(discord::interactions))
        .route("/discord/linked-roles", get(discord::linked_roles))
        .route("/discord/linked-roles/", get(discord::linked_roles))
        .route("/auth/linkkeys/start", get(auth::start))
        .route(
            "/auth/linkkeys/callback",
            post(auth::callback).layer(DefaultBodyLimit::max(MAX_CALLBACK_BODY)),
        )
        .route("/auth/logout", post(auth::logout))
        .route("/auth/link/{provider}/start", get(oauth::start))
        .route("/auth/link/{provider}/callback", get(oauth::callback))
        .nest("/api", api);

    if let Some(dir) = ui_dir {
        // The UI is a single-page app: an unknown path gives index.html.
        let index = dir.join("index.html");
        r = r.fallback_service(ServeDir::new(dir).fallback(ServeFile::new(index)));
    }
    r.layer(middleware::from_fn(security_headers))
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024))
        .with_state(app)
}

async fn readyz(State(app): State<AppRef>) -> impl IntoResponse {
    if app.is_ready() {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "stopping")
    }
}

async fn csrf_guard(req: Request, next: Next) -> Response {
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe && req.headers().get(CSRF_HEADER).is_none() {
        return ApiError::new(StatusCode::FORBIDDEN, "missing X-Mercury-Request header")
            .into_response();
    }
    next.run(req).await
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    // A page with its own policy keeps it (the LinkKeys sign-in page).
    h.entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data: https:; frame-ancestors 'none'",
        ));
    resp
}

// ---- errors ---------------------------------------------------------------

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
    pub fn bad_request(m: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, m)
    }
    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not found")
    }
    pub fn internal(e: impl std::fmt::Display) -> Self {
        tracing::error!(error = %e, "internal error");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

impl From<mercury_store::StoreError> for ApiError {
    fn from(e: mercury_store::StoreError) -> Self {
        match e {
            mercury_store::StoreError::NotFound => Self::not_found(),
            mercury_store::StoreError::Conflict(m) => Self::new(StatusCode::CONFLICT, m),
            other => Self::internal(other),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({"error": self.message}))).into_response()
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

// ---- cookies --------------------------------------------------------------

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

pub fn set_cookie(name: &str, value: &str, max_age_secs: i64, secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}"
    ))
    .expect("cookie values are URL-safe base64")
}

/// A cookie that the browser also sends with a cross-site POST: the IDP
/// posts the sign-in reply. Browsers accept `SameSite=None` only with
/// `Secure`, which they also permit on `http://localhost`.
pub fn cross_site_cookie(name: &str, value: &str, max_age_secs: i64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=None; Secure; Max-Age={max_age_secs}"
    ))
    .expect("cookie values are URL-safe base64")
}

pub fn clear_cookie(name: &str, secure: bool) -> HeaderValue {
    set_cookie(name, "", 0, secure)
}

// ---- session extractors ---------------------------------------------------

/// A signed-in principal. Rejects with 401.
pub struct Session(pub Principal);

/// A signed-in admin. Rejects with 401 or 403.
pub struct Admin(pub Principal);

impl FromRequestParts<AppRef> for Session {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &AppRef) -> Result<Self, Self::Rejection> {
        let token = cookie(&parts.headers, SESSION_COOKIE)
            .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "not signed in"))?;
        app.store
            .session_principal(&token)?
            .map(Session)
            .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "not signed in"))
    }
}

impl FromRequestParts<AppRef> for Admin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &AppRef) -> Result<Self, Self::Rejection> {
        let Session(p) = Session::from_request_parts(parts, app).await?;
        if !p.is_admin {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "admins only"));
        }
        Ok(Admin(p))
    }
}

/// A redirect that does not cache (`303 See Other`).
pub fn redirect(to: &str) -> Response {
    let mut r = StatusCode::SEE_OTHER.into_response();
    r.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(to).unwrap_or_else(|_| HeaderValue::from_static("/")),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// A redirect back to the UI with a notice in the query
/// (`/?notice=...` or `/?error=...`).
pub fn back_to_ui(kind: &str, message: &str) -> Response {
    redirect(&format!(
        "/?{kind}={}",
        mercury_linkkeys::urlencode(message)
    ))
}
