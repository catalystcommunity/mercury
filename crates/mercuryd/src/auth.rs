//! LinkKeys sign-in. This is the only way to sign in to Mercury.
//!
//! 1. `GET /auth/linkkeys/start?login=you@example.org`: parse the login
//!    name, check the domain allowlist, make a nonce and a state, bind the
//!    state to a new browser cookie, ask the RP to sign the request, and
//!    answer with a page that posts the request to the IDP of the domain.
//! 2. The browser comes back with `POST /auth/linkkeys/callback?state=..` and
//!    the form field `encrypted_token`. This is a cross-site POST, so the
//!    flow cookie is `SameSite=None`.
//!    Take the pending state (single use), check the browser binding, have
//!    the RP decrypt and verify, check the assertion, fetch the required
//!    claims (handle, display name, email, each verified by the home
//!    domain), and make a session.

use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{Html, IntoResponse, Response};
use mercury_core::LinkKeysIdentity;
use mercury_linkkeys::{RpConfig, TcpRpCaller};
use mercury_store::{random_token, token_hash, PendingFlow, Profile};
use serde::Deserialize;

use crate::config;
use crate::state::AppRef;
use crate::web::{
    back_to_ui, clear_cookie, cookie, cross_site_cookie, redirect, set_cookie, FLOW_COOKIE,
    SESSION_COOKIE,
};

const FLOW_TTL: time::Duration = time::Duration::minutes(10);
pub const SESSION_TTL: time::Duration = time::Duration::days(7);

pub fn rp_config(app: &AppRef) -> RpConfig {
    RpConfig {
        address: config::get(&app.store, "linkkeys.rp_address").unwrap_or_default(),
        fingerprints: config::list(&app.store, "linkkeys.rp_fingerprints"),
        rp_domain: config::get(&app.store, "linkkeys.rp_domain").unwrap_or_default(),
        application_id: config::get(&app.store, "linkkeys.application_id")
            .unwrap_or_else(|| "mercury".into()),
        api_key: app.secrets.linkkeys_api_key.clone().unwrap_or_default(),
    }
}

fn domain_allowed(app: &AppRef, domain: &str) -> bool {
    let allowed = config::list(&app.store, "linkkeys.allowed_domains");
    allowed.is_empty() || allowed.iter().any(|d| d.eq_ignore_ascii_case(domain))
}

#[derive(Deserialize)]
pub struct StartQuery {
    login: String,
    /// A local path to open after the sign-in.
    return_to: Option<String>,
}

/// A path on this origin, or nothing: never a redirect to another site.
pub(crate) fn local_path(p: Option<&str>) -> Option<String> {
    let p = p?.trim();
    let ok = p.starts_with('/')
        && !p.starts_with("//")
        && !p.starts_with("/\\")
        && p.len() <= 512
        && !p.chars().any(|c| c.is_control() || c == '\\');
    ok.then(|| p.to_string())
}

pub async fn start(State(app): State<AppRef>, Query(q): Query<StartQuery>) -> Response {
    let Some(public) = config::public_url(&app.store) else {
        return back_to_ui("error", "Mercury has no public_url setting");
    };
    let input = match mercury_linkkeys::parse_identity_input(&q.login) {
        Ok(i) => i,
        Err(e) => return back_to_ui("error", &e.to_string()),
    };
    let domain = input.domain.to_ascii_lowercase();
    if !domain_allowed(&app, &domain) {
        return back_to_ui("error", "This LinkKeys domain cannot sign in to Mercury");
    }
    let cfg = rp_config(&app);
    if cfg.rp_domain.is_empty() {
        return back_to_ui(
            "error",
            "LinkKeys login is not configured (linkkeys.rp_domain)",
        );
    }
    let caller = match TcpRpCaller::new(&cfg) {
        Ok(c) => c,
        Err(e) => return back_to_ui("error", &e.to_string()),
    };

    let state = random_token();
    let nonce = random_token();
    let binding = random_token();
    let callback = format!("{public}/auth/linkkeys/callback?state={state}");
    let username = input.username.clone();
    let nonce_for_rp = nonce.clone();
    let domain_for_dns = domain.clone();
    let signed = tokio::task::spawn_blocking(move || {
        let rp = mercury_linkkeys::Rp { caller: &caller };
        let signed = rp.sign_request(&callback, &nonce_for_rp)?;
        Ok::<_, mercury_linkkeys::LoginError>((
            signed,
            mercury_linkkeys::browser_base(&domain_for_dns),
        ))
    })
    .await;
    let (signed_request, base) = match signed {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "linkkeys sign-request failed");
            return back_to_ui("error", "The LinkKeys RP did not sign the request");
        }
        Err(e) => {
            tracing::error!(error = %e, "sign-request task failed");
            return back_to_ui("error", "Sign-in failed");
        }
    };
    let flow = PendingFlow {
        kind: "linkkeys".into(),
        binding_hash: token_hash(&binding),
        nonce: Some(nonce),
        domain: Some(domain),
        principal_id: None,
        return_to: local_path(q.return_to.as_deref()),
        expires_at: mercury_store::now() + FLOW_TTL,
    };
    if let Err(e) = app.store.put_pending(&state, &flow) {
        tracing::error!(error = %e, "store pending login");
        return back_to_ui("error", "Sign-in failed");
    }
    let mut resp = authorize_response(&base, &signed_request, username.as_deref());
    resp.headers_mut().append(
        header::SET_COOKIE,
        cross_site_cookie(FLOW_COOKIE, &binding, FLOW_TTL.whole_seconds()),
    );
    resp
}

/// The page that posts the signed request to the IDP, with a CSP that
/// permits only its own script.
pub(crate) fn authorize_response(
    base: &str,
    signed_request: &str,
    username: Option<&str>,
) -> Response {
    let nonce = random_token();
    let page = mercury_linkkeys::authorize_page(base, signed_request, username, &nonce);
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; base-uri 'none'; frame-ancestors 'none'"
    );
    (
        [
            (header::CONTENT_SECURITY_POLICY, csp),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        Html(page),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    state: String,
}

#[derive(Deserialize)]
pub struct CallbackForm {
    encrypted_token: Option<String>,
}

pub async fn callback(
    State(app): State<AppRef>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
    Form(form): Form<CallbackForm>,
) -> Response {
    let flow = match app.store.take_pending(&q.state) {
        Ok(Some(f)) if f.kind == "linkkeys" => f,
        Ok(_) => {
            return back_to_ui(
                "error",
                "The sign-in expired or was already used. Try again.",
            )
        }
        Err(e) => {
            tracing::error!(error = %e, "take pending login");
            return back_to_ui("error", "Sign-in failed");
        }
    };
    // Login CSRF: the browser that finishes must be the one that started.
    let bound = cookie(&headers, FLOW_COOKIE).map(|b| token_hash(&b) == flow.binding_hash);
    if bound != Some(true) {
        return back_to_ui(
            "error",
            "The sign-in started in another browser. Try again.",
        );
    }
    let Some(token) = form.encrypted_token else {
        return back_to_ui("error", "The sign-in reply has no token");
    };
    let (Some(domain), Some(nonce)) = (flow.domain, flow.nonce) else {
        return back_to_ui("error", "Sign-in failed");
    };

    let cfg = rp_config(&app);
    let verified = tokio::task::spawn_blocking(move || {
        let caller = TcpRpCaller::new(&cfg)?;
        let rp = mercury_linkkeys::Rp { caller: &caller };
        let api_base = mercury_linkkeys::browser_base(&domain);
        mercury_linkkeys::complete_login(&rp, &cfg, &token, &domain, &nonce, &api_base)
    })
    .await;
    let login = match verified {
        Ok(Ok(l)) => l,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "linkkeys login refused");
            if matches!(&e, mercury_linkkeys::LoginError::Refused(m) if m.starts_with("required_claim_unverified"))
                || matches!(&e, mercury_linkkeys::LoginError::Invalid(m) if m.starts_with("no verified"))
            {
                return back_to_ui(
                    "error",
                    "Mercury needs a handle, a display name, and an email address that your home domain has verified. Add them to your LinkKeys account, then sign in again.",
                );
            }
            return back_to_ui("error", "LinkKeys did not verify the sign-in");
        }
        Err(e) => {
            tracing::error!(error = %e, "complete-login task failed");
            return back_to_ui("error", "Sign-in failed");
        }
    };
    // The domain may have changed the allowlist between start and finish.
    if !domain_allowed(&app, &login.domain) {
        return back_to_ui("error", "This LinkKeys domain cannot sign in to Mercury");
    }

    let identity = LinkKeysIdentity {
        domain: login.domain,
        user_id: login.user_id,
    };
    let session = app
        .store
        .upsert_principal(
            &identity,
            &Profile {
                display_name: Some(&login.display_name),
                handle: Some(&login.handle),
                email: Some(&login.email),
            },
        )
        .and_then(|p| {
            if app.store.apply_admin_grant(&p)? {
                tracing::info!(principal = %p.id, "admin grant applied at first login");
            }
            app.store.create_session(&p.id, SESSION_TTL)
        });
    let session = match session {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "create session");
            return back_to_ui("error", "Sign-in failed");
        }
    };
    let secure = app.secure_cookies();
    let mut resp = redirect(flow.return_to.as_deref().unwrap_or("/"));
    let h = resp.headers_mut();
    h.append(
        header::SET_COOKIE,
        set_cookie(
            SESSION_COOKIE,
            &session,
            SESSION_TTL.whole_seconds(),
            secure,
        ),
    );
    h.append(header::SET_COOKIE, cross_site_cookie(FLOW_COOKIE, "", 0));
    resp
}

pub async fn logout(State(app): State<AppRef>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(tok) = cookie(&headers, SESSION_COOKIE) {
        if let Err(e) = app.store.delete_session(&tok) {
            tracing::error!(error = %e, "delete session");
        }
    }
    let mut resp = redirect("/");
    resp.headers_mut().append(
        header::SET_COOKIE,
        clear_cookie(SESSION_COOKIE, app.secure_cookies()),
    );
    resp
}
