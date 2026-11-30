//! Webhook intake. Verify, de-duplicate, normalize, audit, queue. The
//! reply goes back fast (GitHub waits 10 s at most); the dispatcher sends.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use mercury_core::Event;
use mercury_store::audit::AuditRecord;
use serde_json::{json, Value};

use crate::config;
use crate::state::AppRef;

type Reply = (StatusCode, Json<Value>);

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn rec(source: &str, stage: &str, detail: Value) -> AuditRecord {
    AuditRecord {
        at: mercury_store::now(),
        stage: stage.into(),
        source: source.into(),
        event_id: None,
        event_kind: None,
        scope: None,
        detail,
    }
}

/// Audit a refused signature (no payload: it is not authenticated).
fn rejected(app: &AppRef, source: &str, reason: String, no_secret: bool, detail: Value) -> Reply {
    let mut d = detail;
    d["reason"] = json!(reason);
    app.audit(rec(source, "rejected", d));
    let status = if no_secret {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::UNAUTHORIZED
    };
    (status, Json(json!({"error": reason})))
}

/// `Some(reply)` when this delivery was seen before.
fn duplicate(app: &AppRef, source: &str, key: Option<&str>, detail: Value) -> Option<Reply> {
    let key = key?;
    match app.store.first_delivery(source, key) {
        Ok(true) => None,
        Ok(false) => {
            app.audit(rec(source, "duplicate", detail));
            Some((StatusCode::OK, Json(json!({"status": "duplicate"}))))
        }
        Err(e) => {
            tracing::error!(error = %e, "delivery de-duplication failed; processing anyway");
            None
        }
    }
}

async fn accept(app: &AppRef, event: Event) -> Reply {
    app.audit(AuditRecord {
        at: mercury_store::now(),
        stage: "received".into(),
        source: event.source.clone(),
        event_id: Some(event.id.clone()),
        event_kind: Some(event.kind.clone()),
        scope: event.scope.clone(),
        detail: serde_json::to_value(&event).unwrap_or(Value::Null),
    });
    let id = event.id.clone();
    if app.queue.send(event).await.is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "stopping"})),
        );
    }
    (
        StatusCode::ACCEPTED,
        Json(json!({"status": "queued", "event_id": id})),
    )
}

/// Audit a verified delivery that a setting says to drop.
fn ignored(app: &AppRef, source: &str, reason: &str, detail: Value) -> Reply {
    let mut d = detail;
    d["reason"] = json!(reason);
    app.audit(rec(source, "ignored", d));
    (
        StatusCode::OK,
        Json(json!({"status": "ignored", "reason": reason})),
    )
}

fn skip_mirrored(app: &AppRef) -> bool {
    config::get(&app.store, "vcsstar.skip_mirrored").is_some_and(|v| v == "true")
}

fn bad_payload(app: &AppRef, source: &str, reason: String, delivery: Option<&str>) -> Reply {
    app.audit(rec(
        source,
        "rejected",
        json!({"reason": reason, "delivery": delivery}),
    ));
    (StatusCode::BAD_REQUEST, Json(json!({"error": reason})))
}

pub async fn github(State(app): State<AppRef>, headers: HeaderMap, body: Bytes) -> Reply {
    const SRC: &str = mercury_github::SOURCE;
    let delivery = header(&headers, "x-github-delivery");
    let event_name = header(&headers, "x-github-event").unwrap_or("");
    let secret = app.secrets.github_webhook_secret.as_deref().unwrap_or("");

    if let Err(e) = mercury_github::verify_signature(
        secret.as_bytes(),
        header(&headers, "x-hub-signature-256"),
        &body,
    ) {
        let no_secret = matches!(e, mercury_github::WebhookError::NoSecret);
        return rejected(
            &app,
            SRC,
            e.to_string(),
            no_secret,
            json!({"delivery": delivery, "event": event_name, "bytes": body.len()}),
        );
    }
    if event_name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "missing X-GitHub-Event"})),
        );
    }
    if skip_mirrored(&app) && mercury_github::mirrored_from_vcsstar(&body) {
        return ignored(
            &app,
            SRC,
            "mirror of a VCSStar item",
            json!({"delivery": delivery, "event": event_name}),
        );
    }
    if let Some(r) = duplicate(
        &app,
        SRC,
        delivery,
        json!({"delivery": delivery, "event": event_name}),
    ) {
        return r;
    }
    match mercury_github::normalize(event_name, delivery, &body) {
        Ok(event) => accept(&app, event).await,
        Err(e) => bad_payload(&app, SRC, e.to_string(), delivery),
    }
}

/// A VCSStar HTTPS hook endpoint with content type JSON. De-duplication
/// uses the event's `lane:seq`, so a retry or a second endpoint for the
/// same event does nothing.
pub async fn vcsstar(State(app): State<AppRef>, headers: HeaderMap, body: Bytes) -> Reply {
    const SRC: &str = mercury_vcsstar::SOURCE;
    let delivery = header(&headers, "x-vcsstar-delivery");
    let event_name = header(&headers, "x-vcsstar-event").unwrap_or("");
    let secret = app.secrets.vcsstar_webhook_secret.as_deref().unwrap_or("");

    if let Err(e) = mercury_vcsstar::verify_signature(
        secret.as_bytes(),
        header(&headers, "x-vcsstar-signature-256"),
        &body,
    ) {
        let no_secret = matches!(e, mercury_vcsstar::WebhookError::NoSecret);
        return rejected(
            &app,
            SRC,
            e.to_string(),
            no_secret,
            json!({"delivery": delivery, "event": event_name, "bytes": body.len()}),
        );
    }
    if skip_mirrored(&app) && mercury_vcsstar::mirrored_from_github(&body) {
        return ignored(
            &app,
            SRC,
            "import of a GitHub item",
            json!({"delivery": delivery, "event": event_name}),
        );
    }
    let key = mercury_vcsstar::delivery_key(&body);
    if let Some(r) = duplicate(
        &app,
        SRC,
        key.as_deref().or(delivery),
        json!({"delivery": delivery, "event": event_name, "key": key}),
    ) {
        return r;
    }
    let web = config::get(&app.store, "vcsstar.web_url");
    match mercury_vcsstar::normalize(delivery, &body, web.as_deref()) {
        Ok(event) => accept(&app, event).await,
        Err(e) => bad_payload(&app, SRC, e.to_string(), delivery),
    }
}
