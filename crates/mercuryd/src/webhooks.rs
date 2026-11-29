//! Webhook intake. Verify, de-duplicate, normalize, audit, queue. The
//! reply goes back fast (GitHub waits 10 s at most); the dispatcher sends.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use mercury_store::audit::AuditRecord;
use serde_json::{json, Value};

use crate::state::AppRef;

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn rec(stage: &str, detail: Value) -> AuditRecord {
    AuditRecord {
        at: mercury_store::now(),
        stage: stage.into(),
        source: mercury_github::SOURCE.into(),
        event_id: None,
        event_kind: None,
        scope: None,
        detail,
    }
}

pub async fn github(
    State(app): State<AppRef>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let delivery = header(&headers, "x-github-delivery");
    let event_name = header(&headers, "x-github-event").unwrap_or("");
    let secret = app.secrets.github_webhook_secret.as_deref().unwrap_or("");

    if let Err(e) = mercury_github::verify_signature(
        secret.as_bytes(),
        header(&headers, "x-hub-signature-256"),
        &body,
    ) {
        // No payload in the audit: it is not authenticated.
        app.audit(rec(
            "rejected",
            json!({"reason": e.to_string(), "delivery": delivery, "event": event_name, "bytes": body.len()}),
        ));
        let status = if matches!(e, mercury_github::WebhookError::NoSecret) {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::UNAUTHORIZED
        };
        return (status, Json(json!({"error": e.to_string()})));
    }
    if event_name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "missing X-GitHub-Event"})),
        );
    }
    if let Some(d) = delivery {
        match app.store.first_delivery(mercury_github::SOURCE, d) {
            Ok(true) => {}
            Ok(false) => {
                app.audit(rec(
                    "duplicate",
                    json!({"delivery": d, "event": event_name}),
                ));
                return (StatusCode::OK, Json(json!({"status": "duplicate"})));
            }
            Err(e) => {
                tracing::error!(error = %e, "delivery de-duplication failed; processing anyway")
            }
        }
    }
    let event = match mercury_github::normalize(event_name, delivery, &body) {
        Ok(e) => e,
        Err(e) => {
            app.audit(rec(
                "rejected",
                json!({"reason": e.to_string(), "delivery": delivery}),
            ));
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": e.to_string()})),
            );
        }
    };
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
