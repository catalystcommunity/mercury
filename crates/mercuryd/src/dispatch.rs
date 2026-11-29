//! The dispatcher: route each event, send each delivery, audit each step.
//!
//! The queue is in memory. An event that is in the queue when the process
//! stops is lost after the drain timeout; the audit log shows it as
//! `received` with no `routed` record. A durable queue is planned (see
//! docs/architecture.md).

use std::time::Duration;

use mercury_core::{router, ConnectorError, Delivery, Event};
use mercury_store::audit::AuditRecord;
use serde_json::json;
use tokio::sync::{mpsc, watch};

use crate::state::AppRef;

const SEND_ATTEMPTS: u32 = 3;

/// Run until `stop` turns true, then close the queue (new sends fail),
/// process what is left, and return. The app holds the queue sender, so
/// the queue cannot close by itself.
pub async fn run(app: AppRef, mut rx: mpsc::Receiver<Event>, mut stop: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Some(event) => process(&app, &event).await,
                None => break,
            },
            _ = async { let _ = stop.wait_for(|s| *s).await; } => {
                rx.close();
                while let Some(event) = rx.recv().await {
                    process(&app, &event).await;
                }
                break;
            }
        }
    }
    tracing::info!("dispatcher stopped: queue drained");
}

fn record(event: &Event, stage: &str, detail: serde_json::Value) -> AuditRecord {
    AuditRecord {
        at: mercury_store::now(),
        stage: stage.into(),
        source: event.source.clone(),
        event_id: Some(event.id.clone()),
        event_kind: Some(event.kind.clone()),
        scope: event.scope.clone(),
        detail,
    }
}

pub async fn process(app: &AppRef, event: &Event) {
    let routed = {
        let rules = match app.store.rules() {
            Ok(r) => r,
            Err(e) => {
                app.audit(record(
                    event,
                    "failed",
                    json!({"error": format!("load rules: {e}")}),
                ));
                return;
            }
        };
        router::route(event, &rules, &app.store.directory())
    };
    app.audit(record(
        event,
        "routed",
        json!({"deliveries": routed.deliveries, "skips": routed.skips.iter().map(|s| json!({"rule_id": s.rule_id, "reason": s.reason})).collect::<Vec<_>>()}),
    ));
    for d in &routed.deliveries {
        let result = send(app, d, event).await;
        match result {
            Ok(attempts) => app.audit(record(
                event,
                "delivered",
                json!({"delivery": d, "attempts": attempts}),
            )),
            Err(e) => {
                tracing::warn!(event = %event.id, connector = %d.connector, error = %e, "delivery failed");
                app.audit(record(
                    event,
                    "failed",
                    json!({"delivery": d, "error": e.to_string()}),
                ));
            }
        }
    }
}

async fn send(app: &AppRef, d: &Delivery, event: &Event) -> Result<u32, ConnectorError> {
    let connector = app
        .connectors
        .get(&d.connector)
        .ok_or_else(|| ConnectorError::NotConfigured(format!("no connector {:?}", d.connector)))?;
    let mut attempt = 0;
    loop {
        attempt += 1;
        match connector.send(&d.address, &event.message).await {
            Ok(()) => return Ok(attempt),
            // Only a transport fault or a server error is worth another try.
            Err(ConnectorError::Transport(_))
            | Err(ConnectorError::Refused {
                status: 500..=599, ..
            }) if attempt < SEND_ATTEMPTS => {
                tokio::time::sleep(Duration::from_millis(500 * 2u64.pow(attempt))).await;
            }
            Err(e) => return Err(e),
        }
    }
}
