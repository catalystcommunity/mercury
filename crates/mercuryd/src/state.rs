use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use mercury_core::{Connector, Event};
use mercury_store::audit::{AuditLog, AuditRecord};
use mercury_store::seal::Sealer;
use mercury_store::Store;
use tokio::sync::mpsc;

use crate::config::Secrets;

pub struct App {
    pub store: Arc<Store>,
    pub audit: Arc<AuditLog>,
    pub secrets: Secrets,
    pub sealer: Option<Sealer>,
    pub connectors: HashMap<String, Arc<dyn Connector>>,
    pub http: reqwest::Client,
    pub queue: mpsc::Sender<Event>,
    pub ready: AtomicBool,
    /// OAuth endpoints; tests point them at a fake.
    pub oauth_endpoints: crate::oauth::Endpoints,
}

pub type AppRef = Arc<App>;

impl App {
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    /// Write an audit record. A failed write is logged, not returned: the
    /// audit log must not stop delivery.
    pub fn audit(&self, rec: AuditRecord) {
        if let Err(e) = self.audit.append(&rec) {
            tracing::error!(error = %e, stage = rec.stage, "audit write failed");
        }
    }

    /// Whether cookies get the `Secure` flag: always, unless the public URL
    /// is plain HTTP (local development).
    pub fn secure_cookies(&self) -> bool {
        !crate::config::public_url(&self.store)
            .map(|u| u.starts_with("http://"))
            .unwrap_or(false)
    }
}
