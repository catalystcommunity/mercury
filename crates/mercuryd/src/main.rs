//! `mercuryd`: the Mercury server and its admin CLI.

mod api;
mod auth;
mod config;
mod discord;
mod dispatch;
mod oauth;
mod state;
mod web;
mod webhooks;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use mercury_core::{Connector, Event};
use mercury_store::audit::AuditLog;
use mercury_store::seal::Sealer;
use mercury_store::Store;
use serde::Deserialize;
use tokio::sync::mpsc;

use crate::config::{ProcessEnv, Secrets};
use crate::state::{App, AppRef};

#[derive(Parser)]
#[command(
    name = "mercuryd",
    version,
    about = "Mercury: route events and notifications between systems"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server (MERCURY_LISTEN, MERCURY_DATA_DIR, MERCURY_UI_DIR).
    Serve,
    /// Read or change instance settings in the database.
    Settings {
        #[command(subcommand)]
        cmd: SettingsCmd,
    },
    /// Manage admins.
    Admin {
        #[command(subcommand)]
        cmd: AdminCmd,
    },
    /// Manage routing rules.
    Rules {
        #[command(subcommand)]
        cmd: RulesCmd,
    },
    /// Apply a bootstrap document from stdin (JSON: settings, admin_grants,
    /// rules). Safe to run again: it sets settings, adds grants, and adds
    /// rules whose name is not in use.
    Bootstrap,
}

#[derive(Subcommand)]
enum SettingsCmd {
    /// List the settings that have a value.
    List,
    /// List each known key with its description.
    Keys,
    Get {
        key: String,
    },
    Set {
        key: String,
        value: String,
    },
    Unset {
        key: String,
    },
}

#[derive(Subcommand)]
enum AdminCmd {
    /// Make a LinkKeys identity an admin. Give the user ID, the verified
    /// email, or the verified handle. A user ID grant applies now if the
    /// identity signed in before; otherwise each grant applies at the next
    /// sign-in. An email or handle grant is then pinned to the user ID.
    Grant {
        domain: String,
        /// LinkKeys user ID, verified email, or verified handle.
        user_id: String,
    },
    /// Remove a grant that has not applied yet (by user ID, email, or
    /// handle). It does not take the admin role from a principal.
    Revoke {
        domain: String,
        /// LinkKeys user ID, email, or handle, as in the grant.
        user_id: String,
    },
    /// List principals and their admin role.
    List,
}

#[derive(Subcommand)]
enum RulesCmd {
    List,
    /// Add a rule from a JSON document, for example
    /// '{"name":"PRs","event_pattern":"pull_request.*","scope_pattern":"catalystcommunity/*",
    ///   "target":{"type":"channel","connector":"discord","channel_id":"123"}}'
    Add {
        json: String,
    },
    Delete {
        id: i64,
    },
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=warn".into()),
        )
        .json()
        .init();
    let cli = Cli::parse();
    let env = ProcessEnv::from_env();
    std::fs::create_dir_all(&env.data_dir)
        .with_context(|| format!("create data dir {}", env.data_dir.display()))?;
    match cli.cmd {
        Cmd::Serve => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(serve(env)),
        Cmd::Settings { cmd } => settings_cmd(&open_store(&env)?, cmd),
        Cmd::Admin { cmd } => admin_cmd(&open_store(&env)?, cmd),
        Cmd::Rules { cmd } => rules_cmd(&open_store(&env)?, cmd),
        Cmd::Bootstrap => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            bootstrap(&open_store(&env)?, &s)
        }
    }
}

fn open_store(env: &ProcessEnv) -> anyhow::Result<Store> {
    Store::open(&env.db_path()).with_context(|| format!("open {}", env.db_path().display()))
}

/// Build the application. Returns the dispatcher queue receiver.
pub(crate) fn build_app(
    store: Store,
    audit: AuditLog,
    secrets: Secrets,
    connectors: Vec<Arc<dyn Connector>>,
    http: reqwest::Client,
    oauth_endpoints: oauth::Endpoints,
) -> anyhow::Result<(AppRef, mpsc::Receiver<Event>)> {
    let sealer = match secrets.token_key.as_deref() {
        Some(k) => Some(Sealer::from_base64(k).context("SECRET_MERCURY__TOKEN_KEY")?),
        None => None,
    };
    let (tx, rx) = mpsc::channel(1024);
    let connectors: HashMap<String, Arc<dyn Connector>> = connectors
        .into_iter()
        .map(|c| (c.key().to_string(), c))
        .collect();
    let app = Arc::new(App {
        store: Arc::new(store),
        audit: Arc::new(audit),
        secrets,
        sealer,
        connectors,
        http,
        queue: tx,
        ready: AtomicBool::new(true),
        oauth_endpoints,
    });
    Ok((app, rx))
}

async fn serve(env: ProcessEnv) -> anyhow::Result<()> {
    let secrets = Secrets::from_env();
    tracing::info!(secrets = ?secrets, data_dir = %env.data_dir.display(), "starting mercury");
    let store = open_store(&env)?;
    let audit = AuditLog::open(&env.audit_dir())?;
    let http = reqwest::Client::builder()
        .user_agent(concat!("mercury/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(20))
        .build()?;
    let discord = Arc::new(mercury_discord::DiscordConnector::new(
        http.clone(),
        secrets.discord_bot_token.clone(),
    ));
    if !discord.is_configured() {
        tracing::warn!("Discord bot token is not set: Discord deliveries will fail");
    }
    let (app, rx) = build_app(
        store,
        audit,
        secrets,
        vec![discord.clone()],
        http,
        oauth::Endpoints::default(),
    )?;
    if config::public_url(&app.store).is_none() {
        tracing::warn!("setting public_url is not set: sign-in and linking are off");
    }
    if discord.is_configured() {
        if let Some(app_id) = config::get(&app.store, "discord.client_id") {
            let discord = discord.clone();
            let app_store = app.store.clone();
            tokio::spawn(async move {
                let guild = config::get(&app_store, "discord.guild_id");
                match discord.register_commands(&app_id, guild.as_deref()).await {
                    Ok(()) => tracing::info!("discord slash commands registered"),
                    Err(e) => {
                        tracing::warn!(error = %e, "discord slash command registration failed")
                    }
                }
                match discord.register_role_metadata(&app_id).await {
                    Ok(()) => tracing::info!("discord linked roles metadata registered"),
                    Err(e) => {
                        tracing::warn!(error = %e, "discord linked roles metadata registration failed")
                    }
                }
            });
        }
    }

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let dispatcher = tokio::spawn(dispatch::run(app.clone(), rx, stop_rx));
    let maintenance = tokio::spawn(maintenance(app.clone()));

    let listener = tokio::net::TcpListener::bind(&env.listen)
        .await
        .with_context(|| format!("bind {}", env.listen))?;
    tracing::info!(listen = %env.listen, "listening");
    let router = web::router(app.clone(), env.ui_dir.as_deref());
    let shutdown_app = app.clone();
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            // Fail readiness first, so the Service stops sending traffic.
            shutdown_app.ready.store(false, Ordering::Relaxed);
            tracing::info!("stop signal: draining");
        })
        .await?;

    maintenance.abort();
    // The HTTP side is done: let the dispatcher drain, with a bound.
    let _ = stop_tx.send(true);
    if tokio::time::timeout(Duration::from_secs(20), dispatcher)
        .await
        .is_err()
    {
        tracing::warn!("dispatcher did not drain in 20 s; queued events are lost");
    }
    tracing::info!("stopped");
    Ok(())
}

/// SIGTERM or SIGINT. PID 1 in a container gets no default SIGTERM action,
/// so this handler is what makes a rollout stop the pod quickly.
async fn shutdown_signal() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "no SIGTERM handler");
                std::future::pending::<()>().await
            }
        }
    };
    tokio::select! {
        _ = term => {},
        _ = tokio::signal::ctrl_c() => {},
    }
}

/// Each hour: prune the audit log to 14 days, and sweep expired rows.
async fn maintenance(app: AppRef) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tick.tick().await;
        match app.audit.prune(mercury_store::now()) {
            Ok(n) if n > 0 => tracing::info!(removed = n, "audit log pruned"),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "audit prune failed"),
        }
        let keep = time::Duration::days(mercury_store::audit::RETENTION_DAYS);
        if let Err(e) = app.store.sweep(keep) {
            tracing::error!(error = %e, "store sweep failed");
        }
    }
}

// ---- CLI ------------------------------------------------------------------

fn settings_cmd(store: &Store, cmd: SettingsCmd) -> anyhow::Result<()> {
    match cmd {
        SettingsCmd::List => {
            for (k, v) in store.settings()? {
                println!("{k} = {v}");
            }
        }
        SettingsCmd::Keys => {
            for (k, d) in config::SETTINGS {
                println!("{k:28} {d}");
            }
        }
        SettingsCmd::Get { key } => match store.setting(&key)? {
            Some(v) => println!("{v}"),
            None => bail!("{key} is not set"),
        },
        SettingsCmd::Set { key, value } => {
            if !config::is_known_setting(&key) {
                bail!("unknown setting {key:?} (see `mercuryd settings keys`)");
            }
            store.set_setting(&key, &value)?;
        }
        SettingsCmd::Unset { key } => store.delete_setting(&key)?,
    }
    Ok(())
}

fn admin_cmd(store: &Store, cmd: AdminCmd) -> anyhow::Result<()> {
    match cmd {
        AdminCmd::Grant { domain, user_id } => {
            store.add_admin_grant(&domain, &user_id)?;
            println!("admin grant for {user_id} at {domain}");
        }
        AdminCmd::Revoke { domain, user_id } => {
            if store.remove_admin_grant(&domain, &user_id)? {
                println!("removed the admin grant for {user_id} at {domain}");
            } else {
                println!("no admin grant for {user_id} at {domain}");
            }
        }
        AdminCmd::List => {
            for p in store.principals()? {
                println!(
                    "{}  {}  {}  {}{}",
                    p.id,
                    p.identity.domain,
                    p.identity.user_id,
                    p.display_name.as_deref().unwrap_or("-"),
                    if p.is_admin { "  [admin]" } else { "" }
                );
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct RuleDoc {
    name: String,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default = "star")]
    source: String,
    #[serde(default = "star")]
    event_pattern: String,
    #[serde(default = "star")]
    scope_pattern: String,
    target: mercury_core::Target,
}

fn yes() -> bool {
    true
}
fn star() -> String {
    "*".into()
}

impl From<RuleDoc> for mercury_store::NewRule {
    fn from(d: RuleDoc) -> Self {
        Self {
            name: d.name,
            enabled: d.enabled,
            source: d.source,
            event_pattern: d.event_pattern,
            scope_pattern: d.scope_pattern,
            target: d.target,
        }
    }
}

fn rules_cmd(store: &Store, cmd: RulesCmd) -> anyhow::Result<()> {
    match cmd {
        RulesCmd::List => {
            for r in store.rules()? {
                println!("{}", serde_json::to_string(&r)?);
            }
        }
        RulesCmd::Add { json } => {
            let doc: RuleDoc = serde_json::from_str(&json).context("rule JSON")?;
            println!("{}", store.add_rule(&doc.into())?);
        }
        RulesCmd::Delete { id } => {
            if !store.delete_rule(id)? {
                bail!("no rule {id}");
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct BootstrapDoc {
    #[serde(default)]
    settings: HashMap<String, String>,
    #[serde(default)]
    admin_grants: Vec<Grant>,
    #[serde(default)]
    rules: Vec<RuleDoc>,
}

#[derive(Deserialize)]
struct Grant {
    domain: String,
    user_id: String,
}

fn bootstrap(store: &Store, text: &str) -> anyhow::Result<()> {
    if text.trim().is_empty() {
        println!("empty bootstrap document: nothing to do");
        return Ok(());
    }
    let doc: BootstrapDoc = serde_json::from_str(text).context("bootstrap JSON")?;
    for k in doc.settings.keys() {
        if !config::is_known_setting(k) {
            bail!("unknown setting {k:?} in bootstrap document");
        }
    }
    for (k, v) in &doc.settings {
        store.set_setting(k, v)?;
    }
    for g in &doc.admin_grants {
        store.add_admin_grant(&g.domain, &g.user_id)?;
    }
    let existing: Vec<String> = store.rules()?.into_iter().map(|r| r.name).collect();
    let mut added = 0;
    for r in doc.rules {
        if !existing.contains(&r.name) {
            store.add_rule(&r.into())?;
            added += 1;
        }
    }
    println!(
        "bootstrap: {} settings, {} admin grants, {} new rules",
        doc.settings.len(),
        doc.admin_grants.len(),
        added
    );
    Ok(())
}
