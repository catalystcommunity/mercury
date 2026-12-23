//! Process environment and settings keys.
//!
//! Three kinds of input, kept apart on purpose:
//!
//! 1. Process settings (environment, `MERCURY_*`): where the data lives and
//!    where to listen. Nothing about the instance.
//! 2. Secrets (environment, `SECRET_MERCURY__*`): tokens and keys. The
//!    `SECRET_` prefix keeps them apart from settings. Reactorcide puts
//!    them in a Kubernetes Secret at deploy time.
//! 3. Instance configuration: the `settings` table in SQLite. Change it
//!    with `mercuryd settings set` or the admin page.

use std::path::PathBuf;

use mercury_store::Store;

pub struct ProcessEnv {
    pub data_dir: PathBuf,
    pub listen: String,
    pub ui_dir: Option<PathBuf>,
}

impl ProcessEnv {
    pub fn from_env() -> Self {
        Self {
            data_dir: std::env::var_os("MERCURY_DATA_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("./data")),
            listen: std::env::var("MERCURY_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into()),
            ui_dir: std::env::var_os("MERCURY_UI_DIR").map(PathBuf::from),
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("mercury.db")
    }

    pub fn audit_dir(&self) -> PathBuf {
        self.data_dir.join("audit")
    }
}

/// Secrets from the environment. `Debug` prints only which ones are set.
#[derive(Default, Clone)]
pub struct Secrets {
    pub linkkeys_api_key: Option<String>,
    pub github_webhook_secret: Option<String>,
    pub github_client_secret: Option<String>,
    pub vcsstar_webhook_secret: Option<String>,
    pub discord_bot_token: Option<String>,
    pub discord_client_secret: Option<String>,
    /// base64 of 32 bytes; seals provider tokens at rest.
    pub token_key: Option<String>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets")
            .field("linkkeys_api_key", &self.linkkeys_api_key.is_some())
            .field(
                "github_webhook_secret",
                &self.github_webhook_secret.is_some(),
            )
            .field("github_client_secret", &self.github_client_secret.is_some())
            .field(
                "vcsstar_webhook_secret",
                &self.vcsstar_webhook_secret.is_some(),
            )
            .field("discord_bot_token", &self.discord_bot_token.is_some())
            .field(
                "discord_client_secret",
                &self.discord_client_secret.is_some(),
            )
            .field("token_key", &self.token_key.is_some())
            .finish()
    }
}

fn secret(name: &str) -> Option<String> {
    std::env::var(format!("SECRET_MERCURY__{name}"))
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl Secrets {
    pub fn from_env() -> Self {
        Self {
            linkkeys_api_key: secret("LINKKEYS_API_KEY"),
            github_webhook_secret: secret("GITHUB_WEBHOOK_SECRET"),
            github_client_secret: secret("GITHUB_CLIENT_SECRET"),
            vcsstar_webhook_secret: secret("VCSSTAR_WEBHOOK_SECRET"),
            discord_bot_token: secret("DISCORD_BOT_TOKEN"),
            discord_client_secret: secret("DISCORD_CLIENT_SECRET"),
            token_key: secret("TOKEN_KEY"),
        }
    }
}

/// Settings keys, with a description for `mercuryd settings keys` and the
/// admin page. A key that is not here is refused.
pub const SETTINGS: &[(&str, &str)] = &[
    (
        "public_url",
        "External HTTPS origin of Mercury, for example https://mercury.example.org",
    ),
    (
        "linkkeys.rp_address",
        "host:port of the LinkKeys RP CSIL-RPC listener",
    ),
    (
        "linkkeys.rp_fingerprints",
        "Comma-separated SHA-256 fingerprints of the RP domain signing keys (the fp= values in DNS)",
    ),
    ("linkkeys.rp_domain", "RP domain (the assertion audience)"),
    (
        "linkkeys.application_id",
        "Application ID of the RP account (default: mercury)",
    ),
    (
        "linkkeys.allowed_domains",
        "Comma-separated LinkKeys domains that can sign in (empty: any)",
    ),
    (
        "discord.client_id",
        "Discord application client ID, for account linking",
    ),
    (
        "discord.public_key",
        "Discord application public key (hex), to check interaction requests",
    ),
    (
        "discord.guild_id",
        "Discord server ID. Set: slash commands are registered for this server only, and Mercury refuses commands from other places",
    ),
    (
        "discord.command_channels",
        "Comma-separated Discord channel IDs where slash commands work (empty: any channel)",
    ),
    (
        "discord.oauth_scopes",
        "Discord OAuth scopes (default: identify)",
    ),
    (
        "github.client_id",
        "GitHub OAuth app (or GitHub App) client ID, for account linking",
    ),
    (
        "github.oauth_scopes",
        "GitHub OAuth scopes (default: read:user)",
    ),
    (
        "vcsstar.skip_mirrored",
        "true: each item posts once when both webhooks are on. GitHub deliveries about items that VCSStar mirrored to GitHub, and VCSStar events by GitHub shadow identities (github.com), are audited as ignored",
    ),
    (
        "vcsstar.web_url",
        "VCSStar web origin, for example https://vcs.example.org. Set: VCSStar messages link to the pull request or the repository",
    ),
];

pub fn is_known_setting(key: &str) -> bool {
    SETTINGS.iter().any(|(k, _)| *k == key)
}

/// Read a setting, with an empty value as absent.
pub fn get(store: &Store, key: &str) -> Option<String> {
    store
        .setting(key)
        .ok()
        .flatten()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub fn list(store: &Store, key: &str) -> Vec<String> {
    get(store, key)
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub fn public_url(store: &Store) -> Option<String> {
    get(store, "public_url").map(|u| u.trim_end_matches('/').to_string())
}
