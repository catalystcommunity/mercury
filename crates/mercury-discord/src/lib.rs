//! Discord connector. It uses only the REST API with a bot token: a
//! channel message is one `POST /channels/{id}/messages`, and a DM opens
//! (or reuses) the DM channel first. No gateway connection is needed to
//! send. Inbound Discord features (slash commands) will use the HTTP
//! interactions endpoint as a separate source.

use std::collections::HashMap;
use std::time::Duration;

use mercury_core::{Address, Connector, ConnectorError, Message};
use serde_json::{json, Value};
use tokio::sync::Mutex;

pub mod interactions;
pub mod linked_roles;

pub const PROVIDER: &str = "discord";
pub const API_BASE: &str = "https://discord.com/api/v10";

// Discord limits (https://discord.com/developers/docs/resources/message#embed-object-embed-limits).
const TITLE_MAX: usize = 256;
const DESCRIPTION_MAX: usize = 4096;
const FIELD_NAME_MAX: usize = 256;
const FIELD_VALUE_MAX: usize = 1024;
const FIELDS_MAX: usize = 25;
const FOOTER_MAX: usize = 2048;
const AUTHOR_MAX: usize = 256;

pub struct DiscordConnector {
    http: reqwest::Client,
    api_base: String,
    bot_token: Option<String>,
    dm_channels: Mutex<HashMap<String, String>>,
}

impl DiscordConnector {
    pub fn new(http: reqwest::Client, bot_token: Option<String>) -> Self {
        Self::with_api_base(http, bot_token, API_BASE)
    }

    pub fn with_api_base(http: reqwest::Client, bot_token: Option<String>, api_base: &str) -> Self {
        Self {
            http,
            api_base: api_base.trim_end_matches('/').to_string(),
            bot_token: bot_token.filter(|t| !t.is_empty()),
            dm_channels: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.bot_token.is_some()
    }

    fn token(&self) -> Result<&str, ConnectorError> {
        self.bot_token.as_deref().ok_or_else(|| {
            ConnectorError::NotConfigured(
                "Discord bot token (SECRET_MERCURY__DISCORD_BOT_TOKEN)".into(),
            )
        })
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value, ConnectorError> {
        self.request(reqwest::Method::POST, path, body).await
    }

    /// Set the slash commands of the application (a bulk overwrite, so it
    /// is safe to do at each start). With a server ID, the commands are
    /// registered for that server only, and the global list is cleared.
    pub async fn register_commands(
        &self,
        application_id: &str,
        guild_id: Option<&str>,
    ) -> Result<(), ConnectorError> {
        let global = format!("/applications/{application_id}/commands");
        match guild_id {
            Some(g) => {
                self.request(
                    reqwest::Method::PUT,
                    &format!("/applications/{application_id}/guilds/{g}/commands"),
                    &interactions::commands(),
                )
                .await?;
                self.request(reqwest::Method::PUT, &global, &json!([]))
                    .await?;
            }
            None => {
                self.request(reqwest::Method::PUT, &global, &interactions::commands())
                    .await?;
            }
        }
        Ok(())
    }

    /// Set the Linked Roles metadata schema of the application (a bulk
    /// overwrite, so it is safe to do at each start).
    pub async fn register_role_metadata(&self, application_id: &str) -> Result<(), ConnectorError> {
        self.request(
            reqwest::Method::PUT,
            &format!("/applications/{application_id}/role-connections/metadata"),
            &linked_roles::metadata(),
        )
        .await
        .map(|_| ())
    }

    /// A request with one retry on 429, after the delay that Discord asks
    /// for (capped at 10 s).
    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: &Value,
    ) -> Result<Value, ConnectorError> {
        let token = self.token()?;
        let url = format!("{}{path}", self.api_base);
        for attempt in 0..2 {
            let resp = self
                .http
                .request(method.clone(), &url)
                .header("Authorization", format!("Bot {token}"))
                .json(body)
                .send()
                .await
                .map_err(|e| ConnectorError::Transport(e.to_string()))?;
            let status = resp.status();
            if status.as_u16() == 429 && attempt == 0 {
                let wait = resp
                    .json::<Value>()
                    .await
                    .ok()
                    .and_then(|v| v.get("retry_after").and_then(Value::as_f64))
                    .unwrap_or(1.0)
                    .min(10.0);
                tracing::warn!(path, wait, "discord rate limit, retrying");
                tokio::time::sleep(Duration::from_secs_f64(wait)).await;
                continue;
            }
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(ConnectorError::Refused {
                    status: status.as_u16(),
                    body: body.chars().take(500).collect(),
                });
            }
            return resp
                .json()
                .await
                .map_err(|e| ConnectorError::Transport(e.to_string()));
        }
        Err(ConnectorError::Transport("rate limited twice".into()))
    }

    async fn dm_channel(&self, user_id: &str) -> Result<String, ConnectorError> {
        if let Some(id) = self.dm_channels.lock().await.get(user_id) {
            return Ok(id.clone());
        }
        let v = self
            .post("/users/@me/channels", &json!({"recipient_id": user_id}))
            .await?;
        let id = v
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| ConnectorError::Transport("DM channel reply has no id".into()))?
            .to_string();
        self.dm_channels
            .lock()
            .await
            .insert(user_id.to_string(), id.clone());
        Ok(id)
    }
}

#[async_trait::async_trait]
impl Connector for DiscordConnector {
    fn key(&self) -> &str {
        PROVIDER
    }

    fn supports_dm(&self) -> bool {
        true
    }

    async fn send(&self, address: &Address, message: &Message) -> Result<(), ConnectorError> {
        let channel_id = match address {
            Address::Channel { channel_id } => channel_id.clone(),
            Address::User { user_id, .. } => self.dm_channel(user_id).await?,
        };
        self.post(
            &format!("/channels/{channel_id}/messages"),
            &message_body(message),
        )
        .await
        .map(|_| ())
    }
}

pub(crate) fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max - 1).collect();
        out.push('…');
        out
    }
}

/// The Discord message body for a Mercury message: one embed, and no
/// mentions. Text from outside (a pull request title, a comment) must
/// never ping `@everyone` or a role.
pub fn message_body(m: &Message) -> Value {
    let mut embed = json!({
        "title": cut(&m.title, TITLE_MAX),
        "description": cut(&m.body, DESCRIPTION_MAX),
    });
    if let Some(url) = m.url.as_deref().filter(|u| u.starts_with("https://")) {
        embed["url"] = json!(url);
    }
    if let Some(c) = m.color {
        embed["color"] = json!(c & 0xFF_FFFF);
    }
    if let Some(a) = &m.author {
        let mut author = json!({"name": cut(&a.name, AUTHOR_MAX)});
        if let Some(u) = a.url.as_deref().filter(|u| u.starts_with("https://")) {
            author["url"] = json!(u);
        }
        if let Some(u) = a.icon_url.as_deref().filter(|u| u.starts_with("https://")) {
            author["icon_url"] = json!(u);
        }
        embed["author"] = author;
    }
    if !m.fields.is_empty() {
        embed["fields"] = Value::Array(
            m.fields
                .iter()
                .take(FIELDS_MAX)
                .map(|f| {
                    json!({
                        "name": cut(&f.name, FIELD_NAME_MAX),
                        "value": cut(&f.value, FIELD_VALUE_MAX),
                        "inline": f.inline,
                    })
                })
                .collect(),
        );
    }
    if let Some(f) = &m.footer {
        embed["footer"] = json!({"text": cut(f, FOOTER_MAX)});
    }
    json!({
        "embeds": [embed],
        "allowed_mentions": {"parse": []},
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mercury_core::{Author, Field};

    #[test]
    fn body_shape_and_limits() {
        let m = Message {
            title: "x".repeat(300),
            url: Some("https://github.com/o/r/pull/1".into()),
            body: "**a** @everyone".into(),
            color: Some(0x2da44e),
            author: Some(Author {
                name: "alice".into(),
                url: Some("javascript:alert(1)".into()),
                icon_url: Some("https://avatars.example/1".into()),
            }),
            fields: vec![Field {
                name: "Branches".into(),
                value: "`a` → `b`".into(),
                inline: true,
            }],
            footer: Some("o/r".into()),
        };
        let b = message_body(&m);
        let e = &b["embeds"][0];
        assert_eq!(e["title"].as_str().unwrap().chars().count(), TITLE_MAX);
        assert_eq!(e["color"], 0x2da44e);
        assert!(e["author"].get("url").is_none(), "non-https URL dropped");
        assert_eq!(e["author"]["icon_url"], "https://avatars.example/1");
        assert_eq!(e["fields"][0]["name"], "Branches");
        assert_eq!(b["allowed_mentions"]["parse"], json!([]));
    }

    #[tokio::test]
    async fn not_configured() {
        let c = DiscordConnector::new(reqwest::Client::new(), Some(String::new()));
        assert!(!c.is_configured());
        let err = c
            .send(
                &Address::Channel {
                    channel_id: "1".into(),
                },
                &Message::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ConnectorError::NotConfigured(_)));
    }
}
