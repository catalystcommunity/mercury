//! Mercury core: the platform-neutral model.
//!
//! - A *source* (GitHub webhooks today) turns an outside payload into an
//!   [`Event`] that carries a rendered, platform-neutral [`Message`].
//! - The [`router`] matches events against [`Rule`]s and gives
//!   [`Delivery`] values. A rule can target a channel, a LinkKeys principal,
//!   or the participants of the event.
//! - A *connector* ([`Connector`]: Discord today) sends a message to an
//!   address on its platform.
//!
//! Identity rule: a person is always a LinkKeys principal. An account on
//! another platform has meaning only through its link to a principal (see
//! [`IdentityDirectory`]). Mercury never sends a DM to a raw platform user
//! ID from configuration.

pub mod glob;
pub mod router;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// A LinkKeys identity: the home domain and the opaque user ID that the
/// domain gives. This pair is the only identity Mercury trusts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LinkKeysIdentity {
    pub domain: String,
    pub user_id: String,
}

/// An account on another platform. Mercury knows the account only by its
/// stable platform ID; the login or user name can change.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExternalAccount {
    /// Provider key, for example `discord` or `github`.
    pub provider: String,
    /// Stable ID on the provider (GitHub numeric user ID, Discord snowflake).
    pub external_id: String,
}

/// A person that an event names, in the source's own terms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Participant {
    pub account: ExternalAccount,
    /// Display login (not trusted, only shown).
    pub login: String,
    /// Why the person is in the event: `author`, `reviewer`, `assignee`, ...
    pub role: String,
}

/// One normalized inbound event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// Mercury event ID (UUID v7, sorts by time).
    pub id: String,
    /// Source key, for example `github`.
    pub source: String,
    /// Dotted kind, for example `pull_request.opened` or `push`.
    pub kind: String,
    /// Scope of the event, for example `catalystcommunity/mercury`.
    pub scope: Option<String>,
    /// The account that caused the event, if known.
    pub actor: Option<ExternalAccount>,
    /// People the event concerns.
    pub participants: Vec<Participant>,
    /// The rendered message.
    pub message: Message,
    #[serde(with = "time::serde::rfc3339")]
    pub received_at: OffsetDateTime,
    /// The source's own delivery ID, for de-duplication and audit.
    pub source_delivery_id: Option<String>,
}

impl Event {
    pub fn new_id() -> String {
        uuid::Uuid::now_v7().to_string()
    }
}

/// A platform-neutral message. Connectors map it to their own format (a
/// Discord embed, a Slack block list, plain text, ...).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub title: String,
    pub url: Option<String>,
    /// Short body in light Markdown (bold, links, code spans, line breaks).
    pub body: String,
    /// Accent color as `0xRRGGBB`.
    pub color: Option<u32>,
    pub author: Option<Author>,
    pub fields: Vec<Field>,
    pub footer: Option<String>,
}

impl Message {
    /// A plain text form for connectors with no rich format.
    pub fn plain_text(&self) -> String {
        let mut out = self.title.clone();
        if let Some(url) = &self.url {
            out.push_str(&format!(" <{url}>"));
        }
        if !self.body.is_empty() {
            out.push('\n');
            out.push_str(&self.body);
        }
        for f in &self.fields {
            out.push_str(&format!("\n{}: {}", f.name, f.value));
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Author {
    pub name: String,
    pub url: Option<String>,
    pub icon_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub value: String,
    pub inline: bool,
}

/// Where a rule sends a match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Target {
    /// A channel on one connector (for example a Discord channel ID).
    Channel {
        connector: String,
        channel_id: String,
    },
    /// A direct message to one LinkKeys principal (Mercury principal ID).
    Principal { principal_id: String },
    /// A direct message to each event participant with one of these roles
    /// (empty = all roles), when the participant links to a principal.
    Participants {
        #[serde(default)]
        roles: Vec<String>,
    },
}

/// A routing rule. Patterns use `*` (any run of characters) and `?`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    /// Source key or `*`.
    pub source: String,
    /// Pattern over [`Event::kind`], for example `pull_request.*`.
    pub event_pattern: String,
    /// Pattern over [`Event::scope`], for example `catalystcommunity/*`.
    /// An event with no scope matches only `*`.
    pub scope_pattern: String,
    pub target: Target,
}

/// The address of one message on one connector.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Address {
    Channel {
        channel_id: String,
    },
    /// A direct message to this platform user.
    User {
        user_id: String,
        /// The principal the DM resolved through (for audit).
        principal_id: String,
    },
}

/// One message to send.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Delivery {
    pub rule_id: i64,
    pub connector: String,
    pub address: Address,
}

/// Look-ups from external accounts to principals and back. The store
/// implements it; tests use a fake.
pub trait IdentityDirectory {
    /// The principal that this external account links to, if any.
    fn principal_for(&self, account: &ExternalAccount) -> Option<String>;
    /// The account of `principal_id` on `provider`, if any.
    fn account_for(&self, principal_id: &str, provider: &str) -> Option<String>;
    /// Connectors that can send a DM, in order of preference, for this
    /// principal.
    fn dm_connectors(&self, principal_id: &str) -> Vec<String>;
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectorError {
    #[error("connector is not configured: {0}")]
    NotConfigured(String),
    #[error("platform refused the message ({status}): {body}")]
    Refused { status: u16, body: String },
    #[error("transport: {0}")]
    Transport(String),
}

/// A platform that Mercury sends to (Discord today; Slack, Matrix, email
/// later). Inbound features of a platform (commands, replies) are separate
/// sources, so a connector stays a small, send-only contract.
#[async_trait::async_trait]
pub trait Connector: Send + Sync {
    /// Provider key, the same key as in [`ExternalAccount::provider`].
    fn key(&self) -> &str;
    /// Whether the connector can send to [`Address::User`].
    fn supports_dm(&self) -> bool;
    async fn send(&self, address: &Address, message: &Message) -> Result<(), ConnectorError>;
}
