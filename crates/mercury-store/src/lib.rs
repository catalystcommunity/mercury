//! Mercury storage.
//!
//! - [`Store`]: the SQLite database. It holds all configuration (settings,
//!   rules), principals, linked accounts, sessions, and pending logins.
//!   There is no YAML or file configuration.
//! - [`audit::AuditLog`]: the event audit log, one JSON Lines file per UTC
//!   day, kept for [`audit::RETENTION_DAYS`] days. Only admins can read it.
//! - [`seal::Sealer`]: AES-256-GCM for provider tokens at rest. The key is
//!   a secret from the environment, never in the database.
//!
//! Secrets never go in the database in clear text: bot tokens, client
//! secrets, and webhook secrets come from the environment (Reactorcide
//! writes them into a Kubernetes Secret at deploy time).

pub mod audit;
mod schema;
pub mod seal;

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use mercury_core::{ExternalAccount, IdentityDirectory, LinkKeysIdentity, Rule, Target};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("invalid stored data: {0}")]
    Invalid(String),
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

pub fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn ts(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .expect("RFC 3339 formatting of a UTC time")
}

fn parse_ts(s: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .map_err(|e| StoreError::Invalid(format!("time {s:?}: {e}")))
}

/// SHA-256 hex of a secret token, for storage of session and state values.
pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// A random URL-safe token with 256 bits of entropy.
pub fn random_token() -> String {
    use base64::Engine;
    let mut b = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

#[derive(Debug, Clone, Serialize)]
pub struct Principal {
    pub id: String,
    pub identity: LinkKeysIdentity,
    pub display_name: Option<String>,
    /// Verified `handle` claim at the last sign-in.
    pub handle: Option<String>,
    /// Verified `email` claim at the last sign-in.
    pub email: Option<String>,
    pub is_admin: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_login_at: Option<OffsetDateTime>,
}

/// The state of a link between a principal and an outside account.
///
/// `oauth` means the person proved control of the account with an OAuth
/// login while signed in with LinkKeys. `validated` is for a later,
/// stronger check (for example a LinkKeys claim signed by the home domain
/// that names the account). Routing accepts both for now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkValidation {
    Oauth,
    Validated,
}

impl LinkValidation {
    fn as_str(self) -> &'static str {
        match self {
            Self::Oauth => "oauth",
            Self::Validated => "validated",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        match s {
            "oauth" => Ok(Self::Oauth),
            "validated" => Ok(Self::Validated),
            other => Err(StoreError::Invalid(format!("link validation {other:?}"))),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LinkedAccount {
    pub id: i64,
    pub principal_id: String,
    pub provider: String,
    pub external_id: String,
    pub username: Option<String>,
    pub validation: LinkValidation,
    pub scopes: Option<String>,
    #[serde(skip)]
    pub sealed_tokens: Option<Vec<u8>>,
    #[serde(with = "time::serde::rfc3339")]
    pub linked_at: OffsetDateTime,
}

/// A login or account-link flow in progress. The state value travels
/// through the browser; the binding hash ties it to the browser cookie that
/// started it (login CSRF protection).
#[derive(Debug, Clone)]
pub struct PendingFlow {
    pub kind: String,
    pub binding_hash: String,
    pub nonce: Option<String>,
    pub domain: Option<String>,
    pub principal_id: Option<String>,
    pub return_to: Option<String>,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize)]
pub struct NewRule {
    pub name: String,
    pub enabled: bool,
    pub source: String,
    pub event_pattern: String,
    pub scope_pattern: String,
    pub target: Target,
}

type PrincipalRow = (
    String,
    String,
    String,
    Option<String>,
    bool,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// Profile data from a verified sign-in. `None` keeps the stored value.
#[derive(Debug, Clone, Default)]
pub struct Profile<'a> {
    pub display_name: Option<&'a str>,
    pub handle: Option<&'a str>,
    pub email: Option<&'a str>,
}

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        schema::migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn c(&self) -> MutexGuard<'_, Connection> {
        // A panic while the lock is held leaves SQLite consistent (each
        // statement is atomic), so a poisoned lock is safe to reuse.
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    // ---- settings ----------------------------------------------------

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .c()
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.c().execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, value, ts(now())],
        )?;
        Ok(())
    }

    pub fn delete_setting(&self, key: &str) -> Result<()> {
        self.c()
            .execute("DELETE FROM settings WHERE key = ?1", [key])?;
        Ok(())
    }

    pub fn settings(&self) -> Result<Vec<(String, String)>> {
        let c = self.c();
        let mut st = c.prepare("SELECT key, value FROM settings ORDER BY key")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---- principals --------------------------------------------------

    /// Find or create the principal for a verified LinkKeys identity, and
    /// record the login.
    pub fn upsert_principal(
        &self,
        identity: &LinkKeysIdentity,
        profile: &Profile<'_>,
    ) -> Result<Principal> {
        let domain = identity.domain.to_ascii_lowercase();
        let t = ts(now());
        {
            let c = self.c();
            c.execute(
                "INSERT INTO principals (id, domain, user_id, display_name, handle, email, is_admin, created_at, last_login_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?7)
                 ON CONFLICT(domain, user_id) DO UPDATE SET
                   display_name = COALESCE(excluded.display_name, principals.display_name),
                   handle = COALESCE(excluded.handle, principals.handle),
                   email = COALESCE(excluded.email, principals.email),
                   last_login_at = excluded.last_login_at",
                params![
                    uuid::Uuid::now_v7().to_string(),
                    domain,
                    identity.user_id,
                    profile.display_name,
                    profile.handle,
                    profile.email,
                    t
                ],
            )?;
        }
        self.principal_by_identity(&domain, &identity.user_id)?
            .ok_or(StoreError::NotFound)
    }

    fn row_principal(r: &rusqlite::Row<'_>) -> rusqlite::Result<PrincipalRow> {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
            r.get(7)?,
            r.get(8)?,
        ))
    }

    fn to_principal(
        (id, domain, user_id, display_name, is_admin, created, last, handle, email): PrincipalRow,
    ) -> Result<Principal> {
        Ok(Principal {
            id,
            identity: LinkKeysIdentity { domain, user_id },
            display_name,
            handle,
            email,
            is_admin,
            created_at: parse_ts(&created)?,
            last_login_at: last.as_deref().map(parse_ts).transpose()?,
        })
    }

    const PRINCIPAL_COLS: &'static str =
        "id, domain, user_id, display_name, is_admin, created_at, last_login_at, handle, email";

    pub fn principal(&self, id: &str) -> Result<Option<Principal>> {
        let row = self
            .c()
            .query_row(
                &format!(
                    "SELECT {} FROM principals WHERE id = ?1",
                    Self::PRINCIPAL_COLS
                ),
                [id],
                Self::row_principal,
            )
            .optional()?;
        row.map(Self::to_principal).transpose()
    }

    pub fn principal_by_identity(&self, domain: &str, user_id: &str) -> Result<Option<Principal>> {
        let row = self
            .c()
            .query_row(
                &format!(
                    "SELECT {} FROM principals WHERE domain = ?1 AND user_id = ?2",
                    Self::PRINCIPAL_COLS
                ),
                params![domain.to_ascii_lowercase(), user_id],
                Self::row_principal,
            )
            .optional()?;
        row.map(Self::to_principal).transpose()
    }

    pub fn principals(&self) -> Result<Vec<Principal>> {
        let c = self.c();
        let mut st = c.prepare(&format!(
            "SELECT {} FROM principals ORDER BY created_at",
            Self::PRINCIPAL_COLS
        ))?;
        let rows = st.query_map([], Self::row_principal)?;
        rows.map(|r| Self::to_principal(r?)).collect()
    }

    pub fn set_admin(&self, principal_id: &str, is_admin: bool) -> Result<()> {
        let n = self.c().execute(
            "UPDATE principals SET is_admin = ?2 WHERE id = ?1",
            params![principal_id, is_admin],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Admin grant for an identity that may not have signed in yet.
    /// `subject` is the LinkKeys user ID, the verified email, or the
    /// verified handle. A grant applies at the next sign-in of that
    /// identity.
    pub fn add_admin_grant(&self, domain: &str, subject: &str) -> Result<()> {
        let domain = domain.to_ascii_lowercase();
        let subject = subject.trim();
        self.c().execute(
            "INSERT OR IGNORE INTO admin_grants (domain, user_id, created_at) VALUES (?1, ?2, ?3)",
            params![domain, subject, ts(now())],
        )?;
        // An identity that signed in already gets admin now. An email or
        // handle grant waits for a sign-in, so that the claim is verified
        // at that time.
        self.c().execute(
            "UPDATE principals SET is_admin = 1 WHERE domain = ?1 AND user_id = ?2",
            params![domain, subject],
        )?;
        Ok(())
    }

    /// Remove an admin grant that has not applied yet, or the pinned grant
    /// of a user ID. It does not remove the admin role of a principal (use
    /// [`Store::set_admin`]). Returns whether a grant was removed.
    pub fn remove_admin_grant(&self, domain: &str, subject: &str) -> Result<bool> {
        let n = self.c().execute(
            "DELETE FROM admin_grants WHERE domain = ?1 AND lower(user_id) = lower(?2)",
            params![domain.to_ascii_lowercase(), subject.trim()],
        )?;
        Ok(n > 0)
    }

    /// Apply a pending admin grant to a principal after login. A grant by
    /// email or handle matches the verified claims of this sign-in (case
    /// does not matter), then is pinned to the user ID: a later owner of a
    /// released handle or address gets nothing.
    pub fn apply_admin_grant(&self, p: &Principal) -> Result<bool> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let domain = &p.identity.domain;
        let uid = &p.identity.user_id;
        let by_id: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM admin_grants WHERE domain = ?1 AND user_id = ?2)",
            params![domain, uid],
            |r| r.get(0),
        )?;
        let claims: Vec<String> = [p.email.as_deref(), p.handle.as_deref()]
            .into_iter()
            .flatten()
            .map(|v| v.trim().to_lowercase())
            .filter(|v| !v.is_empty())
            .collect();
        let mut by_claim = false;
        if !by_id {
            for v in &claims {
                let n = tx.execute(
                    "DELETE FROM admin_grants WHERE domain = ?1 AND lower(user_id) = ?2",
                    params![domain, v],
                )?;
                by_claim |= n > 0;
            }
            if by_claim {
                tx.execute(
                    "INSERT OR IGNORE INTO admin_grants (domain, user_id, created_at) VALUES (?1, ?2, ?3)",
                    params![domain, uid, ts(now())],
                )?;
            }
        }
        let n = if by_id || by_claim {
            tx.execute("UPDATE principals SET is_admin = 1 WHERE id = ?1", [&p.id])?
        } else {
            0
        };
        tx.commit()?;
        Ok(n > 0)
    }

    // ---- linked accounts ----------------------------------------------

    /// Link an outside account to a principal. One account links to one
    /// principal only; a principal has at most one account per provider (a
    /// new link replaces the old one).
    pub fn link_account(
        &self,
        principal_id: &str,
        account: &ExternalAccount,
        username: Option<&str>,
        scopes: Option<&str>,
        sealed_tokens: Option<&[u8]>,
    ) -> Result<LinkedAccount> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let owner: Option<String> = tx
            .query_row(
                "SELECT principal_id FROM linked_accounts WHERE provider = ?1 AND external_id = ?2",
                params![account.provider, account.external_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(owner) = owner {
            if owner != principal_id {
                return Err(StoreError::Conflict(format!(
                    "this {} account is already linked to another LinkKeys identity",
                    account.provider
                )));
            }
        }
        tx.execute(
            "DELETE FROM linked_accounts WHERE principal_id = ?1 AND provider = ?2",
            params![principal_id, account.provider],
        )?;
        tx.execute(
            "INSERT INTO linked_accounts
               (principal_id, provider, external_id, username, validation, scopes, sealed_tokens, linked_at)
             VALUES (?1, ?2, ?3, ?4, 'oauth', ?5, ?6, ?7)",
            params![principal_id, account.provider, account.external_id, username, scopes, sealed_tokens, ts(now())],
        )?;
        tx.commit()?;
        drop(c);
        self.linked_accounts(principal_id)?
            .into_iter()
            .find(|a| a.provider == account.provider)
            .ok_or(StoreError::NotFound)
    }

    pub fn unlink_account(&self, principal_id: &str, provider: &str) -> Result<bool> {
        let n = self.c().execute(
            "DELETE FROM linked_accounts WHERE principal_id = ?1 AND provider = ?2",
            params![principal_id, provider],
        )?;
        Ok(n > 0)
    }

    /// Mark a link as validated (or back to `oauth`) after a stronger check.
    pub fn set_link_validation(
        &self,
        principal_id: &str,
        provider: &str,
        v: LinkValidation,
    ) -> Result<()> {
        let n = self.c().execute(
            "UPDATE linked_accounts SET validation = ?3 WHERE principal_id = ?1 AND provider = ?2",
            params![principal_id, provider, v.as_str()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn linked_accounts(&self, principal_id: &str) -> Result<Vec<LinkedAccount>> {
        let c = self.c();
        let mut st = c.prepare(
            "SELECT id, principal_id, provider, external_id, username, validation, scopes, sealed_tokens, linked_at
             FROM linked_accounts WHERE principal_id = ?1 ORDER BY provider",
        )?;
        let rows = st.query_map([principal_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<Vec<u8>>>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;
        rows.map(|r| {
            let (
                id,
                principal_id,
                provider,
                external_id,
                username,
                validation,
                scopes,
                sealed_tokens,
                linked,
            ) = r?;
            Ok(LinkedAccount {
                id,
                principal_id,
                provider,
                external_id,
                username,
                validation: LinkValidation::parse(&validation)?,
                scopes,
                sealed_tokens,
                linked_at: parse_ts(&linked)?,
            })
        })
        .collect()
    }

    /// The live directory for the router.
    pub fn directory(&self) -> Directory<'_> {
        Directory { store: self }
    }

    // ---- rules ---------------------------------------------------------

    pub fn rules(&self) -> Result<Vec<Rule>> {
        let c = self.c();
        let mut st = c.prepare(
            "SELECT id, name, enabled, source, event_pattern, scope_pattern, target_json FROM rules ORDER BY id",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, bool>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;
        rows.map(|r| {
            let (id, name, enabled, source, event_pattern, scope_pattern, target) = r?;
            Ok(Rule {
                id,
                name,
                enabled,
                source,
                event_pattern,
                scope_pattern,
                target: serde_json::from_str(&target)
                    .map_err(|e| StoreError::Invalid(format!("rule {id} target: {e}")))?,
            })
        })
        .collect()
    }

    pub fn add_rule(&self, rule: &NewRule) -> Result<i64> {
        let target =
            serde_json::to_string(&rule.target).map_err(|e| StoreError::Invalid(e.to_string()))?;
        let c = self.c();
        c.execute(
            "INSERT INTO rules (name, enabled, source, event_pattern, scope_pattern, target_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![rule.name, rule.enabled, rule.source, rule.event_pattern, rule.scope_pattern, target, ts(now())],
        )?;
        Ok(c.last_insert_rowid())
    }

    pub fn update_rule(&self, id: i64, rule: &NewRule) -> Result<()> {
        let target =
            serde_json::to_string(&rule.target).map_err(|e| StoreError::Invalid(e.to_string()))?;
        let n = self.c().execute(
            "UPDATE rules SET name = ?2, enabled = ?3, source = ?4, event_pattern = ?5, scope_pattern = ?6,
               target_json = ?7 WHERE id = ?1",
            params![id, rule.name, rule.enabled, rule.source, rule.event_pattern, rule.scope_pattern, target],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn delete_rule(&self, id: i64) -> Result<bool> {
        Ok(self.c().execute("DELETE FROM rules WHERE id = ?1", [id])? > 0)
    }

    // ---- sessions --------------------------------------------------------

    /// Make a session and return the cookie value (only its hash is kept).
    pub fn create_session(&self, principal_id: &str, ttl: time::Duration) -> Result<String> {
        let token = random_token();
        let t = now();
        self.c().execute(
            "INSERT INTO sessions (id_hash, principal_id, created_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![token_hash(&token), principal_id, ts(t), ts(t + ttl)],
        )?;
        Ok(token)
    }

    pub fn session_principal(&self, token: &str) -> Result<Option<Principal>> {
        let row: Option<(String, String)> = self
            .c()
            .query_row(
                "SELECT principal_id, expires_at FROM sessions WHERE id_hash = ?1",
                [token_hash(token)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((pid, expires)) = row else {
            return Ok(None);
        };
        if parse_ts(&expires)? < now() {
            self.delete_session(token)?;
            return Ok(None);
        }
        self.principal(&pid)
    }

    pub fn delete_session(&self, token: &str) -> Result<()> {
        self.c().execute(
            "DELETE FROM sessions WHERE id_hash = ?1",
            [token_hash(token)],
        )?;
        Ok(())
    }

    // ---- pending flows -------------------------------------------------

    pub fn put_pending(&self, state: &str, f: &PendingFlow) -> Result<()> {
        self.c().execute(
            "INSERT INTO pending_flows (state_hash, kind, binding_hash, nonce, domain, principal_id, return_to, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                token_hash(state),
                f.kind,
                f.binding_hash,
                f.nonce,
                f.domain,
                f.principal_id,
                f.return_to,
                ts(f.expires_at)
            ],
        )?;
        Ok(())
    }

    /// Take a pending flow: read and delete in one transaction, so a state
    /// value works one time only. An expired flow gives `None`.
    pub fn take_pending(&self, state: &str) -> Result<Option<PendingFlow>> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let h = token_hash(state);
        let row = tx
            .query_row(
                "SELECT kind, binding_hash, nonce, domain, principal_id, return_to, expires_at
                 FROM pending_flows WHERE state_hash = ?1",
                [&h],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, String>(6)?,
                    ))
                },
            )
            .optional()?;
        tx.execute("DELETE FROM pending_flows WHERE state_hash = ?1", [&h])?;
        tx.commit()?;
        let Some((kind, binding_hash, nonce, domain, principal_id, return_to, expires)) = row
        else {
            return Ok(None);
        };
        let expires_at = parse_ts(&expires)?;
        if expires_at < now() {
            return Ok(None);
        }
        Ok(Some(PendingFlow {
            kind,
            binding_hash,
            nonce,
            domain,
            principal_id,
            return_to,
            expires_at,
        }))
    }

    // ---- inbound de-duplication -------------------------------------------

    /// Record a source delivery ID. Returns false when it was seen before
    /// (GitHub redelivers on timeouts and on manual redelivery).
    pub fn first_delivery(&self, source: &str, delivery_id: &str) -> Result<bool> {
        let n = self.c().execute(
            "INSERT OR IGNORE INTO seen_deliveries (source, delivery_id, seen_at) VALUES (?1, ?2, ?3)",
            params![source, delivery_id, ts(now())],
        )?;
        Ok(n > 0)
    }

    /// Remove expired sessions, pending flows, and old delivery IDs.
    pub fn sweep(&self, keep_deliveries: time::Duration) -> Result<()> {
        let t = now();
        let c = self.c();
        c.execute("DELETE FROM sessions WHERE expires_at < ?1", [ts(t)])?;
        c.execute("DELETE FROM pending_flows WHERE expires_at < ?1", [ts(t)])?;
        c.execute(
            "DELETE FROM seen_deliveries WHERE seen_at < ?1",
            [ts(t - keep_deliveries)],
        )?;
        Ok(())
    }
}

/// [`IdentityDirectory`] over the store. Errors read as "no link", so a
/// database fault never sends a message to the wrong person.
pub struct Directory<'a> {
    store: &'a Store,
}

impl IdentityDirectory for Directory<'_> {
    fn principal_for(&self, account: &ExternalAccount) -> Option<String> {
        self.store
            .c()
            .query_row(
                "SELECT principal_id FROM linked_accounts WHERE provider = ?1 AND external_id = ?2",
                params![account.provider, account.external_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    fn account_for(&self, principal_id: &str, provider: &str) -> Option<String> {
        self.store
            .c()
            .query_row(
                "SELECT external_id FROM linked_accounts WHERE principal_id = ?1 AND provider = ?2",
                params![principal_id, provider],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    fn dm_connectors(&self, _principal_id: &str) -> Vec<String> {
        // One DM-capable connector today. A per-principal preference goes
        // here when a second connector arrives.
        vec!["discord".into()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(user: &str) -> LinkKeysIdentity {
        LinkKeysIdentity {
            domain: "Example.COM".into(),
            user_id: user.into(),
        }
    }

    #[test]
    fn principals_links_and_directory() {
        let s = Store::open_in_memory().unwrap();
        let a = s
            .upsert_principal(
                &id("u1"),
                &Profile {
                    display_name: Some("Alice"),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(a.identity.domain, "example.com");
        let again = s.upsert_principal(&id("u1"), &Profile::default()).unwrap();
        assert_eq!(a.id, again.id);
        assert_eq!(again.display_name.as_deref(), Some("Alice"));
        let b = s.upsert_principal(&id("u2"), &Profile::default()).unwrap();

        let gh = ExternalAccount {
            provider: "github".into(),
            external_id: "42".into(),
        };
        s.link_account(&a.id, &gh, Some("alice"), None, None)
            .unwrap();
        assert!(matches!(
            s.link_account(&b.id, &gh, Some("alice"), None, None),
            Err(StoreError::Conflict(_))
        ));
        let dc = ExternalAccount {
            provider: "discord".into(),
            external_id: "999".into(),
        };
        s.link_account(&a.id, &dc, Some("alice#0"), None, Some(b"sealed"))
            .unwrap();
        let dir = s.directory();
        assert_eq!(dir.principal_for(&gh).as_deref(), Some(a.id.as_str()));
        assert_eq!(dir.account_for(&a.id, "discord").as_deref(), Some("999"));
        assert_eq!(dir.account_for(&b.id, "discord"), None);
        assert!(s.unlink_account(&a.id, "github").unwrap());
        assert_eq!(s.directory().principal_for(&gh), None);
    }

    #[test]
    fn admin_grant_before_first_login() {
        let s = Store::open_in_memory().unwrap();
        s.add_admin_grant("EXAMPLE.com", "u1").unwrap();
        let p = s.upsert_principal(&id("u1"), &Profile::default()).unwrap();
        assert!(!p.is_admin);
        assert!(s.apply_admin_grant(&p).unwrap());
        assert!(s.principal(&p.id).unwrap().unwrap().is_admin);
        let q = s.upsert_principal(&id("u2"), &Profile::default()).unwrap();
        assert!(!s.apply_admin_grant(&q).unwrap());
    }

    #[test]
    fn admin_grant_by_claim_is_pinned_at_first_use() {
        let s = Store::open_in_memory().unwrap();
        s.add_admin_grant("example.com", "Alice@Example.com")
            .unwrap();
        s.add_admin_grant("example.com", "alicesmith").unwrap();
        let alice = Profile {
            handle: Some("AliceSmith"),
            email: Some("alice@example.com"),
            ..Default::default()
        };
        let p = s.upsert_principal(&id("u1"), &alice).unwrap();
        assert_eq!(p.handle.as_deref(), Some("AliceSmith"));
        assert!(s.apply_admin_grant(&p).unwrap());
        assert!(s.principal(&p.id).unwrap().unwrap().is_admin);
        // A later owner of the same handle and address gets no admin: both
        // grants now name the user ID.
        let q = s.upsert_principal(&id("u2"), &alice).unwrap();
        assert!(!s.apply_admin_grant(&q).unwrap());
        // The pinned grant still applies to the first user.
        assert!(s.apply_admin_grant(&p).unwrap());
        // No claims: no match. A grant at another domain: no match.
        let r = s.upsert_principal(&id("u3"), &Profile::default()).unwrap();
        assert!(!s.apply_admin_grant(&r).unwrap());
        // A removed grant does not apply.
        s.add_admin_grant("example.com", "Ann").unwrap();
        assert!(s.remove_admin_grant("EXAMPLE.com", "ann").unwrap());
        let ann_h = Profile {
            handle: Some("ann"),
            ..Default::default()
        };
        let x = s.upsert_principal(&id("u5"), &ann_h).unwrap();
        assert!(!s.apply_admin_grant(&x).unwrap());
        s.add_admin_grant("other.com", "ann@example.com").unwrap();
        let ann = Profile {
            email: Some("ann@example.com"),
            ..Default::default()
        };
        let a = s.upsert_principal(&id("u4"), &ann).unwrap();
        assert!(!s.apply_admin_grant(&a).unwrap());
    }

    #[test]
    fn pending_flow_is_single_use_and_expires() {
        let s = Store::open_in_memory().unwrap();
        let f = PendingFlow {
            kind: "linkkeys".into(),
            binding_hash: "b".into(),
            nonce: Some("n".into()),
            domain: Some("example.com".into()),
            principal_id: None,
            return_to: None,
            expires_at: now() + time::Duration::minutes(5),
        };
        s.put_pending("st", &f).unwrap();
        assert!(s.take_pending("st").unwrap().is_some());
        assert!(s.take_pending("st").unwrap().is_none());
        let old = PendingFlow {
            expires_at: now() - time::Duration::minutes(1),
            ..f
        };
        s.put_pending("old", &old).unwrap();
        assert!(s.take_pending("old").unwrap().is_none());
    }

    #[test]
    fn sessions_rules_settings_dedupe() {
        let s = Store::open_in_memory().unwrap();
        let p = s.upsert_principal(&id("u1"), &Profile::default()).unwrap();
        let tok = s.create_session(&p.id, time::Duration::hours(1)).unwrap();
        assert_eq!(s.session_principal(&tok).unwrap().unwrap().id, p.id);
        s.delete_session(&tok).unwrap();
        assert!(s.session_principal(&tok).unwrap().is_none());

        let rid = s
            .add_rule(&NewRule {
                name: "prs".into(),
                enabled: true,
                source: "github".into(),
                event_pattern: "pull_request.*".into(),
                scope_pattern: "*".into(),
                target: Target::Participants { roles: vec![] },
            })
            .unwrap();
        assert_eq!(s.rules().unwrap()[0].id, rid);
        assert!(s.delete_rule(rid).unwrap());

        s.set_setting("public_url", "https://x").unwrap();
        s.set_setting("public_url", "https://y").unwrap();
        assert_eq!(
            s.setting("public_url").unwrap().as_deref(),
            Some("https://y")
        );

        assert!(s.first_delivery("github", "d1").unwrap());
        assert!(!s.first_delivery("github", "d1").unwrap());
    }

    #[test]
    fn reopen_keeps_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.db");
        {
            let s = Store::open(&path).unwrap();
            s.set_setting("k", "v").unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert_eq!(s.setting("k").unwrap().as_deref(), Some("v"));
    }
}
