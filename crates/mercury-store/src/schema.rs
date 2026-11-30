//! Schema migrations, tracked with `PRAGMA user_version`. Add a new entry
//! at the end; never change an entry that a release has applied.

use rusqlite::Connection;

const MIGRATIONS: &[&str] = &[
    // 1: initial schema
    r#"
    CREATE TABLE settings (
        key        TEXT PRIMARY KEY,
        value      TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );

    -- A LinkKeys identity. Every other identity hangs from one of these.
    CREATE TABLE principals (
        id            TEXT PRIMARY KEY,
        domain        TEXT NOT NULL,
        user_id       TEXT NOT NULL,
        display_name  TEXT,
        is_admin      INTEGER NOT NULL DEFAULT 0,
        created_at    TEXT NOT NULL,
        last_login_at TEXT,
        UNIQUE (domain, user_id)
    );

    CREATE TABLE admin_grants (
        domain     TEXT NOT NULL,
        user_id    TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (domain, user_id)
    );

    -- An outside account (Discord, GitHub, ...). principal_id is NOT NULL:
    -- an account with no LinkKeys identity cannot exist here.
    CREATE TABLE linked_accounts (
        id            INTEGER PRIMARY KEY,
        principal_id  TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
        provider      TEXT NOT NULL,
        external_id   TEXT NOT NULL,
        username      TEXT,
        validation    TEXT NOT NULL,
        scopes        TEXT,
        sealed_tokens BLOB,
        linked_at     TEXT NOT NULL,
        UNIQUE (provider, external_id),
        UNIQUE (principal_id, provider)
    );

    CREATE TABLE rules (
        id            INTEGER PRIMARY KEY,
        name          TEXT NOT NULL,
        enabled       INTEGER NOT NULL,
        source        TEXT NOT NULL,
        event_pattern TEXT NOT NULL,
        scope_pattern TEXT NOT NULL,
        target_json   TEXT NOT NULL,
        created_at    TEXT NOT NULL
    );

    CREATE TABLE sessions (
        id_hash      TEXT PRIMARY KEY,
        principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
        created_at   TEXT NOT NULL,
        expires_at   TEXT NOT NULL
    );

    CREATE TABLE pending_flows (
        state_hash   TEXT PRIMARY KEY,
        kind         TEXT NOT NULL,
        binding_hash TEXT NOT NULL,
        nonce        TEXT,
        domain       TEXT,
        principal_id TEXT,
        return_to    TEXT,
        expires_at   TEXT NOT NULL
    );

    CREATE TABLE seen_deliveries (
        source      TEXT NOT NULL,
        delivery_id TEXT NOT NULL,
        seen_at     TEXT NOT NULL,
        PRIMARY KEY (source, delivery_id)
    );
    "#,
    // 2: verified LinkKeys claims of a principal (handle and email). An
    // admin grant can name a handle; it is pinned to the user ID at the
    // first sign-in that uses it.
    r#"
    ALTER TABLE principals ADD COLUMN handle TEXT;
    ALTER TABLE principals ADD COLUMN email TEXT;
    "#,
];

pub fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    let current: usize =
        conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? as usize;
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(current) {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", (i + 1) as i64)?;
        tx.commit()?;
    }
    Ok(())
}
