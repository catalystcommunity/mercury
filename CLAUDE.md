# Mercury

Event and notification router. Read README.md and docs/architecture.md first.

- No secrets and no environment data in this repo (hosts, namespaces, registry,
  gateway names, IDs). They live in the Reactorcide store (docs/deploy.md).
- Instance configuration is the SQLite `settings` table, never a file. Add a new
  key to `SETTINGS` in crates/mercuryd/src/config.rs.
- Every outside account must link to a LinkKeys principal. Never route a DM to a
  raw platform user ID from configuration.
- Schema changes: append to `MIGRATIONS` in crates/mercury-store/src/schema.rs;
  never edit an applied entry.
- Docs follow ASD-STE100 Simplified Technical English.
- Checks: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets`
  with `RUSTFLAGS=-D warnings`, `cargo test --workspace`, `(cd ui && npm run build)`.
