# Mercury

Mercury is a router for events and notifications. It receives events from
sources, selects them with rules, and sends formatted messages to
connectors.

- Sources: GitHub organization webhooks and VCSStar hook endpoints.
- Connectors: Discord (channel messages and direct messages).
- Sign-in: LinkKeys only. Each Discord or GitHub account in Mercury links to
  one LinkKeys identity. A sign-in must carry a handle, a display name, and
  an email address that the home domain of the person verified.
- Discord slash command: `/catalyst channels` shows the channels that
  Mercury posts to.
- Discord Linked Roles: a server can give a role to each person with a
  verified LinkKeys identity (metadata `linkkeys_verified`).

Mercury is a prototype. Read [docs/architecture.md](docs/architecture.md)
for the design and the planned work.

## Rules for this repository

- Do not put secrets in this repository. Secrets are in the Reactorcide
  secret store. The deploy job writes them into a Kubernetes Secret.
- Do not put data about an environment in this repository (host names,
  namespaces, registry addresses, gateway names, IDs). This data is also in
  the Reactorcide secret store.
- Configuration is in the SQLite database, not in a file.

## Layout

| Path | Contents |
| --- | --- |
| `crates/mercury-core` | Events, messages, rules, the router, and the connector contract. No I/O. |
| `crates/mercury-store` | SQLite store, the audit log, and token sealing. |
| `crates/mercury-github` | GitHub webhook signature check and event formatting. |
| `crates/mercury-vcsstar` | VCSStar webhook signature check and event formatting. |
| `crates/mercury-discord` | Discord connector (REST API). |
| `crates/mercury-linkkeys` | LinkKeys regular-RP login client. |
| `crates/mercuryd` | The server, the JSON API, and the admin CLI. |
| `ui/` | Web UI. TypeScript with Zest components, built with Vite. |
| `helm/mercury` | Helm chart. |
| `.reactorcide/` | CI and deploy jobs, workflows, and secret grants. |
| `deploy/` | Examples of the Helm overlay and the bootstrap document. |

## Build and test

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
(cd ui && npm ci && npm run build)
```

The CI job is `.reactorcide/jobs/test.yaml`. To run it locally:

```sh
reactorcide run-local --source-dir . .reactorcide/jobs/test.yaml
```

## Run locally

```sh
export MERCURY_DATA_DIR=./data MERCURY_LISTEN=127.0.0.1:8080 MERCURY_UI_DIR=$PWD/ui/dist
cargo run -p mercuryd -- settings set public_url http://127.0.0.1:8080
SECRET_MERCURY__GITHUB_WEBHOOK_SECRET=devsecret cargo run -p mercuryd -- serve
```

For UI work, run `npm run dev` in `ui/`. The Vite server sends `/api`,
`/auth`, and `/hooks` to `127.0.0.1:8080`.

## Configuration

### Process environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `MERCURY_DATA_DIR` | `./data` | Directory for `mercury.db` and `audit/`. |
| `MERCURY_LISTEN` | `127.0.0.1:8080` | HTTP listen address. |
| `MERCURY_UI_DIR` | none | Built UI files. With no value, the server does not serve the UI. |
| `RUST_LOG` | `info` | Log filter. |

### Secrets

The deploy job sets these from the Reactorcide store. A missing secret
turns off its feature. The admin Settings page shows which secrets are set.

| Variable | Purpose |
| --- | --- |
| `SECRET_MERCURY__LINKKEYS_API_KEY` | API key of the LinkKeys application account. |
| `SECRET_MERCURY__GITHUB_WEBHOOK_SECRET` | Secret of the GitHub organization webhook. |
| `SECRET_MERCURY__GITHUB_CLIENT_SECRET` | GitHub OAuth client secret (account linking). |
| `SECRET_MERCURY__VCSSTAR_WEBHOOK_SECRET` | Secret of the VCSStar hook endpoint. |
| `SECRET_MERCURY__DISCORD_BOT_TOKEN` | Discord bot token (sending). |
| `SECRET_MERCURY__DISCORD_CLIENT_SECRET` | Discord OAuth client secret (account linking). |
| `SECRET_MERCURY__TOKEN_KEY` | 32 bytes, base64. Seals provider tokens in the database. The deploy job makes it one time. Do not change it. |

### Settings (SQLite)

Use the admin Settings page, or the CLI:

```sh
mercuryd settings keys              # each key and its description
mercuryd settings set public_url https://mercury.example.org
mercuryd settings list
```

### Bootstrap

`mercuryd bootstrap` reads a JSON document from stdin. It sets settings,
adds admin grants, and adds rules whose name is not in use. You can apply
the same document again. See [deploy/bootstrap-example.json](deploy/bootstrap-example.json).
The deploy job applies the store key `catalystcommunity/mercury:bootstrap`
after each rollout.

### Admins

An admin can read the audit log and change rules and settings. To make the
first admin, add a grant for the LinkKeys identity. Give the user ID, the
verified email, or the verified handle. The grant applies at the next
sign-in of that identity. An email or handle grant then changes to the user
ID, so a later owner of the same address or handle does not get admin:

```sh
mercuryd admin grant example.org <linkkeys user id, email, or handle>
mercuryd admin list
```

The "My accounts" page shows the user ID of the signed-in identity.

## Rules

A rule has a source, an event pattern, a scope pattern, and a target.
Patterns use `*` and `?`, and do not use case.

- Event kinds are `<event>.<action>`, for example `pull_request.opened`,
  `issues.closed`, and `release.published`. A merged pull request is
  `pull_request.merged`. A workflow run that failed is
  `workflow_run.failed` (other finished runs are `workflow_run.completed`). An event with no action is its name, for example
  `push`.
- The scope is the repository, for example `catalystcommunity/mercury`.
- Targets:
  - `channel`: a channel of a connector.
  - `principal`: a direct message to one LinkKeys identity.
  - `participants`: a direct message to each person that the event names,
    with a role filter. Roles: `author`, `assignee`, `assigned`,
    `reviewer`, `requested_reviewer`, `review_author`, `commenter`.

Mercury sends one copy to each address, also when two rules select it. The
person who caused an event gets no direct message about it.

## Audit log

Mercury writes each step of each event to `audit/YYYY-MM-DD.jsonl` (UTC).
The stages are `received`, `rejected`, `duplicate`, `ignored` (a mirror
copy, see `vcsstar.skip_mirrored`), `routed`, `delivered`, `failed`, and
`command` (a Discord slash command: the command, the person,
and the channel, with no message text). Mercury deletes files older than 14 days. Only admins can read
the log (admin page "Audit log", or `GET /api/admin/audit`).

## Deploy

See [docs/deploy.md](docs/deploy.md).
