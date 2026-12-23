# Mercury architecture

## Purpose

Mercury moves information between systems. A source gives events. Rules
select events. Connectors send messages. Discord and GitHub are the first
systems. The design does not depend on them: a new system is a new source,
a new connector, or both.

## Data flow

```
GitHub org webhook
  -> POST /hooks/github
     verify HMAC (X-Hub-Signature-256), refuse when no secret is set
     de-duplicate on X-GitHub-Delivery
     normalize to Event { source, kind, scope, actor, participants, message }
     audit "received"
     queue (in memory)
VCSStar hook endpoint (kind https, content type json)
  -> POST /hooks/vcsstar
     verify HMAC (X-Vcsstar-Signature-256), refuse when no secret is set
     de-duplicate on lane:seq of the event
     normalize, audit "received", queue
  -> dispatcher
     router::route(event, rules, identity directory)
     audit "routed" (deliveries and skips)
     Connector::send for each delivery, up to 3 tries for transport and 5xx errors
     audit "delivered" or "failed"
```

The webhook reply does not wait for the sends. GitHub waits 10 seconds at
most for a reply.

## Comments and reviews

| Source | Kind | Message |
| --- | --- | --- |
| GitHub | `issue_comment.created` (also `edited`, `deleted`) | Comment on an issue or a pull request, with an excerpt of the text. |
| GitHub | `pull_request_review_comment.created` | Comment on a line of code in a pull request, with the file and an excerpt. |
| GitHub | `pull_request_review.submitted` | Review: approved, changes requested, or commented, with an excerpt. |
| VCSStar | `pull_request_comment.created` (also `edited`, `deleted`) | Comment on a pull request, with the file and an excerpt of the text. |
| VCSStar | `pull_request_review.submitted` | Review: approved, changes requested, or commented, with an excerpt. |

### VCSStar pull requests

A VCSStar pull request event can include the pull request, the comment,
and the review. Older VCSStar versions send only the number and the
branches. The message uses the data that the event has:

- The title is `org/repo#number: title`. With no pull request data, the
  title is `org/repo#number`.
- When a pull request opens, opens again, or becomes ready for review, the
  message shows the branches and the description. Mercury removes HTML
  comments (templates and mirror markers) and extra empty lines from the
  description. It shows 800 characters at most, and cuts a longer
  description at a line end when possible.
- A comment or a review shows an excerpt of 300 characters at most.
- When the `vcsstar.web_url` setting is set, the message links to the pull
  request.

VCSStar issue events use the GitHub names: `issues.opened`,
`issues.closed`, `issue_comment.created`, and the others. The message for
an issue that opens shows the description, with the same limits.

A VCSStar commit status has the kind `status.<state>`: `status.failure`,
`status.error`, `status.success`, or `status.pending`. To send failed
checks to a channel, make rules for `status.failure` and `status.error`.
The message links to the `target_url` of the status (for example, the CI
run).

`crates/mercury-vcsstar/src/lib.rs` has the full kind table.

GitHub sends one `pull_request_review_comment` for each line comment in a
review, and also one `pull_request_review.submitted`.

### Mirrors

VCSStar can mirror a repository to GitHub in the two directions. When both
webhooks are on, one comment can come from each source. Set
`vcsstar.skip_mirrored` to `true` to post each item one time:

- A GitHub delivery about an item that VCSStar wrote to GitHub (its body
  has a `<!-- vcsstar` marker) is audited as `ignored`.
- A VCSStar event whose actor is a GitHub shadow identity (domain
  `github.com`) is audited as `ignored`.

A GitHub person who linked their account in VCSStar has a VCSStar
identity. VCSStar imports of their GitHub changes are not ignored, so these
items can post two times.

## Model (`mercury-core`)

- `Event`: one normalized inbound event. It carries a rendered `Message`.
  The source renders the message, because only the source knows its
  payload.
- `Message`: title, URL, short Markdown body, color, author, fields, footer.
  It has no platform format. A connector maps it to its format (Discord
  embed). `plain_text()` is the fallback.
- `Rule` and `Target`: see the README.
- `Address`: a channel, or a platform user for a direct message. A user
  address records the principal that the router used.
- `Connector`: a send-only contract. An inbound feature of a platform (for
  example Discord slash commands) is a separate source. Then a connector
  stays small.
- `IdentityDirectory`: maps an outside account to a principal, and a
  principal to its account on a provider.

## Identity

- A principal is one LinkKeys identity: (home domain, user ID). It is the
  only identity that Mercury trusts.
- Sign-in uses only LinkKeys, as a regular relying party. Mercury holds no
  RP keys. It calls the `Rp` service of a LinkKeys server over CSIL-RPC on
  TCP with TLS. The server proves a domain signing key on each connection
  (`Handshake/bind`). The fingerprint of that key must be in
  `linkkeys.rp_fingerprints`. The TLS certificate carries no trust.
  - `sign-request` -> IDP authorize page -> callback -> `decrypt-token` ->
    `verify-assertion`.
  - The signed request and the token are too large for a URL. The start page
    posts a form to the IDP, and the IDP posts the token to the callback.
    The callback POST is cross-site, so the flow cookie is
    `SameSite=None; Secure`. The session cookie stays `SameSite=Lax`.
  - Mercury then checks the domain, the audience (the RP domain), the
    application ID, the nonce, and the times.
  - Mercury asks for the claims `handle`, `display_name`, and `email` as
    required, each with `verified_by: home_domain`. After
    `verify-assertion`, it calls `userinfo-fetch` at the IDP of the person
    (`_linkkeys_apis` https base). The RP refuses the login when a claim is
    not verified (`required_claim_unverified`). Mercury then checks each
    claim again: subject, not revoked, not expired, text value.
  - Any home domain can sign in when `linkkeys.allowed_domains` is empty.
  - The pending login is single use and bound to a browser cookie (login
    CSRF protection).
  - The RP account must be an application account
    (`linkkeys user create mercury "Mercury" --application-id mercury`).
- An outside account (Discord, GitHub) links to a principal with OAuth,
  only during a LinkKeys session. The database makes `principal_id` NOT
  NULL. One outside account links to one principal only.
- Link state is `oauth` now. `validated` is for a later, stronger check, for
  example a claim that the home domain signs and that names the account.
  The router accepts both states now.
- Provider tokens are sealed with AES-256-GCM. The associated data is
  `<provider>:<principal id>`, so a sealed value cannot move to another row.
  A later "on behalf of" feature uses these tokens.

## Storage

- SQLite (`mercury.db`, WAL mode). It holds settings, principals, admin
  grants, linked accounts, rules, sessions, pending flows, and the delivery
  IDs for de-duplication. Migrations use `PRAGMA user_version`.
- Session cookies and flow state values are random 256-bit tokens. The
  database keeps only their SHA-256.
- The audit log is JSON Lines, one file per UTC day, mode 0600, 14 days.
  It is not in SQLite, so a large log does not slow down configuration.
- SQLite needs one writer. The chart runs one replica with a `Recreate`
  rollout.

## HTTP surface

| Route | Access |
| --- | --- |
| `GET /healthz`, `GET /readyz` | Public. `readyz` fails during a stop. |
| `POST /hooks/github` | HMAC signature. |
| `POST /hooks/vcsstar` | HMAC signature. |
| `GET /discord/linked-roles` (also with `/`) | Session; without one, the sign-in page, which comes back here. |
| `POST /discord/interactions` (also with `/`) | Ed25519 signature of Discord (`discord.public_key`), timestamp within 5 minutes. |

Slash commands work only in the server of `discord.guild_id` and in the
channels of `discord.command_channels`, when these settings are set. With
`discord.guild_id`, Mercury registers the commands for that server only.
| `GET /auth/linkkeys/start`, `POST /auth/linkkeys/callback` | Public (sign-in). |
| `POST /auth/logout` | Session. |
| `GET /auth/link/{provider}/start`, `/callback` | Session. |
| `GET /api/me`, `DELETE /api/accounts/{provider}` | Session. |
| `/api/admin/*` | Admin session. |

A state-changing `/api` request must have the `X-Mercury-Request` header.
A cross-site form cannot set it, and Mercury allows no CORS.

## Discord Linked Roles

1. The person opens the verification URL from Discord:
   `/discord/linked-roles/`.
2. With no session, Mercury sends the person to sign in with
   `return_to=/discord/linked-roles/`. `return_to` must be a path on this
   origin.
3. Mercury starts the Discord link flow with the scopes
   `identify role_connections.write`.
4. At the callback, Mercury links the Discord account, then sets the role
   connection with the token of the person: platform `LinkKeys`, user name
   `<handle>@<domain>`, metadata `linkkeys_verified = 1`.

Mercury registers the metadata schema at each start (bot token and
`discord.client_id` must be set).

## Stop sequence

On SIGTERM: readiness fails, the HTTP server stops, the dispatcher closes
the queue and sends what is in it, with a limit of 20 seconds. The
grace period of the chart is 40 seconds. A process that is PID 1 gets no
default SIGTERM action, so the handler is necessary.

## Known limits of the prototype

- The queue is in memory. An event in the queue at a crash is lost. The
  audit log shows it as `received` with no `routed` record.
- The dispatcher sends one event at a time.
- Linked accounts are not validated past the OAuth login.
- No Discord gateway: Mercury does not read channel messages. It receives
  only slash commands, through the interactions endpoint.
- Linked Roles sets the role connection one time, at the link. Mercury
  does not update or clear it later (for example at unlink).
- The Discord DM channel cache is in memory.
- Only one connector (Discord) can take a DM. `dm_connectors` is the place
  for a per-person preference.

## Planned work

1. A durable queue in SQLite (an outbox), with retries after a restart.
2. Linked Roles metadata from linked accounts (for example "has a linked
   GitHub account") and updates after a change.
3. Per-person subscriptions: a person selects the events they want as DMs.
4. Validation of linked accounts through signed LinkKeys claims.
5. Actions for a person with their stored tokens ("on behalf of").
6. More connectors (Slack, Matrix, email) and sources.
