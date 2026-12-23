# Deploy Mercury

The deploy job is `.reactorcide/jobs/deploy.yaml`. It builds the image with
BuildKit, writes the Kubernetes Secrets from the Reactorcide store, runs
`helm upgrade`, and applies the bootstrap document.

The job holds no data about the environment. All of that data is in the
store.

## 1. Make the store keys

Path `catalystcommunity/mercury`:

| Key | Contents |
| --- | --- |
| `namespace` | Kubernetes namespace. |
| `registry` | Registry host. |
| `image-path` | Image path in the registry. |
| `values` | Helm overlay text. Template: `deploy/values-example.yaml`. |
| `bootstrap` | Bootstrap JSON. Template: `deploy/bootstrap-example.json`. |
| `linkkeys-api-key` | API key of the LinkKeys application account. |
| `github-webhook-secret` | Secret of the GitHub organization webhook. |
| `github-client-secret` | GitHub OAuth client secret. |
| `vcsstar-webhook-secret` | Secret of the VCSStar hook endpoint. Use `unset` when there is no endpoint. |
| `discord-bot-token` | Discord bot token. |
| `discord-client-secret` | Discord OAuth client secret. |

The job also reads `catalystcommunity/registry:user`, `:password`, and
`catalystcommunity/k8s:kubeconfig`.

Make each key before the first run. The job stops when a key is missing,
and the store cannot hold an empty value. For a secret that you do not have
yet, set the value `unset`. The job then leaves it out, and its feature
stays off.

The job makes `SECRET_MERCURY__TOKEN_KEY` one time, in the Secret
`mercury-token-key`. Do not delete that Secret: a new key makes the stored
provider tokens unreadable. Then each person must link their accounts again.

## 2. Apply the secret grants

```sh
reactorcide secret-grants --api-url <coordinator URL> apply --file .reactorcide/secret-grants.yaml
```

The grants give the three store paths to the job `mercury-deploy` only, on
the base branch.

## 3. Deploy

- CI: push to the `production` branch. The workflow is
  `.reactorcide/workflows/deploy.yaml`.
- Local, with the local store: `tools/deploy.sh dev` or
  `tools/deploy.sh release`.

## 4. Set up the outside systems

### LinkKeys

Make an application account on the RP server:

```sh
linkkeys user create mercury "Mercury" --application-id mercury --api-key
```

The consent screen shows the display name. Put the API key in
`linkkeys-api-key`. Put the RP address, fingerprints, and domain in the
bootstrap settings `linkkeys.rp_address`, `linkkeys.rp_fingerprints`, and
`linkkeys.rp_domain`.

`linkkeys.rp_fingerprints` has the `fp=` values of the DNS record
`_linkkeys.<RP domain>`, with commas between them. When the RP domain
changes its keys, update this setting before the RP server uses the new
keys. If you do not, sign-in stops. During a change, put the old and the new
values in the setting.

The RP server must be a LinkKeys release with post-quantum keys (0.17.0
or later). An older server does not answer `Handshake/bind`.

### GitHub

- Organization webhook: payload URL `<public_url>/hooks/github`, content
  type `application/json`, the secret from `github-webhook-secret`. Select
  the events to send.
- OAuth app (account linking): callback URL
  `<public_url>/auth/link/github/callback`. Put the client ID in the
  `github.client_id` setting and the secret in `github-client-secret`.

### VCSStar

- Hook endpoint for the organization: kind `https`, URL
  `<public_url>/hooks/vcsstar`, content type `json`, the secret from
  `vcsstar-webhook-secret`. An empty event filter sends all kinds. To send
  only comments and reviews, use `pr_comment` and `pr_review`.
- Put the VCSStar web origin in the `vcsstar.web_url` setting, so messages
  link to the pull request.
- With a GitHub mirror and both webhooks on, set `vcsstar.skip_mirrored` to
  `true` (see docs/architecture.md, "Mirrors").

### Discord

- Make an application with a bot. Put the bot token in
  `discord-bot-token`. Invite the bot to the server with the permissions
  "View Channels", "Send Messages", and "Embed Links".
- OAuth2 redirect: `<public_url>/auth/link/discord/callback`. Put the
  application ID in the `discord.client_id` setting and the client secret in
  `discord-client-secret`.
- A person must share a server with the bot to get a DM from it.
- Client secret: on the "OAuth2" page of the application, under "Client
  information", select "Reset Secret". Discord shows the secret one time.
  Put it in `discord-client-secret`. Account linking and Linked Roles need
  it.
- Linked Roles Verification URL (page "General Information"):
  `<public_url>/discord/linked-roles/`. The OAuth2 redirect above must also
  be set.
- Interactions endpoint URL: `<public_url>/discord/interactions/`. Put the
  application public key in the `discord.public_key` setting before you
  save the URL: Discord sends a signed test request. Mercury registers the
  slash commands at each start when the bot token and `discord.client_id`
  are set.
- Terms of Service URL: `<public_url>/terms.html`. Privacy Policy URL:
  `<public_url>/privacy.html`. The files are in `ui/public/`. Deploy them
  before you set the URLs.
