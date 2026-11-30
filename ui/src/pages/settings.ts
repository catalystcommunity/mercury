import { api, type Me, type Setting } from "../api";
import { h, notify } from "../dom";

interface Status {
  public_url: string | null;
  linkkeys: { rp_address: boolean; rp_fingerprints: number; rp_domain: boolean; api_key: boolean };
  github: { webhook_secret: boolean; oauth: boolean; webhook_url: string | null };
  vcsstar: { webhook_secret: boolean; webhook_url: string | null };
  discord: { bot_token: boolean; oauth: boolean };
  token_key: boolean;
}

function check(ok: boolean, label: string, hint: string): HTMLElement {
  return h("li", { class: ok ? "ok" : "missing" }, h("span", { class: "mark", "aria-hidden": "true" }, ok ? "✓" : "✗"), ` ${label}`, ok ? null : h("span", { class: "muted" }, ` — ${hint}`));
}

export async function settingsPage(_me: Me): Promise<HTMLElement> {
  const [status, { settings }] = await Promise.all([
    api.get<Status>("/api/admin/status"),
    api.get<{ settings: Setting[] }>("/api/admin/settings"),
  ]);
  const secret = (name: string) => `secret SECRET_MERCURY__${name} (Reactorcide store)`;
  const statusCard = h(
    "div",
    { class: "card" },
    h("h2", {}, "Status"),
    h(
      "ul",
      { class: "checks" },
      check(status.public_url !== null, "Public URL", "setting public_url"),
      check(status.linkkeys.rp_address && status.linkkeys.rp_fingerprints > 0 && status.linkkeys.rp_domain, "LinkKeys RP connection", "settings linkkeys.*"),
      check(status.linkkeys.api_key, "LinkKeys API key", secret("LINKKEYS_API_KEY")),
      check(status.github.webhook_secret, "GitHub webhook secret", secret("GITHUB_WEBHOOK_SECRET")),
      check(status.vcsstar.webhook_secret, "VCSStar webhook secret", secret("VCSSTAR_WEBHOOK_SECRET")),
      check(status.github.oauth, "GitHub account linking", `setting github.client_id and ${secret("GITHUB_CLIENT_SECRET")}`),
      check(status.discord.bot_token, "Discord bot token", secret("DISCORD_BOT_TOKEN")),
      check(status.discord.oauth, "Discord account linking", `setting discord.client_id and ${secret("DISCORD_CLIENT_SECRET")}`),
      check(status.token_key, "Token sealing key", secret("TOKEN_KEY")),
    ),
    status.github.webhook_url
      ? h("p", {}, "GitHub org webhook URL: ", h("code", {}, status.github.webhook_url), ". Content type application/json, with the webhook secret.")
      : null,
    status.vcsstar.webhook_url
      ? h("p", {}, "VCSStar hook endpoint URL: ", h("code", {}, status.vcsstar.webhook_url), ". Kind https, content type json, with the webhook secret.")
      : null,
  );

  const rows = settings.map((s) => {
    const input = h("text-field", { label: s.key, name: s.key, value: s.value ?? "", helper: s.description });
    const save = h("push-button", { "aria-label": `Save ${s.key}` }, "Save");
    save.addEventListener("click", async () => {
      try {
        await api.put("/api/admin/settings", { key: s.key, value: (input as unknown as { value: string }).value });
        notify("notice", `Saved ${s.key}`);
      } catch (e) {
        notify("error", (e as Error).message);
      }
    });
    return h("div", { class: "setting" }, input, save);
  });

  return h(
    "section",
    {},
    h("h1", {}, "Settings"),
    statusCard,
    h(
      "div",
      { class: "card" },
      h("h2", {}, "Instance settings"),
      h("p", { class: "muted" }, "These values live in the Mercury database. Secrets do not: they come from the Reactorcide secret store through the deployment."),
      ...rows,
    ),
  );
}
