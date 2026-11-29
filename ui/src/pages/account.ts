import { api, type Me } from "../api";
import { h, notify, when } from "../dom";

const LOGIN_KEY = "mercury.login.name";

const PROVIDER_NAMES: Record<string, string> = { discord: "Discord", github: "GitHub" };

/** Sign in with a LinkKeys login name. A native GET form: the server
 *  redirects to the identity provider of the domain. */
export function signInPage(): HTMLElement {
  const remembered = localStorage.getItem(LOGIN_KEY) ?? "";
  const login = h("text-field", {
    label: "LinkKeys login name",
    name: "login",
    required: true,
    autocomplete: "username",
    placeholder: "you@example.org",
    value: remembered,
    autofocus: remembered ? null : true,
  });
  const remember = h("check-box", { name: "remember", checked: remembered !== "" }, "Remember my login name");
  const submit = h("push-button", { type: "submit", variant: "primary", autofocus: remembered ? true : null }, "Sign in");
  const form = h("form", { method: "get", action: "/auth/linkkeys/start", class: "card narrow" }, login, remember, submit);
  form.addEventListener("submit", () => {
    const name = (login as unknown as { value: string }).value.trim();
    const keep = (remember as unknown as { checked: boolean }).checked;
    if (keep && name) localStorage.setItem(LOGIN_KEY, name);
    else localStorage.removeItem(LOGIN_KEY);
  });
  return h(
    "section",
    {},
    h("h1", {}, "Sign in"),
    h("p", {}, "Mercury routes events and notifications for the Catalyst Community. Sign in with your LinkKeys identity."),
    form,
  );
}

export async function accountPage(me: Me): Promise<HTMLElement> {
  const p = me.principal;
  const rows = me.accounts.map((a) => {
    const unlink = h("push-button", { variant: "danger", "aria-label": `Unlink ${PROVIDER_NAMES[a.provider] ?? a.provider}` }, "Unlink");
    unlink.addEventListener("click", async () => {
      try {
        await api.del(`/api/accounts/${encodeURIComponent(a.provider)}`);
        location.reload();
      } catch (e) {
        notify("error", (e as Error).message);
      }
    });
    return h(
      "tr",
      {},
      h("td", {}, PROVIDER_NAMES[a.provider] ?? a.provider),
      h("td", {}, a.username ?? "—"),
      h("td", {}, h("code", {}, a.external_id)),
      h("td", {}, a.validation === "validated" ? "Validated" : "OAuth (not validated yet)"),
      h("td", {}, when(a.linked_at)),
      h("td", {}, unlink),
    );
  });
  const linked = new Set(me.accounts.map((a) => a.provider));
  const linkButtons = me.link_providers.map((lp) => {
    const name = PROVIDER_NAMES[lp.key] ?? lp.key;
    if (!lp.available) return h("p", { class: "muted" }, `${name}: linking is not configured yet.`);
    return h("a", { class: "button-link", href: `/auth/link/${lp.key}/start` }, linked.has(lp.key) ? `Link a different ${name} account` : `Link ${name}`);
  });

  return h(
    "section",
    {},
    h("h1", {}, "My accounts"),
    h(
      "div",
      { class: "card" },
      h("h2", {}, "LinkKeys identity"),
      h(
        "dl",
        { class: "facts" },
        h("dt", {}, "Domain"),
        h("dd", {}, p.identity.domain),
        h("dt", {}, "User ID"),
        h("dd", {}, h("code", {}, p.identity.user_id)),
        h("dt", {}, "Mercury ID"),
        h("dd", {}, h("code", {}, p.id)),
        h("dt", {}, "Role"),
        h("dd", {}, p.is_admin ? "Admin" : "Member"),
      ),
      h("p", { class: "muted" }, "Every other account in Mercury links to this identity. Mercury sends a direct message only through a linked account."),
    ),
    h(
      "div",
      { class: "card" },
      h("h2", {}, "Linked accounts"),
      rows.length
        ? h(
            "table",
            {},
            h("thead", {}, h("tr", {}, ...["Service", "Name", "Account ID", "State", "Linked", ""].map((t) => h("th", { scope: "col" }, t)))),
            h("tbody", {}, ...rows),
          )
        : h("p", {}, "No linked accounts yet."),
      h("div", { class: "row" }, ...linkButtons),
    ),
  );
}
