import { api, type LinkedAccount, type Me, type Principal } from "../api";
import { h, notify, when } from "../dom";

export async function peoplePage(me: Me): Promise<HTMLElement> {
  const { principals } = await api.get<{ principals: { principal: Principal; accounts: LinkedAccount[] }[] }>("/api/admin/principals");
  const rows = principals.map(({ principal: p, accounts }) => {
    const self = p.id === me.principal.id;
    const toggle = h(
      "push-button",
      { disabled: self, "aria-label": `${p.is_admin ? "Remove admin role from" : "Make admin:"} ${p.display_name ?? p.identity.user_id}` },
      p.is_admin ? "Remove admin" : "Make admin",
    );
    toggle.addEventListener("click", async () => {
      try {
        await api.put(`/api/admin/principals/${encodeURIComponent(p.id)}/admin`, { is_admin: !p.is_admin });
        location.reload();
      } catch (e) {
        notify("error", (e as Error).message);
      }
    });
    return h(
      "tr",
      {},
      h("td", {}, p.display_name ?? "—"),
      h("td", {}, p.handle ?? "—"),
      h("td", {}, p.identity.domain),
      h("td", {}, h("code", {}, p.identity.user_id)),
      h("td", {}, accounts.length ? accounts.map((a) => `${a.provider}: ${a.username ?? a.external_id}`).join(", ") : "—"),
      h("td", {}, when(p.last_login_at)),
      h("td", {}, p.is_admin ? "Admin" : "Member"),
      h("td", {}, toggle),
    );
  });
  return h(
    "section",
    {},
    h("h1", {}, "People"),
    h("p", { class: "muted" }, "Each person is a LinkKeys identity. Linked accounts belong to that identity."),
    h(
      "div",
      { class: "card" },
      h(
        "table",
        {},
        h("thead", {}, h("tr", {}, ...["Name", "Handle", "Domain", "User ID", "Linked accounts", "Last sign-in", "Role", ""].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", {}, ...rows),
      ),
    ),
  );
}
