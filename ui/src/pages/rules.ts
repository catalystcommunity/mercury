import { api, type Me, type Principal, type Rule, type Target } from "../api";
import { field, h, notify } from "../dom";

function describeTarget(t: Target, names: Map<string, string>): string {
  switch (t.type) {
    case "channel":
      return `${t.connector} channel ${t.channel_id}`;
    case "principal":
      return `DM to ${names.get(t.principal_id) ?? t.principal_id}`;
    case "participants":
      return t.roles.length ? `DM to participants: ${t.roles.join(", ")}` : "DM to all participants";
  }
}

function principalName(p: Principal): string {
  return `${p.display_name ?? p.identity.user_id} @ ${p.identity.domain}`;
}

export async function rulesPage(_me: Me): Promise<HTMLElement> {
  const [{ rules }, { principals }] = await Promise.all([
    api.get<{ rules: Rule[] }>("/api/admin/rules"),
    api.get<{ principals: { principal: Principal }[] }>("/api/admin/principals"),
  ]);
  const names = new Map(principals.map(({ principal }) => [principal.id, principalName(principal)]));

  const rows = rules.map((r) => {
    const toggle = h("push-button", { "aria-label": `${r.enabled ? "Disable" : "Enable"} ${r.name}` }, r.enabled ? "Disable" : "Enable");
    toggle.addEventListener("click", () =>
      act(() => api.put(`/api/admin/rules/${r.id}`, { ...r, enabled: !r.enabled })),
    );
    const test = h("push-button", { "aria-label": `Send a test for ${r.name}`, disabled: r.target.type === "participants" }, "Test");
    test.addEventListener("click", async () => {
      try {
        await api.post("/api/admin/test-message", r.target);
        notify("notice", `Test message sent for "${r.name}"`);
      } catch (e) {
        notify("error", (e as Error).message);
      }
    });
    const del = h("push-button", { variant: "danger", "aria-label": `Delete ${r.name}` }, "Delete");
    del.addEventListener("click", () => {
      if (confirm(`Delete the rule "${r.name}"?`)) void act(() => api.del(`/api/admin/rules/${r.id}`));
    });
    return h(
      "tr",
      { class: r.enabled ? null : "disabled" },
      h("td", {}, r.name),
      h("td", {}, h("code", {}, r.source)),
      h("td", {}, h("code", {}, r.event_pattern)),
      h("td", {}, h("code", {}, r.scope_pattern)),
      h("td", {}, describeTarget(r.target, names)),
      h("td", { class: "actions" }, toggle, test, del),
    );
  });

  return h(
    "section",
    {},
    h("h1", {}, "Routing rules"),
    h(
      "p",
      { class: "muted" },
      "A rule selects events by source, kind, and scope. Patterns use * and ?. Examples of kinds: pull_request.opened, pull_request.merged, issues.*, push, release.published. A scope is a repository, for example catalystcommunity/mercury.",
    ),
    h(
      "div",
      { class: "card" },
      rows.length
        ? h(
            "table",
            {},
            h("thead", {}, h("tr", {}, ...["Name", "Source", "Event", "Scope", "Target", ""].map((t) => h("th", { scope: "col" }, t)))),
            h("tbody", {}, ...rows),
          )
        : h("p", {}, "No rules yet. Events arrive and go in the audit log, but Mercury sends nothing."),
    ),
    addRuleForm(principals.map((p) => p.principal)),
  );
}

async function act(fn: () => Promise<unknown>): Promise<void> {
  try {
    await fn();
    location.reload();
  } catch (e) {
    notify("error", (e as Error).message);
  }
}

function addRuleForm(principals: Principal[]): HTMLElement {
  const kind = h(
    "combo-box",
    { label: "Target", name: "target_type", value: "channel" },
    h("option", { value: "channel" }, "Channel"),
    h("option", { value: "principal" }, "DM to one person"),
    h("option", { value: "participants" }, "DM to event participants"),
  );
  const channel = h(
    "div",
    { class: "group" },
    h("combo-box", { label: "Connector", name: "connector", value: "discord" }, h("option", { value: "discord" }, "Discord")),
    h("text-field", { label: "Channel ID", name: "channel_id", inputmode: "numeric" }),
  );
  const principal = h(
    "div",
    { class: "group", hidden: true },
    principals.length
      ? h(
          "combo-box",
          { label: "Person", name: "principal_id", value: principals[0].id },
          ...principals.map((p) => h("option", { value: p.id }, principalName(p))),
        )
      : h("p", { class: "muted" }, "Nobody has signed in yet."),
  );
  const participants = h(
    "div",
    { class: "group", hidden: true },
    h("text-field", {
      label: "Roles (comma-separated, empty for all)",
      name: "roles",
      placeholder: "requested_reviewer, assigned",
    }),
    h("p", { class: "muted" }, "Roles: author, assignee, assigned, reviewer, requested_reviewer, review_author, commenter. The actor of an event gets no DM about their own action."),
  );
  const groups: Record<string, HTMLElement> = { channel, principal, participants };
  kind.addEventListener("change", () => {
    const v = (kind as unknown as { value: string }).value;
    for (const [k, el] of Object.entries(groups)) el.hidden = k !== v;
  });

  const form = h(
    "form",
    { class: "card" },
    h("h2", {}, "Add a rule"),
    h(
      "div",
      { class: "grid" },
      h("text-field", { label: "Name", name: "name", required: true }),
      h("text-field", { label: "Source", name: "source", value: "github" }),
      h("text-field", { label: "Event pattern", name: "event_pattern", value: "pull_request.*" }),
      h("text-field", { label: "Scope pattern", name: "scope_pattern", value: "catalystcommunity/*" }),
    ),
    kind,
    channel,
    principal,
    participants,
    h("push-button", { type: "submit", variant: "primary" }, "Add rule"),
  );
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const d = new FormData(form);
    const type = field(d, "target_type");
    let target: Target;
    if (type === "principal") target = { type, principal_id: field(d, "principal_id") };
    else if (type === "participants")
      target = {
        type,
        roles: field(d, "roles")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
      };
    else target = { type: "channel", connector: field(d, "connector") || "discord", channel_id: field(d, "channel_id") };
    void act(() =>
      api.post("/api/admin/rules", {
        name: field(d, "name"),
        source: field(d, "source") || "*",
        event_pattern: field(d, "event_pattern") || "*",
        scope_pattern: field(d, "scope_pattern") || "*",
        enabled: true,
        target,
      }),
    );
  });
  return form;
}
