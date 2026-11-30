import { api, type AuditRecord, type Me } from "../api";
import { field, h, notify } from "../dom";

const STAGES = ["", "received", "routed", "delivered", "failed", "rejected", "duplicate", "ignored", "command"];

export async function auditPage(_me: Me): Promise<HTMLElement> {
  const { days, retention_days } = await api.get<{ days: string[]; retention_days: number }>("/api/admin/audit/days");
  const today = new Date().toISOString().slice(0, 10);
  const dayList = days.includes(today) ? days : [today, ...days];
  const results = h("div", { class: "card", "aria-live": "polite" });

  const form = h(
    "form",
    { class: "card filters" },
    h("combo-box", { label: "Day (UTC)", name: "day", value: dayList[0] }, ...dayList.map((d) => h("option", { value: d }, d))),
    h("combo-box", { label: "Stage", name: "stage", value: "" }, ...STAGES.map((s) => h("option", { value: s }, s || "Any"))),
    h("text-field", { label: "Kind or scope contains", name: "q", type: "search" }),
    h("text-field", { label: "Event ID", name: "event_id" }),
    h("push-button", { type: "submit", variant: "primary" }, "Show"),
  );

  async function load(): Promise<void> {
    const d = new FormData(form);
    const params = new URLSearchParams();
    for (const k of ["day", "stage", "q", "event_id"]) {
      const v = field(d, k);
      if (v) params.set(k, v);
    }
    try {
      const { records } = await api.get<{ records: AuditRecord[] }>(`/api/admin/audit?${params}`);
      results.replaceChildren(table(records, (id) => {
        (form.querySelector('[name="event_id"]') as unknown as { value: string }).value = id;
        void load();
      }));
    } catch (e) {
      notify("error", (e as Error).message);
    }
  }
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void load();
  });
  void load();

  return h(
    "section",
    {},
    h("h1", {}, "Audit log"),
    h("p", { class: "muted" }, `Each inbound event and each delivery, kept for ${retention_days} days. Newest first. Admins only.`),
    form,
    results,
  );
}

function table(records: AuditRecord[], follow: (eventId: string) => void): HTMLElement {
  if (!records.length) return h("p", {}, "No records match.");
  return h(
    "table",
    { class: "audit" },
    h("thead", {}, h("tr", {}, ...["Time", "Stage", "Kind", "Scope", "Event", "Detail"].map((t) => h("th", { scope: "col" }, t)))),
    h(
      "tbody",
      {},
      ...records.map((r) => {
        const ev = r.event_id
          ? h("button", { type: "button", class: "link", title: "Show only this event" }, r.event_id.slice(0, 8))
          : h("span", {}, "—");
        if (r.event_id) ev.addEventListener("click", () => follow(r.event_id!));
        return h(
          "tr",
          { class: `stage-${r.stage}` },
          h("td", {}, new Date(r.at).toLocaleTimeString()),
          h("td", {}, r.stage),
          h("td", {}, h("code", {}, r.event_kind ?? "—")),
          h("td", {}, r.scope ?? "—"),
          h("td", {}, ev),
          h("td", {}, h("details", {}, h("summary", {}, "JSON"), h("pre", {}, JSON.stringify(r.detail, null, 2)))),
        );
      }),
    ),
  );
}
