// Mercury web UI: Zest controls, no framework. One shell, a few pages.
import "@catalystcommunity/design-tokens/src/tokens.css";
import "./styles.css";
import { defineControls } from "@catalystcommunity/controls";
import { api, ApiError, type Me } from "./api";
import { h, notify } from "./dom";
import { accountPage, rememberSignedInLogin, signInPage } from "./pages/account";
import { rulesPage } from "./pages/rules";
import { peoplePage } from "./pages/people";
import { settingsPage } from "./pages/settings";
import { auditPage } from "./pages/audit";

defineControls();

type Page = (me: Me) => Promise<HTMLElement>;

const ROUTES: { path: string; label: string; admin: boolean; page: Page }[] = [
  { path: "/", label: "My accounts", admin: false, page: accountPage },
  { path: "/admin/rules", label: "Routing rules", admin: true, page: rulesPage },
  { path: "/admin/people", label: "People", admin: true, page: peoplePage },
  { path: "/admin/settings", label: "Settings", admin: true, page: settingsPage },
  { path: "/admin/audit", label: "Audit log", admin: true, page: auditPage },
];

const root = document.getElementById("root")!;

function takeNotices(): void {
  const url = new URL(location.href);
  for (const kind of ["notice", "error"] as const) {
    const text = url.searchParams.get(kind);
    if (text) notify(kind, text);
    url.searchParams.delete(kind);
  }
  history.replaceState(null, "", url.pathname + url.search);
}

async function render(me: Me | null): Promise<void> {
  const main = h("main", { id: "main", tabindex: "-1" });
  const notices = h("div", { id: "notices", class: "notices" });
  if (!me) {
    root.replaceChildren(h("header", { class: "top" }, h("span", { class: "brand" }, "Mercury")), notices, main);
    takeNotices();
    main.append(signInPage());
    return;
  }
  const routes = ROUTES.filter((r) => !r.admin || me.principal.is_admin);
  const route = routes.find((r) => r.path === location.pathname) ?? routes[0];
  const nav = h(
    "nav",
    { "aria-label": "Main" },
    ...routes.map((r) => {
      const a = h("a", { href: r.path, "aria-current": r === route ? "page" : null }, r.label);
      a.addEventListener("click", (e) => {
        e.preventDefault();
        history.pushState(null, "", r.path);
        void render(me);
      });
      return a;
    }),
  );
  const who = me.principal.display_name ?? me.principal.identity.user_id;
  const signOut = h(
    "form",
    { method: "post", action: "/auth/logout", class: "sign-out" },
    h("span", { class: "who" }, `${who} @ ${me.principal.identity.domain}`),
    h("push-button", { type: "submit", variant: "flat" }, "Sign out"),
  );
  root.replaceChildren(h("header", { class: "top" }, h("span", { class: "brand" }, "Mercury"), nav, signOut), notices, main);
  takeNotices();
  try {
    main.append(await route.page(me));
  } catch (e) {
    main.append(h("p", { class: "error-text" }, `This page could not load: ${(e as Error).message}`));
  }
}

async function start(): Promise<void> {
  let me: Me | null = null;
  try {
    me = await api.get<Me>("/api/me");
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 401)) {
      root.replaceChildren(h("p", { class: "error-text" }, `Mercury is not reachable: ${(e as Error).message}`));
      return;
    }
  }
  if (me) rememberSignedInLogin();
  window.addEventListener("popstate", () => void render(me));
  await render(me);
}

void start();
