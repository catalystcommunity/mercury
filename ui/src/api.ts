// Calls to the Mercury JSON API. Each state change carries the
// X-Mercury-Request header (the server refuses it otherwise).

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-Mercury-Request"] = "1";
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const resp = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  if (resp.status === 204) return undefined as T;
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new ApiError(resp.status, data.error ?? resp.statusText);
  return data as T;
}

export const api = {
  get: <T>(path: string) => call<T>("GET", path),
  post: <T>(path: string, body: unknown) => call<T>("POST", path, body),
  put: <T>(path: string, body: unknown) => call<T>("PUT", path, body),
  del: <T>(path: string) => call<T>("DELETE", path),
};

export interface Identity {
  domain: string;
  user_id: string;
}

export interface Principal {
  id: string;
  identity: Identity;
  display_name: string | null;
  handle: string | null;
  email: string | null;
  is_admin: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface LinkedAccount {
  id: number;
  principal_id: string;
  provider: string;
  external_id: string;
  username: string | null;
  validation: "oauth" | "validated";
  scopes: string | null;
  linked_at: string;
}

export interface Me {
  principal: Principal;
  accounts: LinkedAccount[];
  link_providers: { key: string; available: boolean }[];
}

export type Target =
  | { type: "channel"; connector: string; channel_id: string }
  | { type: "principal"; principal_id: string }
  | { type: "participants"; roles: string[] };

export interface Rule {
  id: number;
  name: string;
  enabled: boolean;
  source: string;
  event_pattern: string;
  scope_pattern: string;
  target: Target;
}

export interface Setting {
  key: string;
  description: string;
  value: string | null;
}

export interface AuditRecord {
  at: string;
  stage: string;
  source: string;
  event_id: string | null;
  event_kind: string | null;
  scope: string | null;
  detail: unknown;
}
