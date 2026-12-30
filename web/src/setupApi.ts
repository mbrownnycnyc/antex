// First-run wizard client (/api/setup/*). Separate from api.ts: the wizard runs before any session exists.
export type Status = { mode: string; setupNeeded: boolean; loopback: boolean; wizard: boolean; tokenFile?: string | null; features: { mock: boolean }; me?: { username: string; role: "viewer" | "operator" | "approver" | "admin" } | null };
export type SetupState = { complete: boolean; loopback: boolean; admin: string | null; approver: string | null; roe: string[] };
export type Answers = {
  engagement: string;
  owned_domains: string;
  roe_ack: boolean;
  origin: { name: string; upstream: string; listen: string; trusted_xff: string };
  decoys: { kind: string; host: string; port: number; on: boolean }[];
  advertise_host: string;
};
export type Preview = { yaml: string; errors: string[]; hash: string; mode: string };
export type Done = { ok: boolean; hash: string; drafter: string; approver: string; mode: string; next: string };

let token = "";
export const setToken = (t: string) => { token = t.trim(); };

async function call<T>(path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = token ? { "x-setup-token": token } : {};
  if (body !== undefined) headers["content-type"] = "application/json";
  const r = await fetch(path, { method: body === undefined ? "GET" : "POST", credentials: "same-origin", headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const j = (await r.json().catch(() => ({}))) as { error?: string };
  if (!r.ok) throw Object.assign(new Error(j.error ?? `HTTP ${r.status}`), { status: r.status });
  return j as T;
}

const payload = (a: Answers) => ({
  engagement: a.engagement,
  owned_domains: a.owned_domains.split(/[\s,]+/).filter(Boolean),
  roe_ack: a.roe_ack,
  origin: { ...a.origin, trusted_xff: a.origin.trusted_xff.split(/[\s,]+/).filter(Boolean) },
  decoys: a.decoys.filter((d) => d.on).map(({ kind, host, port }) => ({ kind, host, port: Number(port) })),
  advertise_host: a.advertise_host.trim(),
});

export const setupApi = {
  status: () => call<Status>("/api/auth/status"),
  state: () => call<SetupState>("/api/setup/state"),
  admin: (username: string, password: string) => call("/api/setup/admin", { username, password }),
  approver: (username: string, password: string) => call("/api/setup/approver", { username, password }),
  preview: (a: Answers) => call<Preview>("/api/setup/preview", payload(a)),
  complete: (a: Answers, confirm_hash: string) => call<Done>("/api/setup/complete", { ...payload(a), confirm_hash }),
};
