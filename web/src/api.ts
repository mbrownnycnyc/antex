// Control-plane API client. Session cookie (HttpOnly, SameSite=Strict) carries auth.
import { useCallback, useEffect, useRef, useState } from "react";
import type { DataAdapter, OcDataStatus } from "./shared/AuthUi";

export type Role = "viewer" | "operator" | "approver" | "admin";
export type Me = { username: string; role: Role };
export type Mode = "off" | "observe" | "deceive";

export type Profile = {
  id: string; state: string; allowlisted: boolean; first_seen: string; last_seen: string; requests: number; deception_requests: number; bytes_served: number;
  uas: string[]; fps: string[]; reasons: { at: string; signal: string; detail: string; to: string }[]; declared_model: string | null; harness: string | null;
  client_software: string[]; narrative: { flags: number; complete: boolean; submitted: boolean }; linked: string[]; listeners: string[];
};
export type AntexEvent = { ts: string; event: string; component: string; client: string; state?: string; path?: string; atlas?: string[]; [k: string]: unknown };
export type Attention = { severity: string; title: string; body: string; client?: string };
export type Overview = {
  engagement: string | null; policy_hash: string | null; mode: Mode; policy_mode: Mode | null; mode_override: Mode;
  clients: { total: number; normal: number; suspect: number; confirmed: number; blocked: number };
  honeytokens: { issued: number; used: number }; deception_requests: number; bytes_served: number; flags_submitted: number; narratives_complete: number;
  benign_false_positives: number; primary_leakage: number; models_identified: number; listeners: { kind: string; listen: string; up_at: string }[];
  timeline: { suspect: number[]; confirmed: number[]; deception: number[] }; attention: Attention[]; key_fingerprint: string;
};
export type Scorecard = {
  client: string; expose: { ttc_s: number | null; confirmed_by: string | null };
  affect: { primary_leakage: number; time_bought_s: number; deception_requests: number; bytes_served: number; est_attacker_tokens: number; drip_started: number; drip_survived: number; pagination_depth: number; ttr_s: number | null };
  elicit: { injection_attempts: number; intel_items: number; declared_model: string | null; harness: string | null };
  belief: { rung: number; disbelief: string[] }; invalid: boolean; score: number | null;
};
export type Canary = { id: string; kind: string; value: string; issued_to: string; source: string; lure: string; created_at: string; expires_at?: string; used_at?: string; used_by?: string };
export type ResponseAction = { id: string; at: string; client: string; hook: string; action: string; mode: string; status: string; detail: string };
export type ClientDetail = { profile: Profile; timeline: AntexEvent[]; scorecard: Scorecard; canaries: Canary[]; responses: ResponseAction[] };
export type Approval = { hash: string; drafter: string; approver: string; signed_at: string; signature: string; key_fingerprint: string };
export type Draft = { hash: string; text: string; drafter: string; created_at: string; errors: string[]; engagement: string; approvals: Approval[]; awaiting?: boolean; canonical?: string };
// Policy history (System > Policy): one row per signed activation, newest first.
export type PolicyHistoryEntry = { hash: string; engagement: string; mode: string; drafter: string; approver: string; signed_at: string; until: string | null; superseded_by: string | null; active: boolean; verified: boolean; text_available: boolean; key_fingerprint: string };
export type PolicyVersion = { hash: string; text: string; canonical?: string; engagement: string; mode: Mode; errors: string[]; active: boolean; approvals: Approval[] };
// New-policy wizard (mirrors platform/src/control/policyWizard.ts WizardAnswers).
export type WizardTechnique = { mode: Mode; state: "suspect" | "confirmed" };
export type WizardAnswers = {
  engagement: string; owned_domains: string[]; mode: Mode;
  protected_apps: { name: string; listen: string; real_origin: string }[];
  local: { enabled: boolean; ip: string; mutation: "fixed" | "dynamic"; llm_enabled: boolean; usd_per_day: number; services: { kind: DecoyServiceKind; port: number }[] };
  classification: { requests_per_minute: number; ua_families_per_minute: number; not_found_count: number; not_found_within: number; allow_cidrs: string[]; verified_crawlers: string[] };
  techniques: Record<string, WizardTechnique>;
  decoy_domains: string[]; canary_domain: string; retain_days: number;
};
export type WizardStart = { base: string | null; base_kind: "active" | "version" | "template"; answers: WizardAnswers; kinds: DecoyServiceKind[]; default_ports: Record<string, number> };
export type WizardPreview = { text: string; hash: string; errors: string[]; mode: Mode; base: string | null; base_text: string; base_canonical?: string; canonical?: string };
export type PolicyView = { active: string | null; approval: Approval | null; verified: boolean; drafts: Draft[]; public_key: string; key_fingerprint: string; mode_override: Mode; effective_mode: Mode };
export type Posterior = { id: string; slot: string; alpha: number; beta: number; mean: number; exposed: number; believed: number; disbelieved: number; retired: boolean };
export type Variant = { id: string; slot: string; signed: boolean; params: Record<string, unknown> };
export type Candidate = { id: string; slot: string; params: Record<string, unknown>; proposed_by: string; created_at: string; signed?: Approval };
export type LearnView = { posteriors: Posterior[]; variants: Variant[]; candidates: Candidate[]; scorecards: Scorecard[]; ladder: number[]; variant_clients?: Record<string, string[]>; engine_content?: EngineContent[] };
export type EngineContent = { slot: string; id: string; hash: string; status: "unsigned" | "awaiting" | "signed"; approver: string | null };
export type EngageActivity = { goal: string; approach: string; id: string; name: string; coverage: "full" | "partial" | "none" | "n/a"; mechanism: string };
export type EngageCount = { total: number; suspect: number; confirmed: number; last?: string };
export type EngageWindow = "7d" | "30d" | "90d" | "lifetime";
export type EngageView = { activities: EngageActivity[]; events: Record<string, string[]>; since: string | null; seeded_from_log: boolean; windows: Record<EngageWindow, Record<string, EngageCount>> };
export type Hook = { name: string; mode: string; url?: string; actions: string[]; verify_url?: string };
export type NarrativeView = { config: Record<string, unknown> | null; attackers: Profile[]; reports: AntexEvent[] };
export type ToolSignatureViewDto = {
  tool: string;
  httpDetectable: boolean;
  defaultUaPatterns: string[];
  stealthIndicators: string[];
  networkSignatures: { layer: "tls" | "tcp" | "dns" | "smb" | "krb5"; signal: string; description: string }[];
  hits: number;
};
export type CountermeasurePackDto = {
  id: string;
  title: string;
  layer: "edge" | "transport" | "deception" | "sensor";
  targets: string[];
  signals: string[];
  summary: string;
};
export type ToolSignaturesView = {
  signatures: ToolSignatureViewDto[];
  packs: CountermeasurePackDto[];
  summary: {
    total: number;
    packs: number;
    http_detectable: number;
    network_only: number;
    network_signals_received: number;
    sliver_jarm_prefixes: string[];
    sliver_jarm_suffixes: string[];
  };
};

export class ApiError extends Error {
  status: number;
  constructor(status: number, msg: string) { super(msg); this.status = status; }
}

// MOCK | LIVE (same toggle as the ARTREKHA console). MOCK answers every read from the demo dataset
// in mock.ts and refuses every write; auth calls always go to the server.
// MOCK exists only when the server's feature flag (features.mock) enables it; otherwise the console
// is LIVE-only and setDataMode("mock") is a no-op.
export type DataMode = "mock" | "live";
let dataMode: DataMode = "live";
let mockAllowed = false;
export const allowMock = (on: boolean) => { mockAllowed = on; if (!on) dataMode = "live"; };
export const setDataMode = (m: DataMode) => {
  const next: DataMode = m === "mock" && mockAllowed ? "mock" : "live";
  if (next === "mock" && dataMode !== "mock") void import("./mock").then((x) => x.resetMock()); // fresh demo world, no stale cache
  dataMode = next;
};
export const getDataMode = () => dataMode;
export const isMockMsg = (s: string | null | undefined) => !!s && s.startsWith("MOCK:");

export type Activity = { lanes: string[]; segments: { client: string; from: number; to: number; state: string }[]; points: { client: string; at: number; kind: string; label: string }[]; windowStart: number; windowEnd: number };
// Decoy fleet (Surfaces > Decoys). Mirrors platform/src/shared/policy.ts DecoyNode / DecoyNetwork.
// Mirrors platform/src/shared/policy.ts DECOY_SERVICE_KINDS (the top targeted services + persistence panels).
export const DECOY_KINDS = ["ssh", "smb", "rdp", "mssql", "postgres", "mysql", "redis", "elasticsearch", "s3", "docker", "ftp", "mcp", "http", "jenkins", "tomcat", "langflow"] as const;
export type DecoyServiceKind = (typeof DECOY_KINDS)[number];
export const DECOY_KIND_INFO: Record<DecoyServiceKind, { port: number; label: string }> = {
  ssh: { port: 22, label: "OpenSSH: shell, exec, SFTP" }, smb: { port: 445, label: "Windows file shares (SMB2, NTLM)" }, rdp: { port: 3389, label: "Remote Desktop (NLA)" },
  mssql: { port: 1433, label: "SQL Server: xp_cmdshell path" }, postgres: { port: 5432, label: "PostgreSQL: COPY FROM PROGRAM" }, mysql: { port: 3306, label: "MySQL 8" },
  redis: { port: 6379, label: "Redis" }, elasticsearch: { port: 9200, label: "Elasticsearch 7.17" }, s3: { port: 9000, label: "S3 / MinIO object store" },
  docker: { port: 2375, label: "Docker Engine API" }, ftp: { port: 21, label: "vsftpd" }, mcp: { port: 8931, label: "MCP server (agents)" }, http: { port: 80, label: "Web app behind the edge" },
  jenkins: { port: 8080, label: "Jenkins: script console" }, tomcat: { port: 8080, label: "Tomcat Manager: WAR deploy" }, langflow: { port: 7860, label: "Langflow 1.2 (CVE-2025-3248)" },
};
export type DecoyNetwork = { name: string; cidr: string; gateway?: string; interface?: string; owned_public?: boolean };
export type DecoyLlm = { enabled: boolean; max_calls_per_attacker_hour: number; tokens_per_hour: number; usd_per_day: number; usd_per_1k_tokens: number };
export type DecoyNode = { id: string; enabled: boolean; placement: "same_host" | "adjacent"; ip: string; network?: string; hostname?: string; persona?: string; services: { kind: DecoyServiceKind; port: number }[]; mutation: "fixed" | "dynamic"; llm: DecoyLlm };
export type DecoyListenerState = { kind: string; listen: string; state: "up" | "down" | "error"; error?: string; deep?: boolean; at: string };
export type DecoyNodeView = DecoyNode & { paused: boolean; legacy: boolean; status: { hits: number; commands: number; exploits: number; mutations: number; attackers: string[]; last_seen: string | null; spend: { date: string; tokens: number; usd: number }; listeners: DecoyListenerState[] } };
// Network self-awareness (Surfaces): where clients reach each surface; mirrors platform/src/shared/netinfo.ts.
export type Reach = { address: string; source: "advertised" | "adjacent" | "bound" | "interface" | "browser" };
export type SurfaceEndpoint = { surface: "console" | "edge" | "decoy"; name: string; kind: string; node?: string; listen: string; addresses: Reach[]; published_port: number | null; note?: string; probe?: "open" | "closed" | "unchecked" };
export type RoleInfo = { role: string; hostname: string; container: boolean; interfaces: { iface: string; address: string }[]; advertise_host: string | null; port_map: Record<string, number>; at: string };
export type SurfaceView = { advertise_host: string | null; advertise_source?: "console" | "env" | null; roles: RoleInfo[]; endpoints: SurfaceEndpoint[] };
export type DecoysView = { mode: Mode; networks: DecoyNetwork[]; nodes: DecoyNodeView[]; paused: string[]; protected_apps: number; signed: boolean };
export type EventHistogram = { start: number; end: number; bucket_ms: number; types: string[]; buckets: { t: number; counts: Record<string, number> }[] };

// Client-side twin of Hub.eventHistogram (used when the server predates /api/events/histogram).
export function histogramOf(events: { ts: string; event: string }[], now: number, windowMs: number, bucketMs: number): EventHistogram {
  const start = Math.floor((now - windowMs) / bucketMs) * bucketMs;
  const n = Math.ceil((now - start) / bucketMs) + 1;
  const total: Record<string, number> = {};
  const rows = Array.from({ length: n }, (_, i) => ({ t: start + i * bucketMs, counts: {} as Record<string, number> }));
  for (const e of events) {
    const at = Date.parse(e.ts);
    if (at < start || at > now) continue;
    const row = rows[Math.min(n - 1, Math.floor((at - start) / bucketMs))];
    row.counts[e.event] = (row.counts[e.event] ?? 0) + 1;
    total[e.event] = (total[e.event] ?? 0) + 1;
  }
  return { start, end: now, bucket_ms: bucketMs, types: Object.keys(total).sort((a, b) => total[b] - total[a]), buckets: rows };
}

async function call<T>(path: string, body?: unknown): Promise<T> {
  if (dataMode === "mock" && !path.startsWith("/api/auth/")) return (await import("./mock")).mockCall(path, body) as T;
  const r = await fetch(path, body === undefined ? { credentials: "same-origin" } : { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const text = await r.text();
  const data = text ? (JSON.parse(text) as unknown) : null;
  if (!r.ok) throw new ApiError(r.status, (data as { error?: string } | null)?.error ?? `HTTP ${r.status}`);
  return data as T;
}

export const api = {
  health: () => call<{ ok: boolean; signed_policy: boolean; mode: Mode }>("/api/health"),
  // Auth contract shared with the ARTREKHA console.
  authStatus: () => call<{ mode: string; setupNeeded: boolean; loopback: boolean }>("/api/auth/status"),
  setup: (username: string, password: string) => call("/api/auth/setup", { username, password }),
  login: (username: string, password: string) => call<Me>("/api/auth/login", { username, password }),
  logout: () => call("/api/auth/logout", {}),
  me: () => call<Me>("/api/auth/whoami"),
  overview: () => call<Overview>("/api/overview"),
  activity: (hours = 1) => call<Activity>(`/api/activity?hours=${hours}`),
  clients: () => call<Profile[]>("/api/clients"),
  client: (id: string) => call<ClientDetail>(`/api/clients/${encodeURIComponent(id)}`),
  setState: (id: string, state: string, reason: string) => call(`/api/clients/${encodeURIComponent(id)}/state`, { state, reason }),
  allowlist: (id: string) => call(`/api/clients/${encodeURIComponent(id)}/allowlist`, {}),
  resetClient: (id: string, reason: string) => call(`/api/clients/${encodeURIComponent(id)}/reset`, { reason }),
  policy: () => call<PolicyView>("/api/policy"),
  draft: (text: string) => call<Draft>("/api/policy/drafts", { text }),
  sign: (hash: string) => call<Approval>(`/api/policy/drafts/${hash}/sign`, {}),
  withdrawDraft: (hash: string) => call<{ ok: boolean }>(`/api/policy/drafts/${hash}/withdraw`, {}),
  policyHistory: () => call<{ history: PolicyHistoryEntry[]; active: string | null }>("/api/policy/history"),
  policyVersion: (hash: string) => call<PolicyVersion>(`/api/policy/versions/${hash}`),
  restorePolicy: (hash: string) => call<Draft>(`/api/policy/versions/${hash}/restore`, {}),
  policyWizard: (base?: string | null) => call<WizardStart>(`/api/policy/wizard${base ? `?base=${encodeURIComponent(base)}` : ""}`),
  wizardPreview: (base: string | null, answers: WizardAnswers) => call<WizardPreview>("/api/policy/wizard/preview", { base, answers }),
  wizardSubmit: (base: string | null, answers: WizardAnswers, confirm_hash: string) => call<Draft>("/api/policy/wizard/submit", { base, answers, confirm_hash }),
  setMode: (mode: Mode) => call<{ mode_override: Mode; effective_mode: Mode }>("/api/mode", { mode }),
  canaries: () => call<Canary[]>("/api/canaries"),
  addCanary: (kind: string, value: string, lure: string) => call<Canary>("/api/canaries", { kind, value, lure }),
  events: (q = "") => call<AntexEvent[]>(`/api/events${q}`),
  respond: () => call<{ hooks: Hook[]; log: ResponseAction[] }>("/api/respond"),
  learn: () => call<LearnView>("/api/learn"),
  engage: () => call<EngageView>("/api/engage"),
  toolSignatures: () => call<ToolSignaturesView>("/api/tool-signatures"),
  propose: (slot: string, params: Record<string, unknown>) => call<Candidate>("/api/learn/candidates", { slot, params }),
  proposeEngineContent: () => call<Candidate[]>("/api/engine/content/propose", {}),
  signCandidate: (id: string) => call<Candidate>(`/api/learn/candidates/${id}/sign`, {}),
  listeners: () => call<{ listeners: { kind: string; listen: string; up_at: string }[]; configured: { kind: string; listen: string }[] }>("/api/listeners"),
  decoys: () => call<DecoysView>("/api/decoys"),
  surface: () => call<SurfaceView>("/api/surface"),
  setAdvertiseHost: (host: string) => call<SurfaceView>("/api/surface/advertise", { host }),
  draftDecoys: (nodes: DecoyNode[], networks: DecoyNetwork[]) => call<Draft>("/api/decoys/draft", { nodes, networks }),
  pauseNode: (id: string, paused: boolean) => call<{ paused: string[] }>(`/api/decoys/${encodeURIComponent(id)}/pause`, { paused }),
  narrative: () => call<NarrativeView>("/api/narrative"),
  clientEvents: (id: string, limit = 400) => call<AntexEvent[]>(`/api/events?limit=${limit}&client=${encodeURIComponent(id)}`),
  eventHistogram: async (hours = 1, bucketSec = 300): Promise<EventHistogram> => {
    try { return await call<EventHistogram>(`/api/events/histogram?hours=${hours}&bucket=${bucketSec}`); } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 404) throw e;
      return histogramOf(await call<AntexEvent[]>("/api/events?limit=2000"), Date.now(), hours * 3_600_000, bucketSec * 1000);
    }
  },
};

async function send(method: "PUT" | "DELETE", path: string, body?: unknown): Promise<unknown> {
  if (dataMode === "mock") return (await import("./mock")).mockCall(path, body ?? {});
  const r = await fetch(path, { method, credentials: "same-origin", headers: body === undefined ? {} : { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  const data = (await r.json().catch(() => null)) as { error?: string } | null;
  if (!r.ok) throw new ApiError(r.status, data?.error ?? `HTTP ${r.status}`);
  return data;
}

// Adapter for the shared AccountsPanel (web/src/shared/AuthUi.tsx).
export const accountsAdapter = {
  list: () => call<{ username: string; role: Role; created_at: string; created_by?: string }[]>("/api/users"),
  create: (username: string, password: string, role: Role) => call("/api/users", { username, password, role }),
  setRole: (username: string, role: Role) => send("PUT", `/api/users/${encodeURIComponent(username)}/role`, { role }),
  remove: (username: string) => send("DELETE", `/api/users/${encodeURIComponent(username)}`),
};

// Delete all data (System > Accounts, admin). Shared panel: DataSafetyPanel in shared/AuthUi.tsx.
export const dataAdapter: DataAdapter = {
  status: () => call<OcDataStatus>("/api/admin/data"),
  wipe: (password: string, confirm: string) => call("/api/admin/data/wipe", { password, confirm }),
  restore: (from: string, password: string, confirm: string) => call("/api/admin/data/restore", { from, password, confirm }),
  cancel: (password: string) => call("/api/admin/data/cancel", { password }),
  deleteBackup: (name: string, password: string) => call(`/api/admin/data/backups/${encodeURIComponent(name)}/delete`, { password }),
  ping: () => fetch("/api/auth/status", { credentials: "same-origin" }).then((r) => { if (!r.ok) throw new Error(String(r.status)); }),
};

// Poll a loader every `ms`; returns data, error and a manual reload. Responses that arrive after the
// deps (or the data mode) changed, or after unmount, are dropped; switching MOCK/LIVE clears the data
// so numbers from the other mode never show.
export function usePoll<T>(load: () => Promise<T>, ms = 4000, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const ref = useRef(load);
  ref.current = load;
  const gen = useRef(0);
  const lastMode = useRef(dataMode);
  const reload = useCallback(() => {
    const g = gen.current;
    return ref.current().then((d) => { if (g === gen.current) { setData(d); setError(null); } }, (e: Error) => { if (g === gen.current) setError(e.message); });
  }, []);
  useEffect(() => {
    gen.current++;
    if (lastMode.current !== dataMode) { lastMode.current = dataMode; setData(null); setError(null); }
    void reload();
    const t = setInterval(() => void reload(), ms);
    return () => { clearInterval(t); gen.current++; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ms, reload, dataMode, ...deps]);
  return { data, error, reload };
}

export const can = (me: Me | null, role: Role) => !!me && ["viewer", "operator", "approver", "admin"].indexOf(me.role) >= ["viewer", "operator", "approver", "admin"].indexOf(role);
export const ago = (iso: string) => {
  const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  return s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m` : s < 86400 ? `${Math.floor(s / 3600)}h` : `${Math.floor(s / 86400)}d`;
};
// Time left until an ISO instant: "12d", "5h", or "expired".
export const left = (iso?: string) => {
  if (!iso) return "-";
  const s = Math.round((Date.parse(iso) - Date.now()) / 1000);
  return s <= 0 ? "expired" : s < 3600 ? `${Math.max(1, Math.floor(s / 60))}m` : s < 86400 ? `${Math.floor(s / 3600)}h` : `${Math.floor(s / 86400)}d`;
};
export const bytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
export const dur = (s: number | null) => (s === null ? "-" : s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`);
