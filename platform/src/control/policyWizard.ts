// New-policy wizard (System > Policy > New policy): the operator answers a few questions on top of a
// base policy (the active one, a historic version, or a fresh template) and the result becomes a
// DRAFT that a different person signs, exactly like a hand-written draft (RoE 1). Everything the
// wizard does not ask about (respond hooks, learn variants, extra decoy nodes and networks, personas,
// custom technique parameters) is carried over from the base unchanged.
import { DECOY_SERVICE_KINDS, type DecoyServiceKind, type ModuleMode } from "../shared/policy.ts";
import { parseYaml, toYaml } from "../shared/yaml.ts";
import { HubError } from "./hub.ts";
import { buildPolicyYaml, WIZARD_PORTS } from "./setup.ts";

export type WizardTechnique = { mode: ModuleMode; state: "suspect" | "confirmed" };
export type WizardAnswers = {
  engagement: string;
  owned_domains: string[];
  mode: ModuleMode;
  protected_apps: { name: string; listen: string; real_origin: string }[];
  // The same-host node "local"; other nodes and networks come from the base (Surfaces > Decoys edits them).
  local: { enabled: boolean; ip: string; mutation: "fixed" | "dynamic"; llm_enabled: boolean; usd_per_day: number; services: { kind: DecoyServiceKind; port: number }[] };
  classification: { requests_per_minute: number; ua_families_per_minute: number; not_found_count: number; not_found_within: number; allow_cidrs: string[]; verified_crawlers: string[] };
  techniques: Record<string, WizardTechnique>;
  decoy_domains: string[];
  canary_domain: string;
  retain_days: number;
};

const MODES: ModuleMode[] = ["off", "observe", "deceive"];
const KINDS: readonly string[] = DECOY_SERVICE_KINDS;
const bad = (m: string): never => { throw new HubError(400, m); };
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const strs = (v: unknown, max = 253): string[] => (Array.isArray(v) ? v : String(v ?? "").split(/[\s,]+/)).map((x) => String(x ?? "").trim().slice(0, max)).filter(Boolean);
const num = (v: unknown, lo: number, hi: number, what: string): number => {
  const n = Number(v);
  if (!Number.isFinite(n) || n < lo || n > hi) bad(`${what} must be ${lo}..${hi}`);
  return n;
};

export function parseText(text: string): Record<string, unknown> {
  const t = text.trim();
  return obj(t.startsWith("{") ? JSON.parse(t) : parseYaml(t));
}

// Fresh template for a first policy written with the wizard (same shape as the setup wizard's).
export function templateText(): string {
  return buildPolicyYaml({
    engagement: "new-engagement", owned_domains: ["example.com"], roe_ack: true, inline: false, origin: null,
    decoys: [{ kind: "ssh", host: "0.0.0.0", port: WIZARD_PORTS.ssh }], decoy_llm: { enabled: false, usd_per_day: 1 }, mutation: "fixed", advertise_host: null,
  });
}

// The answers a base policy implies (what the wizard shows pre-filled).
export function answersFrom(raw: Record<string, unknown>): WizardAnswers {
  const cls = obj(raw.classification), sus = obj(cls.suspect), nf = obj(sus.not_found_burst), allow = obj(cls.allowlist);
  const nodes = arr(raw.decoy_nodes).map(obj);
  const local = nodes.find((n) => n.id === "local");
  const legacy = arr(raw.decoy_listeners).map(obj);
  const llm = obj(local?.llm);
  const services = local
    ? arr(local.services).map(obj).map((s) => ({ kind: String(s.kind) as DecoyServiceKind, port: Number(s.port) }))
    : legacy.map((l) => { const at = String(l.listen ?? ""); return { kind: String(l.kind) as DecoyServiceKind, port: Number(at.slice(at.lastIndexOf(":") + 1)) }; });
  const legacyHost = legacy.length ? String(legacy[0].listen ?? "").slice(0, String(legacy[0].listen ?? "").lastIndexOf(":")) : "";
  const techniques: Record<string, WizardTechnique> = {};
  for (const [k, v] of Object.entries(obj(raw.techniques))) {
    if (k === "personas") continue;
    const t = obj(v);
    techniques[k] = { mode: (MODES.includes(t.mode as ModuleMode) ? t.mode : "off") as ModuleMode, state: t.state === "suspect" ? "suspect" : "confirmed" };
  }
  return {
    engagement: String(raw.engagement ?? ""),
    owned_domains: strs(raw.owned_domains),
    mode: (MODES.includes(raw.mode as ModuleMode) ? raw.mode : "observe") as ModuleMode,
    protected_apps: arr(raw.protected_apps).map(obj).map((a) => ({ name: String(a.name ?? ""), listen: String(a.listen ?? ""), real_origin: String(a.real_origin ?? "") })),
    local: {
      enabled: local ? local.enabled !== false : services.length > 0,
      ip: String(local?.ip ?? (legacyHost || "0.0.0.0")),
      mutation: local?.mutation === "dynamic" ? "dynamic" : "fixed",
      llm_enabled: llm.enabled === true,
      usd_per_day: Number(llm.usd_per_day ?? 1),
      services,
    },
    classification: {
      requests_per_minute: Number(sus.requests_per_minute ?? 20),
      ua_families_per_minute: Number(sus.ua_families_per_minute ?? 3),
      not_found_count: Number(nf.count ?? 5),
      not_found_within: Number(nf.within_requests ?? 20),
      allow_cidrs: strs(allow.cidrs),
      verified_crawlers: strs(allow.verified_crawlers),
    },
    techniques,
    decoy_domains: strs(obj(raw.engine).decoy_domains),
    canary_domain: String(obj(raw.canaries).domain ?? ""),
    retain_days: Number(obj(raw.telemetry).retain_days ?? 180),
  };
}

// Shape checks only; the policy rules themselves (RoE 1/3, ports, CIDRs) are validate()'s job, and
// their errors are shown on the review step before anything can be submitted.
export function parseAnswers(b: unknown): WizardAnswers {
  const a = obj(b), l = obj(a.local), c = obj(a.classification);
  const engagement = String(a.engagement ?? "").trim().toLowerCase().slice(0, 64);
  if (!/^[a-z0-9][a-z0-9._-]{1,63}$/.test(engagement)) bad("engagement: 2-64 chars, lowercase letters, digits, . _ -");
  const mode = String(a.mode ?? "observe") as ModuleMode;
  if (!MODES.includes(mode)) bad("mode must be off|observe|deceive");
  const apps = arr(a.protected_apps).map(obj).map((x) => ({ name: String(x.name ?? "").trim().toLowerCase().slice(0, 32), listen: String(x.listen ?? "").trim().slice(0, 100), real_origin: String(x.real_origin ?? "").trim().slice(0, 300) }));
  for (const x of apps) if (!/^[a-z][a-z0-9_-]{0,31}$/.test(x.name)) bad(`protected_apps: invalid name "${x.name}"`);
  const services: WizardAnswers["local"]["services"] = [];
  for (const s of arr(l.services).map(obj)) {
    const kind = String(s.kind ?? "");
    if (!KINDS.includes(kind)) bad(`decoys: unknown kind ${kind}`);
    services.push({ kind: kind as DecoyServiceKind, port: num(s.port, 1, 65535, `decoys: ${kind} port`) });
  }
  const techniques: Record<string, WizardTechnique> = {};
  for (const [k, v] of Object.entries(obj(a.techniques))) {
    const t = obj(v);
    if (!/^[a-z0-9_]{1,40}$/.test(k)) bad(`techniques: invalid name ${k}`);
    if (!MODES.includes(t.mode as ModuleMode)) bad(`techniques.${k}.mode must be off|observe|deceive`);
    if (t.state !== "suspect" && t.state !== "confirmed") bad(`techniques.${k}.state must be suspect|confirmed (RoE 3: never normal)`);
    techniques[k] = { mode: t.mode as ModuleMode, state: t.state as WizardTechnique["state"] };
  }
  return {
    engagement,
    owned_domains: strs(a.owned_domains).map((d) => d.toLowerCase()),
    mode,
    protected_apps: apps,
    local: {
      enabled: l.enabled !== false,
      ip: String(l.ip ?? "0.0.0.0").trim().slice(0, 45) || "0.0.0.0",
      mutation: l.mutation === "dynamic" ? "dynamic" : "fixed",
      llm_enabled: l.llm_enabled === true,
      usd_per_day: num(l.usd_per_day ?? 1, 0, 1000, "decoys: usd_per_day"),
      services,
    },
    classification: {
      requests_per_minute: num(c.requests_per_minute ?? 20, 1, 100_000, "requests_per_minute"),
      ua_families_per_minute: num(c.ua_families_per_minute ?? 3, 1, 1000, "ua_families_per_minute"),
      not_found_count: num(c.not_found_count ?? 5, 1, 10_000, "not_found_burst.count"),
      not_found_within: num(c.not_found_within ?? 20, 1, 100_000, "not_found_burst.within_requests"),
      allow_cidrs: strs(c.allow_cidrs, 18),
      verified_crawlers: strs(c.verified_crawlers, 32),
    },
    techniques,
    decoy_domains: strs(a.decoy_domains).map((d) => d.toLowerCase()),
    canary_domain: String(a.canary_domain ?? "").trim().toLowerCase().slice(0, 253),
    retain_days: num(a.retain_days ?? 180, 1, 3650, "telemetry.retain_days"),
  };
}

// Base policy + answers -> policy text. Keys the wizard owns are replaced; everything else is kept.
export function applyAnswers(base: Record<string, unknown>, a: WizardAnswers, note: string): string {
  const raw: Record<string, unknown> = structuredClone(base);
  raw.engagement = a.engagement;
  raw.mode = a.mode;
  raw.owned_domains = a.owned_domains;
  // Keep any extra per-app fields (shadow_origin, shadow_image) for apps that keep their name.
  const oldApps = new Map(arr(base.protected_apps).map(obj).map((x) => [String(x.name), x]));
  raw.protected_apps = a.protected_apps.map((x) => ({ ...(oldApps.get(x.name) ?? {}), name: x.name, listen: x.listen, real_origin: x.real_origin }));

  const nodes = arr(base.decoy_nodes).map(obj);
  const old = nodes.find((n) => n.id === "local") ?? {};
  const oldSvc = new Map(arr(old.services).map(obj).map((s) => [String(s.kind), s]));
  const others = nodes.filter((n) => n.id !== "local");
  if (a.local.services.length) {
    const local = {
      ...old,
      id: "local",
      enabled: a.local.enabled,
      placement: "same_host",
      ip: a.local.ip,
      mutation: a.local.mutation,
      llm: { ...obj(old.llm), enabled: a.local.llm_enabled, max_calls_per_attacker_hour: obj(old.llm).max_calls_per_attacker_hour ?? 20, tokens_per_hour: obj(old.llm).tokens_per_hour ?? 50_000, usd_per_day: a.local.usd_per_day, usd_per_1k_tokens: obj(old.llm).usd_per_1k_tokens ?? 0.002 },
      // Keep per-service extras (e.g. mcp require_model_declaration) for kinds that stay.
      services: a.local.services.map((s) => ({ ...(oldSvc.get(s.kind) ?? (s.kind === "mcp" ? { require_model_declaration: true } : {})), kind: s.kind, port: s.port })),
    };
    raw.decoy_nodes = [local, ...others];
  } else raw.decoy_nodes = others;
  delete raw.decoy_listeners; // the legacy list is node "local" now
  raw.decoy_networks = arr(base.decoy_networks);

  const cls = obj(base.classification), sus = obj(cls.suspect), allow = obj(cls.allowlist);
  raw.classification = {
    ...cls,
    suspect: { ...sus, ua_families_per_minute: a.classification.ua_families_per_minute, requests_per_minute: a.classification.requests_per_minute, not_found_burst: { count: a.classification.not_found_count, within_requests: a.classification.not_found_within } },
    allowlist: { ...allow, verified_crawlers: a.classification.verified_crawlers, cidrs: a.classification.allow_cidrs },
  };
  const tech = obj(base.techniques);
  const nextTech: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(tech)) nextTech[k] = k in a.techniques ? { ...obj(v), state: a.techniques[k].state, mode: a.techniques[k].mode } : v;
  for (const [k, t] of Object.entries(a.techniques)) if (!(k in tech)) nextTech[k] = { state: t.state, mode: t.mode };
  raw.techniques = nextTech;
  raw.engine = { ...obj(base.engine), decoy_domains: a.decoy_domains };
  raw.canaries = { ...obj(base.canaries), domain: a.canary_domain };
  raw.telemetry = { ...obj(base.telemetry), retain_days: a.retain_days };

  // Stable, readable key order: the usual sections first, anything unknown after them.
  const order = ["version", "engagement", "mode", "owned_domains", "protected_apps", "decoy_networks", "decoy_nodes", "classification", "techniques", "engine", "canaries", "respond", "learn", "telemetry"];
  const sorted: Record<string, unknown> = { version: raw.version ?? 1 };
  for (const k of order) if (k in raw && !(k in sorted)) sorted[k] = raw[k];
  for (const k of Object.keys(raw)) if (!(k in sorted)) sorted[k] = raw[k];
  return toYaml(sorted, { header: note });
}
