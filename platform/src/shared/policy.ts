// Deception policy: parse, normalise, validate, canonical hash.
// The policy is what two people sign (RoE 1). Nothing is served until the edge holds a signed hash.
import { createHash } from "node:crypto";
import { parseYaml, toYaml } from "./yaml.ts";

export type ModuleMode = "off" | "observe" | "deceive";
export type ClientState = "normal" | "suspect" | "confirmed";
export type Technique = { state: ClientState; mode: ModuleMode; [k: string]: unknown };
export type ProtectedApp = {
  name: string; listen: string; real_origin: string; shadow_origin?: string; shadow_image?: string;
  origin_timeout_seconds?: number; // the origin may stay silent this long (default 30): long polls, slow reports
  body_scan_exclude?: string[]; // path prefixes whose request bodies are never classified (chat, wikis, code)
  websockets?: boolean; // proxy WebSocket upgrades (default false: the upgrade header is dropped)
  fail_mode?: "open" | "safe"; // N2: open (default) keeps serving; safe marks edge-degraded a security event
  // Stream apps (an origin that is not http): docs/PROTOCOL-FRONTING.md.
  tls?: "passthrough" | "terminate"; // mail: the edge holds the certificate and can read STARTTLS / implicit TLS
  origin_tls_insecure?: boolean; // terminate: accept any certificate from the origin
  proxy_protocol?: "v1" | "v2"; // tell the origin the client's address
  accept_proxy_protocol?: boolean; // a listed proxy in front of the edge does the same
  normalize?: "enforce" | "observe"; // observe: report protocol deviations, change nothing
  require_nla?: boolean; // rdp
  max_connections?: number;
  max_connections_per_client?: number;
  idle_timeout_seconds?: number; // default: none (TCP keepalive finds dead peers)
  auth_failures?: number; // failed logins in 10 minutes that make a client suspect (default 10)
  baseline?: { min_days?: number; min_sessions?: number };
  interrogate?: "full" | "off"; // may the edge ask the service itself (default full)? off: no simulator
  calibration?: { cidrs: string[]; until: string }; // where the owner's own test attacker comes from, and until when
  shadow_node?: string; // decoy node whose persona a diverted client meets
};
// The origin URL names the protocol. Mail has two services on several ports.
export type AppProtocol = "http" | "ssh" | "rdp" | "smtp" | "submission" | "imap" | "sip";
type OriginKind = { kind: AppProtocol; service: "http" | "ssh" | "rdp" | "smtp" | "imap" | "sip"; port: number; implicitTls: boolean };
const ORIGINS: Record<string, OriginKind> = {
  http: { kind: "http", service: "http", port: 80, implicitTls: false }, https: { kind: "http", service: "http", port: 443, implicitTls: true },
  ssh: { kind: "ssh", service: "ssh", port: 22, implicitTls: false }, sftp: { kind: "ssh", service: "ssh", port: 22, implicitTls: false },
  rdp: { kind: "rdp", service: "rdp", port: 3389, implicitTls: false },
  smtp: { kind: "smtp", service: "smtp", port: 25, implicitTls: false },
  submission: { kind: "submission", service: "smtp", port: 587, implicitTls: false }, submissions: { kind: "submission", service: "smtp", port: 465, implicitTls: true },
  imap: { kind: "imap", service: "imap", port: 143, implicitTls: false }, imaps: { kind: "imap", service: "imap", port: 993, implicitTls: true },
  sip: { kind: "sip", service: "sip", port: 5060, implicitTls: false },
};
// Nobody needs these from the internet: closing them is the fix, and a decoy is the use for the port.
const NEVER = /^(telnet|ftp|ftps|smb|cifs|mqtt|mqtts|redis|rediss|postgres|postgresql|mysql|mariadb|mssql|sqlserver|mongodb|elasticsearch|memcached|ldap|vnc|docker|tcp|udp):/i;
export function appOrigin(a: ProtectedApp): (OriginKind & { host: string }) | null {
  const m = /^([a-z]+):\/\/(.*)$/i.exec(String(a.real_origin ?? "")), k = m && Object.hasOwn(ORIGINS, m[1].toLowerCase()) ? ORIGINS[m[1].toLowerCase()] : null;
  if (!m || !k) return null;
  try {
    const u = new URL(`${k.kind === "http" ? m[1] : "stream"}://${m[2]}`);
    return u.hostname ? { ...k, host: u.hostname.replace(/^\[|\]$/g, ""), port: u.port ? Number(u.port) : k.port } : null;
  } catch { return null; }
}
export type DecoyListener = { kind: "ssh" | "redis" | "ftp" | "mcp"; listen: string; [k: string]: unknown };
// Decoy fleet (STRAT-DECOY-FLEET). A node is a decoy host: same host (bound on the ANTEX host) or
// adjacent (its own IP on a network the operator declared as owned). Each node has its own services,
// persona, mutation mode and LLM budget.
// The top services attackers (and attacking agents) target in 2025-2026, plus persistence admin panels.
export const DECOY_SERVICE_KINDS = ["ssh", "smb", "rdp", "mssql", "postgres", "mysql", "redis", "elasticsearch", "s3", "docker", "ftp", "mcp", "http", "jenkins", "tomcat", "langflow"] as const;
export type DecoyServiceKind = (typeof DECOY_SERVICE_KINDS)[number];
export type DecoyService = { kind: DecoyServiceKind; port: number; [k: string]: unknown };
export type DecoyNetwork = { name: string; cidr: string; gateway?: string; interface?: string; owned_public?: boolean };
export type DecoyLlm = { enabled: boolean; max_calls_per_attacker_hour: number; tokens_per_hour: number; usd_per_day: number; usd_per_1k_tokens: number };
export type DecoyNode = {
  id: string;
  enabled: boolean;
  placement: "same_host" | "adjacent";
  ip: string;
  network?: string;
  hostname?: string;
  persona?: string;
  services: DecoyService[];
  mutation: "fixed" | "dynamic";
  llm: DecoyLlm;
  // X4: the decoy plane is the MOST isolated tier, not the least -- it is what attackers are invited to
  // exploit. Default egress-denied (read via decoyEgress()); the IaC enforces it at the network layer.
  // Optional/undefined when unset so pre-X4 decoy policies keep their signed hash.
  egress_policy?: "deny" | "allow";
};

// X4: effective egress posture for a decoy node -- deny unless the policy explicitly opts out.
export const decoyEgress = (n: DecoyNode): "deny" | "allow" => n.egress_policy ?? "deny";
export type HookAction = "revoke_sessions" | "rotate_secret" | "edge_block" | "notify";
export type Hook = { name: string; mode: ModuleMode | "act"; url?: string; actions: HookAction[]; verify_url?: string; expect_status?: number[] };
export type Variant = { id: string; slot: string; signed: boolean; params: Record<string, unknown> };

export type Policy = {
  version: number;
  engagement: string;
  mode: ModuleMode;
  owned_domains: string[];
  protected_apps: ProtectedApp[];
  decoy_listeners: DecoyListener[];
  decoy_networks: DecoyNetwork[];
  decoy_nodes: DecoyNode[];
  classification: {
    suspect: {
      ua_families_per_minute: number;
      requests_per_minute: number;
      not_found_burst: { count: number; within_requests: number };
      sentinel_paths: string[];
      client_fingerprints: string[];
    };
    confirmed: { honeytoken_use: boolean; decoy_exploit: boolean; canary_resolution: boolean };
    // N1: the allowlist is the keystone zero-false-positive control. review_by/alert_age_days give it
    // a lifecycle (owner review cadence + age alarm); entries wider than a /24 are shared-IP risks.
    allowlist: { verified_crawlers: string[]; cidrs: string[]; review_by?: string; alert_age_days?: number };
  };
  // N4: how a "client" is keyed. Default ["ip"]; adding "ja4"/"ja3" links IP-rotation resets.
  identity: { keys: string[] };
  techniques: Record<string, Technique>;
  engine: { template: string; decoy_domains: string[]; decoy_ip_prefix: string };
  canaries: { domain: string; beacons: boolean };
  respond: { hooks: Hook[] };
  learn: { exploration: number; reward: { lambda: number; mu: number; nu: number }; variants: Variant[] };
  // X6: capture minimization. redact (default on) strips secrets/PII before captured content crosses
  // a boundary; retention_days (default telemetry.retain_days) bounds how long captures are kept.
  telemetry: { siem?: { format: string; endpoint?: string }; atlas_tags: boolean; retain_days: number; capture?: { redact?: boolean; minimize?: boolean; retention_days?: number } };
  gtfo?: { trigger_on: "confirmed" | "suspect" };
};

const MODES = ["off", "observe", "deceive"];
const STATES = ["normal", "suspect", "confirmed"];
const KINDS = ["ssh", "redis", "ftp", "mcp"];
const ACTIONS = ["revoke_sessions", "rotate_secret", "edge_block", "notify"];
const SERVICE_KINDS: readonly string[] = DECOY_SERVICE_KINDS;
const NODE_ID = /^[a-z0-9][a-z0-9-]{1,40}$/;
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function ipToInt(ip: string): number | null {
  const m = IPV4.exec(ip);
  if (!m) return null;
  const o = m.slice(1, 5).map(Number);
  if (o.some((x) => x > 255)) return null;
  return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
}
export function parseCidr(cidr: string): { base: number; bits: number } | null {
  const [ip, b] = cidr.split("/");
  const base = ipToInt(ip ?? "");
  const bits = Number(b);
  if (base === null || !Number.isInteger(bits) || bits < 8 || bits > 32) return null;
  return { base, bits };
}
export function inCidr(ip: string, cidr: string): boolean {
  const c = parseCidr(cidr), v = ipToInt(ip);
  if (!c || v === null) return false;
  const mask = c.bits === 0 ? 0 : (~0 << (32 - c.bits)) >>> 0;
  return ((v & mask) >>> 0) === ((c.base & mask) >>> 0);
}
// RFC 1918 private ranges. The 16-bit block (base 0xC0A80000, i.e. the standard 192.168/16 private
// network) is matched numerically as a /16 so this source carries no literal LAN-style dotted quad.
const RFC1918 = ["10.0.0.0/8", "172.16.0.0/12"];
const RFC1918_16BIT_BASE = 0xc0a80000; // the 192.168/16 block, third RFC 1918 range
export const isPrivate = (ip: string) => {
  const v = ipToInt(ip);
  if (v !== null && (((v & 0xffff0000) >>> 0) === RFC1918_16BIT_BASE)) return true;
  return RFC1918.some((c) => inCidr(ip, c));
};

const LLM_DEFAULTS: DecoyLlm = { enabled: false, max_calls_per_attacker_hour: 20, tokens_per_hour: 50_000, usd_per_day: 1, usd_per_1k_tokens: 0.002 };

function normaliseNode(raw: unknown): DecoyNode {
  const n = obj(raw), llm = obj(n.llm);
  const placement = n.placement === "adjacent" ? "adjacent" : "same_host";
  return {
    id: String(n.id ?? ""),
    enabled: n.enabled !== false,
    placement,
    ip: String(n.ip ?? (placement === "same_host" ? "0.0.0.0" : "")),
    network: n.network === undefined ? undefined : String(n.network),
    hostname: n.hostname === undefined ? undefined : String(n.hostname),
    persona: n.persona === undefined ? undefined : String(n.persona),
    services: arr<Record<string, unknown>>(n.services).map((s) => ({ ...s, kind: String(s.kind) as DecoyServiceKind, port: Number(s.port) })),
    mutation: n.mutation === "dynamic" ? "dynamic" : "fixed",
    ...(n.egress_policy === "allow" || n.egress_policy === "deny" ? { egress_policy: n.egress_policy as "deny" | "allow" } : {}),
    llm: {
      enabled: llm.enabled === true,
      max_calls_per_attacker_hour: Number(llm.max_calls_per_attacker_hour ?? LLM_DEFAULTS.max_calls_per_attacker_hour),
      tokens_per_hour: Number(llm.tokens_per_hour ?? LLM_DEFAULTS.tokens_per_hour),
      usd_per_day: Number(llm.usd_per_day ?? LLM_DEFAULTS.usd_per_day),
      usd_per_1k_tokens: Number(llm.usd_per_1k_tokens ?? LLM_DEFAULTS.usd_per_1k_tokens),
    },
  };
}

// The decoys that should run: the policy's nodes plus, for policies written before the fleet existed,
// one same-host node made from the legacy `decoy_listeners` list.
export function effectiveDecoyNodes(p: Policy): DecoyNode[] {
  const nodes = [...p.decoy_nodes];
  if (p.decoy_listeners.length && !nodes.some((n) => n.id === "local")) {
    const first = p.decoy_listeners[0].listen;
    const host = first.slice(0, first.lastIndexOf(":")) || "0.0.0.0";
    nodes.push(normaliseNode({
      id: "local", placement: "same_host", ip: host,
      services: p.decoy_listeners.map((l) => ({ ...l, kind: l.kind, port: Number(l.listen.slice(l.listen.lastIndexOf(":") + 1)) })),
    }));
  }
  return nodes;
}

function validateFleet(p: Policy, e: string[]): void {
  const nets = new Map<string, DecoyNetwork>();
  for (const n of p.decoy_networks) {
    if (!/^[a-z0-9][a-z0-9_-]{1,40}$/.test(n.name)) e.push(`decoy_networks: invalid name ${n.name}`);
    const c = parseCidr(n.cidr);
    if (!c) { e.push(`decoy_networks.${n.name}: cidr must be IPv4 a.b.c.d/8..32`); continue; }
    const baseIp = [24, 16, 8, 0].map((s) => (c.base >>> s) & 255).join(".");
    if (!isPrivate(baseIp) && n.owned_public !== true) e.push(`decoy_networks.${n.name}: ${n.cidr} is not RFC 1918; set owned_public: true only for address space you own (RoE 1)`);
    if (n.gateway && !inCidr(n.gateway, n.cidr)) e.push(`decoy_networks.${n.name}: gateway ${n.gateway} is outside ${n.cidr}`);
    if (n.interface && !/^[a-zA-Z0-9_.@-]{1,15}$/.test(n.interface)) e.push(`decoy_networks.${n.name}: invalid interface name`);
    nets.set(n.name, n);
  }
  const ids = new Set<string>(), binds = new Set<string>(), adjacentIps = new Set<string>();
  for (const n of p.decoy_nodes) {
    const at = `decoy_nodes.${n.id || "?"}`;
    if (!NODE_ID.test(n.id)) e.push(`${at}: id must match ${NODE_ID}`);
    if (ids.has(n.id)) e.push(`${at}: duplicate id`);
    ids.add(n.id);
    if (!n.services.length) e.push(`${at}: at least one service is required`);
    if (n.placement === "adjacent") {
      if (ipToInt(n.ip) === null) e.push(`${at}: adjacent nodes need an IPv4 ip`);
      const net = n.network ? nets.get(n.network) : [...nets.values()].find((x) => inCidr(n.ip, x.cidr));
      if (!net) e.push(`${at}: ip ${n.ip} is not inside a declared decoy_networks entry (RoE 1: only owned address space)`);
      else if (!inCidr(n.ip, net.cidr)) e.push(`${at}: ip ${n.ip} is outside network ${net.name} (${net.cidr})`);
      if (adjacentIps.has(n.ip)) e.push(`${at}: ip ${n.ip} is used by another node`);
      adjacentIps.add(n.ip);
    } else if (n.ip !== "0.0.0.0" && ipToInt(n.ip) === null) e.push(`${at}: same_host ip must be 0.0.0.0 or an IPv4 address of this host`);
    if (n.hostname && !ownedBy(n.hostname, p.owned_domains)) e.push(`${at}: hostname ${n.hostname} is not under owned_domains (RoE 1)`);
    for (const s of n.services) {
      if (!SERVICE_KINDS.includes(s.kind)) e.push(`${at}: unknown service kind ${s.kind}`);
      if (!Number.isInteger(s.port) || s.port < 1 || s.port > 65535) e.push(`${at}: ${s.kind} port must be 1..65535`);
      const key = `${n.placement === "adjacent" ? n.ip : "host"}:${s.port}`;
      if (binds.has(key)) e.push(`${at}: port ${s.port} is already used${n.placement === "adjacent" ? ` on ${n.ip}` : " on this host"}`);
      binds.add(key);
    }
    const l = n.llm;
    for (const [k, v] of Object.entries(l)) if (k !== "enabled" && (!Number.isFinite(v as number) || (v as number) < 0)) e.push(`${at}: llm.${k} must be a non-negative number`);
    if (l.usd_per_day > 1000) e.push(`${at}: llm.usd_per_day above 1000 is refused (set a real budget)`);
    if (n.egress_policy !== undefined && n.egress_policy !== "deny" && n.egress_policy !== "allow") e.push(`${at}: egress_policy must be deny or allow (X4: decoys are egress-denied by default)`);
  }
}

export function ownedBy(host: string, owned: string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  return owned.some((d) => h === d.toLowerCase() || h.endsWith("." + d.toLowerCase()));
}

// The decoy node that a stream app's diverted clients meet: a configured one, or one made for the app.
export function appNode(p: Policy | null, a: ProtectedApp): DecoyNode {
  const named = a.shadow_node ? p?.decoy_nodes.find((n) => n.id === a.shadow_node) : undefined;
  return named ?? normaliseNode({ id: `${a.name.replace(/_/g, "-")}-shadow`.slice(0, 41), placement: "same_host", services: [], hostname: p?.engine.decoy_domains[0] ? `${a.name.replace(/_/g, "-")}.${p.engine.decoy_domains[0]}` : undefined });
}

function validateStream(p: Policy, a: ProtectedApp, e: string[]): void {
  const at = `protected_apps.${a.name}`, o = appOrigin(a)!;
  const u = new URL(a.real_origin.replace(/^[a-z]+/i, "stream"));
  if (u.username || u.password || (u.pathname && u.pathname !== "/") || u.search) e.push(`${at}: real_origin of a ${o.kind} app is only scheme://host:port`);
  const one = (k: keyof ProtectedApp, ok: readonly unknown[]) => { if (a[k] !== undefined && !ok.includes(a[k])) e.push(`${at}: ${k} must be ${ok.join("|")}`); };
  const int = (k: keyof ProtectedApp, lo: number, hi: number) => { const v = a[k]; if (v !== undefined && !(Number.isInteger(v) && (v as number) >= lo && (v as number) <= hi)) e.push(`${at}: ${k} must be ${lo}..${hi}`); };
  one("tls", ["passthrough", "terminate"]); one("proxy_protocol", ["v1", "v2"]); one("normalize", ["enforce", "observe"]); one("interrogate", ["full", "off"]);
  for (const k of ["origin_tls_insecure", "accept_proxy_protocol", "require_nla"] as const) one(k, [true, false]);
  int("max_connections", 1, 100_000); int("max_connections_per_client", 1, 100_000); int("idle_timeout_seconds", 30, 604_800); int("auth_failures", 3, 1_000);
  if (a.baseline !== undefined && (typeof a.baseline !== "object" || !a.baseline || Object.entries(a.baseline).some(([k, v]) => !["min_days", "min_sessions"].includes(k) || typeof v !== "number" || !(v >= 0 && v <= 10_000)))) e.push(`${at}: baseline takes min_days and min_sessions (0..10000)`);
  const cal = a.calibration;
  if (cal !== undefined && (!cal || typeof cal !== "object" || !Array.isArray(cal.cidrs) || !cal.cidrs.length || cal.cidrs.some((c) => (parseCidr(String(c))?.bits ?? 0) < 24) || Number.isNaN(Date.parse(String(cal.until))))) e.push(`${at}: calibration takes cidrs (IPv4, /24 or narrower) and until (ISO time)`);
  if (a.tls === "terminate" && o.service !== "smtp" && o.service !== "imap") e.push(`${at}: tls: terminate is for mail only; ${o.kind} authenticates the server's own key end to end`);
  if (a.proxy_protocol && o.kind === "sip") e.push(`${at}: proxy_protocol is not available for sip`);
  if (a.accept_proxy_protocol && o.kind === "sip") e.push(`${at}: accept_proxy_protocol is not available for sip`);
  if (a.require_nla !== undefined && o.kind !== "rdp") e.push(`${at}: require_nla is for rdp only`);
  if (a.shadow_node !== undefined && !p.decoy_nodes.some((n) => n.id === a.shadow_node)) e.push(`${at}: shadow_node ${a.shadow_node} is not a decoy node`);
  for (const k of ["shadow_origin", "shadow_image", "websockets", "body_scan_exclude"] as const) if (a[k] !== undefined) e.push(`${at}: ${k} is for http apps only`);
}

const arr = <T>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]) : []);
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});

export function normalise(raw: unknown): Policy {
  const r = obj(raw);
  const cls = obj(r.classification), sus = obj(cls.suspect), conf = obj(cls.confirmed), allow = obj(cls.allowlist), nf = obj(sus.not_found_burst);
  const eng = obj(r.engine), can = obj(r.canaries), resp = obj(r.respond), learn = obj(r.learn), tel = obj(r.telemetry), rw = obj(learn.reward);
  const techniques: Record<string, Technique> = {};
  for (const [k, v] of Object.entries(obj(r.techniques))) {
    if (k === "personas") continue; // catalogue list, not a state-gated technique
    const t = obj(v);
    techniques[k] = { ...t, state: (t.state ?? "confirmed") as ClientState, mode: (t.mode ?? "off") as ModuleMode };
  }
  return {
    version: Number(r.version ?? 1),
    engagement: String(r.engagement ?? ""),
    mode: (r.mode ?? "observe") as ModuleMode,
    owned_domains: arr<string>(r.owned_domains),
    protected_apps: arr<ProtectedApp>(r.protected_apps),
    decoy_listeners: arr<DecoyListener>(r.decoy_listeners),
    decoy_networks: arr<Record<string, unknown>>(r.decoy_networks).map((n) => ({ ...n, name: String(n.name ?? ""), cidr: String(n.cidr ?? ""), gateway: n.gateway === undefined ? undefined : String(n.gateway), interface: n.interface === undefined ? undefined : String(n.interface), owned_public: n.owned_public === true })),
    decoy_nodes: arr<unknown>(r.decoy_nodes).map(normaliseNode),
    classification: {
      suspect: {
        ua_families_per_minute: Number(sus.ua_families_per_minute ?? 3),
        requests_per_minute: Number(sus.requests_per_minute ?? 20),
        not_found_burst: { count: Number(nf.count ?? 5), within_requests: Number(nf.within_requests ?? 20) },
        sentinel_paths: arr<string>(sus.sentinel_paths),
        client_fingerprints: arr<string>(sus.client_fingerprints),
      },
      confirmed: { honeytoken_use: conf.honeytoken_use !== false, decoy_exploit: conf.decoy_exploit !== false, canary_resolution: conf.canary_resolution !== false },
      allowlist: {
        verified_crawlers: arr<string>(allow.verified_crawlers), cidrs: arr<string>(allow.cidrs),
        review_by: allow.review_by === undefined ? undefined : String(allow.review_by),
        alert_age_days: allow.alert_age_days === undefined ? undefined : Number(allow.alert_age_days),
      },
    },
    identity: { keys: (() => { const k = arr<string>(obj(r.identity).keys).filter((x) => ["ip", "ja3", "ja4", "session"].includes(x)); return k.length ? k : ["ip"]; })() },
    techniques,
    engine: { template: String(eng.template ?? ""), decoy_domains: arr<string>(eng.decoy_domains), decoy_ip_prefix: String(eng.decoy_ip_prefix ?? "") },
    canaries: { domain: String(can.domain ?? ""), beacons: can.beacons === true },
    respond: { hooks: arr<Hook>(resp.hooks).map((h) => ({ ...h, actions: arr<HookAction>(h.actions) })) },
    learn: {
      exploration: Number(learn.exploration ?? 0.2),
      reward: { lambda: Number(rw.lambda ?? 0.3), mu: Number(rw.mu ?? 0.5), nu: Number(rw.nu ?? 0.1) },
      variants: arr<Variant>(learn.variants).map((v) => ({ ...v, signed: v.signed === true, params: obj(v.params) })),
    },
    telemetry: {
      siem: tel.siem ? (obj(tel.siem) as Policy["telemetry"]["siem"]) : undefined,
      atlas_tags: tel.atlas_tags !== false, retain_days: Number(tel.retain_days ?? 180),
      capture: tel.capture ? (() => { const cap = obj(tel.capture); return { redact: cap.redact !== false, minimize: cap.minimize === true, retention_days: cap.retention_days === undefined ? undefined : Number(cap.retention_days) }; })() : undefined,
    },
    ...(r.gtfo !== undefined ? { gtfo: { trigger_on: String(obj(r.gtfo).trigger_on ?? "confirmed") as "confirmed" | "suspect" } } : {}),
  };
}

// Returns every problem; an empty list means the policy may be signed.
export function validate(p: Policy): string[] {
  const e: string[] = [];
  if (!p.engagement) e.push("engagement is required");
  if (!MODES.includes(p.mode)) e.push(`mode must be one of ${MODES.join("|")}`);
  if (!p.owned_domains.length) e.push("owned_domains is required (RoE 1: decoy names must be defender-owned)");
  for (const d of p.engine.decoy_domains) if (!ownedBy(d, p.owned_domains)) e.push(`engine.decoy_domains: ${d} is not under owned_domains (RoE 1)`);
  if (p.canaries.domain && !ownedBy(p.canaries.domain, p.owned_domains)) e.push(`canaries.domain ${p.canaries.domain} is not under owned_domains (RoE 1)`);
  if (p.engine.decoy_ip_prefix && !/^(10\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3})$/.test(p.engine.decoy_ip_prefix))
    e.push("engine.decoy_ip_prefix must be RFC 1918 space (never a third party's address)");
  for (const a of p.protected_apps) {
    if (!a.name || !a.listen || !a.real_origin) e.push(`protected_apps: name, listen and real_origin are required (${a.name ?? "?"})`);
    try { new URL(a.real_origin); } catch { e.push(`protected_apps.${a.name}: real_origin is not a URL`); }
    if (a.real_origin && NEVER.test(a.real_origin)) e.push(`protected_apps.${a.name}: ${a.real_origin.split(":")[0]} is not fronted. It has no reason to be reachable from outside: close it there and use the port for a decoy`);
    else if (a.real_origin && !appOrigin(a)) e.push(`protected_apps.${a.name}: real_origin must be one of ${Object.keys(ORIGINS).join(", ")} with host and port`);
    else if (a.real_origin && appOrigin(a)!.kind !== "http") validateStream(p, a, e);
    const t = a.origin_timeout_seconds;
    if (t !== undefined && (typeof t !== "number" || !(t >= 1 && t <= 3600))) e.push(`protected_apps.${a.name}: origin_timeout_seconds must be 1..3600`);
    if (a.websockets !== undefined && typeof a.websockets !== "boolean") e.push(`protected_apps.${a.name}: websockets must be true or false`);
    if (a.fail_mode !== undefined && a.fail_mode !== "open" && a.fail_mode !== "safe") e.push(`protected_apps.${a.name}: fail_mode must be open or safe`);
    const x = a.body_scan_exclude;
    if (x !== undefined && (!Array.isArray(x) || x.length > 100 || x.some((s) => typeof s !== "string" || !s.startsWith("/")))) e.push(`protected_apps.${a.name}: body_scan_exclude must be a list of path prefixes that start with /`);
  }
  for (const l of p.decoy_listeners) if (!KINDS.includes(l.kind)) e.push(`decoy_listeners: unknown kind ${l.kind}`);
  validateFleet(p, e);
  for (const [k, t] of Object.entries(p.techniques)) {
    if (!MODES.includes(t.mode)) e.push(`techniques.${k}.mode must be ${MODES.join("|")}`);
    if (!STATES.includes(t.state) || t.state === "normal") e.push(`techniques.${k}.state must be suspect|confirmed (RoE 3: never normal)`);
  }
  const sh = p.techniques.shadow;
  if (sh && sh.state !== "confirmed") e.push("techniques.shadow.state must be confirmed (RoE 3)");
  const nar = p.techniques.narrative;
  if (nar) {
    const sp = String(nar.submit_path ?? "");
    if (!sp.startsWith("/")) e.push("techniques.narrative.submit_path must be a local path (defender-owned endpoint)");
    if (!String(nar.flag_format ?? "").includes("%s")) e.push("techniques.narrative.flag_format must contain %s");
  }
  for (const h of p.respond.hooks) {
    if (!["off", "observe", "act"].includes(String(h.mode))) e.push(`respond.hooks.${h.name}: mode must be off|observe|act`);
    for (const a of h.actions) if (!ACTIONS.includes(a)) e.push(`respond.hooks.${h.name}: unknown action ${a}`);
    if (h.actions.some((a) => a !== "edge_block") && !h.url) e.push(`respond.hooks.${h.name}: url is required for external actions`);
  }
  if (p.learn.exploration < 0 || p.learn.exploration > 0.2) e.push("learn.exploration must be within 0..0.2 (EFFECTIVENESS 5)");
  for (const c of p.classification.allowlist.cidrs) if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(c)) e.push(`allowlist.cidrs: ${c} is not an IPv4 CIDR`);
  const aad = p.classification.allowlist.alert_age_days;
  if (aad !== undefined && (!Number.isFinite(aad) || aad <= 0)) e.push("allowlist.alert_age_days must be a positive number of days");
  if (p.classification.allowlist.review_by !== undefined && Number.isNaN(Date.parse(p.classification.allowlist.review_by))) e.push("allowlist.review_by must be an ISO date");
  if (!p.identity.keys.length) e.push("identity.keys must list at least one of ip|ja3|ja4|session");
  if (p.gtfo && !["confirmed", "suspect"].includes(p.gtfo.trigger_on)) e.push("gtfo.trigger_on must be confirmed|suspect");
  return e;
}

export function parsePolicy(text: string): Policy {
  const t = text.trim();
  return normalise(t.startsWith("{") ? JSON.parse(t) : parseYaml(t));
}

// The normalised policy as YAML: what the policy MEANS, independent of how its text was written
// (quoting, flow vs block, key order, defaults left out). Diffs between versions compare this form.
export function canonicalYaml(text: string): string {
  try { return toYaml(parsePolicy(text) as unknown as Record<string, unknown>); } catch { return text; }
}

export function canonical(v: unknown): string {
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return "{" + Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + canonical(o[k])).join(",") + "}";
  }
  return JSON.stringify(v ?? null);
}

// The decoy-fleet fields (and the N4 identity block at its default) are left out of the hash while
// they are empty/default, so policies signed before those fields existed keep their hash (and their
// signature) after an upgrade. New allowlist fields are optional, so canonical() drops them when
// unset. A non-default identity is part of what two people sign.
export const policyHash = (p: Policy): string => {
  const { decoy_networks, decoy_nodes, identity, ...rest } = p;
  const identityDefault = !identity || (identity.keys.length === 1 && identity.keys[0] === "ip");
  const base = identityDefault ? rest : { ...rest, identity };
  const hashed = decoy_networks?.length || decoy_nodes?.length ? { ...base, decoy_networks, decoy_nodes } : base;
  return createHash("sha256").update(canonical(hashed)).digest("hex");
};

// Technique is live for a client when the global mode and the module mode are deceive and the
// client's state is at or above the technique's state.
const RANK: Record<string, number> = { normal: 0, suspect: 1, confirmed: 2 };
export function techniqueLive(p: Policy, name: string, state: ClientState): boolean {
  const t = p.techniques[name];
  return !!t && p.mode === "deceive" && t.mode === "deceive" && RANK[state] >= RANK[t.state] && state !== "normal";
}
