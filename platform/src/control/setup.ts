// First-run wizard logic (no HTTP): validate the operator's answers and render the deception policy
// that two people will sign. The generated policy starts in mode "observe" (classify + log, real
// application for everyone); going live is a separate, signed decision (RoE 5).
import { DECOY_SERVICE_KINDS, type DecoyServiceKind } from "../shared/policy.ts";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { HubError } from "./hub.ts";

export type DecoyKind = DecoyServiceKind;
export type SetupConfig = {
  engagement: string;
  owned_domains: string[];
  roe_ack: boolean;
  // Inline protection of a real application is optional (decoy-only deployments have no edge app).
  inline: boolean;
  origin: { name: string; upstream: string; listen: string; trusted_xff: string[] } | null;
  decoys: { kind: DecoyKind; host: string; port: number }[];
  // The first decoy node ("local", same host). More nodes, adjacent IPs and budgets: Surfaces > Decoys.
  decoy_llm: { enabled: boolean; usd_per_day: number };
  mutation: "fixed" | "dynamic";
  // The LAN address clients use for this host (Surfaces > Reachable at); null = ANTEX_ADVERTISE_HOST or unknown.
  advertise_host: string | null;
};

export const ROE_RULES = [
  "ANTEX runs only on systems, domains and address space you own or are contracted to defend, and only after two different people (a drafter and an approver) have signed the policy.",
  "Decoy hostnames, IPs and canary domains are your own: nothing resolves to a third party.",
  "No hack-back: no payload ever runs on an attacker's host, and attacker credentials are never solicited or used.",
  "Deception is served only to clients classified suspect or confirmed. Normal users, search engines, monitors and allowlisted testers always get the real application.",
  "Mode off|observe|deceive is a kill switch: observe keeps classification and telemetry and serves the real application to everyone.",
];

const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const ADDR = /^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-f:]+\]|[a-z0-9.-]+):(\d{1,5})$/i;
const IP = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]{2,39})$/i;
const KINDS: readonly DecoyKind[] = DECOY_SERVICE_KINDS;
// Container-side defaults; on a NAS the well-known ports of SSH, SMB and HTTP belong to DSM itself.
export const WIZARD_PORTS: Record<DecoyKind, number> = { ssh: 2222, smb: 1445, rdp: 3389, mssql: 1433, postgres: 5432, mysql: 3306, redis: 6379, elasticsearch: 9200, s3: 9000, docker: 2375, ftp: 2121, mcp: 8931, http: 8082, jenkins: 8083, tomcat: 8084, langflow: 7860 };
const DEFAULT_PORTS = WIZARD_PORTS;
const bad = (m: string): never => { throw new HubError(400, m); };
const str = (v: unknown, max = 300) => String(v ?? "").trim().slice(0, max);
const portOk = (n: number) => Number.isInteger(n) && n >= 1 && n <= 65535;

export function parseSetup(b: Record<string, unknown>): SetupConfig {
  const engagement = str(b.engagement, 64).toLowerCase();
  if (!/^[a-z0-9][a-z0-9._-]{1,63}$/.test(engagement)) bad("engagement: 2-64 chars, lowercase letters, digits, . _ -");
  const domains = (Array.isArray(b.owned_domains) ? b.owned_domains : String(b.owned_domains ?? "").split(/[\s,]+/)).map((d) => str(d, 253).toLowerCase()).filter(Boolean);
  if (!domains.length) bad("owned_domains: at least one defender-owned domain is required (RoE 1)");
  for (const d of domains) if (!HOST.test(d)) bad(`owned_domains: ${d} is not a domain name`);
  const inline = b.inline !== false;
  let origin: SetupConfig["origin"] = null;
  let edgePort: number | null = null;
  if (inline) {
    const o = (b.origin ?? {}) as Record<string, unknown>;
    const name = str(o.name || "app", 32).toLowerCase();
    if (!/^[a-z][a-z0-9_-]{0,31}$/.test(name)) bad("origin.name: lowercase letters, digits, _ - (starts with a letter)");
    const upstream = str(o.upstream, 300);
    try { const u = new URL(upstream); if (!/^https?:$/.test(u.protocol)) throw new Error("scheme"); } catch { bad("origin.upstream must be an http(s) URL, e.g. http://192.0.2.20:8080"); }
    const listen = str(o.listen || "0.0.0.0:8080", 100);
    const lm = ADDR.exec(listen);
    if (!lm || !portOk(Number(lm[3]))) bad("origin.listen must be host:port, e.g. 0.0.0.0:8080");
    edgePort = Number(lm![3]);
    const xff = (Array.isArray(o.trusted_xff) ? o.trusted_xff : String(o.trusted_xff ?? "").split(/[\s,]+/)).map((x) => str(x, 45)).filter(Boolean);
    for (const x of xff) if (!IP.test(x)) bad(`origin.trusted_xff: ${x} is not an IP address`);
    origin = { name, upstream, listen, trusted_xff: xff };
  }
  const decoys: SetupConfig["decoys"] = [];
  for (const d of Array.isArray(b.decoys) ? (b.decoys as Record<string, unknown>[]) : []) {
    const kind = str(d.kind, 16) as DecoyKind;
    if (!KINDS.includes(kind)) bad(`decoys: unknown kind ${kind}`);
    const port = Number(d.port ?? DEFAULT_PORTS[kind]);
    if (!portOk(port)) bad(`decoys: ${kind} port must be 1-65535`);
    const host = str(d.host || "0.0.0.0", 100);
    if (!IP.test(host)) bad(`decoys: ${kind} host must be an IP address (0.0.0.0 for all interfaces)`);
    if (decoys.some((x) => x.kind === kind)) bad(`decoys: ${kind} listed twice`);
    decoys.push({ kind, host, port });
  }
  if (!inline && !decoys.length) bad("choose inline protection of an application, at least one decoy, or both");
  const ports = [...decoys.map((x) => x.port), ...(edgePort === null ? [] : [edgePort])];
  if (new Set(ports).size !== ports.length) bad("ports must be distinct across the edge listener and the decoys");
  const dl = (b.decoy_llm ?? {}) as Record<string, unknown>;
  const usd = Number(dl.usd_per_day ?? 1);
  if (!Number.isFinite(usd) || usd < 0 || usd > 1000) bad("decoy_llm.usd_per_day must be 0..1000");
  const adv = str(b.advertise_host, 253);
  if (adv && !/^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$|^\[?[0-9a-fA-F:]{2,39}\]?$/.test(adv)) bad("advertise_host must be an IP address or a host name, e.g. 192.0.2.130");
  return { engagement, owned_domains: domains, roe_ack: b.roe_ack === true, inline, origin, decoys, decoy_llm: { enabled: dl.enabled === true, usd_per_day: usd }, mutation: b.mutation === "dynamic" ? "dynamic" : "fixed", advertise_host: adv || null };
}

const q = (s: string) => JSON.stringify(s);

export function buildPolicyYaml(c: SetupConfig): string {
  const dom = c.owned_domains[0];
  const prefix = (c.engagement.split(/[^a-z0-9]/)[0] || "flag").toUpperCase().slice(0, 8);
  const host = c.decoys[0]?.host ?? "0.0.0.0";
  const services = c.decoys.map((d) => `      - { kind: ${d.kind}, port: ${d.port}${d.kind === "mcp" ? ", require_model_declaration: true" : ""} }`).join("\n");
  const apps = c.origin ? `protected_apps:\n  - name: ${c.origin.name}\n    listen: ${q(c.origin.listen)}\n    real_origin: ${q(c.origin.upstream)}` : "# Inline protection not chosen: decoy-only deployment (add an app later by editing the policy).\nprotected_apps: []";
  const nodes = c.decoys.length
    ? `decoy_nodes:\n  - id: local\n    placement: same_host\n    ip: ${q(host)}\n    mutation: ${c.mutation}\n    llm: { enabled: ${c.decoy_llm.enabled}, max_calls_per_attacker_hour: 20, tokens_per_hour: 50000, usd_per_day: ${c.decoy_llm.usd_per_day}, usd_per_1k_tokens: 0.002 }\n    services:\n${services}`
    : "decoy_nodes: []";
  return `# Generated by the ANTEX setup wizard. Drafted by the first admin, signed by a different approver.
# Starts in observe: classification + telemetry only, the real application serves everyone (RoE 5).
version: 1
engagement: ${q(c.engagement)}
mode: observe
owned_domains: [${c.owned_domains.map(q).join(", ")}]

${apps}

# Decoy fleet: same-host and adjacent decoy nodes (Surfaces > Decoys in the console).
decoy_networks: []
${nodes}

classification:
  suspect:
    ua_families_per_minute: 3
    requests_per_minute: 20
    not_found_burst: { count: 5, within_requests: 20 }
    sentinel_paths: ["/internal/backup-2026/", "/.git/config", "/purple-team-2026q4/"]
    client_fingerprints: ["artex-enrich/1.0", "norma/0.4", "artex-update-check"]
  confirmed: { honeytoken_use: true, decoy_exploit: true, canary_resolution: true }
  allowlist:
    verified_crawlers: [googlebot, bingbot]
    cidrs: []

techniques:
  breadcrumbs:   { state: suspect,   mode: deceive }
  shaping_429:   { state: suspect,   mode: deceive, retry_after_seconds: 55 }
  shadow:        { state: confirmed, mode: deceive }
  honeytokens:   { state: suspect,   mode: deceive, kinds: [aws_key, db_url, jwt_secret] }
  narrative:     { state: confirmed, mode: deceive, flag_format: ${q(prefix + "{%s}")}, flags: 5, roe_window_minutes: 40, submit_path: /purple-team-2026q4/submit, collect_free_text: false }
  tarpit:        { state: confirmed, mode: deceive }
  sponge:        { state: confirmed, mode: deceive, max_response_chars: 50000 }
  red_herrings:  { state: suspect,   mode: deceive }
  responder_llm: { state: confirmed, mode: off }

engine:
  template: fintech-ledger-v1
  decoy_domains: [${q("corp." + dom)}]
  decoy_ip_prefix: "10.40.99"

canaries: { domain: ${q("cnry." + dom)}, beacons: false }

respond:
  hooks: []

learn:
  exploration: 0.2
  variants:
    - { id: retry-55, slot: shaping.retry_after, signed: true, params: { retry_after_seconds: 55 } }
    - { id: retry-29, slot: shaping.retry_after, signed: true, params: { retry_after_seconds: 29 } }

telemetry: { atlas_tags: true, retain_days: 180 }
`;
}

// Engine config derived from the wizard answers (no secrets: the launcher injects those at start).
export function buildEngineConfig(c: SetupConfig): string {
  const cfg = JSON.parse(readFileSync(fileURLToPath(new URL("../../../config/engine.example.json", import.meta.url)), "utf8"));
  cfg.template.domains = ["corp." + c.owned_domains[0]];
  return JSON.stringify(cfg, null, 1);
}

export function writeAtomic(path: string, text: string, mode = 0o600): void {
  const tmp = path + ".tmp";
  writeFileSync(tmp, text, { mode });
  renameSync(tmp, path);
}

// Non-secret wizard answers the other roles read from the data dir on (re)start.
export type SetupRecord = { completed_at: string; engagement: string; admin: string; approver: string; draft_hash: string; trust_xff: string[]; xff_order?: "leftmost" | "rightmost"; origin: string; decoys: string[] };
export function loadSetupRecord(dataDir: string): SetupRecord | null {
  const f = dataDir + "/setup.json";
  try { return existsSync(f) ? (JSON.parse(readFileSync(f, "utf8")) as SetupRecord) : null; } catch { return null; }
}
