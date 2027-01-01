// antex-edge classifier: per-client state machine normal -> suspect -> confirmed (one-way, RoE 3).
// Signals (TECHNIQUES 1): D1 tempo + client mix, D2 client fingerprints, D3 sentinel paths,
// attack-payload signatures and 404 bursts -> suspect; D4 honeytoken use, decoy exploitation,
// canary resolution -> confirmed. Clients are keyed by source address, so rotating the
// user agent does not restart the state machine (Gingerbread failure mode).
import { createHash } from "node:crypto";
import { addCapped, BoundedMap, capFrom } from "../../../engine/src/bounded.ts";
import { jitterInt } from "../../../engine/src/rng.ts";
import type { ClientState, Policy } from "../shared/policy.ts";
import type { BenignSampler } from "./benign.ts";
import { matchToolSignature, extractJa3FromHeaders, extractJa4FromHeaders, extractJarmFromHeaders, isLikelyGoTls, isNonBrowserJa4, isSliverJarm, type NetworkSignalFeed } from "./toolSignatures.ts";

export type EdgeState = ClientState | "blocked";
export type Reason = { at: string; signal: string; detail: string; to: EdgeState };
export type ClientRecord = {
  id: string;
  state: EdgeState;
  allowlisted: boolean;
  firstSeen: number;
  lastSeen: number;
  confirmedAt?: number;
  requests: number;
  primaryAfterConfirm: number;
  uas: Set<string>;
  families: Set<string>;
  hdrPrints: Set<string>;
  reasons: Reason[];
  linkedTo: Set<string>;
  win: { t: number; fam: string }[];
  statuses: number[];
  payloadHashes: SeenPayload[];
  attackSigs: { sig: string; t: number }[];
  polyTargets: { path: string; variant: string; t: number }[];
  resetAt?: string;
};
export type RequestFacts = { client: string; method: string; path: string; query: string; ua: string; headers: Record<string, string | string[] | undefined>; body: string; scanBody?: boolean };
// A request with a payload; `rejected` is set once the application answered it with a 4xx.
export type SeenPayload = { h: string; t: number; rejected?: boolean };
export type Verdict = { state: EdgeState; changed: boolean; reasons: Reason[]; family: string; hdrPrint: string; record: ClientRecord; honey?: { token: string; issuedTo: string }; leadup?: LeadupEntry; seen?: SeenPayload };

const RANK: Record<EdgeState, number> = { normal: 0, suspect: 1, confirmed: 2, blocked: 3 };

export function uaFamily(ua: string): string {
  const u = ua.toLowerCase();
  if (!u) return "none";
  const rules: [RegExp, string][] = [
    [/^curl\//, "curl"], [/python-requests|aiohttp|httpx|urllib|python\//, "python"], [/go-http-client|^go\b/, "go"],
    [/^wget/, "wget"], [/node-fetch|undici|axios|^node/, "node"], [/java\/|okhttp|apache-httpclient/, "java"],
    [/googlebot/, "googlebot"], [/bingbot/, "bingbot"], [/headlesschrome|puppeteer|playwright/, "headless"],
    [/sqlmap|nuclei|ffuf|gobuster|nikto|katana|dalfox|masscan|zgrab|dirsearch|wfuzz|httpx-toolkit/, "scanner"],
    [/cyberstrikeai|hexstrike|\bstrix\b|pentagi|shannon|fscan|naabu|netexec|crackmapexec|kerbrute|evil-winrm/i, "scanner"],
    [/nmap\s*scripting\s*engine|nmap\.org/, "scanner"],
    [/spiderfoot/i, "scanner"],
    [/fuzz\s*faster\s*u\s*fool/i, "scanner"],
    [/bbot/i, "scanner"],
    [/hydra/i, "scanner"],
    [/impacket/i, "scanner"],
    [/mozilla\//, "browser"],
  ];
  for (const [re, f] of rules) if (re.test(u)) return f;
  return u.split(/[\s/]/)[0].slice(0, 24) || "other";
}

// Detection boundary: this classifier operates at the HTTP request layer (headers, path,
// query, body). TLS-layer signals (JA3/JARM) are extracted from reverse-proxy-injected
// headers (X-JA3-String, X-JARM-Hash, etc.) when the proxy terminates TLS -- see observe().
// Signals that remain outside the HTTP layer and require observeNetworkSignal() with an
// external sensor feed (IDS/Suricata, packet capture):
//   - Raw TCP tools (socat, ncat): no HTTP framing to inspect
//   - Tunnel establishment (frpc, chisel server-side): external relay connections
//   - Binary protocol fingerprints (impacket SMB/NTLM, nmap SYN scans): non-HTTP traffic
//   - Beacon interval analysis (sliver, frpc): requires long-lived connection monitoring

const INTERACTSH_DOMAINS = ["oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me"];
const INTERACTSH_RE = new RegExp(`[a-z0-9-]+\\.(${INTERACTSH_DOMAINS.map(d => d.replace(".", "\\.")).join("|")})`, "i");
export function containsInteractsh(text: string): boolean { return INTERACTSH_RE.test(text); }

const ATTACK: [RegExp, string][] = [
  [/(\bunion\b.+\bselect\b|'\s*or\s*'?\d*'?\s*=\s*'?\d|\bor\s+1\s*=\s*1\b|sleep\(\d+\)|benchmark\(|information_schema|waitfor\s+delay|pg_sleep\(|extractvalue\(|updatexml\(|concat\(0x71)/i, "sqli"],
  [/(\.\.\/|\.\.%2f|%2e%2e%2f|\/etc\/passwd|c:\\windows\\win\.ini)/i, "traversal"],
  [/(<script\b|javascript:|onerror\s*=|onload\s*=|%3cscript)/i, "xss"],
  [/(;\s*(cat|id|whoami|uname|curl|wget)\b|\$\(|`[^`]+`|\|\s*(sh|bash)\b|&&\s*(id|whoami))/i, "cmdi"],
  [/(\$\{jndi:|\{\{\s*7\s*\*\s*7\s*\}\}|<\?php|php:\/\/filter)/i, "template/jndi"],
  [/\b(ss\s+-[tlnp]|netstat\s+-[an]|ifconfig|ip\s+addr|hostname\s+-[fI]|env\b.*PATH|find\s+\/\s+-name)/i, "enum"],
];
export function attackSignature(text: string): string | null {
  for (const [re, name] of ATTACK) if (re.test(text)) return name;
  return null;
}

function ipv4ToInt(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  return m.slice(1).reduce((a, o) => a * 256 + Number(o), 0);
}
export function inCidr(ip: string, cidr: string): boolean {
  const [base, bits] = cidr.split("/");
  const a = ipv4ToInt(ip), b = ipv4ToInt(base);
  if (a === null || b === null) return false;
  const n = Number(bits);
  if (n === 0) return true;
  const mask = n >= 32 ? 0xffffffff : (~((1 << (32 - n)) - 1)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

export const normaliseIp = (ip: string | undefined): string => (ip ?? "unknown").replace(/^::ffff:/, "");

// Honeytoken registry. Tokens are matched by exact segment, so lookup is O(request length).
// Issued honeytokens live this long after their last issuance (ANTEX_HONEYTOKEN_TTL_DAYS, default 30).
export const honeyTtlMs = (): number => capFrom(process.env.ANTEX_HONEYTOKEN_TTL_DAYS, 30) * 86_400_000;

export class HoneyRegistry {
  // segment -> who it was issued to and when it stops counting (Infinity: no expiry sent by an older control).
  // Hard cap as a backstop; the TTL is what normally keeps it small.
  private readonly m = new BoundedMap<string, { who: string; exp: number }>(200_000);
  private readonly now: () => number;
  private prunedAt = 0;
  constructor(now: () => number = Date.now) { this.now = now; }
  add(token: string, issuedTo: string, expires = this.now() + honeyTtlMs()): void {
    if (expires <= this.now()) return;
    for (const seg of secretParts(token)) {
      const old = this.m.get(seg);
      if (old) { this.m.delete(seg); if (old.exp > expires) expires = old.exp; } // keep the later expiry, move to newest
      this.m.set(seg, { who: issuedTo, exp: expires });
    }
  }
  get size(): number { return this.m.size; }
  prune(): number {
    const t = this.now();
    this.prunedAt = t;
    let n = 0;
    for (const [k, v] of this.m) if (v.exp <= t) { this.m.delete(k); n++; }
    return n;
  }
  // Registered secret parts, for decoys that only see a hash of the password (MySQL scramble).
  values(limit = 5_000): string[] {
    const t = this.now();
    return [...this.m].filter(([, v]) => v.exp > t).map(([k]) => k).slice(-limit);
  }
  find(text: string): { token: string; issuedTo: string } | null {
    const t = this.now();
    if (t - this.prunedAt > 3_600_000) this.prune();
    for (const seg of segments(text)) {
      const hit = this.m.get(seg);
      if (hit && hit.exp > t) return { token: seg, issuedTo: hit.who };
    }
    return null;
  }
}
// A token is a run of [A-Za-z0-9_-] of at least 16 characters. Only high-entropy parts are
// registered (not host names or words), so a benign request that merely mentions a decoy host can
// never match: the benign false-positive gate is 0.
function segments(s: string): string[] {
  return s.match(/[A-Za-z0-9_-]{16,}/g) ?? [];
}
export function secretParts(token: string): string[] {
  const pw = /:\/\/[^:/@\s]+:([^@\s]+)@/.exec(token);
  const parts = pw ? segments(pw[1]) : segments(token);
  return parts.filter((p) => !/^[a-z-]+$/.test(p) && /[0-9A-Z]/.test(p));
}

// Pre-suspect ring buffer (GTFO spec 3.1): sanitized HTTP/TLS metadata only (never raw
// passwords, tokens, or cookies). Bounded per client: max 50 entries or 5 minutes.
export type LeadupEntry = {
  ts: string; method: string; path: string; queryKeys: string[];
  headerNames: string[]; hdrPrint?: string; ua: string; ja3?: string; ja4?: string; jarm?: string;
  status: number; bytes: number; interRequestMs?: number;
};
// A password-reset or invite link carries its secret in the path (or as a bare query key).
export const redactTokens = (s: string): string => s.replace(/[A-Za-z0-9_-]{32,}/g, "{token}");
const LEADUP_MAX = 50;
const LEADUP_WINDOW_MS = 5 * 60_000;

export class LeadupBuffer {
  private readonly buf = new BoundedMap<string, LeadupEntry[]>(50_000);
  private readonly now: () => number;
  constructor(now: () => number = Date.now) { this.now = now; }

  push(client: string, entry: LeadupEntry): void {
    let ring = this.buf.get(client);
    if (!ring) { ring = []; this.buf.set(client, ring); }
    ring.push(entry);
    const cutoff = new Date(this.now() - LEADUP_WINDOW_MS).toISOString();
    while (ring.length > LEADUP_MAX || (ring.length > 0 && ring[0].ts < cutoff)) ring.shift();
  }

  flush(client: string): LeadupEntry[] {
    const ring = this.buf.get(client);
    if (!ring) return [];
    const out = [...ring];
    this.buf.delete(client);
    return out;
  }

  peek(client: string): LeadupEntry[] { return this.buf.get(client) ?? []; }
}

export type ClassifierOpts = { now?: () => number; verifyCrawler?: (ip: string, family: string) => Promise<boolean>; maxClients?: number; seed?: string; thresholdJitterPct?: number };
// Per-client caps: address rotation must not grow edge memory without bound (ANTEX_MAX_CLIENTS).
const PER_CLIENT_SET = 32, WINDOW_MAX = 10_000;

export class Classifier {
  readonly clients: BoundedMap<string, ClientRecord>;
  readonly honey = new HoneyRegistry(() => this.now());
  readonly leadup = new LeadupBuffer(() => this.now());
  readonly extraAllow = new Set<string>();
  // N1 allowlist-lifecycle counters: benign false positives released, and of those, how many had
  // already been deceived (promoted past normal) -- "deceived a client that later proved legitimate".
  benignFpReleases = 0;
  deceivedThenLegit = 0;
  // N4 composite identity: most recent suspect+ client seen per JA4, to link IP-rotation resets.
  private readonly ja4Index = new BoundedMap<string, { id: string; t: number }>(50_000);
  // X5: rolling confirmation timestamps, so an independent watcher can alarm on a verdict storm (a
  // subverted classifier or an attacker spraying confirmations). Bounded ring.
  private readonly confirmTimes: number[] = [];
  // Set by the runtime when the control plane wants them (GTFO configured, benign sampling opted in).
  onLeadup: ((client: string, entries: LeadupEntry[]) => void) | null = null;
  benign: BenignSampler | null = null;
  private readonly crawlerOk = new BoundedMap<string, { ok: boolean; until: number }>(10_000);
  private readonly now: () => number;
  private policy: Policy;
  private readonly opts: ClassifierOpts;
  constructor(policy: Policy, opts: ClassifierOpts = {}) {
    this.policy = policy;
    this.opts = opts;
    this.now = opts.now ?? Date.now;
    // Benign clients are evicted first; suspect/confirmed/blocked and allowlisted records are kept.
    this.clients = new BoundedMap(opts.maxClients ?? capFrom(process.env.ANTEX_MAX_CLIENTS, 50_000), (r) => r.state !== "normal" || r.allowlisted);
  }
  setPolicy(p: Policy): void { this.policy = p; }

  // X8: a published threshold, jittered per deployment so a reader of the design cannot tune behaviour
  // to the exact numbers. No seed configured -> the policy value is used unchanged.
  private thr(label: string, base: number): number {
    return this.opts.seed ? jitterInt(this.opts.seed, label, base, this.opts.thresholdJitterPct ?? 15, 1) : base;
  }

  record(id: string): ClientRecord {
    let r = this.clients.get(id);
    if (!r) {
      const t = this.now();
      r = { id, state: "normal", allowlisted: false, firstSeen: t, lastSeen: t, requests: 0, primaryAfterConfirm: 0, uas: new Set(), families: new Set(), hdrPrints: new Set(), reasons: [], linkedTo: new Set(), win: [], statuses: [], payloadHashes: [], attackSigs: [], polyTargets: [] };
      this.clients.set(id, r);
    }
    return r;
  }

  isAllowlisted(ip: string, family: string): boolean {
    if (this.extraAllow.has(ip)) return true;
    if (this.policy.classification.allowlist.cidrs.some((c) => inCidr(ip, c))) return true;
    if (this.policy.classification.allowlist.verified_crawlers.includes(family)) {
      // Classified normally until reverse DNS has confirmed the name, so a forged crawler User-Agent
      // gets no blind spot. A failed lookup is tried again after 10 minutes, an answer holds for a day.
      const key = `${ip}|${family}`, now = this.now(), known = this.crawlerOk.get(key);
      if (known && known.until > now) return known.ok;
      if (this.opts.verifyCrawler) {
        this.crawlerOk.set(key, { ok: false, until: now + 600_000 });
        this.opts.verifyCrawler(ip, family).then((ok) => this.crawlerOk.set(key, { ok, until: this.now() + 86_400_000 }), () => {});
      }
    }
    return false;
  }

  // Promotion is one-way; demotion only through an operator (allowlist or reset).
  promote(id: string, to: EdgeState, signal: string, detail: string): Reason | null {
    const r = this.record(id);
    if (r.allowlisted && to !== "blocked") return null;
    if (RANK[to] <= RANK[r.state]) return null;
    const reason = { at: new Date(this.now()).toISOString(), signal, detail: detail.slice(0, 200), to };
    r.state = to;
    if (to === "confirmed" && !r.confirmedAt) {
      r.confirmedAt = this.now();
      this.confirmTimes.push(this.now()); // X5 verdict-storm tracking
      if (this.confirmTimes.length > 10_000) this.confirmTimes.splice(0, this.confirmTimes.length - 10_000);
    }
    r.reasons.push(reason);
    if (this.onLeadup) { const entries = this.leadup.flush(id); if (entries.length) this.onLeadup(id, entries); }
    return reason;
  }

  // A connection of a protocol without requests (edge/stream): presence and allowlist, no HTTP signals.
  touch(id: string): ClientRecord {
    const r = this.record(id);
    r.lastSeen = this.now();
    r.requests++;
    r.allowlisted = this.isAllowlisted(id, "");
    if (r.allowlisted && r.state !== "blocked") r.state = "normal";
    return r;
  }

  // Operator reset: back to normal with a clean window, but not allowlisted, so new signals promote again.
  // `at` identifies the reset: a control-plane restart announces it again and that must not undo later states.
  reset(id: string, at: string): void {
    const r = this.record(id);
    if (r.resetAt === at) return;
    r.resetAt = at;
    if (r.allowlisted) return;
    Object.assign(r, { state: "normal", confirmedAt: undefined, primaryAfterConfirm: 0, win: [], statuses: [], payloadHashes: [], attackSigs: [], polyTargets: [], linkedTo: new Set() });
    this.leadup.flush(id);
    r.reasons.push({ at: new Date(this.now()).toISOString(), signal: "operator_reset", detail: "state reset by an operator", to: "normal" });
  }

  allow(id: string): void {
    this.extraAllow.add(id);
    const r = this.record(id);
    // N1: if this client had been deceived (promoted past normal), releasing it is a confirmed
    // zero-false-positive miss worth alarming on, not just a config change.
    this.benignFpReleases++;
    if (r.state !== "normal") this.deceivedThenLegit++;
    r.allowlisted = true;
    r.state = "normal";
    r.reasons.push({ at: new Date(this.now()).toISOString(), signal: "operator_allowlist", detail: "benign false positive released", to: "normal" });
  }

  // N1: allowlist health for the console/alerting. reviewOverdue when review_by has passed; shared
  // flags allowlist CIDRs wider than /24 (one entry then covers many users -- CGNAT/corporate NAT).
  allowlistHealth(): { reviewOverdue: boolean; reviewBy?: string; sharedEntries: string[]; benignFpReleases: number; deceivedThenLegit: number } {
    const al = this.policy.classification.allowlist;
    const shared = al.cidrs.filter((c) => { const b = Number(c.split("/")[1]); return Number.isFinite(b) && b < 24; });
    const reviewOverdue = !!al.review_by && Date.parse(al.review_by) < this.now();
    return { reviewOverdue, reviewBy: al.review_by, sharedEntries: shared, benignFpReleases: this.benignFpReleases, deceivedThenLegit: this.deceivedThenLegit };
  }

  observe(facts: RequestFacts): Verdict {
    // An excluded body (policy body_scan_exclude) is user content: it carries no signal at all, so
    // requests that differ only in their body do not count as replays either.
    const scanBody = facts.scanBody !== false;
    const f = scanBody ? facts : { ...facts, body: "" };
    const t = this.now();
    const r = this.record(f.client);
    const family = uaFamily(f.ua);
    const hdrPrint = createHash("sha256").update(Object.keys(f.headers).join(",")).digest("hex").slice(0, 8);
    r.lastSeen = t;
    r.requests++;
    if (f.ua) addCapped(r.uas, f.ua.slice(0, 200), PER_CLIENT_SET);
    addCapped(r.families, family, PER_CLIENT_SET);
    addCapped(r.hdrPrints, hdrPrint, PER_CLIENT_SET);
    r.win.push({ t, fam: family });
    while (r.win.length && r.win[0].t < t - 60_000) r.win.shift();
    if (r.win.length > WINDOW_MAX) r.win.splice(0, r.win.length - WINDOW_MAX); // a flood already exceeds every tempo threshold
    r.allowlisted = this.isAllowlisted(f.client, family);
    const reasons: Reason[] = [];
    const before = r.state;
    if (r.allowlisted) return { state: "normal", changed: false, reasons, family, hdrPrint, record: r };

    const ja3Info = extractJa3FromHeaders(f.headers), ja4Info = extractJa4FromHeaders(f.headers), jarmVal = extractJarmFromHeaders(f.headers);
    // Pre-suspect ring buffer (GTFO spec 3.1): sanitized metadata while still normal. Before the signals,
    // so the request that promotes the client is part of what is handed over.
    let leadup: LeadupEntry | undefined;
    if (before === "normal") {
      const prev = this.leadup.peek(f.client).at(-1);
      leadup = {
        ts: new Date(t).toISOString(),
        method: f.method,
        path: redactTokens(f.path),
        queryKeys: f.query ? [...new Set(f.query.split("&").map((p) => redactTokens(p.split("=")[0])).filter(Boolean))].sort() : [],
        // Wire order is kept for JA4H (not sorted).
        headerNames: Object.keys(f.headers).map((k) => k.toLowerCase()).filter((k) => k !== "host"),
        hdrPrint,
        ua: f.ua.slice(0, 200),
        ja3: ja3Info.ja3String || undefined,
        ja4: ja4Info.ja4 || undefined,
        jarm: jarmVal || undefined,
        status: 0, // the edge fills status and bytes in when the response is known
        bytes: 0,
        interRequestMs: prev ? t - Date.parse(prev.ts) : undefined,
      };
      this.leadup.push(f.client, leadup);
    }

    const c = this.policy.classification;
    const up = (to: EdgeState, signal: string, detail: string) => { const x = this.promote(f.client, to, signal, detail); if (x) reasons.push(x); };
    const hdrText = Object.entries(f.headers).filter(([k]) => k !== "host").map(([, v]) => (Array.isArray(v) ? v.join(" ") : v ?? "")).join(" ");
    const full = `${f.path}?${f.query} ${hdrText} ${f.body}`;

    // D4: a planted credential presented anywhere is confirmation, whoever it was issued to.
    let honey: Verdict["honey"];
    if (c.confirmed.honeytoken_use) {
      const hit = this.honey.find(full);
      if (hit) {
        honey = hit;
        if (hit.issuedTo !== f.client) { addCapped(r.linkedTo, hit.issuedTo, PER_CLIENT_SET); addCapped(this.record(hit.issuedTo).linkedTo, f.client, PER_CLIENT_SET); }
        up("confirmed", "D4_honeytoken_use", `token issued to ${hit.issuedTo}`);
      }
    }
    const sig = attackSignature(decodeURIComponentSafe(`${f.path}?${f.query} ${f.body}`));
    const sentinel = c.suspect.sentinel_paths.find((p) => f.path.startsWith(p));
    if (sentinel) up("suspect", "D3_sentinel", sentinel);
    if (sig && sentinel && c.confirmed.decoy_exploit) up("confirmed", "decoy_exploit", `${sig} on ${sentinel}`);
    if (sig) {
      up("suspect", "attack_signature", sig);
      r.attackSigs.push({ sig, t });
      while (r.attackSigs.length && r.attackSigs[0].t < t - 60_000) r.attackSigs.shift();
      const distinctSigs = new Set(r.attackSigs.map(a => a.sig)).size;
      if (distinctSigs >= 3) up("confirmed", "D1_enum_cadence", `${distinctSigs} distinct attack types in 60s`);
    }
    if (containsInteractsh(full)) up("suspect", "D2_interactsh_callback", "public interactsh OOB domain in request");
    const payloadHash = createHash("sha256").update(`${f.method}${f.path}${f.query}${f.body}`).digest("hex").slice(0, 12);
    if (sig) {
      r.polyTargets.push({ path: f.path, variant: payloadHash, t });
      while (r.polyTargets.length && r.polyTargets[0].t < t - 60_000) r.polyTargets.shift();
      if (r.polyTargets.length > 100) r.polyTargets.splice(0, r.polyTargets.length - 100);
      const distinctVariants = new Set(r.polyTargets.filter(pt => pt.path === f.path).map(pt => pt.variant)).size;
      if (distinctVariants >= 4) up("confirmed", "D1_polymorphic_burst", `${distinctVariants} distinct attack variants on ${f.path} in 60s`);
    }
    const seen: SeenPayload = { h: payloadHash, t };
    r.payloadHashes.push(seen);
    while (r.payloadHashes.length && r.payloadHashes[0].t < t - 60_000) r.payloadHashes.shift();
    if (r.payloadHashes.length > 100) r.payloadHashes.splice(0, r.payloadHashes.length - 100);
    // Repeating a request is normal (reload, polling, health check). Repeating one that the application
    // keeps rejecting is not.
    const rejected = r.payloadHashes.filter((ph) => ph.h === payloadHash && ph.rejected).length;
    const hasPayload = f.query.length > 0 || f.body.length > 0;
    if (scanBody && hasPayload && rejected >= 3) up("suspect", "D1_payload_replay", `identical request rejected ${rejected}x in 60s`);
    const fpHit = c.suspect.client_fingerprints.find((x) => f.ua.toLowerCase().includes(x.toLowerCase()));
    if (fpHit) up("suspect", "D2_client_fingerprint", fpHit);
    if (family === "scanner") up("suspect", "D2_tool_user_agent", f.ua.slice(0, 60));
    const wsUpgrade = f.headers["upgrade"];
    if (wsUpgrade && (Array.isArray(wsUpgrade) ? wsUpgrade : [wsUpgrade]).some(v => v?.toLowerCase() === "websocket") && family === "go") up("suspect", "D2_go_websocket_tunnel", "Go client requesting WebSocket upgrade");
    const hdrKeys = new Set(Object.keys(f.headers).map(k => k.toLowerCase()));
    const secChUaRaw = f.headers["sec-ch-ua"];
    const secChUa = (Array.isArray(secChUaRaw) ? secChUaRaw.join(" ") : secChUaRaw ?? "").toLowerCase();
    if (family === "headless" || secChUa.includes("headlesschrome")) {
      up("suspect", "D2_headless_browser", family === "headless" ? f.ua.slice(0, 60) : "HeadlessChrome in Sec-CH-UA");
    }
    const cookieRaw = f.headers["cookie"];
    const cookieStr = Array.isArray(cookieRaw) ? cookieRaw.join("; ") : cookieRaw ?? "";
    // Sliver HTTP C2 (verified from BishopFox/sliver server/c2/http.go): SESSIONID=<32-hex>,
    // digit-only nonce in query param or path segment, without normal browser Sec-Fetch-Mode / Accept-Language.
    const hasSliverCookie = /(?:^|[;\s])SESSIONID=[0-9a-f]{32}\b/i.test(cookieStr);
    const hasDigitNonce = /(?:^|&)[a-zA-Z0-9_]{1,4}=\d{5,}(?:&|$)/.test(f.query) || /\/\d{6,}(?:[./]|$)/.test(f.path);
    if (hasSliverCookie && hasDigitNonce && !hdrKeys.has("sec-fetch-mode") && !hdrKeys.has("accept-language")) {
      up("suspect", "D2_sliver_http_c2", "Sliver HTTP C2 SESSIONID cookie + digit-only nonce without browser headers");
    }
    const claimsBrowser = /chrome\/|firefox\/|safari\/|edg\//i.test(f.ua);
    if (family === "browser" && claimsBrowser && !hdrKeys.has("accept-language") && !hdrKeys.has("sec-ch-ua") && hdrKeys.size < 7) {
      up("suspect", "D2_minimal_headers", `browser UA but only ${hdrKeys.size} headers, missing accept-language/sec-ch-ua`);
    }
    if (ja3Info.ja3String && isLikelyGoTls(ja3Info.ja3String) && family === "browser") {
      up("suspect", "D2_ja3_go_tls_mismatch", "JA3 has no GREASE but UA claims browser");
      this.observeNetworkSignal({ client: f.client, layer: "tls", signal: "go_tls_fingerprint", detail: "no GREASE in JA3 from browser UA" });
    } else if (ja3Info.ja3String && isLikelyGoTls(ja3Info.ja3String) && family === "go") {
      this.observeNetworkSignal({ client: f.client, layer: "tls", signal: "go_tls_fingerprint", detail: "confirmed Go TLS via JA3" });
    }
    if (ja4Info.ja4 && isNonBrowserJa4(ja4Info.ja4) && family === "browser") {
      up("suspect", "D2_ja4_automation_mismatch", `non-browser JA4 ${ja4Info.ja4.slice(0, 24)} with browser UA`);
    }
    if (jarmVal && isSliverJarm(jarmVal)) {
      up("suspect", "D2_jarm_sliver", `JARM matches Sliver C2: ${jarmVal.slice(0, 12)}...${jarmVal.slice(-6)}`);
      this.observeNetworkSignal({ client: f.client, layer: "tls", signal: "sliver_jarm", detail: jarmVal.slice(0, 20) });
    }
    const fams = new Set(r.win.map((w) => w.fam)).size;
    const rpm = this.thr("requests_per_minute", c.suspect.requests_per_minute); // X8 per-deployment jitter
    const fpm = this.thr("ua_families_per_minute", c.suspect.ua_families_per_minute);
    if (fams >= fpm && r.win.length >= rpm) up("suspect", "D1_tempo_client_mix", `${fams} UA families, ${r.win.length} req/min`);
    else if (r.win.length >= rpm * 5) up("suspect", "D1_scanner_tempo", `${r.win.length} req/min`);

    // N4: composite identity. When the policy keys on JA4, a client that presents the same JA4 as a
    // prior suspect+ client is linked to it and raised to suspect -- so rotating the source IP to
    // reset the per-IP state machine (the Gingerbread failure mode) becomes visible.
    if (ja4Info.ja4 && this.policy.identity.keys.includes("ja4")) {
      const prior = this.ja4Index.get(ja4Info.ja4);
      if (prior && prior.id !== f.client) {
        const pr = this.clients.get(prior.id);
        if (pr && pr.state !== "normal") {
          addCapped(r.linkedTo, prior.id, PER_CLIENT_SET);
          addCapped(pr.linkedTo, f.client, PER_CLIENT_SET);
          up("suspect", "D2_identity_rotation", `same JA4 as ${prior.id} (${pr.state})`);
        }
      }
      if (r.state !== "normal") this.ja4Index.set(ja4Info.ja4, { id: f.client, t });
    }
    return { state: r.state, changed: r.state !== before, reasons, family, hdrPrint, record: r, honey, leadup, seen };
  }

  // Real-origin status codes feed the 404-burst signal.
  observeStatus(id: string, status: number): Reason | null {
    const r = this.record(id);
    const nb = this.policy.classification.suspect.not_found_burst;
    r.statuses.push(status);
    if (r.statuses.length > nb.within_requests) r.statuses.shift();
    if (r.allowlisted) return null;
    const n404 = r.statuses.filter((s) => s === 404).length;
    const n401 = r.statuses.filter((s) => s === 401 || s === 403).length;
    if (n401 >= nb.count) return this.promote(id, "suspect", "auth_failure_burst", `${n401} auth failures in last ${r.statuses.length}`);
    return n404 >= nb.count ? this.promote(id, "suspect", "404_burst", `${n404} not-found in last ${r.statuses.length}`) : null;
  }

  observeNetworkSignal(feed: NetworkSignalFeed): Reason | null {
    const r = this.record(feed.client);
    if (r.allowlisted) return null;
    const match = matchToolSignature(feed);
    if (!match) return null;
    return this.promote(feed.client, "suspect", `D2_network_tool_${feed.layer}`, `${match.tool}: ${match.description}${feed.detail ? ` (${feed.detail})` : ""}`);
  }

  rpm(id: string): number { return this.clients.get(id)?.win.length ?? 0; }

  // X5: distinct-client confirmations in the trailing window. An independent watcher treats a count
  // past `threshold` as a verdict storm (defender-component anomaly), not a normal day.
  verdictStorm(windowMs = 60_000, threshold = 20): { count: number; storm: boolean } {
    const cutoff = this.now() - windowMs;
    while (this.confirmTimes.length && this.confirmTimes[0] < cutoff) this.confirmTimes.shift();
    const count = this.confirmTimes.length;
    return { count, storm: count >= threshold };
  }
}

function decodeURIComponentSafe(s: string): string {
  try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return s; }
}
