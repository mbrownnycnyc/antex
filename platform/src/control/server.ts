// Control-plane HTTP API + console static files. Dependency-free (node:http).
// Auth: local accounts (scrypt), session cookie (HttpOnly, SameSite=Strict) or Bearer session token;
// machine token (ANTEX_INGEST_TOKEN) for edge/engine/decoy ingest and edge sync.
// Roles: viewer < operator < approver < admin. Two-person rule enforced in Hub (SoD).
import { createServer, type IncomingMessage, type ServerResponse, type Server } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { randomBytes, scryptSync, timingSafeEqual, createHash } from "node:crypto";
import { connect as netConnect } from "node:net";
import { existsSync, readFileSync, statSync, unlinkSync } from "node:fs";
import { dirname, extname, join, normalize } from "node:path";
import { Hub, HubError, mask } from "./hub.ts";
import { BoundedMap } from "../../../engine/src/bounded.ts";
import { mkEvent, type AntexEvent } from "../shared/events.ts";
import type { Tradecraft } from "./tradecraft.ts";
import { ROE_RULES, WIZARD_PORTS, buildEngineConfig, buildPolicyYaml, parseSetup, writeAtomic } from "./setup.ts";
import { DECOY_SERVICE_KINDS, canonicalYaml, parsePolicy, policyHash, validate } from "../shared/policy.ts";
import { answersFrom, applyAnswers, parseAnswers, parseText, templateText } from "./policyWizard.ts";
import { cancelWipe, deleteBackup, failedWipe, listBackups, pendingWipe, requestWipe, topLevelUnder } from "./wipe.ts";

export type Role = "viewer" | "operator" | "approver" | "admin";
type User = { username: string; role: Role; salt: string; hash: string; created_at: string; created_by?: string };
type Session = { username: string; role: Role; expires: number };
const tokenHash = (tok: string) => createHash("sha256").update(tok).digest("hex");
const RANK: Record<Role, number> = { viewer: 0, operator: 1, approver: 2, admin: 3 };

export type ControlOpts = {
  /** Intel cycle with ARTREKHA. Its token opens only the inbox. */
  tradecraft?: Tradecraft; tradecraftToken?: string;
  dataDir: string; ingestToken: string; webDir?: string; now?: () => number; features?: string[]; log?: (s: string) => void; tls?: { cert: Buffer | string; key: Buffer | string } | null;
  // Called after a "delete all data" / restore request is stored; main.ts exits so the container restarts
  // and applies it at start. Without it (tests, embedding) the request waits for the next start.
  restart?: () => void;
};

// What "delete all data" keeps: the signing key (old policies and history still verify), the secrets the
// edge/engine/decoy containers share, TLS material kept under the data dir, the backups, and anything
// listed in ANTEX_WIPE_KEEP (comma separated top-level names).
export function antexWipeKeep(dataDir: string, env: NodeJS.ProcessEnv): string[] {
  const extra = String(env.ANTEX_WIPE_KEEP ?? "").split(",").map((x) => x.trim()).filter((x) => x && !/[\\/]/.test(x) && x !== "." && x !== "..");
  return [...new Set(["keys", "secrets.json", ...topLevelUnder(dataDir, [env.ANTEX_TLS_CERT, env.ANTEX_TLS_KEY]), ...extra])];
}

const eq = (a: string, b: string) => { const x = createHash("sha256").update(a).digest(), y = createHash("sha256").update(b).digest(); return timingSafeEqual(x, y); };
const hashPw = (pw: string, salt: string) => scryptSync(pw, salt, 32).toString("hex");

export class Accounts {
  private users: User[] = [];
  // Keyed by SHA-256 of the token (256 random bits, so a plain hash is enough) and kept in sessions.json
  // next to users.json: a restart does not sign people out, and the file cannot be used to sign in.
  private readonly sessions = new BoundedMap<string, Session>(2_000); // oldest sessions end first past the cap
  private readonly sessionsPath: string;
  private readonly path: string;
  private readonly now: () => number;
  constructor(path: string, now: () => number = Date.now) {
    this.path = path;
    this.sessionsPath = join(dirname(path), "sessions.json");
    this.now = now;
    // Fail closed: an unreadable users.json must not reopen the first-run wizard (that would hand the
    // console to whoever reaches it first). Fix the file or restore <data>/backups, then restart.
    if (existsSync(path)) {
      try { this.users = JSON.parse(readFileSync(path, "utf8")); if (!Array.isArray(this.users)) throw new Error("not a JSON array"); }
      catch (e) { throw new Error(`${path} is unreadable (${(e as Error).message}); refusing to start. Repair it or restore a backup (tools/Reset-AntexData.ps1 -List / -Restore)`); }
    }
    this.loadSessions();
  }
  // Unreadable sessions only mean signing in again. The role always comes from users.json.
  private loadSessions(): void {
    try {
      for (const s of JSON.parse(readFileSync(this.sessionsPath, "utf8")) as { hash: string; username: string; expires: number }[]) {
        const u = this.users.find((x) => x.username === s.username);
        if (u && /^[0-9a-f]{64}$/.test(s.hash) && s.expires > this.now()) this.sessions.set(s.hash, { username: u.username, role: u.role, expires: s.expires });
      }
    } catch { /* none yet, or damaged */ }
  }
  private saveSessions(): void {
    try { writeAtomic(this.sessionsPath, JSON.stringify([...this.sessions].map(([hash, s]) => ({ hash, username: s.username, expires: s.expires })), null, 1)); }
    catch { try { unlinkSync(this.sessionsPath); } catch { /* nothing stored: an ended session must not come back */ } }
  }
  get count(): number { return this.users.length; }
  list() { return this.users.map(({ username, role, created_at, created_by }) => ({ username, role, created_at, created_by })); }
  private persist(): void { writeAtomic(this.path, JSON.stringify(this.users, null, 1)); }
  private endSessions(username: string): void { for (const [t, s] of this.sessions) if (s.username === username) this.sessions.delete(t); this.saveSessions(); }
  private lastAdmin(u: User): boolean { return u.role === "admin" && this.users.filter((x) => x.role === "admin").length === 1; }
  setRole(username: string, role: Role): void {
    const u = this.users.find((x) => x.username === username);
    if (!u) throw new HubError(404, "no such user");
    if (!(role in RANK)) throw new HubError(400, "role must be viewer|operator|approver|admin");
    if (role !== "admin" && this.lastAdmin(u)) throw new HubError(409, "cannot demote the last admin");
    u.role = role;
    this.persist();
    this.endSessions(username); // re-login with the new role
  }
  remove(username: string): void {
    const u = this.users.find((x) => x.username === username);
    if (!u) throw new HubError(404, "no such user");
    if (this.lastAdmin(u)) throw new HubError(409, "cannot remove the last admin");
    this.users = this.users.filter((x) => x.username !== username);
    this.persist();
    this.endSessions(username);
  }
  create(username: string, password: string, role: Role, createdBy = "bootstrap"): void {
    if (!/^[a-z][a-z0-9._-]{1,31}$/.test(username)) throw new HubError(400, "username: lowercase letters, digits, . _ - (2-32)");
    if (password.length < 12) throw new HubError(400, "password must be at least 12 characters");
    if (!(role in RANK)) throw new HubError(400, "role must be viewer|operator|approver|admin");
    if (this.users.some((u) => u.username === username)) throw new HubError(409, "user exists");
    const salt = randomBytes(16).toString("hex");
    this.users.push({ username, role, salt, hash: hashPw(password, salt), created_at: new Date(this.now()).toISOString(), created_by: createdBy });
    this.persist();
  }
  // Re-authentication for destructive actions: checks the password without starting a session.
  checkPassword(username: string, password: string): boolean {
    const u = this.users.find((x) => x.username === username);
    return u ? eq(hashPw(password, u.salt), u.hash) : (hashPw(password, "x".repeat(32)), false);
  }
  login(username: string, password: string): string | null {
    const u = this.users.find((x) => x.username === username);
    const ok = u ? eq(hashPw(password, u.salt), u.hash) : (hashPw(password, "x".repeat(32)), false);
    if (!u || !ok) return null;
    const tok = randomBytes(32).toString("base64url");
    const t = this.now();
    for (const [k, s] of this.sessions) if (s.expires < t) this.sessions.delete(k); // sweep expired on every login
    this.sessions.set(tokenHash(tok), { username: u.username, role: u.role, expires: this.now() + 12 * 3_600_000 });
    this.saveSessions();
    return tok;
  }
  session(tok: string | undefined): Session | null {
    if (!tok) return null;
    const h = tokenHash(tok), s = this.sessions.get(h);
    if (!s || s.expires < this.now()) { if (s) this.sessions.delete(h); return null; }
    return s;
  }
  logout(tok: string): void { if (this.sessions.delete(tokenHash(tok))) this.saveSessions(); }
}

const MIME: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".woff": "font/woff", ".json": "application/json", ".png": "image/png", ".ico": "image/x-icon" };
const SEC = { "x-content-type-options": "nosniff", "x-frame-options": "DENY", "referrer-policy": "no-referrer", "content-security-policy": "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'" };

export function createControl(hub: Hub, o: ControlOpts): { server: Server; accounts: Accounts; ensureSetupToken: () => string | null } {
  const accounts = new Accounts(join(o.dataDir, "users.json"), o.now);
  const send = (res: ServerResponse, code: number, v: unknown, headers: Record<string, string> = {}) => {
    res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store", ...SEC, ...headers });
    res.end(JSON.stringify(v));
  };
  const body = async (req: IncomingMessage, max = 1_048_576): Promise<Record<string, unknown>> => {
    // Bytes first, decoded once: a UTF-8 character split across chunks must not turn into U+FFFD.
    const parts: Buffer[] = [];
    let n = 0;
    for await (const c of req as AsyncIterable<Buffer>) { n += c.length; if (n > max) throw new HubError(413, "body too large"); parts.push(c); }
    const s = Buffer.concat(parts).toString("utf8");
    if (!s) return {};
    if (!/application\/json/.test(String(req.headers["content-type"] ?? ""))) throw new HubError(415, "content-type must be application/json");
    try { return JSON.parse(s); } catch { throw new HubError(400, "invalid JSON"); }
  };
  const cookie = (req: IncomingMessage, name: string) => {
    for (const part of String(req.headers.cookie ?? "").split(";")) {
      const i = part.indexOf("=");
      if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
    }
    return undefined;
  };
  const tokenOf = (req: IncomingMessage) => { const a = String(req.headers.authorization ?? ""); return a.toLowerCase().startsWith("bearer ") ? a.slice(7).trim() : cookie(req, "antex_session"); };
  const who = (req: IncomingMessage) => accounts.session(tokenOf(req));
  const need = (req: IncomingMessage, min: Role) => {
    const s = who(req);
    if (!s) throw new HubError(401, "AUTH_REQUIRED");
    if (RANK[s.role] < RANK[min]) throw new HubError(403, `RBAC_DENIED: '${s.role}' lacks '${min}'`);
    return s;
  };
  // A request relayed by a local reverse proxy carries forwarding headers: it is not "this machine".
  const loopback = (req: IncomingMessage) => ["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(req.socket.remoteAddress ?? "") && !req.headers["x-forwarded-for"] && !req.headers["forwarded"] && !req.headers["x-real-ip"];
  // Secure cookie when the console is reached over TLS (ANTEX_COOKIE_SECURE=1, or a proxy sends x-forwarded-proto: https); plain-HTTP LAN use keeps working.
  const secureCookie = (req: IncomingMessage) => !!o.tls || process.env.ANTEX_COOKIE_SECURE === "1" || String(req.headers["x-forwarded-proto"] ?? "").split(",")[0].trim() === "https";
  const features = { mock: (o.features ?? []).includes("mock") };
  const log = o.log ?? (() => {});

  // ---- first-run wizard state: setup-pending marker, one-time token file ----
  const pendingPath = join(o.dataDir, "setup-pending"), tokenPath = join(o.dataDir, "setup-token");
  const wizardRequired = () => accounts.count === 0 || existsSync(pendingPath);
  const dropToken = () => { try { unlinkSync(tokenPath); } catch { /* absent */ } };
  const readToken = () => { try { return readFileSync(tokenPath, "utf8").trim(); } catch { return ""; } };
  // Called once at start: generates (or reuses) the token while the wizard is open, prints one ASCII line.
  const ensureSetupToken = (): string | null => {
    if (!wizardRequired()) { dropToken(); return null; }
    let t = readToken();
    if (!t) { t = randomBytes(18).toString("base64url"); writeAtomic(tokenPath, t + "\n"); }
    log(`ANTEX setup token: ${t}`);
    return t;
  };
  // Oldest keys age out past the cap (clearing them all would reset every lockout at once).
  const fails = new BoundedMap<string, { n: number; until: number }>(5_000);
  const throttle = (key: string, max: number, windowMs: number, count: boolean) => {
    const t = (o.now ?? Date.now)();
    let f = fails.get(key);
    if (!f || f.until < t) { f = { n: 0, until: t + windowMs }; fails.set(key, f); }
    if (f.n >= max) throw new HubError(429, "too many attempts: wait a minute");
    if (count) f.n++;
  };
  const peerOf = (req: IncomingMessage) => req.socket.remoteAddress ?? "?";
  const setupGate = (req: IncomingMessage) => {
    if (!wizardRequired()) throw new HubError(410, "setup is complete");
    if (loopback(req)) return;
    throttle("setup:" + peerOf(req), 10, 60_000, false);
    const t = readToken(), given = String(req.headers["x-setup-token"] ?? "");
    if (!t || !given || !eq(given, t)) { throttle("setup:" + peerOf(req), 10, 60_000, true); throw new HubError(403, "SETUP_TOKEN_REQUIRED: enter the setup token printed in the container log (or the setup-token file shown on the setup page), or run setup from this machine."); }
  };
  const setupAdmin = () => accounts.list().find((u) => u.created_by === "setup" && u.role === "admin");
  const setupApprover = () => accounts.list().find((u) => u.created_by === "setup" && u.role === "approver");
  // Account actions are control events (telemetry + ECS), like every other ANTEX action. No passwords.
  const audit = (action: string, actor: string, extra: Record<string, unknown> = {}) => hub.ingest([mkEvent("control", { event: `auth_${action}`, client: "control", actor, ...extra })]);
  // Destructive admin actions: a signed-in admin AND their password again (5 tries per 5 minutes).
  const reauth = (req: IncomingMessage, b: Record<string, unknown>) => {
    const s = need(req, "admin");
    throttle("reauth:" + s.username, 5, 300_000, false);
    if (!accounts.checkPassword(s.username, String(b.password ?? ""))) {
      throttle("reauth:" + s.username, 5, 300_000, true);
      audit("reauth_failed", s.username);
      throw new HubError(403, "password incorrect");
    }
    return s;
  };
  // Wizard base: "template", a policy hash (draft or stored version), or default = the active policy.
  const wizardBase = (want: string | null): { id: string | null; kind: "active" | "version" | "template"; text: string } => {
    if (want === "template" || (!want && !hub.active)) return { id: null, kind: "template", text: templateText() };
    const hash = want || hub.active!;
    if (!/^[0-9a-f]{64}$/.test(hash)) throw new HubError(400, "base must be a policy hash or 'template'");
    const text = hub.versionText(hash);
    if (!text) throw new HubError(404, "no stored text for that policy version");
    return { id: hash, kind: hash === hub.active ? "active" : "version", text };
  };
  const wizardNote = (b: { id: string | null; kind: string }) =>
    `Written with the ANTEX policy wizard (System > Policy > New policy).\nBase: ${b.kind === "template" ? "fresh template" : `${b.kind} policy ${b.id!.slice(0, 12)}`}. Drafted by an operator, signed by a different approver.`;
  const tradecraft = () => { if (!o.tradecraft) throw new HubError(501, "the intel cycle is not configured"); return o.tradecraft; };
  const machine = (req: IncomingMessage) => {
    const a = String(req.headers.authorization ?? "");
    if (!a.toLowerCase().startsWith("bearer ") || !eq(a.slice(7).trim(), o.ingestToken)) throw new HubError(401, "machine token required");
  };

  const routes: [string, RegExp, (req: IncomingMessage, res: ServerResponse, m: RegExpExecArray, url: URL) => Promise<void> | void][] = [
    ["GET", /^\/api\/health$/, (_q, res) => send(res, 200, { ok: true, signed_policy: hub.verifyActive(), mode: hub.effectiveMode() })],
    // Auth contract shared with the ARTREKHA console (/api/auth/*).
    ["GET", /^\/api\/auth\/status$/, (req, res) => send(res, 200, { mode: "accounts", setupNeeded: accounts.count === 0, loopback: loopback(req), wizard: wizardRequired(), tokenFile: wizardRequired() && existsSync(tokenPath) ? tokenPath : null, features, me: (() => { const s = who(req); return s ? { username: s.username, role: s.role } : null; })() })],
    // First-run wizard. Allowed from loopback or with the one-time setup token (x-setup-token); 410 once complete.
    ["GET", /^\/api\/setup\/state$/, (req, res) => {
      setupGate(req);
      const rec = (u?: { username: string }) => u?.username ?? null;
      send(res, 200, { complete: false, loopback: loopback(req), admin: rec(setupAdmin()), approver: rec(setupApprover()), roe: ROE_RULES });
    }],
    ["POST", /^\/api\/setup\/admin$/, async (req, res) => {
      setupGate(req);
      if (setupAdmin() || accounts.count) throw new HubError(409, "the first admin already exists");
      const b = await body(req), name = String(b.username ?? "");
      accounts.create(name, String(b.password ?? ""), "admin", "setup");
      writeAtomic(pendingPath, "1\n");
      audit("account_bootstrap", name);
      send(res, 201, { ok: true, username: name });
    }],
    ["POST", /^\/api\/setup\/approver$/, async (req, res) => {
      setupGate(req);
      const adm = setupAdmin();
      if (!adm) throw new HubError(409, "create the first admin first");
      if (setupApprover()) throw new HubError(409, "the approver already exists");
      const b = await body(req), name = String(b.username ?? "");
      if (name === adm.username) throw new HubError(400, "the approver must be a different person than the admin (two-person rule)");
      accounts.create(name, String(b.password ?? ""), "approver", "setup");
      audit("account_create", adm.username, { user: name, role: "approver" });
      send(res, 201, { ok: true, username: name });
    }],
    ["POST", /^\/api\/setup\/preview$/, async (req, res) => {
      setupGate(req);
      const yaml = buildPolicyYaml(parseSetup(await body(req)));
      const p = parsePolicy(yaml);
      send(res, 200, { yaml, errors: validate(p), hash: policyHash(p), mode: p.mode });
    }],
    ["POST", /^\/api\/setup\/complete$/, async (req, res) => {
      setupGate(req);
      const b = await body(req), cfg = parseSetup(b);
      const adm = setupAdmin(), apr = setupApprover();
      if (!adm || !apr) throw new HubError(409, "create the admin and the approver first");
      if (!cfg.roe_ack) throw new HubError(400, "acknowledge the rules of engagement to continue");
      const yaml = buildPolicyYaml(cfg), p = parsePolicy(yaml), errors = validate(p), hash = policyHash(p);
      if (errors.length) throw new HubError(422, "policy has validation errors: " + errors.join("; "));
      if (p.mode !== "observe") throw new HubError(500, "generated policy must start in observe");
      if (String(b.confirm_hash ?? "") !== hash) throw new HubError(409, "the reviewed policy hash does not match: preview again");
      const d = hub.draft(yaml, adm.username);
      writeAtomic(join(o.dataDir, "engine.json"), buildEngineConfig(cfg), 0o644);
      if (cfg.advertise_host) hub.setAdvertiseHost(cfg.advertise_host, adm.username); // shown on Surfaces > Reachable at
      writeAtomic(join(o.dataDir, "setup.json"), JSON.stringify({ completed_at: new Date().toISOString(), engagement: cfg.engagement, admin: adm.username, approver: apr.username, draft_hash: d.hash, trust_xff: cfg.origin?.trusted_xff ?? [], xff_order: "rightmost", origin: cfg.origin?.upstream ?? "", inline: cfg.inline, decoys: cfg.decoys.map((x) => `${x.kind}@${x.host}:${x.port}`), roe_ack_by: adm.username }, null, 1), 0o644);
      try { unlinkSync(pendingPath); } catch { /* absent */ }
      dropToken();
      audit("setup_complete", adm.username, { hash: d.hash, roe_ack: true });
      send(res, 201, { ok: true, hash: d.hash, drafter: adm.username, approver: apr.username, mode: p.mode, next: "Sign in as the approver and sign the draft in System > Policy; deception stays off until then." });
    }],
    ["POST", /^\/api\/auth\/setup$/, async (req, res) => {
      // First run only, from this machine: create the first admin.
      if (accounts.count) throw new HubError(409, "already set up: sign in");
      if (!loopback(req)) throw new HubError(403, "SETUP_LOOPBACK_ONLY: create the first admin from this machine (or through an SSH tunnel), or use ANTEX_BOOTSTRAP_USERS.");
      const b = await body(req);
      accounts.create(String(b.username ?? ""), String(b.password ?? ""), "admin", "first-run");
      audit("account_bootstrap", String(b.username));
      send(res, 201, { ok: true });
    }],
    ["POST", /^\/api\/auth\/login$/, async (req, res) => {
      const b = await body(req);
      const username = String(b.username ?? "").slice(0, 64);
      throttle("login:" + peerOf(req), 10, 300_000, false);
      const tok = accounts.login(username, String(b.password ?? ""));
      if (!tok) { throttle("login:" + peerOf(req), 10, 300_000, true); audit("login_failed", username || "(empty)"); throw new HubError(401, "invalid credentials"); }
      const s = accounts.session(tok)!;
      audit("login", s.username, { role: s.role });
      send(res, 200, { username: s.username, role: s.role, authMode: "accounts", source: "session", token: tok }, { "set-cookie": `antex_session=${tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200${secureCookie(req) ? "; Secure" : ""}` });
    }],
    ["POST", /^\/api\/auth\/logout$/, (req, res) => { const t = tokenOf(req); if (t) accounts.logout(t); send(res, 200, { ok: true }, { "set-cookie": "antex_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0" }); }],
    ["GET", /^\/api\/auth\/whoami$/, (req, res) => { const s = need(req, "viewer"); send(res, 200, { username: s.username, role: s.role, authMode: "accounts", source: "session" }); }],

    ["GET", /^\/api\/overview$/, (req, res) => { need(req, "viewer"); send(res, 200, hub.overview()); }],
    ["GET", /^\/api\/activity$/, (req, res, _m, url) => { need(req, "viewer"); const h = Math.min(24, Math.max(1, Number(url.searchParams.get("hours") ?? 1))); send(res, 200, hub.activity(h * 3_600_000)); }],
    ["GET", /^\/api\/clients$/, (req, res) => { need(req, "viewer"); send(res, 200, [...hub.profiles.values()].sort((a, b) => b.last_seen.localeCompare(a.last_seen)).slice(0, 1000)); }],
    ["GET", /^\/api\/clients\/([^/]+)$/, (req, res, m) => { need(req, "viewer"); const d = hub.clientDetail(decodeURIComponent(m[1])); if (!d) throw new HubError(404, "no such client"); send(res, 200, d); }],
    ["POST", /^\/api\/clients\/([^/]+)\/state$/, async (req, res, m) => {
      const s = need(req, "operator");
      const b = await body(req);
      const to = String(b.state);
      if (!["suspect", "confirmed", "blocked"].includes(to)) throw new HubError(400, "state must be suspect|confirmed|blocked");
      hub.promote(decodeURIComponent(m[1]), to, "operator", `${s.username}: ${String(b.reason ?? "").slice(0, 200)}`);
      send(res, 200, { ok: true });
    }],
    ["POST", /^\/api\/clients\/([^/]+)\/allowlist$/, (req, res, m) => { const s = need(req, "approver"); hub.allowlist(decodeURIComponent(m[1]), s.username); send(res, 200, { ok: true }); }],
    ["POST", /^\/api\/clients\/([^/]+)\/reset$/, async (req, res, m) => { const s = need(req, "approver"); const b = await body(req); hub.resetClient(decodeURIComponent(m[1]), s.username, String(b.reason ?? "").slice(0, 200)); send(res, 200, { ok: true }); }],

    ["GET", /^\/api\/policy$/, (req, res) => {
      need(req, "viewer");
      send(res, 200, { active: hub.active, approval: hub.activeApproval(), verified: hub.verifyActive(), drafts: hub.drafts.map((d) => ({ ...d, canonical: canonicalYaml(d.text), awaiting: hub.awaiting(d), approvals: hub.approvals.filter((a) => a.hash === d.hash) })), public_key: hub.signer.publicKeyPem, key_fingerprint: hub.signer.fingerprint, mode_override: hub.modeOverride, effective_mode: hub.effectiveMode() });
    }],
    ["POST", /^\/api\/policy\/drafts$/, async (req, res) => { const s = need(req, "operator"); const b = await body(req); send(res, 201, hub.draft(String(b.text ?? ""), s.username)); }],
    ["POST", /^\/api\/policy\/drafts\/([0-9a-f]{64})\/sign$/, (req, res, m) => { const s = need(req, "approver"); send(res, 200, hub.sign(m[1], s.username)); void o.tradecraft?.sync(); }],
    ["POST", /^\/api\/policy\/drafts\/([0-9a-f]{64})\/withdraw$/, (req, res, m) => { const s = need(req, "operator"); hub.discard(m[1], s.username); send(res, 200, { ok: true }); }],
    // Policy history: every signed activation, the stored text of any version, two-person restore.
    // Intel cycle (docs/INTEL-CYCLE.md): drafts only. Accepting one changes nothing here; a signed policy does.
    ["GET", /^\/api\/tradecraft$/, (req, res) => { need(req, "viewer"); send(res, 200, tradecraft().view()); }],
    ["POST", /^\/api\/tradecraft\/inbox$/, async (req, res) => {
      const t = o.tradecraftToken, a = String(req.headers.authorization ?? "");
      if (!(t && a.toLowerCase().startsWith("bearer ") && eq(a.slice(7).trim(), t))) need(req, "operator");
      send(res, 200, tradecraft().receive(await body(req, 65_536)));
    }],
    ["POST", /^\/api\/tradecraft\/inbox\/review$/, async (req, res) => { const s = need(req, "approver"); const b = await body(req); send(res, 200, tradecraft().review(b.id, b.decision, b.note, s.username)); }],
    ["GET", /^\/api\/policy\/history$/, (req, res) => { need(req, "viewer"); send(res, 200, { history: hub.history(), active: hub.active }); }],
    ["GET", /^\/api\/policy\/versions\/([0-9a-f]{64})$/, (req, res, m) => {
      need(req, "viewer");
      const text = hub.versionText(m[1]);
      if (!text) throw new HubError(404, "no stored text for that policy version");
      const p = parsePolicy(text);
      send(res, 200, { hash: m[1], text, canonical: canonicalYaml(text), engagement: p.engagement, mode: p.mode, errors: validate(p), active: hub.active === m[1], approvals: hub.approvals.filter((a) => a.hash === m[1]) });
    }],
    ["POST", /^\/api\/policy\/versions\/([0-9a-f]{64})\/restore$/, (req, res, m) => { const s = need(req, "operator"); send(res, 201, hub.restore(m[1], s.username)); }],
    // New-policy wizard: answers on top of a base (active policy, a stored version, or a template).
    ["GET", /^\/api\/policy\/wizard$/, (req, res, _m, url) => {
      need(req, "operator");
      const base = wizardBase(url.searchParams.get("base"));
      send(res, 200, { base: base.id, base_kind: base.kind, answers: answersFrom(parseText(base.text)), kinds: DECOY_SERVICE_KINDS, default_ports: WIZARD_PORTS });
    }],
    ["POST", /^\/api\/policy\/wizard\/preview$/, async (req, res) => {
      need(req, "operator");
      const b = await body(req), base = wizardBase(b.base == null ? null : String(b.base));
      const text = applyAnswers(parseText(base.text), parseAnswers(b.answers), wizardNote(base));
      const p = parsePolicy(text);
      // Canonical forms on both sides: the diff shows what the answers changed, not formatting.
      send(res, 200, { text, hash: policyHash(p), errors: validate(p), mode: p.mode, base: base.id, base_text: base.text, base_canonical: canonicalYaml(base.text), canonical: canonicalYaml(text) });
    }],
    ["POST", /^\/api\/policy\/wizard\/submit$/, async (req, res) => {
      const s = need(req, "operator");
      const b = await body(req), base = wizardBase(b.base == null ? null : String(b.base));
      const text = applyAnswers(parseText(base.text), parseAnswers(b.answers), wizardNote(base));
      const p = parsePolicy(text), errors = validate(p), hash = policyHash(p);
      if (errors.length) throw new HubError(422, "policy has validation errors: " + errors.join("; "));
      if (String(b.confirm_hash ?? "") !== hash) throw new HubError(409, "the reviewed policy hash does not match: preview again");
      if (hash === hub.active) throw new HubError(409, "no change: this is the active policy");
      send(res, 201, hub.draft(text, s.username)); // logged as policy_drafted with the actor
    }],
    ["POST", /^\/api\/mode$/, async (req, res) => { const s = need(req, "operator"); const b = await body(req); hub.setMode(String(b.mode) as never, s.username, s.role); send(res, 200, { mode_override: hub.modeOverride, effective_mode: hub.effectiveMode() }); }],

    ["GET", /^\/api\/canaries$/, (req, res) => { need(req, "viewer"); send(res, 200, [...hub.canaries.values()].slice(-2000).reverse().map((c) => ({ ...c, value: mask(c.value) }))); }],
    ["POST", /^\/api\/canaries$/, async (req, res) => { const s = need(req, "operator"); const b = await body(req); const c = hub.addManualCanary(String(b.kind ?? "secret"), String(b.value ?? ""), String(b.lure ?? ""), s.username); send(res, 201, { ...c, value: mask(c.value) }); }],
    ["POST", /^\/api\/canary\/hit$/, async (req, res) => { machine(req); const b = await body(req); send(res, 200, hub.canaryHit(String(b.value ?? ""), String(b.source_ip ?? "unknown"), String(b.kind ?? "dns"))); }],

    ["GET", /^\/api\/events\/histogram$/, (req, res, _m, url) => { need(req, "viewer"); send(res, 200, hub.eventHistogram(Number(url.searchParams.get("hours") ?? 1), Number(url.searchParams.get("bucket") ?? 300))); }],
    ["GET", /^\/api\/events$/, (req, res, _m, url) => {
      need(req, "viewer");
      const lim = Math.min(2000, Number(url.searchParams.get("limit") ?? 300));
      const f = url.searchParams.get("event"), c = url.searchParams.get("client");
      send(res, 200, hub.events.filter((e) => (!f || e.event === f) && (!c || e.client === c)).slice(-lim).reverse());
    }],
    ["GET", /^\/api\/export\/ecs$/, (req, res) => { need(req, "operator"); res.writeHead(200, { "content-type": "application/x-ndjson", "content-disposition": "attachment; filename=antex-events.ecs.ndjson", ...SEC }); res.end(hub.ecs()); }],

    ["GET", /^\/api\/respond$/, (req, res) => { need(req, "viewer"); send(res, 200, { hooks: hub.policy()?.respond.hooks ?? [], log: [...hub.responder.log].reverse() }); }],
    ["GET", /^\/api\/learn$/, (req, res) => { need(req, "viewer"); send(res, 200, hub.learnView()); }],
    ["GET", /^\/api\/engage$/, (req, res) => { need(req, "viewer"); send(res, 200, hub.engageView()); }],
    ["GET", /^\/api\/tool-signatures$/, (req, res) => { need(req, "viewer"); send(res, 200, hub.toolSignatures()); }],
    ["POST", /^\/api\/engine\/content\/propose$/, (req, res) => { const s = need(req, "operator"); send(res, 201, hub.proposeEngineContent(s.username)); }],
    ["POST", /^\/api\/learn\/candidates$/, async (req, res) => { const s = need(req, "operator"); const b = await body(req); send(res, 201, hub.propose(String(b.slot ?? ""), (b.params ?? {}) as Record<string, unknown>, s.username)); }],
    ["POST", /^\/api\/learn\/candidates\/([A-Za-z0-9-]+)\/sign$/, (req, res, m) => { const s = need(req, "approver"); send(res, 200, hub.signCandidate(m[1], s.username)); }],
    // Decoy fleet: read model, fleet edits become a policy draft (two-person signing), pause/resume per node.
    ["GET", /^\/api\/decoys$/, (req, res) => { need(req, "viewer"); send(res, 200, hub.decoys()); }],
    // Network self-awareness: where each surface is reachable, with a TCP probe from the control plane.
    ["GET", /^\/api\/surface$/, async (req, res) => { need(req, "viewer"); send(res, 200, await probedSurface(hub)); }],
    ["POST", /^\/api\/surface\/advertise$/, async (req, res) => { const s = need(req, "operator"); const b = await body(req); hub.setAdvertiseHost(String(b.host ?? ""), s.username); surfaceCache = null; send(res, 200, await probedSurface(hub)); }],
    ["POST", /^\/api\/decoys\/draft$/, async (req, res) => { const s = need(req, "operator"); const b = await body(req); send(res, 201, hub.draftDecoys(b.nodes, b.networks, s.username)); }],
    ["POST", /^\/api\/decoys\/([a-z0-9-]{2,41})\/pause$/, async (req, res, m) => { const s = need(req, "operator"); const b = await body(req); hub.pauseNode(m[1], b.paused !== false, s.username, s.role); send(res, 200, { paused: hub.pausedNodes }); }],
    ["GET", /^\/api\/listeners$/, (req, res) => { need(req, "viewer"); send(res, 200, { listeners: [...hub.listeners.values()], configured: hub.policy()?.decoy_listeners ?? [] }); }],
    ["GET", /^\/api\/narrative$/, (req, res) => {
      need(req, "viewer");
      const nar = hub.policy()?.techniques.narrative ?? null;
      const rows = [...hub.profiles.values()].filter((p) => p.narrative.flags || p.narrative.complete || p.narrative.submitted || hub.events.some((e) => e.client === p.id && e.lure === "narrative_readme"));
      send(res, 200, { config: nar, attackers: rows, reports: hub.events.filter((e) => e.event === "report_submitted").slice(-100).reverse() });
    }],

    ["GET", /^\/api\/users$/, (req, res) => { need(req, "admin"); send(res, 200, accounts.list()); }],
    ["POST", /^\/api\/users$/, async (req, res) => {
      const s = need(req, "admin");
      const b = await body(req);
      accounts.create(String(b.username ?? ""), String(b.password ?? ""), String(b.role ?? "viewer") as Role, s.username);
      audit("account_create", s.username, { user: String(b.username), role: String(b.role ?? "viewer") });
      send(res, 201, { ok: true });
    }],
    ["PUT", /^\/api\/users\/([a-z][a-z0-9._-]{1,31})\/role$/, async (req, res, m) => {
      const s = need(req, "admin");
      const role = String((await body(req)).role ?? "") as Role;
      accounts.setRole(m[1], role);
      audit("account_role", s.username, { user: m[1], role });
      send(res, 200, { ok: true });
    }],
    ["DELETE", /^\/api\/users\/([a-z][a-z0-9._-]{1,31})$/, (req, res, m) => {
      const s = need(req, "admin");
      if (m[1] === s.username) throw new HubError(409, "you cannot remove your own account");
      accounts.remove(m[1]);
      audit("account_remove", s.username, { user: m[1] });
      send(res, 200, { ok: true });
    }],

    // Delete all data (admin; contract shared with ARTREKHA). Each action needs the admin's password
    // again; wipe and restore also need the product name typed. The request is stored and applied at the
    // next start (backup first, verified), then the console restarts into the setup wizard.
    ["GET", /^\/api\/admin\/data$/, (req, res) => {
      need(req, "admin");
      send(res, 200, { product: "ANTEX", keep: antexWipeKeep(o.dataDir, process.env), backups: listBackups(o.dataDir), pending: pendingWipe(o.dataDir), failed: failedWipe(o.dataDir), restarts: !!o.restart });
    }],
    ["POST", /^\/api\/admin\/data\/(wipe|restore)$/, async (req, res, m) => {
      const b = await body(req);
      const s = reauth(req, b);
      if (String(b.confirm ?? "").trim() !== "ANTEX") throw new HubError(400, 'type ANTEX to confirm');
      if (pendingWipe(o.dataDir)) throw new HubError(409, "a request is already pending: it is applied at the next start");
      const action = m[1] as "wipe" | "restore";
      try { requestWipe(o.dataDir, { action, by: s.username, at: new Date((o.now ?? Date.now)()).toISOString(), ...(action === "restore" ? { from: String(b.from ?? "") } : {}) }); } catch (e) { throw new HubError(400, (e as Error).message); }
      hub.ingest([mkEvent("control", { event: `data_${action}_requested`, client: "control", actor: s.username, ...(action === "restore" ? { from: String(b.from) } : {}) })]);
      log(`${action} of all data requested by ${s.username}${o.restart ? ": restarting to apply it" : ": applied at the next start"}`);
      send(res, 202, { ok: true, action, restarting: !!o.restart });
      if (o.restart) setTimeout(o.restart, 400).unref?.();
    }],
    ["POST", /^\/api\/admin\/data\/cancel$/, async (req, res) => {
      const s = reauth(req, await body(req));
      if (!cancelWipe(o.dataDir)) throw new HubError(404, "no pending request");
      hub.ingest([mkEvent("control", { event: "data_request_cancelled", client: "control", actor: s.username })]);
      send(res, 200, { ok: true });
    }],
    ["POST", /^\/api\/admin\/data\/backups\/((?:wipe|restore)-\d{8}T\d{6}Z)\/delete$/, async (req, res, m) => {
      const s = reauth(req, await body(req));
      try { deleteBackup(o.dataDir, m[1]); } catch (e) { throw new HubError(400, (e as Error).message); }
      hub.ingest([mkEvent("control", { event: "data_backup_deleted", client: "control", actor: s.username, backup: m[1] })]);
      send(res, 200, { ok: true });
    }],

    // Machine endpoints (edge, engine, decoys).
    ["POST", /^\/api\/ingest$/, async (req, res) => { machine(req); const b = await body(req, 8_388_608); const evs = Array.isArray(b.events) ? (b.events as AntexEvent[]) : []; hub.ingest(evs.slice(0, 5000)); send(res, 202, { accepted: evs.length }); }],
    ["GET", /^\/api\/edge\/sync$/, (req, res, _m, url) => { machine(req); send(res, 200, hub.sync({ promotions: Number(url.searchParams.get("p") ?? 0), honeytokens: Number(url.searchParams.get("h") ?? 0), stream: url.searchParams.get("s") === "1" })); }],
    ["POST", /^\/api\/edge\/network-signals$/, async (req, res) => {
      machine(req);
      const b = await body(req, 1_048_576);
      const signals = Array.isArray(b.signals) ? (b.signals as Array<{ client: string; layer: string; signal: string; detail?: string }>) : [];
      if (!signals.length) return send(res, 400, { error: "signals array required" });
      const results: Array<{ client: string; promoted: boolean; signal: string }> = [];
      for (const sig of signals.slice(0, 500)) {
        if (!sig.client || !sig.layer || !sig.signal) continue;
        const reason = hub.observeNetworkSignal({ client: sig.client, layer: sig.layer as "tls" | "tcp" | "dns" | "smb" | "krb5", signal: sig.signal, detail: sig.detail });
        results.push({ client: sig.client, promoted: !!reason, signal: sig.signal });
      }
      send(res, 200, { accepted: results.length, results });
    }],
    ["POST", /^\/api\/gtfo\/profile-candidates$/, async (req, res) => {
      machine(req);
      const b = await body(req, 1_048_576);
      const c = hub.submitGtfoProfileCandidate(b as never);
      send(res, 201, { ok: true, antex_candidate_id: c.id, candidate: c });
    }],
  ];

  const staticFile = (res: ServerResponse, pathname: string) => {
    if (!o.webDir || !existsSync(o.webDir)) return send(res, 404, { error: "console not built (npm run build)" });
    const rel = normalize(decodeURIComponent(pathname)).replace(/^([/\\])+/, "");
    let f = join(o.webDir, rel);
    if (!f.startsWith(normalize(o.webDir)) || !existsSync(f) || statSync(f).isDirectory()) f = join(o.webDir, "index.html");
    const cacheable = /[\\/]assets[\\/]/.test(f);
    res.writeHead(200, { "content-type": MIME[extname(f)] ?? "application/octet-stream", "cache-control": cacheable ? "public, max-age=31536000, immutable" : "no-cache", ...SEC });
    res.end(readFileSync(f));
  };

  const handler = async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? "/", "http://control");
    try {
      if (!url.pathname.startsWith("/api/")) return staticFile(res, url.pathname);
      for (const [method, re, fn] of routes) {
        const m = re.exec(url.pathname);
        if (m && req.method === method) return await fn(req, res, m, url);
      }
      send(res, 404, { error: "not found" });
    } catch (e) {
      if (e instanceof HubError) send(res, e.status, { error: e.message });
      else { log(`error ${req.method} ${url.pathname}: ${(e as Error).message}`); if (!res.headersSent) send(res, 500, { error: "internal error" }); }
    }
  };
  const server: Server = o.tls ? createTlsServer({ cert: o.tls.cert, key: o.tls.key, minVersion: "TLSv1.2" }, handler) : createServer(handler);
  return { server, accounts, ensureSetupToken };
}

// TCP-probes every reachable address the hub computed (1.2 s each, in parallel, cached 20 s), from the
// control plane's own vantage point: "open" means something answered there, not that every client can.
let surfaceCache: { at: number; v: ReturnType<Hub["surface"]> } | null = null;
function tcpOpen(address: string, timeoutMs = 1_200): Promise<boolean> {
  const i = address.lastIndexOf(":");
  const host = address.slice(0, i).replace(/^\[|\]$/g, ""), port = Number(address.slice(i + 1));
  return new Promise((resolve) => {
    const s = netConnect({ host, port });
    const done = (ok: boolean) => { s.destroy(); resolve(ok); };
    s.setTimeout(timeoutMs, () => done(false));
    s.once("connect", () => done(true));
    s.once("error", () => done(false));
  });
}
async function probedSurface(hub: Hub): Promise<ReturnType<Hub["surface"]>> {
  if (surfaceCache && Date.now() - surfaceCache.at < 20_000) return surfaceCache.v;
  const v = hub.surface();
  await Promise.all(v.endpoints.slice(0, 80).map(async (e) => {
    if (!e.addresses.length) { e.probe = "unchecked"; return; }
    const results = await Promise.all(e.addresses.slice(0, 4).map((a) => tcpOpen(a.address)));
    e.probe = results.some(Boolean) ? "open" : "closed";
  }));
  surfaceCache = { at: Date.now(), v };
  return v;
}
