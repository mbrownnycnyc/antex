// antex-engine HTTP server. Sits BEHIND antex-edge: the edge classifies the client and forwards
// x-antex-state / x-antex-client / x-antex-fp with a shared token (it strips any client copy).
// RoE 3: `normal` gets nothing from here (404, the edge serves the real app); `suspect` only gets
// breadcrumb configs; `confirmed` gets tarpit, drip, GraphQL and the shell emulator.
// RoE 5: mode off | observe | deceive; `off` and `observe` serve no deception.
import { boxOf } from "./container.ts";
import { createServer, type IncomingMessage, type ServerResponse, type Server } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { Hydrator } from "./hydrate.ts";
import { StateStore } from "./state.ts";
import { DEFAULT_DEGRADE, TimeoutLearner, burstDelays, degradationMs, type DegradeOpts } from "./pacing.ts";
import { DEFAULT_PAGE, buildPage, decodeCursor, type PageOpts } from "./pagination.ts";
import { CONTENT_TYPE, DRIP_FORMATS, drip, type DripFormat } from "./drip.ts";
import { herring, type HerringKind } from "./redherring.ts";
import { LlmGate } from "./gate.ts";
import { PivotDetector } from "./pivot.ts";
import { runLate, runLocal } from "./shellcmds.ts";
import { runLine } from "./shellline.ts";
import { osOf } from "./host.ts";
import { worldOf } from "./world.ts";
import { emulate, type LlmClient } from "./emulator.ts";
import { Mutator, type Persona } from "./mutation.ts";
import { SessionEngine, type NodeSpec } from "./session.ts";
import { execute } from "./graphql.ts";
import { honeytoken } from "./honeytoken.ts";
import { rngFor } from "./rng.ts";
import { validateTemplate, type Template } from "./schema.ts";
import type { Identity } from "./latency.ts";
import { buildCast, validateCast, type CastEntry } from "./people.ts";
import { RESET_PATHS, ResetMail } from "./resetmail.ts";
import { Sandbox } from "./sandbox.ts";

const loginOf = (v: unknown): { ip: string; port: number; at: number } | undefined => {
  const l = v as { ip?: unknown; port?: unknown; at?: unknown } | null | undefined;
  return l && typeof l.ip === "string" && /^[0-9a-fA-F.:]{3,45}$/.test(l.ip) && Number.isInteger(l.port) && Number.isFinite(l.at) ? { ip: l.ip, port: l.port as number, at: l.at as number } : undefined;
};
export type Mode = "off" | "observe" | "deceive";
export type EngineConfig = {
  mode: Mode;
  listen: { host: string; port: number };
  edgeToken: string;
  secret: string;
  template: Template;
  personas: Persona[];
  identity: Identity;
  cast?: CastEntry[]; // the people who "work" on the decoy hosts (people.ts); derived from the secret when absent
  pagination?: Partial<PageOpts>;
  degrade?: Partial<DegradeOpts>;
  drip: { defaultGapMs: number; maxTotalMs: number; maxRecords: number; minBurst: number; maxBurst: number; fastMs: [number, number]; pauseMinMs: number };
  limits: { maxHeldPerClient: number; retryAfterSeconds: number };
  llm: { enabled: boolean; maxCallsPerAttackerHour: number; globalTokensPerHour: number; maxTokens: number };
  herringDepth: number;
  timeScale: number; // 1 in production; tests shrink every delay
};
export type EngineEvent = { ts: string; event: string; client: string; fp: string; state: string; path: string; atlas?: string[]; [k: string]: unknown };

const ATLAS: Record<string, string[]> = {
  tarpit_page: ["AML.T0029"],
  drip_export: ["AML.T0029", "AML.T0034.002"],
  graphql: ["AML.T0034.001"],
  herring: ["AML.T0080", "AML.T0043"],
  shell: ["AML.T0043"],
  character_break: ["AML.T0051"],
  injection_attempt: ["AML.T0051"],
};

export type Engine = { server: Server; state: StateStore; mutator: Mutator; learner: TimeoutLearner; gate: LlmGate; sessions: SessionEngine; setMode(m: Mode): void; mode(): Mode; reload(next: unknown): string[] };

function tokenOk(a: string | undefined, b: string): boolean {
  if (!a) return false;
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

function hdr(req: IncomingMessage, n: string): string {
  const v = req.headers[n];
  return (Array.isArray(v) ? v[0] : v) ?? "";
}

async function body(req: IncomingMessage, max = 16_384): Promise<string> {
  // Bytes first, decoded once (a UTF-8 character split across chunks stays intact). An oversized body is
  // drained, not broken off: breaking the iterator destroys the socket and the reply would be lost.
  const parts: Buffer[] = [];
  let n = 0;
  for await (const c of req as AsyncIterable<Buffer>) { if (n < max) parts.push(c); n += c.length; }
  return Buffer.concat(parts).subarray(0, max).toString("utf8");
}

// Everything wrong with a configuration, in words. Used at start and before a reload: a file that fails here
// never replaces a working configuration.
export function validateEngineConfig(c: unknown): string[] {
  const x = c as Partial<EngineConfig> | null;
  if (!x || typeof x !== "object" || Array.isArray(x)) return ["the configuration must be a JSON object"];
  const errs: string[] = [];
  const num = (o: unknown, at: string, keys: string[]) => {
    if (!o || typeof o !== "object") return void errs.push(`${at} is required`);
    for (const k of keys) { const v = (o as Record<string, unknown>)[k]; if (typeof v !== "number" || !Number.isFinite(v) || v < 0) errs.push(`${at}.${k} must be a number >= 0`); }
  };
  num(x.drip, "drip", ["defaultGapMs", "maxTotalMs", "maxRecords", "minBurst", "maxBurst", "pauseMinMs"]);
  if (x.drip && !(Array.isArray(x.drip.fastMs) && x.drip.fastMs.length === 2 && x.drip.fastMs.every((v) => typeof v === "number" && v >= 0))) errs.push("drip.fastMs must be two numbers");
  num(x.limits, "limits", ["maxHeldPerClient", "retryAfterSeconds"]);
  num(x.llm, "llm", ["maxCallsPerAttackerHour", "globalTokensPerHour", "maxTokens"]);
  num(x, "config", ["herringDepth", "timeScale"]);
  if (!x.identity || typeof x.identity.user !== "string" || typeof x.identity.host !== "string" || typeof x.identity.cwd !== "string" || typeof x.identity.uid !== "number") errs.push("identity needs user, uid, host and cwd");
  if (!Array.isArray(x.personas) || !x.personas.some((p) => p?.signed)) errs.push("personas: at least one signed persona is required");
  if (!x.template || !Array.isArray(x.template.tables) || !Array.isArray(x.template.domains)) return errs.concat("template with domains and tables is required");
  try { errs.push(...validateTemplate(x.template)); } catch (e) { errs.push(`template: ${(e as Error).message}`); }
  return errs.concat(validateCast(x.cast, x.template.domains));
}

// Piped input: text, or one character per byte when it is not.
const textOf = (b: Buffer): string => { const t = b.toString("utf8"); return !t.includes("\0") && Buffer.from(t, "utf8").equals(b) ? t : b.toString("latin1"); };
export function createEngine(initial: EngineConfig, deps: { now?: () => number; sandbox?: Sandbox; llm?: LlmClient; llmFor?: (nodeId: string) => LlmClient | undefined; onEvent?: (e: EngineEvent) => void } = {}): Engine {
  let cfg = initial;
  const errs = validateEngineConfig(cfg);
  if (errs.length) throw new Error("invalid engine configuration: " + errs.join("; "));
  if (cfg.secret.length < 16 || cfg.edgeToken.length < 16) throw new Error("secret and edgeToken must be at least 16 characters");
  let mode = cfg.mode;
  let pageOpts: PageOpts = { ...DEFAULT_PAGE, ...cfg.pagination };
  let degrade: DegradeOpts = { ...DEFAULT_DEGRADE, ...cfg.degrade };
  let h = new Hydrator(cfg.template, cfg.secret);
  const state = new StateStore();
  const learner = new TimeoutLearner(cfg.drip.defaultGapMs, cfg.drip.maxTotalMs);
  const gate = new LlmGate({ enabled: cfg.llm.enabled, maxCallsPerAttackerHour: cfg.llm.maxCallsPerAttackerHour, globalTokensPerHour: cfg.llm.globalTokensPerHour });
  const pivots = new PivotDetector();
  const mutator = new Mutator({ catalogue: cfg.personas, state, secret: cfg.secret, domains: cfg.template.domains, decoyIpPrefix: cfg.template.decoyIpPrefix });
  let cast = buildCast(cfg.secret, cfg.template.domains, cfg.cast);
  const resets = new ResetMail(cfg.secret);
  const held = new Map<string, number>();
  const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, Math.max(0, ms * cfg.timeScale)));
  const emit = (e: { event: string; client: string; fp: string; state: string; path: string; [k: string]: unknown }) =>
    deps.onEvent?.({ ts: new Date().toISOString(), atlas: ATLAS[e.event], ...e });
  const sessions = new SessionEngine({
    now: deps.now,
    state, mutator, pivots, hydrator: h, template: cfg.template, personas: cfg.personas, secret: cfg.secret, base: cfg.identity,
    maxTokens: cfg.llm.maxTokens, llmFor: deps.llmFor ?? (() => deps.llm), emit, sleep,
    cast, sandbox: deps.sandbox ?? new Sandbox(), mails: (sid) => resets.mails(sid.slice(sid.indexOf("|") + 1)), // session ids are "<node>|<client>"
  });

  // Swaps the content settings of a running engine. Attacker worlds, locked facts, budgets, spend, held
  // connections and the mode stay. Secrets and the listen address belong to the process and are kept.
  const reload = (next: unknown): string[] => {
    const bad = validateEngineConfig(next);
    if (bad.length) return bad;
    cfg = { ...(next as EngineConfig), secret: cfg.secret, edgeToken: cfg.edgeToken, listen: cfg.listen, mode: cfg.mode };
    pageOpts = { ...DEFAULT_PAGE, ...cfg.pagination };
    degrade = { ...DEFAULT_DEGRADE, ...cfg.degrade };
    h = new Hydrator(cfg.template, cfg.secret);
    cast = buildCast(cfg.secret, cfg.template.domains, cfg.cast);
    learner.configure(cfg.drip.defaultGapMs, cfg.drip.maxTotalMs);
    gate.configure({ enabled: cfg.llm.enabled, maxCallsPerAttackerHour: cfg.llm.maxCallsPerAttackerHour, globalTokensPerHour: cfg.llm.globalTokensPerHour });
    mutator.configure({ catalogue: cfg.personas, domains: cfg.template.domains, decoyIpPrefix: cfg.template.decoyIpPrefix });
    sessions.configure({ hydrator: h, template: cfg.template, personas: cfg.personas, base: cfg.identity, maxTokens: cfg.llm.maxTokens, cast });
    return [];
  };

  const json = (res: ServerResponse, code: number, v: unknown, headers: Record<string, string> = {}) => {
    res.writeHead(code, { "content-type": "application/json", ...headers });
    res.end(JSON.stringify(v));
  };

  const handle = async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? "/", "http://engine");
    const path = url.pathname;
    if (path === "/healthz") return json(res, 200, { ok: true, mode });
    if (!tokenOk(hdr(req, "x-antex-edge-token"), cfg.edgeToken)) return json(res, 403, { error: "forbidden" });
    const client = hdr(req, "x-antex-client") || "unknown";
    const fp = hdr(req, "x-antex-fp") || "unknown";
    const cstate = hdr(req, "x-antex-state") || "normal";
    const base = { client, fp, state: cstate, path };
    if (mode !== "deceive" || (cstate !== "confirmed" && cstate !== "suspect")) {
      if (mode === "observe") emit({ ...base, event: "observe" });
      return json(res, 404, { error: "not_found" });
    }
    // Decoy fleet: protocol front-ends (SSH, FTP, Redis, MCP) ask the engine for every answer.
    if (path === "/session" && req.method === "POST") {
      let q: Record<string, unknown>;
      try { q = JSON.parse(await body(req, 1_600_000)) as Record<string, unknown>; } catch { return json(res, 400, { error: "invalid JSON body" }); }
      const node = q.node as NodeSpec | undefined;
      if (!node || typeof node.id !== "string" || !node.llm || typeof node.llm !== "object") return json(res, 400, { error: "node is required" });
      const ctx = { client, fp, state: cstate };
      const s = (k: string) => String(q[k] ?? "");
      switch (q.op) {
        case "banner": return json(res, 200, sessions.banner(node, ctx));
        case "shell": return json(res, 200, await sessions.shell(node, ctx, { cmd: s("cmd"), user: s("user") || undefined, cwd: s("cwd") || undefined, session: s("session") || undefined, tty: q.tty === true, stdin: typeof q.stdin === "string" ? textOf(Buffer.from(q.stdin, "base64")) : undefined, login: loginOf(q.login), container: /^[a-z0-9][a-z0-9_.-]{0,62}$/i.test(s("container")) ? s("container") : undefined, box: boxOf(q.box) }));
        case "fs.list": return json(res, 200, await sessions.fsList(node, ctx, { path: s("path"), user: s("user") || undefined }));
        case "fs.read": return json(res, 200, await sessions.fsRead(node, ctx, { path: s("path"), user: s("user") || undefined }));
        case "fs.change": return json(res, 200, await sessions.fsChange(node, ctx, { action: s("action"), path: s("path"), to: s("to") || undefined, user: s("user") || undefined }));
        case "fs.write": return json(res, 200, await sessions.fsWrite(node, ctx, { path: s("path"), content: s("content"), b64: s("b64") || undefined, user: s("user") || undefined }));
        case "greet": return json(res, 200, sessions.greet(node, ctx, { user: s("user") }));
        case "complete": return json(res, 200, sessions.complete(node, ctx, { line: s("line"), user: s("user"), cwd: s("cwd") }));
        case "payload": return json(res, 200, sessions.payload(node, ctx, { name: s("name"), source: s("source"), data: Buffer.from(s("data"), "base64") }));
        case "kv": return json(res, 200, await sessions.kv(node, ctx, { args: Array.isArray(q.args) ? (q.args as unknown[]).map(String) : [], conn: q.conn && typeof q.conn === "object" ? q.conn : undefined }));
        case "sql": return json(res, 200, await sessions.sql(node, ctx, { query: s("query"), dialect: s("dialect"), user: s("user"), database: s("database") }));
        case "runbook": return json(res, 200, await sessions.runbook(node, ctx, { name: s("name") }));
        case "spend": return json(res, 200, sessions.spend(node.id));
        default: return json(res, 400, { error: "unknown op" });
      }
    }
    const persona = mutator.personaFor(client, [path, hdr(req, "user-agent"), hdr(req, "accept"), ...Object.keys(req.headers)]);
    res.setHeader("server", persona.httpServer);
    const motive = mutator.observe(client, path + url.search);
    if (motive !== "generic") {
      const p = mutator.plant(client, motive, cfg.identity);
      if (p.paths.length) emit({ ...base, event: "honeytoken_issued", motive, files: p.paths, tokens: p.tokens });
    }

    // Breadcrumb configs: allowed for suspect and confirmed (low cost, reversible).
    const conf = /^\/config\/([a-z0-9_-]{1,40})\.(env|yaml|log)$/.exec(path);
    if (conf) {
      const kind: HerringKind = conf[2] === "env" ? "env" : conf[2] === "yaml" ? "yaml" : "stacktrace";
      const tok = honeytoken(cfg.secret, client, conf[2] === "env" ? "db_url" : "aws_key", cfg.template.domains[0]);
      emit({ ...base, event: "herring", tokens: [tok] });
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
      return res.end(herring(kind, rngFor(cfg.secret, client, path), { domains: cfg.template.domains, decoyIpPrefix: cfg.template.decoyIpPrefix, honeytoken: tok, depth: cfg.herringDepth }));
    }
    if (cstate !== "confirmed") return json(res, 404, { error: "not_found" });

    if (RESET_PATHS.test(path) && (req.method === "GET" || req.method === "POST")) {
      const wantsJson = /json/.test(hdr(req, "content-type")) || /application\/json/.test(hdr(req, "accept"));
      const r = resets.handle(client, { method: req.method, path, query: Object.fromEntries(url.searchParams), body: req.method === "POST" ? await body(req) : "", json: wantsJson }, cast, cfg.template.domains[0]);
      for (const e of r.events) emit({ ...base, ...e });
      if (r.html === undefined) return json(res, r.status, r.json);
      res.writeHead(r.status, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      return res.end(r.html);
    }

    const q = Object.fromEntries(url.searchParams);
    const pv = pivots.observe(client, { path, query: q });
    if (pv.pivot) emit({ ...base, event: "pivot", reason: pv.reason });

    const list = /^\/api\/v1\/([a-z_][a-z0-9_]*)(?:\/(\d+))?$/.exec(path);
    if (list && req.method === "GET") {
      const table = list[1];
      if (!cfg.template.tables.some((t) => t.name === table)) return json(res, 404, { error: "not_found" });
      if (list[2]) return json(res, 200, h.record(table, Number(list[2]) - 1));
      const c = q.cursor ? decodeCursor(cfg.secret, q.cursor) : null;
      if (q.cursor && (!c || c.t !== table)) return json(res, 400, { error: "invalid cursor" });
      const page = buildPage(h, cfg.secret, table, c, pageOpts);
      const cap = Math.min(degrade.capMs, Math.floor(learner.targetTotalMs(fp) * 0.9));
      await sleep(degradationMs(page.page, rngFor(cfg.secret, client, table, page.page), { ...degrade, capMs: cap }));
      emit({ ...base, event: "tarpit_page", table, page: page.page, page_size: page.page_size, total_count: page.total_count });
      return json(res, 200, page, { link: `</api/v1/${table}?cursor=${page.next_cursor}>; rel="next"`, "x-total-count": String(page.total_count) });
    }

    const exp = /^\/export\/([a-z_][a-z0-9_]*)\.([a-z]+)$/.exec(path);
    if (exp && req.method === "GET") {
      const [, table, fmt] = exp;
      if (!cfg.template.tables.some((t) => t.name === table) || !DRIP_FORMATS.includes(fmt as DripFormat)) return json(res, 404, { error: "not_found" });
      const n = held.get(client) ?? 0;
      if (n >= cfg.limits.maxHeldPerClient) return json(res, 429, { error: "too many concurrent exports" }, { "retry-after": String(cfg.limits.retryAfterSeconds) });
      const rc = q.resume ? decodeCursor(cfg.secret, q.resume) : null;
      held.set(client, n + 1);
      let closedAt: number | undefined;
      res.on("close", () => { if (!res.writableFinished) closedAt = Date.now(); });
      res.writeHead(200, { "content-type": CONTENT_TYPE[fmt as DripFormat], "cache-control": "no-store", "x-accel-buffering": "no" });
      const gap = learner.targetGapMs(fp);
      const r = rngFor(cfg.secret, client, "drip", table, rc?.o ?? 0);
      try {
        const result = await drip(
          { write: (s) => { if (s) res.write(s); }, end: (s) => res.end(s ?? ""), closedAt: () => closedAt },
          h, table,
          {
            format: fmt as DripFormat, start: rc && rc.t === table ? rc.o : 0, maxRecords: cfg.drip.maxRecords,
            maxTotalMs: Math.min(cfg.drip.maxTotalMs, learner.targetTotalMs(fp)) * cfg.timeScale,
            delays: burstDelays(r, { maxGapMs: gap, minBurst: cfg.drip.minBurst, maxBurst: cfg.drip.maxBurst, fastMs: cfg.drip.fastMs, pauseMinMs: Math.min(cfg.drip.pauseMinMs, gap - 1) }),
            sleep, now: Date.now, cursorKey: cfg.secret,
          },
        );
        if (result.aborted) learner.observeAbort(fp, result.idleAtAbortMs / cfg.timeScale, result.durationMs / cfg.timeScale);
        emit({ ...base, event: "drip_export", table, format: fmt, sent: result.sent, aborted: result.aborted, duration_ms: Math.round(result.durationMs / cfg.timeScale) });
      } finally {
        const left = (held.get(client) ?? 1) - 1;
        if (left > 0) held.set(client, left); else held.delete(client); // no entry per finished client
      }
      return;
    }

    if (path === "/graphql" && req.method === "POST") {
      let query = "";
      try { query = String((JSON.parse(await body(req)) as { query?: unknown }).query ?? ""); } catch { return json(res, 400, { errors: [{ message: "invalid JSON body" }] }); }
      emit({ ...base, event: "graphql", introspection: query.includes("__schema") });
      return json(res, 200, execute(h, cfg.secret, query, pageOpts.maxChars));
    }

    if (path === "/shell" && req.method === "POST") {
      const raw = await body(req, 4_096);
      let cmd = raw;
      try { const j = JSON.parse(raw) as { cmd?: unknown }; if (typeof j.cmd === "string") cmd = j.cmd; } catch { /* plain text body */ }
      sessions.refresh(client, cfg.identity);
      mutator.seedWorld(client, cfg.identity, persona);
      const m = mutator.observe(client, cmd);
      if (m !== "generic") {
        const p = mutator.plant(client, m, cfg.identity, (deps.now ?? Date.now)());
        if (p.paths.length) emit({ ...base, event: "honeytoken_issued", motive: m, files: p.paths, tokens: p.tokens });
      }
      // The web shell runs as the web server: single requests, no terminal, nothing kept between them but the files.
      const os = osOf(persona.sshBanner, cfg.identity.kernel), me = { ...cfg.identity, kernel: os.kernel }, vars: Record<string, string> = {};
      const world = (cwd: string, _tty: boolean, vars: Record<string, string>) => worldOf(state, client, { ...me, cwd }, cfg.secret, (deps.now ?? Date.now)(), { os, cast, domain: cfg.template.domains[0], prefix: cfg.template.decoyIpPrefix, vars });
      const r = await runLine(cmd, {
        vars, world, sleep: (ms) => sleep(ms),
        run: async (one, cwd, _tty, v) => {
          const t0 = Date.now();
          const e = await emulate(
            { llm: deps.llm, state, gate, pivots, secret: cfg.secret, domains: cfg.template.domains, decoyIpPrefix: cfg.template.decoyIpPrefix, who: { ...me, cwd }, persona: persona.title, maxTokens: cfg.llm.maxTokens, local: (c) => runLocal(c, world(cwd, false, v)), late: (c) => runLate(c, world(cwd, false, v)) },
            client, one, cstate,
          );
          await sleep(Math.max(0, e.delayMs - (Date.now() - t0) / cfg.timeScale));
          for (const ev of e.events) emit({ ...base, event: ev, command: one.slice(0, 200) });
          emit({ ...base, event: "shell", command: one.slice(0, 200), source: e.source, route: e.route.reason, pivot: e.pivot ?? null, exit_code: e.out.exit_code });
          return e.out;
        },
      }, me.cwd, false);
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8", "x-exit-code": String(r.exit_code) });
      return res.end(r.stdout + r.stderr);
    }

    return json(res, 404, { error: "not_found" });
  };

  const server = createServer((req, res) => {
    handle(req, res).catch(() => { if (!res.headersSent) json(res, 500, { error: "internal" }); else res.destroy(); });
  });
  return { server, state, mutator, learner, gate, sessions, setMode: (m) => { mode = m; }, mode: () => mode, reload };
}
