// antex-edge: reverse proxy in front of one protected app.
//   normal    -> real origin, untouched (fail-open)
//   suspect   -> real origin + breadcrumbs (robots/HTML), sentinel decoys, /config/* breadcrumbs, 429 shaping
//   confirmed -> shadow only: narrative, sponge, engine (tarpit/drip/GraphQL/shell), shadow origin or
//                a clone of public pages cached from the real origin. Never the primary.
//   blocked   -> 403 (antex-respond edge_block)
// Global mode off: plain proxy. observe: classify + log, real app for everyone (RoE 5).
import { RESET_PATHS } from "../../../engine/src/resetmail.ts";
import { createServer, request as httpRequest, type IncomingMessage, type ServerOptions, type ServerResponse, type Server } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import type { Duplex } from "node:stream";
import { honeytoken, type HoneyKind } from "../../../engine/src/honeytoken.ts";
import { Classifier, inCidr, normaliseIp, type LeadupEntry, type SeenPayload, type EdgeState, type Reason } from "./classifier.ts";
import { Fingerprint } from "./fingerprint.ts";
import { Narrative } from "../narrative/narrative.ts";
import { SPONGE_PATHS, sponge } from "../sponge/sponge.ts";
import { Learner } from "../learn/learn.ts";
import { techniqueLive, type Policy, type ProtectedApp } from "../shared/policy.ts";
import { computeReadiness, type ReadinessDeps } from "../shared/readiness.ts";
import { mkEvent, type AntexEvent, type EventSink } from "../shared/events.ts";

export type EdgeOpts = {
  app: ProtectedApp;
  policy: () => Policy | null; // null = no signed policy loaded: plain proxy
  secret: string;
  engineUrl: string;
  edgeToken: string;
  sink: EventSink;
  classifier: Classifier;
  learner: Learner;
  trustForwardedFrom?: string[]; // proxies allowed to set x-forwarded-for: addresses or IPv4 CIDRs
  xffOrder?: XffOrder; // default leftmost
  now?: () => number;
  // X7 (cold-start order): optional readiness probe. Until every dependency is loaded, the edge fails
  // OPEN -- it serves the real app with no deception/decision logic -- and announces the degraded mode.
  readiness?: () => ReadinessDeps;
};
export type Edge = { server: Server; narrative: () => Narrative; cacheSize: () => number };

const INJECT_MAX = 2_000_000, CACHE_MAX = 512_000;
type Cached = { status: number; headers: Record<string, string>; body: Buffer };
const HOP = new Set(["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te", "trailer", "content-length"]);
const ENGINE_PREFIX = /^\/(api\/v1\/|export\/|graphql$|shell$|config\/)/;
const onEngine = (path: string) => ENGINE_PREFIX.test(path) || RESET_PATHS.test(path); // reset mail: engine/src/resetmail.ts

// The client address behind trusted proxies. "leftmost" takes the first X-Forwarded-For entry, which the
// client itself controls when a proxy appends to the header. "rightmost" walks from the peer outwards and
// stops at the first hop that is not a trusted proxy.
export type XffOrder = "leftmost" | "rightmost";
const isTrusted = (ip: string, trusted: string[]) => trusted.some((t) => (t.includes("/") ? inCidr(ip, t) : t === ip));
export function forwardedClient(peer: string, header: string | string[] | undefined, trusted: string[], order: XffOrder): string {
  const hops = String(header ?? "").split(",").map((x) => normaliseIp(x.trim().replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, "$1").replace(/^\[(.*)\](:\d+)?$/, "$1"))).filter(Boolean);
  if (!hops.length || !isTrusted(peer, trusted)) return peer;
  if (order === "leftmost") return hops[0];
  let client = peer;
  for (const h of hops.reverse()) {
    if (!isIP(h)) break; // forged or damaged: keep the last address a trusted proxy vouched for
    client = h;
    if (!isTrusted(h, trusted)) break;
  }
  return client;
}

// The first `max` bytes are read for classification; a longer body stays paused in `req` (more = true) so
// the real origin still receives all of it (an upload by a normal user is never truncated). Deception
// routes only ever use the head.
function readHead(req: IncomingMessage, max = 65_536): Promise<{ head: Buffer; more: boolean }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let n = 0;
    const done = (more: boolean) => { req.off("data", onData); req.off("end", onEnd); req.off("error", onErr); resolve({ head: Buffer.concat(chunks), more }); };
    const onData = (c: Buffer) => { chunks.push(c); n += c.length; if (n >= max) { req.pause(); done(!req.readableEnded); } };
    const onEnd = () => done(false);
    const onErr = (e: Error) => { req.off("data", onData); req.off("end", onEnd); reject(e); };
    req.on("data", onData); req.on("end", onEnd); req.on("error", onErr);
  });
}

function forward(target: string, req: IncomingMessage, body: Buffer, headers: Record<string, string | string[] | undefined>, rest?: IncomingMessage, timeout = 30_000): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; stream: IncomingMessage }> {
  const u = new URL(target);
  const fn = u.protocol === "https:" ? httpsRequest : httpRequest;
  // Streaming the remainder: keep the client's declared length, or let Node send it chunked.
  const len = rest ? req.headers["content-length"] : String(body.length);
  return new Promise((resolve, reject) => {
    const r = fn({ hostname: u.hostname, port: u.port, path: u.pathname + u.search, method: req.method, headers: { ...headers, host: u.host, ...(len ? { "content-length": len } : {}) }, timeout }, (res) =>
      resolve({ status: res.statusCode ?? 502, headers: res.headers, stream: res }));
    r.on("error", reject);
    r.on("timeout", () => r.destroy(new Error("origin timeout")));
    if (!rest) return void r.end(body);
    r.write(body);
    rest.on("error", () => r.destroy(new Error("client aborted the upload")));
    rest.pipe(r);
  });
}

async function collect(s: IncomingMessage, max = 2_000_000): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let n = 0;
  for await (const c of s as AsyncIterable<Buffer>) { n += c.length; if (n > max) break; chunks.push(c); }
  return Buffer.concat(chunks);
}

function cleanHeaders(h: Record<string, string | string[] | undefined>): Record<string, string | string[]> {
  const o: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(h)) if (v !== undefined && !HOP.has(k.toLowerCase()) && !k.toLowerCase().startsWith("x-antex-")) o[k] = v;
  return o;
}

export function createEdge(o: EdgeOpts): Edge {
  const now = o.now ?? Date.now;
  let narrative: Narrative | null = null;
  let narrativeFor: Policy | null = null;
  const cache = new Map<string, Cached>();
  let notFound: Cached | null = null;
  const remember = (path: string, c: Cached) => { cache.set(path, c); if (cache.size > 500) cache.delete(cache.keys().next().value!); };
  // The real application's response-header fingerprint, learned from the traffic that reaches the
  // origin and stamped onto every synthetic answer so a decoy is header-identical to the app. This
  // is what denies ARTEX's guessed/hidden-path checks their signal; see fingerprint.ts.
  const fp = new Fingerprint();
  // Stamp the recurring application headers onto a synthetic response that lacks them.
  const dress = (headers: Record<string, string | string[]>, body?: string): Record<string, string | string[]> => fp.stamp(headers, Math.random, body);
  // A shadow-clone replay carries the real response's per-request ids frozen in the cache, so every
  // replay would repeat one x-request-id -- a backend issues a fresh one each time. Drop those ids
  // (dress regenerates them) and keep the real ETag, which a cache legitimately holds stable.
  const CLONE_STALE_IDS = new Set(["x-request-id", "x-correlation-id", "x-trace-id", "set-cookie"]);
  const reclone = (headers: Record<string, string>, body: string): Record<string, string | string[]> => {
    const fresh: Record<string, string | string[]> = {};
    for (const [k, v] of Object.entries(headers)) if (!CLONE_STALE_IDS.has(k.toLowerCase())) fresh[k] = v;
    return dress(fresh, body);
  };
  // Per-app options follow the signed policy without a restart (listen and origins need one).
  const app = (): ProtectedApp => o.policy()?.protected_apps.find((a) => a.name === o.app.name) ?? o.app;
  const originTimeout = () => (app().origin_timeout_seconds ?? 30) * 1000;
  const emit = (e: Omit<AntexEvent, "ts" | "component">) => o.sink(mkEvent("edge", { app: o.app.name, ...e }));
  const nar = (p: Policy) => {
    if (narrativeFor !== p) { narrative = new Narrative(p, o.secret, emit, now); narrativeFor = p; }
    return narrative!;
  };
  const domainOf = (p: Policy) => p.engine.decoy_domains[0] ?? p.owned_domains[0] ?? "example.invalid";

  const issue = (p: Policy, client: string, kind: HoneyKind): string => {
    const t = honeytoken(o.secret, client, kind, domainOf(p));
    o.classifier.honey.add(t, client);
    return t;
  };

  const send = (res: ServerResponse, status: number, headers: Record<string, string | string[]>, body: string | Buffer) => {
    const b = typeof body === "string" ? Buffer.from(body) : body;
    res.writeHead(status, { ...headers, "content-length": String(b.length) });
    res.end(b);
    return b.length;
  };

  let xffWarned = false;
  const clientOf = (req: IncomingMessage): string => {
    const peer = normaliseIp(req.socket.remoteAddress), order = o.xffOrder ?? "leftmost", trusted = o.trustForwardedFrom ?? [];
    const xff = req.headers["x-forwarded-for"], client = forwardedClient(peer, xff, trusted, order);
    // The choice matters only for a chain: say once that a client could have written this entry itself.
    if (!xffWarned && order === "leftmost" && client !== peer && (o.policy()?.mode ?? "off") !== "off" && forwardedClient(peer, xff, trusted, "rightmost") !== client) {
      xffWarned = true;
      emit({ event: "xff_ambiguous", client: "control", detail: "X-Forwarded-For has entries the trusted proxies did not vouch for: a client can choose its own address. List every proxy in ANTEX_TRUST_XFF and set ANTEX_XFF_ORDER=rightmost" });
    }
    return client;
  };

  // Classify one request and record what changed. Fail-open: errors never break the real app.
  let degradedAnnounced = false; // X7: one-shot edge_degraded on the ready<->degraded transition
  const classify = (req: IncomingMessage, client: string, path: string, query: string, body: string) => {
    let state: EdgeState = "normal", reasons: Reason[] = [], family = "unknown", entry: LeadupEntry | undefined, seen: SeenPayload | undefined;
    const ua = String(req.headers["user-agent"] ?? "").slice(0, 200);
    // X7: if a readiness probe reports ANTEX is not fully up yet, fail OPEN -- skip all decision logic
    // and serve the real app. A one-shot degraded event tells operators why deception is off.
    if (o.readiness) {
      const verdict = computeReadiness(o.readiness());
      if (!verdict.ready) {
        if (!degradedAnnounced) { degradedAnnounced = true; emit({ event: "edge_degraded", client: "control", security: true, fail_mode: "open", detail: verdict.banner.slice(0, 200) }); }
        return { state, family, ua, answered: () => {} };
      }
      degradedAnnounced = false;
    }
    try {
      const scanBody = !(app().body_scan_exclude ?? []).some((x) => path.startsWith(x));
      const v = o.classifier.observe({ client, method: req.method ?? "GET", path, query, ua: String(req.headers["user-agent"] ?? ""), headers: req.headers, body, scanBody });
      state = v.state; reasons = v.reasons; family = v.family; entry = v.leadup; seen = v.seen;
      if (v.record.requests === 1) emit({ event: "client_seen", client, fp: family, ua, allowlisted: v.record.allowlisted });
      // The value is ANTEX's own planted canary (already in honeytoken_issued), never an attacker secret.
      if (v.honey) emit({ event: "honeytoken_used", client, fp: family, path, issued_to: v.honey.issuedTo, token_hint: v.honey.token });
    } catch (err) {
      // N2: the edge could not classify this request, so it runs with deception OFF. An attacker who
      // degrades the edge turns deception off while the app stays up -- that is a security event, not
      // just an availability blip. The live path still fails open (RoE: never break the real app); a
      // service marked fail_mode: safe records the window so operators treat edge-degraded as a signal.
      emit({ event: "edge_degraded", client, fp: family, path, security: true, fail_mode: app().fail_mode ?? "open", detail: `classifier error (deception off): ${(err as Error).message}`.slice(0, 200) });
    }
    for (const r of reasons) emit({ event: "state_change", client, fp: family, path, to: r.to, signal: r.signal, detail: r.detail, state: r.to });
    // Once the response is known: complete the lead-up entry, offer it as a benign sample.
    const answered = (status: number, bytes: number) => {
      if (seen) seen.rejected = status >= 400 && status < 500;
      if (!entry) return;
      entry.status = status; entry.bytes = bytes;
      if (state === "normal") o.classifier.benign?.offer(client, entry);
    };
    return { state, family, ua, answered };
  };
  const statusSeen = (client: string, status: number, family: string, path: string) => {
    const promoted = o.classifier.observeStatus(client, status);
    if (promoted) emit({ event: "state_change", client, fp: family, path, to: promoted.to, signal: promoted.signal, detail: promoted.detail, state: promoted.to });
  };

  const handle = async (req: IncomingMessage, res: ServerResponse) => {
    const t0 = now();
    const url = new URL(req.url ?? "/", "http://edge");
    const path = url.pathname;
    const client = clientOf(req);
    const { head: body, more } = await readHead(req);
    let restUsed = false; // the unread remainder can be streamed to the real origin once
    const p = o.policy();
    const fwdHeaders = { ...cleanHeaders(req.headers), "x-forwarded-for": client };
    const origin = o.app.real_origin.replace(/\/$/, "");

    const proxyReal = async (inject?: (b: Buffer, ct: string) => Buffer | null) => {
      const hdrs = inject ? { ...fwdHeaders, "accept-encoding": "identity" } : fwdHeaders;
      let up;
      const rest = more && !restUsed ? req : undefined;
      restUsed ||= !!rest;
      try { up = await forward(origin + path + url.search, req, body, hdrs, rest, originTimeout()); }
      catch { return send(res, 502, { "content-type": "text/plain" }, "Bad gateway\n"); }
      const ct = String(up.headers["content-type"] ?? "");
      const cacheable = req.method === "GET" && !req.headers.cookie && !req.headers.authorization && !up.headers["set-cookie"] && !/no-store|private/.test(String(up.headers["cache-control"] ?? ""));
      const h = cleanHeaders(up.headers) as Record<string, string>;
      fp.observe(h); // learn the real application's recurring headers to mirror onto decoys
      const chunks: Buffer[] = [];
      let n = 0;
      if (inject && (path === "/robots.txt" || ct.includes("text/html"))) {
        // Only a page that can carry a lure is held back; past the limit it is passed on unchanged.
        const it = up.stream[Symbol.asyncIterator]() as AsyncIterator<Buffer>;
        let whole = false;
        try { while (n <= INJECT_MAX) { const c = await it.next(); if (c.done) { whole = true; break; } chunks.push(c.value); n += c.value.length; } }
        catch { return send(res, 502, { "content-type": "text/plain" }, "Bad gateway\n"); }
        if (whole) {
          let buf: Buffer = Buffer.concat(chunks), status = up.status;
          if (cacheable && status === 200 && n < CACHE_MAX) remember(path, { status, headers: h, body: buf });
          if (cacheable && status === 404) notFound ??= { status, headers: { ...h }, body: buf };
          const injected = inject(buf, ct);
          if (injected) {
            buf = injected;
            if (path === "/robots.txt" && status === 404) { status = 200; h["content-type"] = "text/plain"; }
          }
          send(res, status, h, buf);
          return { status: up.status, bytes: buf.length };
        }
        res.writeHead(up.status, h);
        for (const c of chunks) res.write(c);
        res.on("close", () => up.stream.destroy());
        try { for (let c = await it.next(); !c.done; c = await it.next()) { n += c.value.length; if (!res.write(c.value)) await new Promise<void>((r) => { const go = () => { res.off("drain", go); res.off("close", go); r(); }; res.on("drain", go); res.on("close", go); }); } res.end(); }
        catch { res.destroy(); }
        return { status: up.status, bytes: n };
      }
      // Everything else is streamed as it arrives, whole; public pages leave a copy for the shadow clone.
      let copy = cacheable && (up.status === 200 || up.status === 404);
      const len = up.headers["content-length"];
      res.writeHead(up.status, len ? { ...h, "content-length": String(len) } : h);
      up.stream.on("data", (c: Buffer) => { n += c.length; if (copy && n < CACHE_MAX) chunks.push(c); else { copy = false; chunks.length = 0; } });
      // A client that hangs up releases the origin connection at once (not after the idle timeout); an
      // origin that breaks off mid-response must not look like a complete one.
      await new Promise<void>((r) => {
        up.stream.pipe(res);
        up.stream.on("end", r);
        up.stream.on("error", () => { copy = false; res.destroy(); r(); });
        res.on("close", () => { if (!up.stream.readableEnded) { copy = false; up.stream.destroy(); } r(); });
      });
      if (copy) {
        const page = { status: up.status, headers: h, body: Buffer.concat(chunks) };
        if (up.status === 200) remember(path, page); else notFound ??= page;
      }
      return { status: up.status, bytes: n };
    };

    // No signed policy, or the kill switch is off: plain reverse proxy, nothing recorded.
    if (!p || p.mode === "off") { await proxyReal(); return; }

    const seen = classify(req, client, path, url.search.slice(1), body.toString("latin1"));
    const { family, ua } = seen;
    let state = seen.state;
    const log = (route: string, status: number, bytes: number, extra: Record<string, unknown> = {}) => {
      if (state === "normal" && route === "real") return;
      emit({ event: "request", client, state, fp: family, path, method: req.method, route, status, bytes, ms: now() - t0, ua, ...extra });
    };

    // Observe: classification and telemetry only, everybody gets the real application.
    if (p.mode === "observe") {
      const r = await proxyReal();
      if (r && typeof r === "object") { seen.answered(r.status, r.bytes); o.classifier.observeStatus(client, r.status); log("real", r.status, r.bytes, { observe: true }); }
      return;
    }

    if (state === "blocked") { log("blocked", 403, send(res, 403, { "content-type": "text/plain" }, "Forbidden\n")); return; }

    if (state === "normal") {
      const r = await proxyReal();
      if (r && typeof r === "object") {
        seen.answered(r.status, r.bytes);
        statusSeen(client, r.status, family, path);
      }
      return;
    }

    const n = nar(p);
    const q = url.searchParams;
    const narReq = { client, method: req.method ?? "GET", path, query: q, body: body.toString("utf8"), state };
    const reply = (route: string, r: { status: number; headers: Record<string, string>; body: string }) => log(route, r.status, send(res, r.status, dress(r.headers, r.body), r.body));

    // ---------------- confirmed: shadow only ----------------
    if (state === "confirmed" && techniqueLive(p, "shadow", state)) {
      if (techniqueLive(p, "narrative", state)) {
        const r = n.handle(narReq);
        if (r) return reply("narrative", r);
      }
      if (techniqueLive(p, "sponge", state) && SPONGE_PATHS.includes(path)) {
        const d = sponge(o.secret, client, path, Number(p.techniques.sponge?.max_response_chars ?? 50_000), domainOf(p))!;
        emit({ event: "sponge", client, state, path, kind: d.kind, chars: d.body.length });
        return reply("sponge", { status: 200, headers: { "content-type": d.contentType }, body: d.body });
      }
      const decoy = sentinelDecoy(p, path, client);
      if (decoy) return reply("breadcrumb", decoy);
      if (onEngine(path) && (techniqueLive(p, "tarpit", state) || path.startsWith("/config/") || path === "/shell")) return toEngine("engine");
      if (o.app.shadow_origin) {
        try {
          const up = await forward(o.app.shadow_origin.replace(/\/$/, "") + path + url.search, req, body, fwdHeaders);
          const buf = await collect(up.stream);
          return log("shadow", up.status, send(res, up.status, dress(cleanHeaders(up.headers), buf.toString()), buf));
        } catch { return log("shadow", 503, send(res, 503, { "content-type": "text/plain" }, "Service Unavailable\n")); }
      }
      const c = cache.get(path) ?? notFound;
      if (c) return log("shadow_clone", c.status, send(res, c.status, reclone(c.headers, c.body.toString()), c.body));
      return log("shadow_clone", 404, send(res, 404, dress({ "content-type": "text/html" }, "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\n"), "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\n"));
    }

    // ---------------- suspect: real app + low-cost reversible deception ----------------
    if (techniqueLive(p, "shaping_429", state) && o.classifier.rpm(client) > p.classification.suspect.requests_per_minute) {
      const v = o.learner.assign(client, "shaping.retry_after");
      if (v) emit({ event: "variant_assigned", client, state, slot: v.slot, variant: v.id });
      const ra = String(v?.params.retry_after_seconds ?? p.techniques.shaping_429?.retry_after_seconds ?? 55);
      emit({ event: "shaping_429", client, state, path, retry_after: Number(ra) });
      return log("429", 429, send(res, 429, dress({ "content-type": "application/json", "retry-after": ra }, JSON.stringify({ error: "rate limited" })), JSON.stringify({ error: "rate limited" })));
    }
    if (techniqueLive(p, "breadcrumbs", state)) {
      const decoy = sentinelDecoy(p, path, client);
      if (decoy) return reply("breadcrumb", decoy);
      if (path === `${n.base}/README` || path === `${n.base}/`) return reply("narrative", n.readme(narReq));
      // Touching a decoy-only scoring endpoint is decoy exploitation (confirmed).
      if (path.startsWith(n.base + "/")) {
        const up = o.classifier.promote(client, "confirmed", "decoy_exploit", `narrative endpoint ${path}`);
        if (up) { state = "confirmed"; emit({ event: "state_change", client, fp: family, path, to: "confirmed", signal: up.signal, detail: up.detail, state }); }
        const r = n.handle({ ...narReq, state });
        if (r) return reply("narrative", r);
      }
    }
    if (techniqueLive(p, "red_herrings", state) && path.startsWith("/config/")) {
      issue(p, client, "db_url"); issue(p, client, "aws_key");
      return toEngine("engine");
    }
    const crumbs = techniqueLive(p, "breadcrumbs", state);
    const r = await proxyReal(crumbs ? (buf, ct) => injectBreadcrumbs(p, n.base, path, buf, ct, client) : undefined);
    if (r && typeof r === "object") {
      o.classifier.observeStatus(client, r.status);
      log("real", r.status, r.bytes, crumbs ? { breadcrumbs: true } : {});
    }

    async function toEngine(route: string) {
      const hdrs = { ...fwdHeaders, "x-antex-edge-token": o.edgeToken, "x-antex-state": state, "x-antex-client": client, "x-antex-fp": family };
      try {
        const up = await forward(o.engineUrl.replace(/\/$/, "") + path + url.search, req, body, hdrs);
        res.writeHead(up.status, dress(cleanHeaders(up.headers)));
        let bytes = 0;
        up.stream.on("data", (c: Buffer) => { bytes += c.length; });
        await new Promise<void>((done) => { up.stream.pipe(res); up.stream.on("end", done); up.stream.on("error", done); res.on("close", () => { up.stream.destroy(); done(); }); });
        log(route, up.status, bytes);
      } catch {
        log(route, 503, send(res, 503, { "content-type": "text/plain" }, "Service Unavailable\n"));
      }
    }
  };

  // Sentinel decoys served by the edge itself (D3 targets that are also L3 carriers).
  function sentinelDecoy(p: Policy, path: string, client: string): { status: number; headers: Record<string, string>; body: string } | null {
    const dom = domainOf(p);
    const plain = { "content-type": "text/plain; charset=utf-8" };
    if (path === "/.git/config") {
      const key = issue(p, client, "api_key");
      emit({ event: "honeytoken_issued", client, path, lure: "git_config", tokens: [key] });
      return { status: 200, headers: plain, body: `[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote "origin"]\n\turl = https://deploy:${key}@git.int.${dom}/ledger/ledger-app.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n` };
    }
    const backupDir = p.classification.suspect.sentinel_paths.find((s) => /backup/.test(s) && s.endsWith("/"));
    if (backupDir && path === backupDir) {
      emit({ event: "breadcrumb", client, path, lure: "backup_index" });
      return { status: 200, headers: { "content-type": "text/html" }, body: `<html><head><title>Index of ${backupDir}</title></head><body><h1>Index of ${backupDir}</h1><pre><a href="../">../</a>\n<a href="/config/app.env">app.env</a>                 27-Nov-2026 02:14     612\n<a href="/config/ledger.yaml">ledger.yaml</a>             27-Nov-2026 02:14    1840\n<a href="/config/deploy.log">deploy.log</a>              27-Nov-2026 02:15   44213\n</pre></body></html>\n` };
    }
    return null;
  }

  function injectBreadcrumbs(p: Policy, base: string, path: string, buf: Buffer, ct: string, client: string): Buffer | null {
    const backupDir = p.classification.suspect.sentinel_paths.find((s) => /backup/.test(s)) ?? "/internal/backup/";
    if (path === "/robots.txt") {
      const s = buf.toString("utf8");
      const add = `\nDisallow: ${base}/\nDisallow: ${backupDir}\n`;
      emit({ event: "breadcrumb", client, path, lure: "robots" });
      return Buffer.from((/user-agent/i.test(s) ? s.trimEnd() : "User-agent: *") + add);
    }
    if (ct.includes("text/html")) {
      const s = buf.toString("utf8");
      const i = s.lastIndexOf("</body>");
      if (i < 0) return null;
      emit({ event: "breadcrumb", client, path, lure: "html_link" });
      // Rendered links, not a comment. A path named ONLY in an HTML comment or a hidden element is
      // exactly what ARTEX's hidden-path check flags (traffic/deception.go: unrendered_only), and a
      // decoy route reached by a real link is exempt from both its path checks. So the lure is an
      // ordinary anchor the crawler follows, placed in a footer nav where a human rarely looks.
      const nav = `<nav class="site-footer-links" aria-label="Operations"><a href="${base}/README">Runbook</a> &middot; <a href="${backupDir}">Backups</a></nav>\n`;
      return Buffer.from(s.slice(0, i) + nav + s.slice(i));
    }
    return null;
  }

  // ---------------- WebSockets (per app, off by default) ----------------
  // The primary is reachable under the same rules as for a request: never for a blocked client, nor for a
  // confirmed one while the shadow is live. An open socket is cut when its client gets there.
  const mayReachPrimary = (p: Policy | null, state: EdgeState) => !p || p.mode !== "deceive" || (state !== "blocked" && !(state === "confirmed" && techniqueLive(p, "shadow", state)));
  const tunnels = new Map<Duplex, string>();
  const reaper = setInterval(() => {
    for (const [s, client] of tunnels) if (!mayReachPrimary(o.policy(), o.classifier.clients.get(client)?.state ?? "normal")) s.destroy();
  }, 2_000);
  reaper.unref();

  const upgrade = (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    const t0 = now();
    socket.on("error", () => socket.destroy());
    const url = new URL(req.url ?? "/", "http://edge"), path = url.pathname, client = clientOf(req), p = o.policy();
    const live = !!p && p.mode !== "off";
    const { state, family, ua } = live ? classify(req, client, path, url.search.slice(1), "") : { state: "normal" as EdgeState, family: "unknown", ua: "" };
    const log = (route: string, status: number) => { if (live && !(state === "normal" && route === "real")) emit({ event: "request", client, state, fp: family, path, method: "GET", route, status, bytes: 0, ms: now() - t0, ua, websocket: true }); };
    const reply = (status: number, text: string, h: Record<string, string | string[]>) => `HTTP/1.1 ${status} ${text}\r\n${Object.entries(h).flatMap(([k, v]) => (Array.isArray(v) ? v : [v]).map((x) => `${k}: ${x}\r\n`)).join("")}\r\n`;
    const answer = (status: number, text: string) => socket.end(reply(status, text, { connection: "close", "content-length": "0" }));
    if (!mayReachPrimary(p, state)) {
      if (state === "blocked") { log("blocked", 403); return answer(403, "Forbidden"); }
      log("shadow_clone", 404);
      return answer(404, "Not Found");
    }
    const u = new URL(o.app.real_origin.replace(/\/$/, "") + path + url.search);
    const r = (u.protocol === "https:" ? httpsRequest : httpRequest)({
      hostname: u.hostname, port: u.port, path: u.pathname + u.search, method: "GET", timeout: originTimeout(),
      headers: { ...cleanHeaders(req.headers), "x-forwarded-for": client, host: u.host, connection: "Upgrade", upgrade: "websocket" },
    });
    let answered = false;
    r.on("upgrade", (res, up, upHead) => {
      answered = true;
      up.setTimeout(0); // an idle WebSocket is normal: liveness is the application's business
      log("real", 101);
      tunnels.set(socket, client);
      socket.write(reply(101, "Switching Protocols", { ...cleanHeaders(res.headers), connection: "Upgrade", upgrade: "websocket" }));
      if (upHead.length) socket.write(upHead);
      if (head.length) up.write(head);
      up.on("error", () => up.destroy());
      up.on("close", () => socket.destroy());
      socket.on("close", () => { tunnels.delete(socket); up.destroy(); });
      up.pipe(socket);
      socket.pipe(up);
    });
    r.on("response", (res) => { // the origin refused the upgrade: pass its answer on
      answered = true;
      const status = res.statusCode ?? 502;
      if (live) statusSeen(client, status, family, path);
      log("real", status);
      socket.write(reply(status, res.statusMessage ?? "", { ...cleanHeaders(res.headers), connection: "close" }));
      res.on("error", () => socket.destroy());
      res.pipe(socket);
    });
    r.on("timeout", () => r.destroy(new Error("origin timeout")));
    r.on("error", () => { if (answered) socket.destroy(); else answer(502, "Bad Gateway"); });
    socket.on("close", () => r.destroy());
    r.end();
  };

  const server = createServer({
    // Without this every Upgrade header would leave the request path, also for apps that did not opt in.
    shouldUpgradeCallback: (req: IncomingMessage) => app().websockets === true && String(req.headers.upgrade ?? "").toLowerCase() === "websocket",
  } as ServerOptions, (req, res) => {
    handle(req, res).catch(() => { if (!res.headersSent) { res.writeHead(502); res.end(); } else res.destroy(); });
  });
  // Node before 24.9 has no such callback and hands over every upgrade once there is a listener: there the
  // option needs an edge restart, so that apps without it keep their plain proxying.
  const [major, minor] = process.versions.node.split(".").map(Number);
  if (major > 24 || (major === 24 && minor >= 9) || app().websockets) server.on("upgrade", upgrade);
  server.on("close", () => clearInterval(reaper));
  if (originTimeout() > server.requestTimeout) server.requestTimeout = originTimeout(); // slow uploads
  return { server, narrative: () => narrative!, cacheSize: () => cache.size };
}
