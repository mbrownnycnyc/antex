// SIP over UDP and TCP. One strict reading of each message; the original bytes are forwarded. UDP is relayed
// like a NAT: one upstream socket per client address and port. A UDP source can be forged, so it counts as
// evidence only after it has used a nonce that the real server sent to it (docs/PROTOCOL-FRONTING.md, 2.7).
import { createSocket, type Socket as UdpSocket } from "node:dgram";
import { isIP } from "node:net";
import { normaliseIp } from "../classifier.ts";
import { appOrigin } from "../../shared/policy.ts";
import { mayReachPrimary, type Core } from "./edge.ts";
import type { Ctx, Inspector, Totals } from "./inspector.ts";
import { EMPTY, safe } from "./wire.ts";

const MAX = 65_535, HEADER_MAX = 16_384;
const COMPACT: Record<string, string> = { v: "via", f: "from", t: "to", i: "call-id", m: "contact", l: "content-length", c: "content-type", e: "content-encoding", s: "subject", k: "supported" };
const ONCE = ["from", "to", "call-id", "cseq", "content-length", "max-forwards"];
const SCANNERS = /friendly-scanner|sipvicious|sipcli|sip-?scan|pplsip|sundayddr|iwar|sipsak|vaxsipuseragent|\bgulp\b|siparmyknife|smap|warvox|masscan|nmap|zgrab/i;

export type SipMsg = { method: string; uri: string; status: number; h: Map<string, string[]>; length: number; size: number };
// Header end and body length decide the size. null: incomplete; string: why it is refused.
export function parseSip(b: Buffer, datagram: boolean): SipMsg | null | string {
  const end = b.indexOf("\r\n\r\n");
  if (end < 0) return b.length > HEADER_MAX ? "headers too long" : datagram ? "no end of headers" : null;
  if (end > HEADER_MAX) return "headers too long";
  const text = b.subarray(0, end).toString("latin1");
  if (text.includes("\0") || /(^|[^\r])\n|\r(?!\n)/.test(text)) return "control characters in headers";
  const lines = text.replace(/\r\n[ \t]+/g, " ").split("\r\n"), first = lines.shift() ?? "";
  const req = /^([A-Z]{1,20}) (\S{1,1024}) SIP\/2\.0$/.exec(first), res = /^SIP\/2\.0 (\d{3}) /.exec(first + " ");
  if (!req && !res) return "not a SIP start line";
  const h = new Map<string, string[]>();
  for (const l of lines) {
    const m = /^([A-Za-z0-9!%*_+`'~.-]+)[ \t]*:[ \t]*(.*)$/.exec(l);
    if (!m) return "invalid header line";
    const k = m[1].toLowerCase(), key = COMPACT[k] ?? k;
    h.set(key, [...(h.get(key) ?? []), m[2].trim()]);
  }
  for (const k of ONCE) if ((h.get(k)?.length ?? 0) > 1) return `${k} given twice`;
  for (const k of ["via", "from", "to", "call-id", "cseq"]) if (!h.has(k)) return `no ${k}`;
  const cs = /^(\d{1,10}) +([A-Z]{1,20})$/.exec(h.get("cseq")![0]);
  if (!cs || (req && cs[2] !== req[1])) return "cseq does not match the method";
  const cl = h.get("content-length")?.[0], body = b.length - end - 4;
  if (cl !== undefined && !/^\d{1,6}$/.test(cl)) return "invalid content-length";
  if (cl === undefined && !datagram) return "no content-length on a stream";
  const length = cl === undefined ? body : Number(cl);
  if (length > MAX) return "body too long";
  if (length > body) return datagram ? "content-length beyond the datagram" : null;
  return { method: req?.[1] ?? "", uri: req?.[2] ?? "", status: res ? Number(res[1]) : 0, h, length, size: end + 4 + length };
}
export const sipMethod = (m: SipMsg): string => m.method || (m.h.get("cseq")![0].split(" ").pop() ?? "");
const userOf = (v: string | undefined): string => /sips?:([^@;>\s]{1,128})@/i.exec(v ?? "")?.[1] ?? "";
const param = (v: string, k: string): string => new RegExp(`\\b${k}\\s*=\\s*"?([^",]+)"?`, "i").exec(v)?.[1] ?? "";

export type SipWatch = Omit<Ctx, "toServer" | "toClient"> & { proven: () => boolean };

// Reads both directions of one client's signalling. false: this message must not be passed on.
export class SipAnalyzer {
  registeredUntil = 0;
  verified = false;
  private readonly w: SipWatch;
  private readonly nonces: string[] = [];
  private readonly open = new Map<string, { user: string; auth: boolean; callee: string }>();
  private readonly now: () => number;
  constructor(w: SipWatch, now: () => number = Date.now) { this.w = w; this.now = now; }
  private get counts(): boolean { return this.verified || this.w.proven(); }

  request(m: SipMsg): boolean {
    const ua = m.h.get("user-agent")?.[0] ?? "", creds = [...(m.h.get("authorization") ?? []), ...(m.h.get("proxy-authorization") ?? [])];
    if (creds.some((c) => this.nonces.includes(param(c, "nonce")))) this.verified = true;
    if (this.counts) { this.w.identify(ua, ua ? `sip:${ua.replace(/[\d.]+/g, "#").slice(0, 60)}` : ""); for (const c of creds) this.w.honey(param(c, "username")); }
    if (SCANNERS.test(ua) || SCANNERS.test(m.h.get("from")![0])) {
      if (this.counts) this.w.strong("D2_tool_user_agent", safe(ua, 60));
      this.w.anomaly("sip_scanner", safe(ua || m.h.get("from")![0], 80));
      if (this.w.enforce) return false;
    }
    if (this.open.size > 200) this.open.clear();
    this.open.set(this.key(m), { user: userOf(m.h.get("to")?.[0]), auth: creds.length > 0, callee: m.method === "INVITE" ? userOf(m.uri) : "" });
    return true;
  }
  private key(m: SipMsg): string { return `${m.h.get("call-id")![0]}|${m.h.get("cseq")![0]}`; }

  response(m: SipMsg): void {
    for (const c of [...(m.h.get("www-authenticate") ?? []), ...(m.h.get("proxy-authenticate") ?? [])]) { const n = param(c, "nonce"); if (n) { this.nonces.push(n); if (this.nonces.length > 8) this.nonces.shift(); } }
    if (m.status < 200) return;
    const q = this.open.get(this.key(m));
    if (!q) return;
    this.open.delete(this.key(m));
    const method = sipMethod(m);
    if (method === "REGISTER" && m.status < 300) {
      const secs = Number(m.h.get("expires")?.[0] ?? param(m.h.get("contact")?.[0] ?? "", "expires") ?? 0) || 3_600;
      this.registeredUntil = this.now() + Math.min(secs, 7_200) * 1_000;
      if (q.auth) this.w.success();
      return;
    }
    if (!this.counts) return;
    const stale = (m.h.get("www-authenticate") ?? []).some((c) => /stale\s*=\s*"?true/i.test(c));
    // The first 401 is the normal challenge. With credentials it is a refusal, and 403/404 always is.
    if (method === "REGISTER" && ((m.status === 401 && q.auth && !stale) || m.status === 403 || m.status === 404)) this.w.failure(q.user, "SIP registration");
    if (method === "INVITE" && q.callee && this.registeredUntil < this.now() && [403, 404, 484, 603].includes(m.status)) {
      const { distinct } = this.w.tally("sip_callee", q.callee);
      if (distinct >= 4) this.w.strong("D1_toll_fraud_probe", `${distinct} refused destinations without a registration`);
    }
  }
}

// SIP over TCP: messages are framed by Content-Length, so a stream has one reading too.
export class SipStream implements Inspector {
  private readonly ctx: Ctx;
  private readonly an: SipAnalyzer;
  private cl = EMPTY;
  private sv = EMPTY;
  private raw = false;
  constructor(ctx: Ctx, w: SipWatch) { this.ctx = ctx; this.an = new SipAnalyzer(w); }
  pending() { return { client: this.cl, server: EMPTY }; }
  fromClient(b: Buffer): void {
    if (this.raw) return this.ctx.toServer(b);
    this.cl = Buffer.concat([this.cl, b]);
    while (this.cl.length) {
      const ping = /^(\r\n)+/.exec(this.cl.subarray(0, 64).toString("latin1"));
      if (ping) { this.ctx.toServer(this.cl.subarray(0, ping[0].length)); this.cl = this.cl.subarray(ping[0].length); continue; }
      if (this.cl.length === 1 && this.cl[0] === 13) return;
      const m = parseSip(this.cl, false);
      if (m === null) return;
      if (typeof m === "string") {
        this.ctx.anomaly("bad_sip", m);
        this.ctx.weak("malformed_handshake", `SIP: ${m}`, 2);
        if (this.ctx.enforce) { this.cl = EMPTY; return this.ctx.close("bad_sip"); }
        this.raw = true;
        const held = this.cl; this.cl = EMPTY;
        return this.ctx.toServer(held);
      }
      const wire = this.cl.subarray(0, m.size);
      this.cl = this.cl.subarray(m.size);
      if (m.status) { this.ctx.toServer(wire); continue; } // an answer to a call the PBX placed
      if (!this.an.request(m)) { this.cl = EMPTY; return this.ctx.close("sip_scanner"); }
      this.ctx.toServer(wire);
    }
  }
  fromServer(b: Buffer): void {
    this.ctx.toClient(b);
    if (this.raw) return;
    this.sv = Buffer.concat([this.sv, b]);
    for (;;) {
      while (this.sv.length && (this.sv[0] === 13 || this.sv[0] === 10)) this.sv = this.sv.subarray(1);
      const m = this.sv.length ? parseSip(this.sv, false) : null;
      if (m === null) return;
      if (typeof m === "string") { this.sv = EMPTY; return; }
      this.sv = this.sv.subarray(m.size);
      if (m.status) this.an.response(m);
    }
  }
  end(t: Totals): void { if (!t.toServer) this.ctx.weak("port_probe", "connected without speaking"); }
}

// ---------------- UDP relay ----------------
type Flow = { up: UdpSocket; client: string; port: number; last: number; an: SipAnalyzer; tokens: number; refill: number; fp: string; taught: boolean; bytes: number };
const UNPROVEN_IDLE = 32_000, IDLE = 180_000, UNPROVEN_RATE = 20, PER_CLIENT = 32;
export type SipRelay = { socket: UdpSocket; flows: () => number; close(): void };

export function createSipRelay(core: Core, answer: (m: SipMsg, port: number, client: string) => Buffer | null = () => null): SipRelay {
  const { o, app, emit, evidence, now, path } = core, origin = appOrigin(o.app)!;
  const flows = new Map<string, Flow>(), per = new Map<string, number>();
  const socket = createSocket({ type: isIP(o.app.listen.slice(0, o.app.listen.lastIndexOf(":")).replace(/^\[|\]$/g, "")) === 6 ? "udp6" : "udp4" });
  const drop = (key: string) => {
    const f = flows.get(key);
    if (!f) return;
    flows.delete(key);
    const n = (per.get(f.client) ?? 1) - 1;
    if (n > 0) per.set(f.client, n); else per.delete(f.client);
    try { f.up.close(); } catch { /* closed */ }
  };
  const idleOf = (f: Flow) => Math.max(f.an.verified ? IDLE : UNPROVEN_IDLE, f.an.registeredUntil ? f.an.registeredUntil - f.last + 60_000 : 0);

  function flow(client: string, port: number): Flow | null {
    const key = `${client}|${port}`, known = flows.get(key);
    if (known) return known;
    if ((per.get(client) ?? 0) >= PER_CLIENT) return null;
    if (flows.size >= (app().max_connections ?? 2_000)) { // oldest unproven one makes room
      const victim = [...flows].find(([, f]) => !f.an.verified && !f.an.registeredUntil)?.[0];
      if (!victim) { if (core.seldom("limit")) emit({ event: "connection_limit", client, path, total: flows.size }); return null; }
      drop(victim);
    }
    const up = createSocket(isIP(origin.host) === 6 ? "udp6" : "udp4");
    const f: Flow = { up, client, port, last: now(), an: null as never, tokens: UNPROVEN_RATE, refill: now(), fp: "", taught: false, bytes: 0 };
    f.an = new SipAnalyzer(watch(f), now);
    up.on("error", () => drop(key));
    up.on("message", (b) => {
      if (flows.get(key) !== f) return;
      f.bytes += b.length;
      if (core.live(o.policy())) {
        // An unverified exception must not stop the relay: the message is passed on either way.
        try { const m = parseSip(b, true); if (m && typeof m === "object" && m.status) f.an.response(m); } catch { /* unreadable */ }
      }
      if (f.an.registeredUntil) f.last = Math.max(f.last, now());
      socket.send(b, port, client, () => {});
    });
    up.bind(0);
    flows.set(key, f);
    per.set(client, (per.get(client) ?? 0) + 1);
    return f;
  }
  const watch = (f: Flow): SipWatch => {
    const { client } = f;
    if (core.calibrating(client)) return { ...core.calibration(client), proven: () => false };
    return {
      app: o.app.name, get enforce() { return core.enforce(o.policy()); }, maxFailures: core.maxFailures(), requireNla: false, terminate: false,
      proven: () => false,
      strong: (s, d) => evidence.strong(client, s, d),
      weak: (s, d, n) => evidence.weak(client, s, d, n),
      tally: (k, v) => evidence.tally(client, k, v),
      count: (k) => evidence.count(client, k),
      failure: (u, w) => core.failed(client, u, w),
      success: () => { evidence.success(client); if (!f.taught) { f.taught = true; core.succeeded(client, f.fp, f.bytes); } },
      identify: (_s, fp) => { if (fp) f.fp = fp; },
      honey: (t) => {
        const hit = o.policy()?.classification.confirmed.honeytoken_use ? o.classifier.honey.find(t) : null;
        if (!hit) return;
        emit({ event: "honeytoken_used", client, path, via: "sip login", issued_to: hit.issuedTo, token_hint: hit.token.slice(-12) });
        core.promote(client, "D4_honeytoken_use", "SIP login with a planted credential", "confirmed");
      },
      anomaly: (k, d) => { if (core.seldom(`${k}:${client}`)) emit({ event: "protocol_anomaly", client, path, kind: k, detail: safe(d), enforced: core.enforce(o.policy()), source: f.an.verified ? "verified" : "unverified" }); },
      close: () => {}, startTls: () => {}, observed: () => {}, refused: () => {},
    };
  };

  socket.on("message", (b, r) => {
    const client = normaliseIp(r.address), p = o.policy(), t = now(), live = core.live(p), enforce = core.enforce(p) && !core.calibrating(client);
    const calibrating = core.calibrating(client), state = calibrating ? "normal" : (o.classifier.clients.get(client)?.state ?? "normal");
    if (!mayReachPrimary(p, state)) {
      if (state !== "confirmed" || !core.simulator() || !core.seldomCount(client)) return; // silence
      const m = read(b), a = typeof m === "object" ? answer(m, r.port, client) : null;
      if (a && a.length <= b.length * 3) setTimeout(() => socket.send(a, r.port, client, () => {}), 30).unref();
      return;
    }
    const keepalive = b.length <= 4 && /^[\r\n\0]*$/.test(b.toString("latin1"));
    const m = live && !keepalive ? read(b) : null;
    if (typeof m === "string") {
      if (core.seldom(`bad_sip:${client}`)) emit({ event: "protocol_anomaly", client, path, kind: "bad_sip", detail: m, enforced: enforce, source: "unverified" });
      if (enforce) return;
    }
    if (keepalive && !flows.has(`${client}|${r.port}`)) return;
    const f = flow(client, r.port);
    if (!f) return;
    f.last = t; f.bytes += b.length;
    if (live && !f.an.verified) {
      f.tokens = Math.min(UNPROVEN_RATE, f.tokens + ((t - f.refill) / 1_000) * UNPROVEN_RATE); f.refill = t;
      if (f.tokens < 1 && enforce) return;
      f.tokens--;
    }
    if (m && typeof m === "object" && !m.status) {
      let pass = true;
      try { pass = f.an.request(m); } catch (e) { emit({ event: "edge_degraded", client, path, security: true, fail_mode: "open", detail: `sip inspector error: ${safe((e as Error).message)}` }); }
      if (!pass) return;
      if (f.an.verified) core.see(client);
    }
    f.up.send(b, origin.port, origin.host, () => {});
  });
  const read = (b: Buffer): SipMsg | string => { try { return parseSip(b, true) ?? "incomplete"; } catch { return "unreadable"; } };
  socket.on("error", () => {});
  const timer = setInterval(() => { const t = now(); for (const [k, f] of flows) if (f.last < t - idleOf(f)) { if (core.calibrating(f.client)) core.calibrationDone(f.client, null); drop(k); } }, 5_000);
  timer.unref();
  return { socket, flows: () => flows.size, close() { clearInterval(timer); for (const k of [...flows.keys()]) drop(k); try { socket.close(); } catch { /* closed */ } } };
}
