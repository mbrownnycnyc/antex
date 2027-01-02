// The edge for protocols other than HTTP (docs/PROTOCOL-FRONTING.md). One TCP listener per app:
//   normal, suspect -> the real service, through the protocol's inspector
//   confirmed       -> the decoy (shadow.ts), decided when the connection opens
//   blocked         -> closed
// No signed policy or mode off: a plain pipe. observe: classified and logged, bytes unchanged.
import { connect, createServer, isIP, type Server, type Socket } from "node:net";
import { TLSSocket, connect as tlsConnect, createSecureContext, type SecureContext } from "node:tls";
import { inCidr, normaliseIp, type Classifier, type EdgeState } from "../classifier.ts";
import { appOrigin, techniqueLive, type AppProtocol, type Policy, type ProtectedApp } from "../../shared/policy.ts";
import { mkEvent, type AntexEvent, type EventSink } from "../../shared/events.ts";
import { Baseline } from "./baseline.ts";
import { Evidence } from "./evidence.ts";
import { interrogate } from "./probe.ts";
import { Profiler, readProfile } from "./profile.ts";
import { RawPipe, type Ctx, type Inspector } from "./inspector.ts";
import { ImapInspector, SmtpInspector, TlsInspector } from "./mail.ts";
import { RdpInspector } from "./rdp.ts";
import { Shadow } from "./shadow.ts";
import { SipStream, type SipWatch } from "./sip.ts";
import { SshInspector, sshFamily } from "./ssh.ts";
import { parseProxyHeader, proxyHeader, safe } from "./wire.ts";

export type StreamOpts = {
  app: ProtectedApp;
  policy: () => Policy | null;
  classifier: Classifier;
  sink: EventSink;
  secret: string;
  engineUrl: string;
  edgeToken: string;
  trustForwardedFrom?: string[]; // proxies whose PROXY header is believed (accept_proxy_protocol)
  tls?: { cert: string | Buffer; key: string | Buffer }; // for tls: terminate and the submissions/imaps origins with it
  now?: () => number;
  log?: (s: string) => void;
};
export type Core = ReturnType<typeof createCore>;
export type StreamEdge = { server: Server; core: Core; shadow: Shadow; close(): void };

// Common and public before any login. Everything else is taken from the test attack only.
const PUBLIC = /^(tls:)?(greeting|EHLO|HELO|NOOP|RSET|QUIT|CAPABILITY|LOGOUT)$/;

export const mayReachPrimary = (p: Policy | null, s: EdgeState): boolean => !p || p.mode !== "deceive" || (s !== "blocked" && !(s === "confirmed" && techniqueLive(p, "shadow", s)));

// State shared by the TCP and the UDP side of one app.
export function createCore(o: StreamOpts) {
  const now = o.now ?? Date.now;
  const { kind } = appOrigin(o.app)!;
  const app = (): ProtectedApp => o.policy()?.protected_apps.find((a) => a.name === o.app.name) ?? o.app;
  const emit = (e: Omit<AntexEvent, "ts" | "component">) => o.sink(mkEvent("edge", { app: o.app.name, protocol: kind, ...e }));
  const path = `${kind}:/${o.app.name}`; // what the console shows where a web request has its path
  const promote = (client: string, signal: string, detail: string, to: "suspect" | "confirmed" = "suspect") => {
    const r = o.classifier.promote(client, to, signal, detail);
    if (r) emit({ event: "state_change", client, path, to, signal, detail: r.detail, state: to });
  };
  const evidence = new Evidence({ secret: o.secret, promote, now });
  const baseline = new Baseline({ secret: o.secret, now });
  const quiet = new Map<string, number>(); // event key -> last time, so a flood is one line a minute
  const seldom = (key: string, ms = 60_000): boolean => {
    const t = now();
    if ((quiet.get(key) ?? -Infinity) > t - ms) return false;
    if (quiet.size > 5_000) quiet.clear();
    quiet.set(key, t);
    return true;
  };
  const profiler = new Profiler(kind);
  // The owner's own test attack (policy: calibration). It teaches how the service reacts to an attack and is
  // never held against anybody.
  const calibrating = (client: string): boolean => { const c = app().calibration; return !!c && now() < Date.parse(c.until) && c.cidrs.some((x) => inCidr(client, x)); };
  const signals = new Map<string, Set<string>>();
  const would = (client: string, s: string) => { const x = signals.get(client) ?? new Set<string>(); if (signals.size < 1_000) signals.set(client, x); x.add(s); };
  const hasSimulator = !(appOrigin(o.app)!.implicitTls && o.app.tls !== "terminate");
  let told = "", busy = false, retryAt = 0;
  const core = {
    profiler, calibrating, hasSimulator,
    // The simulator stands in for the service only once the service's own behaviour under attack was recorded.
    simulator: () => hasSimulator && !profiler.missing().length,
    calibration: (client: string): Omit<Ctx, "toServer" | "toClient"> => ({
      app: o.app.name, enforce: false, terminate: o.app.tls === "terminate", maxFailures: 10, requireNla: false,
      strong: (s) => would(client, s), weak: (s) => would(client, s), anomaly: (k) => would(client, k),
      tally: (k, v) => evidence.tally(`calibration:${client}`, k, v), count: (k) => evidence.count(`calibration:${client}`, k),
      failure: () => would(client, "auth_failure"), success: () => {}, identify: () => {}, honey: () => {},
      observed: (key, text, arg, tag, ms) => { if (PUBLIC.test(key) || /^(4|5)\d\d/.test(text) || /^\S+ (NO|BAD)/m.test(text)) profiler.observed(key, text, { arg, tag, client }, ms); },
      refused: () => {}, close: () => {}, startTls: () => {},
    }),
    calibrationDone(client: string, refused: number | null): void {
      const s = signals.get(client) ?? new Set<string>();
      signals.delete(client);
      const before = profiler.missing().length;
      profiler.calibrated(refused, s, now());
      emit({ event: "calibration_session", client, path, would_detect: [...s] });
      if (before && !profiler.missing().length) core.report();
    },
    // What the operator has to do next, once per change.
    report(): void {
      const p = o.policy();
      if (!core.live(p) || !hasSimulator) return;
      const missing = profiler.missing(), key = `${missing.join("|")}|${p.mode}`;
      if (key === told) return;
      told = key;
      const run = missing.some((m) => /calibration range/.test(m)), c = app().calibration, open = !!c && now() < Date.parse(c.until);
      const next = !missing.length ? "" : !run ? "The edge asks the real service again by itself; check that it can reach it."
        : open ? `Run ARTREKHA once against this edge from ${c.cidrs.join(", ")} before ${c.until}.`
          : "Add a calibration range and end time to this app in the policy, have it signed, then run ARTREKHA once against this edge from that range.";
      emit({ event: "app_calibration", client: "control", path, ready: !missing.length, missing, next_step: next, signals: profiler.profile.calibration?.signals ?? {}, gaps: profiler.profile.gaps });
      o.log?.(missing.length ? `edge[${o.app.name}]: simulator not ready (${missing.join("; ")}); confirmed attackers are disconnected until then. ${next}` : `edge[${o.app.name}]: simulator ready`);
    },
    // Ask the service itself: at start, every 30 days, and when it no longer talks like its profile.
    async study(force = false): Promise<void> {
      const mode = app().interrogate ?? "full", t = now();
      if (!hasSimulator || busy || mode !== "full" || !core.live(o.policy())) return core.report();
      if (!force && (t < retryAt || (!profiler.stale && profiler.taken > t - 30 * 86_400_000))) return core.report();
      busy = true;
      retryAt = t + 600_000;
      if (profiler.stale) emit({ event: "origin_changed", client: "control", path, detail: "the service no longer talks like its profile; asking it again" });
      try { profiler.refresh(await interrogate(app(), t)); emit({ event: "origin_profiled", client: "control", path, answers: Object.keys(profiler.profile.replies).length, gaps: profiler.profile.gaps }); }
      catch (e) { if (seldom("profile", 3_600_000)) emit({ event: "origin_profile_failed", client: "control", path, detail: safe((e as Error).message) }); }
      finally { busy = false; }
      core.advise();
      core.report();
    },
    advise(): void {
      const v = /OpenSSH_(\d+)\.(\d+)/.exec(profiler.profile.ssh?.banner ?? "");
      if (v && Number(v[1]) * 100 + Number(v[2]) >= 908 && seldom("penalties", 86_400_000)) emit({ event: "origin_advice", client: "control", path, detail: "OpenSSH 9.8+ refuses a source address after failed logins (PerSourcePenalties). Behind the edge every user has the edge's address: put it in PerSourcePenaltyExemptList, and exempt it in fail2ban" });
    },
    tick(): void { baseline.configure(app().baseline); void core.study(); },
    // One simulated answer per client every 200 ms is enough for a phone and useless for a flood.
    seldomCount: (client: string) => seldom(`sim:${client}`, 200),
    // Kept by the control plane: baseline and profile survive an edge restart.
    snapshot: (all = false): Record<string, unknown> | null => {
      if (!all && !baseline.dirty && !profiler.dirty) return null;
      profiler.dirty = false;
      return { baseline: baseline.export(), profile: structuredClone(profiler.profile) };
    },
    restore(x: unknown): void {
      const s = x as { baseline?: unknown; profile?: unknown } | null, pr = readProfile(s?.profile, kind);
      if (s?.baseline) baseline.restore(s.baseline);
      if (pr) profiler.set(pr, false);
    },
    o, now, kind, app, emit, path, promote, evidence, baseline, seldom,
    maxFailures: () => app().auth_failures ?? 10,
    enforce: (p: Policy | null) => p?.mode === "deceive" && app().normalize !== "observe",
    live: (p: Policy | null): p is Policy => !!p && p.mode !== "off",
    see(client: string): EdgeState {
      const r = o.classifier.touch(client);
      if (r.requests === 1) emit({ event: "client_seen", client, path, allowlisted: r.allowlisted });
      return r.state;
    },
    failed(client: string, user?: string, what?: string): void {
      evidence.failure(client, app().auth_failures ?? 10, user, what);
      const a = baseline.failure();
      if (a) emit({ event: "app_anomaly", client: "control", path, kind: "failed_logins", count: a.failures, expected: a.expected, detail: `${a.failures} failed logins over all clients in 5 min, usually at most ${a.expected}` });
    },
    // A session that logged in: compare with the baseline first, then learn from it.
    succeeded(client: string, fp: string, bytes: number): void {
      const s = { client, fp, bytes }, novel = baseline.novelty(s);
      if (novel.length >= 2) emit({ event: "baseline_anomaly", client, path, fp, novel, detail: `successful session, new for this service: ${novel.join(", ")}` });
      if (o.classifier.record(client).state === "normal") baseline.learn(s);
    },
  };
  return core;
}

export function createStreamEdge(o: StreamOpts): StreamEdge {
  const core = createCore(o), { app, emit, evidence, now, kind, path } = core;
  const shadow = new Shadow({ app: o.app, policy: o.policy, classifier: o.classifier, secret: o.secret, engineUrl: o.engineUrl, edgeToken: o.edgeToken, emit, profile: () => core.profiler.profile });
  const origin = appOrigin(o.app)!;
  const terminate = o.app.tls === "terminate";
  if (terminate && !o.tls) throw new Error(`${o.app.name}: tls: terminate needs a certificate (ANTEX_TLS_CERT_<APP> and ANTEX_TLS_KEY_<APP>)`);
  const secure: SecureContext | null = terminate ? createSecureContext({ ...o.tls!, minVersion: "TLSv1.2" }) : null;
  const open = new Map<string, Set<Socket>>(); // client -> sockets
  const primary = new Map<Socket, string>(); // the ones connected to the real service
  let total = 0;

  const reaper = setInterval(() => {
    const p = o.policy();
    for (const [s, client] of primary) if (!core.calibrating(client) && !mayReachPrimary(p, o.classifier.clients.get(client)?.state ?? "normal")) s.destroy();
    core.baseline.roll();
  }, 2_000);
  reaper.unref();

  const server = createServer({ allowHalfOpen: true }, (sock) => {
    sock.on("error", () => sock.destroy());
    sock.setNoDelay(true);
    sock.setKeepAlive(true, 60_000);
    const peer = normaliseIp(sock.remoteAddress);
    if (!app().accept_proxy_protocol) return accept(sock, peer, sock.remotePort ?? 0);
    // Only a listed proxy may speak for somebody else; anybody else has no business on this port.
    if (!(o.trustForwardedFrom ?? []).some((t) => (t.includes("/") ? inCidr(peer, t) : t === peer))) {
      if (core.seldom(`untrusted:${peer}`)) emit({ event: "proxy_header_refused", client: peer, path, detail: "connection from an address that is not in ANTEX_TRUST_XFF" });
      return void sock.destroy();
    }
    let head = Buffer.alloc(0);
    const timer = setTimeout(() => sock.destroy(), 10_000);
    sock.on("close", () => clearTimeout(timer));
    const onData = (b: Buffer) => {
      head = Buffer.concat([head, b]);
      const r = parseProxyHeader(head);
      if (r === null) return;
      clearTimeout(timer);
      sock.off("data", onData);
      if (r === "bad") { emit({ event: "proxy_header_refused", client: peer, path, detail: "no valid PROXY header" }); return void sock.destroy(); }
      sock.pause();
      if (head.length > r.size) sock.unshift(head.subarray(r.size));
      const ip = normaliseIp(r.from?.ip ?? peer);
      Object.defineProperty(sock, "remoteAddress", { value: ip, configurable: true }); // what the decoys read
      accept(sock, ip, r.from?.port ?? sock.remotePort ?? 0);
    };
    sock.on("data", onData);
  });

  function accept(sock: Socket, client: string, port: number): void {
    const p = o.policy(), live = core.live(p), calibrating = live && core.calibrating(client), state = live && !calibrating ? core.see(client) : "normal";
    const mine = open.get(client) ?? new Set<Socket>();
    const allowlisted = live && o.classifier.record(client).allowlisted;
    if (total >= (app().max_connections ?? 2_000) || (!allowlisted && mine.size >= (app().max_connections_per_client ?? 50))) {
      if (core.seldom(`limit:${client}`)) emit({ event: "connection_limit", client, path, state, open: mine.size, total });
      return void sock.destroy();
    }
    total++;
    mine.add(sock);
    open.set(client, mine);
    sock.on("close", () => { total--; mine.delete(sock); if (!mine.size) open.delete(client); });
    const log = (route: string) => emit({ event: "request", client, state, path, method: "CONNECT", route, status: 0, bytes: 0, ms: 0 });
    if (!mayReachPrimary(p, state)) {
      if (state === "blocked") { log("blocked"); return void sock.destroy(); }
      if (kind !== "sip" && !core.simulator()) { log("closed"); return void sock.destroy(); }
      log("shadow");
      return divert(sock, client);
    }
    const t = p?.techniques.connection_shaping;
    if (live && state === "suspect" && techniqueLive(p, "connection_shaping", state)) {
      if (mine.size > Number(t?.max_concurrent ?? 3)) { log("shaped"); return void sock.destroy(); }
      const timer = setTimeout(() => proxy(sock, client, port, p, state), Math.min(30_000, Math.max(0, Number(t?.delay_ms ?? 2_000))));
      sock.pause();
      sock.on("close", () => clearTimeout(timer));
      return;
    }
    proxy(sock, client, port, p, state);
  }

  function divert(sock: Socket, client: string): void {
    sock.allowHalfOpen = false;
    if (kind === "ssh") { void shadow.sshSession(sock, client).then(() => sock.resume()); return; }
    if (kind === "rdp") { shadow.rdpSession(sock, client); sock.resume(); return; }
    if (kind === "sip") return void sock.destroy();
    const imap = origin.service === "imap";
    if (!origin.implicitTls) { shadow.mailSession(sock, client, imap, secure); sock.resume(); return; }
    const t = new TLSSocket(sock, { isServer: true, secureContext: secure! }); // a simulator exists only with terminate
    t.on("error", () => sock.destroy());
    shadow.mailSession(t, client, imap, secure, true);
  }

  function proxy(raw: Socket, client: string, port: number, p: Policy | null, state: EdgeState): void {
    const t0 = now(), live = core.live(p), calibrating = live && core.calibrating(client), enforce = core.enforce(p) && !calibrating;
    const totals = { toServer: 0, toClient: 0 };
    let c: Socket = raw, u: Socket, fp = "", software = "", ended = false, proven = false, closing = false;
    const seenKinds = new Set<string>();
    const guard = (b: Buffer, dst: Socket, src: Socket) => {
      if (dst.destroyed || !dst.writable) return;
      if (!dst.write(b) && !src.isPaused()) { src.pause(); dst.once("drain", () => src.resume()); }
    };
    let refused: number | null = null;
    const ctx: Ctx = {
      app: o.app.name, enforce, terminate, maxFailures: core.maxFailures(), requireNla: app().require_nla === true, failedMax: core.profiler.profile.calibration?.failedMax,
      toServer: (b) => { totals.toServer += b.length; guard(b, u, c); },
      toClient: (b) => { totals.toClient += b.length; guard(b, c, u); },
      strong: (s, d) => evidence.strong(client, s, d),
      weak: (s, d, n) => evidence.weak(client, s, d, n),
      tally: (k, v) => evidence.tally(client, k, v),
      count: (k) => evidence.count(client, k),
      failure: (user, what) => { core.failed(client, user, what); strange(); },
      success: () => { proven = true; evidence.success(client); },
      identify: (sw, f) => {
        if (f) fp = f;
        if (!sw) return;
        software = safe(sw);
        const hit = p?.classification.suspect.client_fingerprints.find((x) => x && software.toLowerCase().includes(x.toLowerCase()));
        if (hit) evidence.strong(client, "D2_client_fingerprint", hit);
      },
      honey: (text) => {
        if (!p?.classification.confirmed.honeytoken_use) return;
        const hit = o.classifier.honey.find(text);
        if (!hit) return;
        emit({ event: "honeytoken_used", client, path, via: `${kind} login`, issued_to: hit.issuedTo, token_hint: hit.token.slice(-12) });
        core.promote(client, "D4_honeytoken_use", `${kind} login with a planted credential`, "confirmed");
      },
      anomaly: (k, d) => {
        if (seenKinds.has(k)) return;
        seenKinds.add(k);
        if (core.seldom(`${k}:${client}`)) emit({ event: "protocol_anomaly", client, path, kind: k, detail: safe(d), enforced: enforce });
      },
      observed: (key, text, arg, tag, ms) => { if (PUBLIC.test(key)) core.profiler.observed(key, text, { arg, tag, client }, ms); },
      refused: (n) => { refused = n; },
      close: () => { closing = true; c.end(); u.end(); setTimeout(() => { c.destroy(); u.destroy(); }, 1_000).unref(); },
      startTls: () => {
        // The plain sockets become the carriers. Nothing readable is left on them: see LineInspector.starttls.
        const plainC = c, plainU = u;
        detach(plainC); detach(plainU);
        c = new TLSSocket(plainC, { isServer: true, secureContext: secure! });
        u = upstreamTls(plainU);
        wire();
      },
    };
    if (calibrating) { const { toServer, toClient, close, startTls, refused: keep } = ctx; Object.assign(ctx, core.calibration(client), { toServer, toClient, close, startTls, refused: keep }); }
    const strange = () => { const n = core.baseline.novelty({ client, fp, bytes: 0 }, false).filter((x) => x !== "hour"); if (n.length) evidence.weak(client, "unfamiliar_client", n.join(" + ")); };
    const upstreamTls = (s: Socket) => tlsConnect({ socket: s, servername: isIP(origin.host) ? undefined : origin.host, rejectUnauthorized: app().origin_tls_insecure !== true, minVersion: "TLSv1.2" });

    let insp: Inspector = new RawPipe(ctx);
    const failOpen = (e: Error) => {
      const held = insp.pending();
      insp = new RawPipe(ctx);
      emit({ event: "edge_degraded", client, path, security: true, fail_mode: app().fail_mode ?? "open", detail: `${kind} inspector error (passing bytes unchecked): ${safe(e.message)}` });
      if (held.client.length) ctx.toServer(held.client);
      if (held.server.length) ctx.toClient(held.server);
    };
    const finish = () => {
      if (ended) return;
      ended = true;
      primary.delete(raw);
      for (const s of [c, u, raw]) s?.destroy();
      if (!live) return;
      const ms = now() - t0;
      try { insp.end({ ...totals, ms }); } catch { /* the connection is over */ }
      if (calibrating) return core.calibrationDone(client, refused);
      if (proven) core.succeeded(client, fp || sshOr(software), totals.toServer + totals.toClient);
      else if (totals.toServer) strange();
      if (state !== "normal" || o.classifier.record(client).state !== "normal") emit({ event: "request", client, state: o.classifier.record(client).state === "normal" ? state : o.classifier.record(client).state, path, method: "CONNECT", route: "real", status: proven ? 200 : 0, bytes: totals.toClient, ms, ua: software || undefined, fp: fp || undefined, opened_as: state });
    };
    const sshOr = (s: string) => (kind === "ssh" && s ? sshFamily(s) : "");

    const handlers = new Map<Socket, [string, (...a: never[]) => void][]>();
    const on = (s: Socket, ev: string, fn: (...a: never[]) => void) => { s.on(ev, fn as () => void); handlers.set(s, [...(handlers.get(s) ?? []), [ev, fn]]); };
    const detach = (s: Socket) => { for (const [ev, fn] of handlers.get(s) ?? []) if (ev !== "close") s.off(ev, fn as () => void); handlers.delete(s); };
    const wire = () => {
      const [cs, us] = [c, u];
      const feed = (b: Buffer, side: "fromClient" | "fromServer") => { if (ended || closing) return; try { insp[side](b); } catch (e) { failOpen(e as Error); } };
      on(cs, "data", ((b: Buffer) => feed(b, "fromClient")) as never);
      on(us, "data", ((b: Buffer) => feed(b, "fromServer")) as never);
      on(cs, "end", (() => { us.end(); }) as never);
      on(us, "end", (() => { cs.end(); }) as never);
      // A side that is gone ends the session, but only after the other one got everything meant for it.
      const gone = (other: Socket) => {
        if (ended) return;
        if (other.destroyed || other.writableFinished) return finish();
        other.once("finish", () => setTimeout(finish, 250).unref());
        setTimeout(finish, 60_000).unref();
        other.end();
      };
      on(cs, "error", (() => finish()) as never); on(us, "error", (() => cs.end()) as never);
      on(cs, "close", (() => gone(us)) as never); on(us, "close", (() => gone(cs)) as never);
      cs.resume();
    };

    const up = connect({ host: origin.host, port: origin.port, allowHalfOpen: true });
    u = up;
    up.on("error", () => {});
    up.setNoDelay(true);
    up.setKeepAlive(true, 60_000);
    const unreachable = (why: string) => {
      if (core.seldom("origin")) emit({ event: "origin_unreachable", client: "control", path, detail: safe(why) });
      raw.destroy(); up.destroy();
    };
    const timer = setTimeout(() => unreachable("connect timeout"), (app().origin_timeout_seconds ?? 10) * 1_000);
    const early = (e: Error) => { clearTimeout(timer); unreachable(e.message); };
    up.once("error", early);
    raw.once("close", () => { clearTimeout(timer); up.destroy(); });
    raw.pause();
    up.once("connect", () => {
      clearTimeout(timer);
      up.off("error", early);
      if (raw.destroyed) return void up.destroy();
      const pv = app().proxy_protocol;
      if (pv) up.write(proxyHeader(pv, { src: client, srcPort: port, dst: normaliseIp(raw.localAddress), dstPort: raw.localPort ?? 0 }));
      const idle = app().idle_timeout_seconds;
      if (idle) for (const s of [raw, up]) s.setTimeout(idle * 1_000, () => finish());
      primary.set(raw, client);
      if (live) insp = inspector(ctx);
      if (origin.implicitTls && terminate) {
        raw.on("error", finish); up.on("error", finish);
        c = new TLSSocket(raw, { isServer: true, secureContext: secure! });
        u = upstreamTls(up);
      }
      wire();
    });
  }

  function inspector(ctx: Ctx): Inspector {
    if (kind === "ssh") return new SshInspector(ctx, (b) => core.profiler.banner(b), now);
    if (kind === "rdp") return new RdpInspector(ctx);
    if (kind === "sip") return new SipStream(ctx, sipWatch(ctx));
    if (origin.implicitTls && !terminate) return new TlsInspector(ctx);
    return origin.service === "imap" ? new ImapInspector(ctx) : new SmtpInspector(ctx, kind === "smtp");
  }
  const sipWatch = (ctx: Ctx): SipWatch => ({ ...ctx, proven: () => true });

  return { server, core, shadow, close() { clearInterval(reaper); server.close(); for (const set of open.values()) for (const s of set) s.destroy(); } };
}
export type { AppProtocol };
