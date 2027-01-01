// Decoy fleet runtime (docs/STRAT-DECOY-FLEET.md). Reconciles the running decoy listeners with the signed
// policy every 2 s: nodes added in the console come up, edited nodes restart, removed or paused nodes stop,
// adjacent nodes get their IP (AddressManager), and the global mode decides deep (deceive) vs observe
// handlers or nothing at all (off). One `decoys` process can serve same-host nodes, adjacent nodes or both
// (ANTEX_DECOY_SCOPE).
import { createServer as createTcp, type Server as TcpServer } from "node:net";
import { createServer as createHttp, type Server as HttpServer } from "node:http";
import { createEdge } from "../edge/edge.ts";
import { normaliseIp } from "../edge/classifier.ts";
import { mkEvent, type AntexEvent } from "../shared/events.ts";
import { effectiveDecoyNodes, inCidr, type DecoyNode, type DecoyService, type Policy } from "../shared/policy.ts";
import { AddressManager } from "./addresses.ts";
import { engineClient, nodeSpec } from "./engineClient.ts";
import { base, track, type DeepCtx, type TrackedServer } from "./deep.ts";
import { loadSsh2, sshServer } from "./sshd.ts";
import { buildDecoy } from "./services.ts";
import { nodeHostKeyPem, nodeHostKeys } from "./hostkey.ts";
import type { EdgeRuntime } from "../edge/runtime.ts";

export type FleetScope = "same_host" | "adjacent" | "all";
type Running = { key: string; sig: string; node: string; kind: string; listen: string; ip: string; servers: TrackedServer[] };

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);

export class DecoyFleet {
  private readonly o: { rt: EdgeRuntime; secret: string; edgeToken: string; engineUrl: string; sink: (e: AntexEvent) => void; log: (s: string) => void; scope: FleetScope; addresses: AddressManager };
  private running = new Map<string, Running>();
  private nodes = new Map<string, DecoyNode>();
  private failed = new Map<string, string>();
  private adjacentIps = new Set<string>();
  private busy = false;

  constructor(o: { rt: EdgeRuntime; secret: string; edgeToken: string; engineUrl: string; sink: (e: AntexEvent) => void; log?: (s: string) => void; scope?: FleetScope; addresses?: AddressManager }) {
    this.o = { ...o, log: o.log ?? (() => {}), scope: o.scope ?? "all", addresses: o.addresses ?? new AddressManager({ manage: false }) };
  }

  private emit(e: Omit<AntexEvent, "ts" | "component">): void { this.o.sink(mkEvent("decoys", e)); }

  private promote = (client: string, to: "suspect" | "confirmed", signal: string, detail: string) => {
    const r = this.o.rt.classifier.promote(client, to, signal, detail);
    if (r) this.emit({ event: "state_change", client, to, signal, detail, state: to });
  };

  desired(p: Policy | null): { node: DecoyNode; svc: DecoyService; ip: string; mode: string }[] {
    if (!p || p.mode === "off") return [];
    const out: { node: DecoyNode; svc: DecoyService; ip: string; mode: string }[] = [];
    for (const n of effectiveDecoyNodes(p)) {
      if (!n.enabled || this.o.rt.pausedNodes.has(n.id)) continue;
      if (this.o.scope !== "all" && n.placement !== this.o.scope) continue;
      for (const s of n.services) out.push({ node: n, svc: s, ip: n.placement === "adjacent" ? n.ip : n.ip || "0.0.0.0", mode: p.mode });
    }
    return out;
  }

  async reconcile(): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    try {
      const p = this.o.rt.policy();
      const want = this.desired(p);
      const wantKeys = new Map(want.map((w) => [`${w.node.id}/${w.svc.kind}@${w.ip}:${w.svc.port}`, w]));
      for (const w of want) this.nodes.set(w.node.id, w.node);
      for (const [key, r] of this.running) {
        const w = wantKeys.get(key);
        const sig = w ? JSON.stringify([w.node, w.svc, w.mode]) : "";
        if (!w || sig !== r.sig) await this.stop(key, w ? "changed" : "removed");
      }
      for (const [key, w] of wantKeys) {
        if (this.running.has(key)) continue;
        const sig = JSON.stringify([w.node, w.svc, w.mode]);
        if (this.failed.get(key) === sig) continue; // do not hammer a port that failed; retried after an edit
        await this.startListener(key, sig, w, p!);
      }
      // Release adjacent addresses that no running listener uses any more.
      const inUse = new Set([...this.running.values()].map((r) => r.ip));
      for (const ip of [...this.adjacentIps]) if (!inUse.has(ip)) { await this.o.addresses.release(ip); this.adjacentIps.delete(ip); }
    } finally {
      this.busy = false;
    }
  }

  private async stop(key: string, why: string): Promise<void> {
    const r = this.running.get(key);
    if (!r) return;
    for (const s of r.servers) s.close();
    this.running.delete(key);
    this.o.log(`decoy ${r.node}/${r.kind} on ${r.listen} stopped (${why})`);
    this.emit({ event: "listener_down", client: "control", node: r.node, kind: r.kind, listen: r.listen, reason: why });
  }

  private ctxFor(node: DecoyNode): DeepCtx {
    const current = () => this.nodes.get(node.id) ?? node;
    let keys: string[] | undefined; // the SSH host keys, for /etc/ssh of the host the engine shows
    if (node.services.some((s) => s.kind === "ssh")) void nodeHostKeys(this.o.secret, node.id).then((k) => { keys = k.lines; });
    const call = engineClient({ url: this.o.engineUrl, token: this.o.edgeToken, node: () => ({ ...nodeSpec(current()), host_keys: keys }), stateOf: (c) => this.o.rt.classifier.record(c).state });
    return {
      node: current, call, secret: this.o.secret,
      emit: (e) => this.emit({ ...e, client: String((e as { client?: unknown }).client ?? "unknown") }),
      promote: this.promote,
      honey: (text) => this.o.rt.classifier.honey.find(text),
      honeyValues: () => this.o.rt.classifier.honey.values(),
    };
  }

  private async startListener(key: string, sig: string, w: { node: DecoyNode; svc: DecoyService; ip: string; mode: string }, p: Policy): Promise<void> {
    const listen = `${w.ip}:${w.svc.port}`;
    const fail = (error: string) => {
      this.failed.set(key, sig);
      this.o.log(`decoy ${w.node.id}/${w.svc.kind} on ${listen} failed: ${error}`);
      this.emit({ event: "listener_error", client: "control", node: w.node.id, kind: w.svc.kind, listen, error: error.slice(0, 300) });
    };
    if (w.node.placement === "adjacent") {
      const net = p.decoy_networks.find((n) => n.name === w.node.network) ?? p.decoy_networks.find((n) => inCidr(w.ip, n.cidr));
      const a = await this.o.addresses.ensure(w.ip, net);
      if (!a.ok) return fail(a.error);
      this.adjacentIps.add(w.ip);
    }
    const ctx = this.ctxFor(w.node);
    const deep = w.mode === "deceive";
    let servers: TrackedServer[];
    try {
      servers = await this.build(w.svc, ctx, deep);
    } catch (e) {
      return fail((e as Error).message);
    }
    const main = servers[0];
    const ok = await new Promise<string | null>((resolve) => {
      main.server.once("error", (e: Error) => resolve(e.message));
      main.server.listen(w.svc.port, w.ip, () => resolve(null));
    });
    if (ok !== null) { for (const s of servers) s.close(); return fail(ok); }
    main.server.on("error", (e: Error) => this.o.log(`decoy ${w.node.id}/${w.svc.kind}: ${e.message}`));
    this.failed.delete(key);
    this.running.set(key, { key, sig, node: w.node.id, kind: w.svc.kind, listen, ip: w.ip, servers });
    this.o.log(`decoy ${w.node.id}/${w.svc.kind} listening on ${listen} (${deep ? "deep" : "observe"}, ${w.node.placement})`);
    this.emit({ event: "listener_up", client: "control", node: w.node.id, kind: w.svc.kind, listen, placement: w.node.placement, deep });
  }

  // One listener per service, speaking the service's real protocol in both modes (deep.ts, sshd.ts):
  // observe = a locked service that refuses everyone, deceive = the open service backed by the engine.
  private async build(svc: DecoyService, ctx: DeepCtx, deep: boolean): Promise<TrackedServer[]> {
    const mode = { engage: deep };
    switch (svc.kind) {

      case "ssh": {
        const ssh2 = await loadSsh2();
        if (!ssh2) throw new Error("the ssh2 package is missing from this image: rebuild it with the current deploy/Dockerfile");
        const keys = await nodeHostKeys(this.o.secret, ctx.node().id);
        const banner = (deep ? (await ctx.call<{ ssh: string }>("banner", "0.0.0.0"))?.ssh : null) ?? "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10";
        return [track(sshServer(ctx, ssh2, { hostKeyPem: nodeHostKeyPem(this.o.secret, ctx.node().id), hostKeys: keys.pems, banner, engage: deep }))];
      }
      case "http": return this.httpDecoy(svc, ctx, deep);
    }
    return [track(await buildDecoy(svc.kind, ctx, { engage: deep, secret: this.o.secret }))];
  }

  // HTTP decoy: the persona landing site. Observe: served directly, sign-ins refused. Deceive: behind a full
  // edge, so every edge tactic applies (breadcrumbs for suspects; narrative, sponge, tarpit, drip, GraphQL
  // and the shell for confirmed clients).
  private async httpDecoy(svc: DecoyService, ctx: DeepCtx, deep: boolean): Promise<TrackedServer[]> {
    const b = deep ? await ctx.call<{ title: string; http_server: string; hostname: string }>("banner", "0.0.0.0") : null;
    const title = b?.title ?? "Ledger Operations";
    const landing = createHttp((req, res) => {
      if (!deep) {
        const t = base(ctx, "http", normaliseIp(req.socket.remoteAddress));
        t.touched();
        t.emit({ event: "decoy_command", command: `${req.method} ${String(req.url).slice(0, 180)}` });
      }
      const software = b?.http_server ?? "nginx/1.18.0 (Ubuntu)", apache = /^apache/i.test(software);
      res.setHeader("server", software);
      // The error page of the server the header names.
      const missing = () => { const at = String(req.headers.host ?? b?.hostname ?? "localhost").split(":"); res.writeHead(404, { "content-type": apache ? "text/html; charset=iso-8859-1" : "text/html" }); res.end(apache ? `<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n<hr>\n<address>${esc(software)} Server at ${esc(at[0])} Port ${esc(at[1] ?? "80")}</address>\n</body></html>\n` : `<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>${esc(software)}</center>\r\n</body>\r\n</html>\r\n`); };
      const url = (req.url ?? "/").split("?")[0];
      if (url === "/robots.txt") { res.writeHead(200, { "content-type": "text/plain" }); return res.end("User-agent: *\nDisallow: /admin/\n"); }
      if (!/^\/(|login|index\.html|admin\/?)$/.test(url)) { req.resume(); return missing(); }
      if (req.method === "POST") { req.resume(); res.writeHead(401, { "content-type": "text/html; charset=utf-8" }); return res.end(`<!doctype html><title>${esc(title)}</title><p>Invalid username or password.</p>`); }
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><html><head><title>${esc(title)}</title></head><body><h1>${esc(title)}</h1><form method="post" action="/login"><label>Username <input name="u"></label><label>Password <input name="p" type="password"></label><button>Sign in</button></form><p>${esc(b?.hostname ?? "")}</p></body></html>`);
    });
    if (!deep) return [track(landing)];
    await new Promise<void>((r) => landing.listen(0, "127.0.0.1", () => r()));
    const port = (landing.address() as { port: number }).port;
    const node = ctx.node();
    const edge = createEdge({
      app: { name: `${node.id}-http`, listen: `0.0.0.0:${svc.port}`, real_origin: `http://127.0.0.1:${port}`, shadow_origin: `http://127.0.0.1:${port}` },
      policy: this.o.rt.policy, secret: this.o.secret, engineUrl: this.o.engineUrl, edgeToken: this.o.edgeToken,
      sink: (e) => this.o.sink({ ...e, node: node.id }), classifier: this.o.rt.classifier, learner: this.o.rt.learner,
    });
    // A decoy site has no legitimate users: whoever reaches it is at least suspect (RoE 3).
    edge.server.prependListener("request", (req) => this.promote(normaliseIp(req.socket.remoteAddress), "suspect", "decoy_listener", `http on decoy ${node.id}`));
    return [track(edge.server as HttpServer), track(landing)];
  }
  status(): { node: string; kind: string; listen: string }[] {
    return [...this.running.values()].map((r) => ({ node: r.node, kind: r.kind, listen: r.listen }));
  }

  async stopAll(): Promise<void> {
    for (const k of [...this.running.keys()]) await this.stop(k, "shutdown");
    await this.o.addresses.releaseAll();
  }

  start(intervalMs = 2_000): NodeJS.Timeout {
    void this.reconcile();
    return setInterval(() => void this.reconcile(), intervalMs);
  }
}
