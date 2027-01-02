// Control-plane gaps: operator reset, sessions across a restart, log shipping, GTFO lead-up from a separate
// edge, benign samples, signed engine content, engine honeytokens in the registry, and the link over TLS.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { AddressInfo } from "node:net";
import { Hub, GtfoHook } from "../src/control/hub.ts";
import { Accounts, createControl } from "../src/control/server.ts";
import { LogShipper } from "../src/control/logship.ts";
import { createEdge } from "../src/edge/edge.ts";
import { EdgeRuntime } from "../src/edge/runtime.ts";
import { BenignSampler } from "../src/edge/benign.ts";
import { redactTokens, type LeadupEntry } from "../src/edge/classifier.ts";
import { HttpLink, LocalLink } from "../src/shared/link.ts";
import { contentItems } from "../src/shared/content.ts";
import { mkEvent, type AntexEvent } from "../src/shared/events.ts";
import { createEngine, type EngineConfig } from "../../engine/src/server.ts";

const root = (p: string) => fileURLToPath(new URL(`../../${p}`, import.meta.url));
const policyText = readFileSync(root("config/antex.local.yaml"), "utf8").replace(/^mode:.*$/m, "mode: deceive");
const engineCfg = () => JSON.parse(readFileSync(root("config/engine.example.json"), "utf8")) as EngineConfig;
const dirs: string[] = [], servers: Server[] = [];
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "antex-gaps-")); dirs.push(d); return d; };
const up = async (s: Server) => { servers.push(s); await new Promise<void>((r) => s.listen(0, "127.0.0.1", () => r())); return `http://127.0.0.1:${(s.address() as AddressInfo).port}`; };
const until = async (f: () => boolean, ms = 8_000) => { const t = Date.now(); while (!f()) { if (Date.now() - t > ms) throw new Error("timed out"); await new Promise((r) => setTimeout(r, 10)); } };
after(() => { for (const s of servers) { s.closeAllConnections(); s.close(); } for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
const TOKEN = "control-gaps-token-0123456789";
const signedHub = (dir = tmp()) => { const hub = new Hub(dir); hub.sign(hub.draft(policyText, "dana").hash, "lee"); return hub; };
const change = (client: string, to: string, signal = "test") => mkEvent("edge", { event: "state_change", client, to, signal, detail: "", state: to });
const browser = { "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/130", "accept-language": "en", "sec-ch-ua": "x", "sec-fetch-mode": "navigate" };

test("operator reset: normal at the control plane and the edge, not allowlisted, later signals count", async () => {
  const dir = tmp(), hub = signedHub(dir), rt = new EdgeRuntime(new LocalLink(hub), "secret-0123456789abcdef"), ip = "203.0.113.20";
  await rt.tick();
  hub.promote(ip, "confirmed", "operator", "");
  await rt.tick();
  assert.equal(rt.classifier.record(ip).state, "confirmed");
  hub.resetClient(ip, "lee", "address reassigned");
  await rt.tick();
  assert.equal(rt.classifier.record(ip).state, "normal");
  assert.equal(hub.profiles.get(ip)!.state, "normal");
  assert.ok(!hub.allow.includes(ip) && !rt.classifier.record(ip).allowlisted);
  assert.throws(() => hub.resetClient(ip, "lee", ""), /already normal/);
  assert.equal(rt.classifier.promote(ip, "suspect", "D3_sentinel", "")?.to, "suspect");

  // A restarted control plane announces the reset again: an edge that has it keeps its newer state...
  const again = new Hub(dir), link = new LocalLink(again);
  assert.equal(again.profiles.get(ip)!.state, "normal", "the reset survives the replay of the log");
  (rt as unknown as { link: LocalLink }).link = link;
  await rt.tick();
  assert.equal(rt.classifier.record(ip).state, "suspect");
  // ...and one that missed it converges.
  const late = new EdgeRuntime(link, "secret-0123456789abcdef");
  late.classifier.promote(ip, "confirmed", "old", "");
  await late.tick();
  assert.equal(late.classifier.record(ip).state, "normal");
});

test("operator reset: approver only, over the API, and the response hooks answer a new confirmation", async () => {
  const dir = tmp(), hub = signedHub(dir), c = createControl(hub, { dataDir: dir, ingestToken: TOKEN }), url = await up(c.server);
  c.accounts.create("dana", "dana-password-123", "operator");
  c.accounts.create("lee", "lee-password-1234", "approver");
  hub.ingest([change("203.0.113.21", "confirmed")]);
  const reset = (tok: string) => fetch(`${url}/api/clients/203.0.113.21/reset`, { method: "POST", headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" }, body: JSON.stringify({ reason: "fixed" }) });
  assert.equal((await reset(c.accounts.login("dana", "dana-password-123")!)).status, 403);
  let forgot = "";
  hub.responder.forget = (x) => { forgot = x; };
  assert.equal((await reset(c.accounts.login("lee", "lee-password-1234")!)).status, 200);
  assert.equal(forgot, "203.0.113.21");
  assert.ok(hub.events.some((e) => e.event === "operator_reset" && e.actor === "lee" && e.from === "confirmed"));
});

test("sessions survive a restart; only token hashes are stored; ended sessions stay ended", () => {
  const f = join(tmp(), "users.json"), store = f.replace("users.json", "sessions.json");
  let now = Date.now();
  const a = new Accounts(f, () => now);
  a.create("root", "root-password-1234", "admin"); a.create("vic", "vic-password-1234", "viewer"); a.create("lee", "lee-password-1234", "approver");
  const root1 = a.login("root", "root-password-1234")!, root2 = a.login("root", "root-password-1234")!, vic = a.login("vic", "vic-password-1234")!, lee = a.login("lee", "lee-password-1234")!;
  const text = readFileSync(store, "utf8");
  for (const t of [root1, root2, vic, lee]) assert.ok(!text.includes(t), "no token on disk");
  if (process.platform !== "win32") assert.equal(statSync(store).mode & 0o777, 0o600);
  a.logout(root2); a.setRole("vic", "operator"); a.remove("lee");
  const b = new Accounts(f, () => now);
  assert.equal(b.session(root1)?.role, "admin");
  for (const t of [root2, vic, lee]) assert.equal(b.session(t), null);
  const hash = (JSON.parse(readFileSync(store, "utf8")) as { hash: string }[])[0].hash;
  assert.equal(b.session(hash), null, "the stored hash does not sign in");
  now += 13 * 3_600_000;
  assert.equal(new Accounts(f, () => now).session(root1), null, "expired");
  writeFileSync(store, "{broken");
  assert.equal(new Accounts(f, () => now).session(root1), null);
});

type Push = { streams: { stream: Record<string, string>; values: [string, string][] }[] };
test("log shipping: ECS lines with bounded labels, planted secrets masked, retries, refused batches dropped", async () => {
  const hub = signedHub(), pushes: Push[] = [], lines: string[] = [];
  let status = 503;
  hub.shipper = new LogShipper({ url: "http://loki.test/", engagement: () => "ENG-1", intervalMs: 60_000, log: (s) => lines.push(s), fetch: (async (u: string, i: RequestInit) => { assert.equal(u, "http://loki.test/loki/api/v1/push"); pushes.push(JSON.parse(String(i.body)) as Push); return new Response(null, { status }); }) as typeof fetch });
  const secret = "postgres://svc:Zk39vbn2MMqpLw81xx@db.example/x", issued = new Date().toISOString(); // a fixed date would expire
  hub.ingest([mkEvent("engine", { event: "honeytoken_issued", client: "203.0.113.5", state: "suspect", tokens: [secret], ts: issued } as never)]);
  await hub.shipper.flush(); await hub.shipper.flush();
  assert.equal(lines.length, 1, "one log line per outage");
  status = 204;
  await hub.shipper.flush();
  const s = pushes.at(-1)!.streams.find((x) => x.stream.component === "engine")!;
  assert.deepEqual(s.stream, { service: "antex", engagement: "ENG-1", component: "engine", antex_state: "suspect" });
  assert.equal(s.values[0][0], `${Date.parse(issued)}000000`);
  const ecs = JSON.parse(s.values[0][1]) as Record<string, unknown>;
  assert.equal(ecs["source.ip"], "203.0.113.5");
  assert.ok(!JSON.stringify(pushes).includes("Zk39vbn2MMqpLw81xx"));
  assert.ok([...hub.canaries.keys()].includes(secret), "the registry still has the real value");
  status = 400;
  hub.ingest([change("203.0.113.5", "suspect")]);
  await hub.shipper.flush();
  const n = pushes.length;
  await hub.shipper.flush();
  assert.equal(pushes.length, n, "a refused batch is not sent again");
  assert.match(lines.at(-1)!, /refused/);
});

// A GTFO stand-in, a control plane over HTTP and an edge with its own runtime: production's shape.
async function split() {
  const calls: { path: string; body: Record<string, any> }[] = [];
  const gtfo = await up(createServer((q, r) => { let b = ""; q.on("data", (d) => (b += d)); q.on("end", () => { calls.push({ path: q.url!, body: JSON.parse(b) }); r.end("{}"); }); }));
  const dir = tmp(), hub = signedHub(dir), ctl = await up(createControl(hub, { dataDir: dir, ingestToken: TOKEN }).server);
  hub.gtfoHook = new GtfoHook({ url: gtfo, token: TOKEN }, hub.leadup);
  const origin = await up(createServer((q, r) => { r.statusCode = q.url === "/missing" ? 404 : 200; r.end("hello"); }));
  const link = new HttpLink(ctl, TOKEN), rt = new EdgeRuntime(link, "secret-0123456789abcdef");
  await rt.tick();
  const edge = await up(createEdge({ app: { name: "shop", listen: "", real_origin: origin }, policy: rt.policy, secret: "secret-0123456789abcdef", engineUrl: "http://127.0.0.1:1", edgeToken: TOKEN, sink: (e) => link.send(e), classifier: rt.classifier, learner: rt.learner, trustForwardedFrom: ["127.0.0.1"] }).server);
  const get = async (ip: string, path: string) => { await (await fetch(edge + path, { headers: { ...browser, "x-forwarded-for": ip, cookie: "sid=cookie-secret" } })).text(); };
  return { calls, hub, link, rt, get, dir };
}

test("GTFO lead-up: a separate edge ships its ring buffer, metadata only, with the trigger and statuses", async () => {
  const { calls, hub, link, rt, get, dir } = await split(), ip = "203.0.113.30", reset = "A1".repeat(20);
  await get(ip, "/"); await get(ip, `/missing`); await get(ip, `/reset/${reset}?${reset}&user=alice-secret`);
  await get(ip, "/search?q=../../etc/passwd");
  await link.flush();
  await until(() => calls.length >= 2);
  assert.deepEqual(calls.map((c) => c.path), ["/api/signals/antex", "/api/ingest/leadup"]);
  assert.equal(calls[0].body.stage, "watch");
  assert.equal(calls[0].body.evidence.at(-1).signal, "attack_signature", "the evidence names the trigger");
  const entries = calls[1].body.entries as LeadupEntry[];
  assert.deepEqual(entries.map((e) => [e.path, e.status]), [["/", 200], ["/missing", 404], ["/reset/{token}", 200], ["/search", 0]]);
  assert.equal(entries[0].bytes, 5);
  assert.ok(entries[0].headerNames.includes("cookie"));
  for (const s of ["cookie-secret", reset, "alice-secret", "passwd"]) assert.ok(!JSON.stringify(entries).includes(s), `not in the lead-up: ${s}`);
  assert.ok(!hub.events.some((e) => e.event === "leadup") && !readFileSync(join(dir, "events.jsonl"), "utf8").includes('"leadup"'), "not in the event log");

  // Promoted somewhere else (a decoy): the edge learns it by sync and still hands over what it saw.
  const other = "203.0.113.31";
  await get(other, "/a");
  hub.ingest([change(other, "suspect", "decoy_listener")]);
  await rt.tick(); await link.flush();
  await until(() => calls.some((c) => c.path === "/api/ingest/leadup" && c.body.client === other));
  // Straight to confirmed: contain, plus the lead-up.
  const fast = "203.0.113.32";
  await get(fast, "/b");
  const v = rt.classifier.promote(fast, "confirmed", "D4_honeytoken_use", "")!;
  link.send(change(fast, v.to, v.signal)); await link.flush();
  await until(() => calls.filter((c) => c.body.client === fast).length === 2);
  assert.equal(calls.find((c) => c.body.client === fast)!.body.stage, "contain");
});

test("no lead-up leaves the edge unless GTFO is configured; a failing GTFO is logged once", async () => {
  const hub = signedHub(), rt = new EdgeRuntime(new LocalLink(hub), "secret-0123456789abcdef");
  await rt.tick();
  assert.equal(rt.classifier.onLeadup, null);
  assert.equal(rt.classifier.benign, null);
  const log: string[] = [];
  const hook = new GtfoHook({ url: "http://gtfo.test", token: "t" }, hub.leadup, (async () => new Response(null, { status: 401 })) as unknown as typeof fetch, (s) => log.push(s));
  await hook.onStateChange("1.2.3.4", "suspect", "x", []); await hook.onStateChange("1.2.3.4", "confirmed", "x", []);
  assert.deepEqual(log, ["GTFO relay failed: /api/signals/antex HTTP 401"]);
});

test("benign samples: opt-in, held back, only from clients that stay normal, no address", async () => {
  let now = 1_800_000_000_000;
  const e = (ua: string): LeadupEntry => ({ ts: new Date(now).toISOString(), method: "GET", path: "/p", queryKeys: ["k"], headerNames: ["accept"], ua, ja4: "t13d", status: 200, bytes: 1 });
  const b = new BenignSampler(() => now), all = () => true;
  b.offer("10.0.0.1", e("A")); b.offer("10.0.0.2", e("A")); b.offer("10.0.0.3", e("B"));
  assert.equal(b.due(all).length, 0);
  now += 11 * 60_000;
  const out = b.due((c) => c !== "10.0.0.3");
  assert.deepEqual(out.map((s) => s.ua), ["A"]);
  b.offer("10.0.0.1", e("A")); now += 11 * 60_000;
  assert.equal(b.due(all).length, 0, "once per fingerprint and hour");
  for (let i = 0; i < 10_000; i++) { b.offer("10.0.0.1", e(`ua${i}`)); if (i % 400 === 399) { now += 11 * 60_000; out.push(...b.due(all)); } }
  assert.ok(out.length <= 3_001, `daily cap: ${out.length}`);

  const { calls, hub, rt, link, get } = await split();
  const send = async () => { link.send(mkEvent("edge", { event: "benign_sample", client: "unknown", entries: [{ ...out[0], cookie: "x" }] })); await link.flush(); };
  await send();
  assert.equal(rt.classifier.benign, null, "off by default");
  hub.benignSample = true;
  await rt.tick();
  let clock = Date.now();
  rt.classifier.benign = new BenignSampler(() => clock);
  await get("203.0.113.60", "/shop?user=alice-secret");
  await get("203.0.113.61", "/.git/config");
  clock += 11 * 60_000;
  await rt.tick(); await link.flush();
  await until(() => calls.some((c) => c.body.antex_state === "normal"));
  const normal = calls.filter((c) => c.body.antex_state === "normal");
  assert.equal(normal.length, 1);
  assert.equal(normal[0].path, "/api/ingest/leadup");
  assert.deepEqual([normal[0].body.client, normal[0].body.entries.map((x: LeadupEntry) => [x.path, x.status])], ["benign", [["/shop", 200]]]);
  assert.ok(!/203\.0\.113|alice-secret|cookie-secret/.test(JSON.stringify(normal)));
  assert.ok(!hub.events.some((x) => x.event === "benign_sample"));
});

test("engine content: two people sign the template and personas; the engine accepts nothing else", async () => {
  const hub = signedHub(), rt = new EdgeRuntime(new LocalLink(hub), "secret-0123456789abcdef"), cfg = engineCfg();
  hub.ingest([mkEvent("engine", { event: "engine_content", client: "control", items: contentItems(cfg) })]);
  assert.ok(!hub.events.some((e) => e.event === "engine_content"));
  await rt.tick();
  assert.equal(rt.checkContent(engineCfg()).ok, false, "the signed flag in the file proves nothing");
  const cs = hub.proposeEngineContent("dana");
  assert.equal(cs.length, 1 + cfg.personas.length);
  assert.throws(() => hub.proposeEngineContent("dana"), /awaiting/);
  assert.throws(() => hub.signCandidate(cs[0].id, "dana"), /SOD_VIOLATION/);
  hub.signCandidate(cs[0].id, "lee");
  await rt.tick();
  assert.equal(rt.checkContent(engineCfg()).ok, false, "a persona is needed too");
  hub.signCandidate(cs[1].id, "lee");
  await rt.tick();
  const c = engineCfg();
  assert.equal(rt.checkContent(c).ok, true);
  assert.deepEqual(c.personas.map((p) => p.signed), [true, false, false]);
  assert.deepEqual(hub.engineContentView().map((v) => v.status), ["signed", "signed", "awaiting", "awaiting"]);
  assert.equal(hub.allVariants().filter((v) => v.slot.startsWith("engine.")).length, 0, "not a learning variant");
  const edited = engineCfg(); edited.template.tables[0].rows++;
  assert.equal(rt.checkContent(edited).ok, false, "an edit needs a new signature");
});

test("engine honeytokens land in the canary registry and reach the edges", async () => {
  const hub = signedHub(), cfg = engineCfg(), seen: AntexEvent[] = [];
  const eng = createEngine({ ...cfg, secret: "secret-0123456789abcdef", edgeToken: TOKEN, mode: "deceive", timeScale: 0.001 }, { onEvent: (e) => { seen.push(e as unknown as AntexEvent); hub.ingest([{ ...(e as unknown as AntexEvent), component: "engine" }]); } });
  const url = await up(eng.server);
  await (await fetch(`${url}/.env`, { headers: { "x-antex-edge-token": TOKEN, "x-antex-client": "203.0.113.40", "x-antex-state": "confirmed" } })).text();
  const tokens = seen.flatMap((e) => (e.tokens as string[] | undefined) ?? []);
  assert.ok(tokens.length > 0, "the engine issued a token");
  for (const t of tokens) assert.equal(hub.canaries.get(t)?.source, "engine");
  const rt = new EdgeRuntime(new LocalLink(hub), "secret-0123456789abcdef");
  await rt.tick();
  assert.equal(rt.classifier.honey.find(tokens[0])?.issuedTo, "203.0.113.40");
});

test("the link works over https with a private CA (NODE_EXTRA_CA_CERTS), by IP address, and names a certificate problem", async (t) => {
  const dir = tmp(), cert = join(dir, "c.pem"), key = join(dir, "k.pem");
  const mint = spawnSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=antex", "-addext", "subjectAltName=IP:127.0.0.1"]);
  if (mint.status !== 0 || !existsSync(cert)) return t.skip("openssl not found");
  const hub = signedHub(dir), url = (await up(createControl(hub, { dataDir: dir, ingestToken: TOKEN, tls: { cert: readFileSync(cert), key: readFileSync(key) } }).server)).replace("http:", "https:");
  const child = `const { HttpLink } = await import(${JSON.stringify(new URL("../src/shared/link.ts", import.meta.url).href)});
    const { EdgeRuntime } = await import(${JSON.stringify(new URL("../src/edge/runtime.ts", import.meta.url).href)});
    const link = new HttpLink(${JSON.stringify(url)} + "/", ${JSON.stringify(TOKEN)}, console.log), rt = new EdgeRuntime(link, "secret-0123456789abcdef", undefined, console.log);
    await rt.tick(); console.log("mode", rt.policy()?.mode);
    link.send({ ts: new Date().toISOString(), event: "client_seen", component: "edge", client: "203.0.113.50" }); await link.flush(); process.exit(0);`;
  const run = (extra: Record<string, string>) => new Promise<string>((r) => { const { NODE_EXTRA_CA_CERTS: _x, ...env } = process.env; const p = spawn(process.execPath, ["--input-type=module", "-e", child], { env: { ...env, ...extra } }); let o = ""; p.stdout.on("data", (d) => (o += d)); p.stderr.on("data", (d) => (o += d)); p.on("close", () => r(o)); });
  const good = await run({ NODE_EXTRA_CA_CERTS: cert });
  assert.match(good, /mode deceive/);
  assert.ok(hub.profiles.has("203.0.113.50"));
  const bad = await run({});
  assert.match(bad, /control plane not reachable: fetch failed: DEPTH_ZERO_SELF_SIGNED_CERT/);
  assert.match(bad, /mode undefined/);
});

test("path and query-key secrets are redacted, ordinary segments are not", () => {
  assert.equal(redactTokens("/api/v2/orders/12345/items"), "/api/v2/orders/12345/items");
  assert.equal(redactTokens(`/invite/${"x".repeat(32)}/open`), "/invite/{token}/open");
});
