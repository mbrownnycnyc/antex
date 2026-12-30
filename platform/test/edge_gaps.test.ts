// Edge behaviour in front of real applications: slow origins, proxy chains, excluded bodies, large and
// broken responses, WebSockets.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type RequestListener, type Server } from "node:http";
import { connect, type AddressInfo, type Socket } from "node:net";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createEdge, forwardedClient, type XffOrder } from "../src/edge/edge.ts";
import { Classifier } from "../src/edge/classifier.ts";
import { Learner } from "../src/learn/learn.ts";
import { parsePolicy, policyHash, validate, type ModuleMode, type ProtectedApp } from "../src/shared/policy.ts";
import type { AntexEvent } from "../src/shared/events.ts";

const text = readFileSync(fileURLToPath(new URL("../../config/antex.local.yaml", import.meta.url)), "utf8");
const listen = (s: Server) => new Promise<number>((r) => s.listen(0, "127.0.0.1", () => r((s.address() as AddressInfo).port)));

async function lab(origin: RequestListener, app: Partial<ProtectedApp> = {}, o: { mode?: ModuleMode; xffOrder?: XffOrder; onUpgrade?: (req: IncomingMessage, s: Socket) => void } = {}) {
  const os = createServer(origin);
  if (o.onUpgrade) os.on("upgrade", o.onUpgrade as never);
  const protectedApp: ProtectedApp = { name: "shop", listen: "127.0.0.1:0", real_origin: `http://127.0.0.1:${await listen(os)}`, ...app };
  const policy = { ...parsePolicy(text), mode: o.mode ?? ("deceive" as ModuleMode), protected_apps: [protectedApp] };
  const classifier = new Classifier(policy), events: AntexEvent[] = [];
  const edge = createEdge({ app: protectedApp, policy: () => policy, secret: "edge-gaps-secret-0123456789", engineUrl: "http://127.0.0.1:1", edgeToken: "t".repeat(20), sink: (e) => events.push(e), classifier, learner: new Learner("k"), trustForwardedFrom: ["127.0.0.1"], xffOrder: o.xffOrder });
  const port = await listen(edge.server);
  return { url: `http://127.0.0.1:${port}`, port, policy, classifier, events, close: () => { for (const s of [edge.server, os]) { s.closeAllConnections(); s.close(); } } };
}
const browser = (ip: string) => ({ "x-forwarded-for": ip, "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/130", "accept-language": "en", "sec-ch-ua": '"Chromium";v="130"', "sec-fetch-mode": "cors" });

test("policy: the per-app options are validated and do not change the hash of older policies", () => {
  const p = parsePolicy(text);
  assert.equal(policyHash(p), policyHash(parsePolicy(text)));
  assert.ok(!("websockets" in p.protected_apps[0]));
  const bad = { ...p, protected_apps: [{ ...p.protected_apps[0], origin_timeout_seconds: 0, websockets: "yes" as never, body_scan_exclude: ["chat"] }] };
  assert.equal(validate(bad).filter((e) => e.startsWith("protected_apps.")).length, 3);
  assert.deepEqual(validate({ ...p, protected_apps: [{ ...p.protected_apps[0], origin_timeout_seconds: 120, websockets: true, body_scan_exclude: ["/_matrix/"] }] }), []);
});

test("origin timeout is per app", async () => {
  const slow: RequestListener = (_q, res) => { setTimeout(() => res.end("late"), 1_600); };
  const short = await lab(slow, { origin_timeout_seconds: 1 }), long = await lab(slow, { origin_timeout_seconds: 5 });
  assert.equal((await fetch(short.url, { headers: browser("10.1.0.1") })).status, 502);
  assert.equal(await (await fetch(long.url, { headers: browser("10.1.0.1") })).text(), "late");
  short.close(); long.close();
});

test("x-forwarded-for: right to left stops at the first hop no trusted proxy vouched for", () => {
  const t = ["10.0.0.1", "172.16.0.0/12"], right = (peer: string, h: string) => forwardedClient(peer, h, t, "rightmost");
  assert.equal(right("10.0.0.1", "203.0.113.7"), "203.0.113.7");
  assert.equal(right("10.0.0.1", "1.2.3.4, 203.0.113.7, 172.18.0.5"), "203.0.113.7", "the forged first entry is ignored");
  assert.equal(right("10.0.0.1", "1.2.3.4, junk, 172.18.0.5"), "172.18.0.5");
  assert.equal(right("10.0.0.1", "203.0.113.7:51000"), "203.0.113.7");
  assert.equal(right("10.0.0.1", "[2001:db8::7]:443"), "2001:db8::7");
  assert.equal(right("10.0.0.1", "172.16.0.9"), "172.16.0.9", "a request that starts at a proxy");
  assert.equal(right("198.51.100.1", "1.2.3.4"), "198.51.100.1", "an untrusted peer cannot set the header");
  assert.equal(forwardedClient("10.0.0.1", "1.2.3.4, 203.0.113.7", t, "leftmost"), "1.2.3.4", "default, unchanged");
});

test("x-forwarded-for: the default order reports once that clients can choose their address", async () => {
  const l = await lab((_q, res) => res.end("ok")), r = await lab((_q, res) => res.end("ok"), {}, { xffOrder: "rightmost" });
  for (const x of [l, r]) for (let i = 0; i < 2; i++) await (await fetch(x.url, { headers: browser("10.1.0.9, 10.1.0.2") })).text();
  await (await fetch(l.url, { headers: browser("10.1.0.3") })).text();
  assert.equal(l.events.filter((e) => e.event === "xff_ambiguous").length, 1);
  assert.equal(r.events.filter((e) => e.event === "xff_ambiguous").length, 0);
  assert.ok(l.classifier.clients.has("10.1.0.9") && r.classifier.clients.has("10.1.0.2") && !r.classifier.clients.has("10.1.0.9"));
  l.close(); r.close();
});

test("bodies under body_scan_exclude carry no signal; other paths and the URL are still classified", async () => {
  const l = await lab((q, res) => { q.resume(); q.on("end", () => res.end("{}")); }, { body_scan_exclude: ["/_matrix/"] });
  const post = async (ip: string, path: string) => (await fetch(l.url + path, { method: "POST", headers: browser(ip), body: "try: ' or 1=1 -- ; cat /etc/passwd" })).text();
  for (let i = 0; i < 4; i++) await post("10.1.0.4", "/_matrix/send?ts=1");
  assert.equal(l.classifier.record("10.1.0.4").state, "normal");
  await post("10.1.0.5", "/search");
  assert.notEqual(l.classifier.record("10.1.0.5").state, "normal");
  await post("10.1.0.6", "/_matrix/x?q=../../etc/passwd");
  assert.equal(l.classifier.record("10.1.0.6").state, "suspect");
  l.close();
});

test("responses reach a client whole: large public files, event streams, and a page too big for a lure", async () => {
  const big = Buffer.alloc(3_000_000, "x");
  const l = await lab((q, res) => {
    if (q.url === "/events") { res.writeHead(200, { "content-type": "text/event-stream" }); res.write("data: 1\n\n"); return; }
    if (q.url === "/cut") { res.writeHead(200, { "content-length": "1000" }); res.write("part"); setTimeout(() => res.destroy(), 50); return; }
    res.writeHead(200, { "content-type": q.url === "/page" ? "text/html" : "application/octet-stream", "content-length": String(big.length) }); res.end(big);
  });
  const file = await fetch(`${l.url}/app.bin`, { headers: browser("10.1.0.7") });
  assert.equal(file.headers.get("content-length"), String(big.length));
  assert.equal((await file.arrayBuffer()).byteLength, big.length);
  const ev = await fetch(`${l.url}/events`, { headers: browser("10.1.0.7") });
  const rd = ev.body!.getReader();
  assert.match(Buffer.from((await rd.read()).value!).toString(), /data: 1/, "delivered while the stream is open");
  await rd.cancel();
  await assert.rejects(async () => (await fetch(`${l.url}/cut`, { headers: browser("10.1.0.7") })).text(), "a broken response is not passed off as complete");
  assert.equal(l.classifier.record("10.1.0.7").state, "normal");
  l.classifier.promote("10.1.0.8", "suspect", "test", "");
  assert.equal((await (await fetch(`${l.url}/page`, { headers: browser("10.1.0.8") })).arrayBuffer()).byteLength, big.length);
  l.close();
});

// A minimal upgrade client: resolves with the status line and the open socket.
const ws = (port: number, ip: string) => new Promise<{ status: string; s: Socket; data: () => string }>((resolve) => {
  const s = connect(port, "127.0.0.1", () => s.write(`GET /live HTTP/1.1\r\nHost: shop\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: x\r\nX-Forwarded-For: ${ip}\r\nUser-Agent: Mozilla/5.0 Chrome/130\r\nAccept-Language: en\r\nSec-CH-UA: "Chromium"\r\n\r\n`));
  let b = "";
  s.on("error", () => {});
  s.on("data", (d) => { b += d; if (b.includes("\r\n\r\n")) resolve({ status: b.split("\r\n")[0], s, data: () => b }); });
});
const until = async (f: () => boolean, ms = 6_000) => { const t = Date.now(); while (!f()) { if (Date.now() - t > ms) throw new Error("timed out"); await new Promise((r) => setTimeout(r, 10)); } };

test("websockets: opt-in, tunnelled both ways, refused and cut by state", async () => {
  const seen: (string | undefined)[] = [];
  const onUpgrade = (q: IncomingMessage, s: Socket) => { seen.push(String(q.headers["x-forwarded-for"])); s.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: y\r\n\r\n"); s.on("data", (d) => s.write(`echo:${d}`)); s.on("error", () => {}); };
  const plain: RequestListener = (q, res) => { res.statusCode = 426; res.end(String(q.headers.upgrade ?? "no upgrade")); };
  const off = await lab(plain, {}, { onUpgrade }), on = await lab(plain, { websockets: true }, { onUpgrade });

  const no = await ws(off.port, "10.1.1.1");
  assert.match(no.status, / 426 /, "without the option the request is proxied as before");
  await until(() => no.data().includes("no upgrade"));
  no.s.destroy();

  const c = await ws(on.port, "10.1.1.2");
  assert.match(c.status, / 101 /);
  assert.match(c.data(), /sec-websocket-accept: y/i);
  c.s.write("hi");
  await until(() => c.data().includes("echo:hi"));
  assert.deepEqual(seen, ["10.1.1.2"]);

  let cut = false;
  c.s.on("close", () => { cut = true; });
  on.classifier.promote("10.1.1.2", "confirmed", "test", "");
  await until(() => cut);
  assert.match((await ws(on.port, "10.1.1.2")).status, / 404 /, "a confirmed client never reaches the primary");
  on.classifier.promote("10.1.1.2", "blocked", "test", "");
  assert.match((await ws(on.port, "10.1.1.2")).status, / 403 /);
  assert.equal(seen.length, 1);
  assert.ok(on.events.some((e) => e.websocket === true && e.route === "blocked"));

  const refused = await lab(plain, { websockets: true });
  assert.match((await ws(refused.port, "10.1.1.3")).status, / 426 /, "the origin's refusal is passed on");
  const down = await lab(plain, { websockets: true, real_origin: "http://127.0.0.1:1" });
  assert.match((await ws(down.port, "10.1.1.4")).status, / 502 /);
  for (const x of [off, on, refused, down]) x.close();
});
