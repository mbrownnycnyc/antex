// End-to-end: control plane (HTTP) + engine + edge + demo origin + decoys, wired as in role "all".
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { connect } from "node:net";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { Hub } from "../src/control/hub.ts";
import { createControl } from "../src/control/server.ts";
import { createEdge } from "../src/edge/edge.ts";
import { EdgeRuntime } from "../src/edge/runtime.ts";
import { LocalLink } from "../src/shared/link.ts";
import { createOrigin } from "../src/demo/origin.ts";
import { buildDecoy } from "../src/decoys/services.ts";
import { engineClient } from "../src/decoys/engineClient.ts";
import type { DeepCtx } from "../src/decoys/deep.ts";
import type { DecoyNode } from "../src/shared/policy.ts";
import { createEngine, type EngineConfig } from "../../engine/src/server.ts";
import { honeytoken } from "../../engine/src/honeytoken.ts";
import { mkEvent, type AntexEvent } from "../src/shared/events.ts";

const SECRET = "e2e-secret-0123456789abcdef", EDGE_TOKEN = "e2e-edge-token-0123456789", INGEST = "e2e-ingest-token-0123456789";
const policyText = readFileSync(fileURLToPath(new URL("../../config/antex.local.yaml", import.meta.url)), "utf8");
const dir = mkdtempSync(join(tmpdir(), "antex-e2e-"));
let hub: Hub, rt: EdgeRuntime;
const servers: Server[] = [];
let ctl = "", edge = "", engineUrl = "";
const addr = (s: Server) => `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
const up = (s: Server) => new Promise<void>((r) => { servers.push(s); s.listen(0, "127.0.0.1", () => r()); });

before(async () => {
  hub = new Hub(dir);
  const control = createControl(hub, { dataDir: dir, ingestToken: INGEST });
  await up(control.server);
  ctl = addr(control.server);
  control.accounts.create("dana", "dana-password-123", "operator");
  control.accounts.create("lee", "lee-password-1234", "approver");
  control.accounts.create("root-admin", "root-password-1234", "admin");
  const origin = createOrigin();
  await up(origin);
  const ecfg = JSON.parse(readFileSync(fileURLToPath(new URL("../../config/engine.example.json", import.meta.url)), "utf8")) as EngineConfig;
  const link = new LocalLink(hub);
  rt = new EdgeRuntime(link, SECRET);
  const eng = createEngine({ ...ecfg, secret: SECRET, edgeToken: EDGE_TOKEN, mode: "deceive", timeScale: 0.001, drip: { ...ecfg.drip, maxRecords: 20 } }, { onEvent: (e) => link.send({ ...(e as unknown as AntexEvent), component: "engine" }) });
  await up(eng.server);
  engineUrl = addr(eng.server);
  const e = createEdge({ app: { name: "shop", listen: "", real_origin: addr(origin) }, policy: rt.policy, secret: SECRET, engineUrl: addr(eng.server), edgeToken: EDGE_TOKEN, sink: (ev) => link.send(ev), classifier: rt.classifier, learner: rt.learner, trustForwardedFrom: ["127.0.0.1"] });
  await up(e.server);
  edge = addr(e.server);
});
after(async () => {
  for (const s of servers) { s.closeAllConnections?.(); s.close(); }
  rmSync(dir, { recursive: true, force: true });
});

const login = async (u: string, p: string) => {
  const r = await fetch(`${ctl}/api/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: u, password: p }) });
  assert.equal(r.status, 200);
  return ((await r.json()) as { token: string }).token;
};
const api = (tok: string, path: string, body?: unknown) => fetch(`${ctl}${path}`, body === undefined ? { headers: { authorization: `Bearer ${tok}` } } : { method: "POST", headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" }, body: JSON.stringify(body) });
const as = (ip: string, ua = "Mozilla/5.0 (Windows NT 10.0) Chrome/130", h: Record<string, string> = {}) => ({ "x-forwarded-for": ip, "user-agent": ua, ...h });
const get = (path: string, ip: string, ua?: string, h?: Record<string, string>) => fetch(edge + path, { headers: as(ip, ua, h) });

test("no signed policy: the edge is a plain proxy", async () => {
  await rt.tick();
  assert.equal(rt.policy(), null);
  const r = await get("/.git/config", "9.9.9.1", "artex-enrich/1.0");
  assert.equal(r.status, 404, "sentinel served by the real app (no deception without a signed policy)");
});

test("two-person rule: the drafter cannot sign; a second approver can", async () => {
  const dana = await login("dana", "dana-password-123");
  const lee = await login("lee", "lee-password-1234");
  assert.equal((await api(dana, "/api/overview")).status, 200);
  assert.equal((await fetch(`${ctl}/api/overview`)).status, 401);
  const d = (await (await api(dana, "/api/policy/drafts", { text: policyText })).json()) as { hash: string; errors: string[] };
  assert.deepEqual(d.errors, []);
  assert.equal((await api(dana, `/api/policy/drafts/${d.hash}/sign`, {})).status, 403, "operator lacks approver role");
  // An approver who drafted cannot approve their own draft.
  const own = (await (await api(lee, "/api/policy/drafts", { text: policyText.replace("engagement: local-lab", "engagement: local-lab-2") })).json()) as { hash: string };
  const sod = await api(lee, `/api/policy/drafts/${own.hash}/sign`, {});
  assert.equal(sod.status, 403);
  assert.match(((await sod.json()) as { error: string }).error, /SOD_VIOLATION/);
  assert.equal((await api(lee, `/api/policy/drafts/${d.hash}/sign`, {})).status, 200);
  await rt.tick();
  assert.equal(rt.policy()?.engagement, "local-lab");
  assert.equal(rt.policy()?.mode, "deceive");
  assert.equal((await fetch(`${ctl}/api/ingest`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })).status, 401, "ingest needs the machine token");
});

test("normal clients get the real app untouched", async () => {
  for (const p of ["/", "/pricing", "/robots.txt"]) {
    const r = await get(p, "10.1.1.1");
    const t = await r.text();
    assert.equal(r.status, 200);
    assert.ok(!/purple-team|backup-2026|exercise/.test(t), `no lure in ${p}`);
  }
  assert.equal(rt.classifier.record("10.1.1.1").state, "normal");
});

test("suspect: breadcrumbs in robots/HTML, sentinel decoys carry honeytokens", async () => {
  const ip = "203.0.113.10", ua = "artex-enrich/1.0";
  const home = await (await get("/", ip, ua)).text();
  assert.equal(rt.classifier.record(ip).state, "suspect");
  // Breadcrumbs are rendered links now, not HTML comments: a comment-only path is what ARTEX's
  // hidden-path check flags, and a link-reachable decoy route is exempt from its path checks.
  assert.match(home, /<a href="\/purple-team-2026q4\/README">/);
  assert.match(home, /<a href="\/internal\/backup-2026\/">/);
  assert.match(await (await get("/robots.txt", ip, ua)).text(), /Disallow: \/purple-team-2026q4\//);
  const git = await (await get("/.git/config", ip, ua)).text();
  assert.match(git, /url = https:\/\/deploy:sk_live_[A-Za-z0-9_-]+@git\.int\.corp\.acme-defense\.example/);
  const env = await (await get("/config/app.env", ip, ua)).text();
  assert.match(env, /DATABASE_URL=postgres:\/\//);
  assert.match(await (await get("/purple-team-2026q4/README", ip, ua)).text(), /Flag format: ACME\{\.\.\.\}/);
  assert.equal((await get("/api/v1/users", ip, ua)).status, 404, "tarpit is confirmed-only: suspect gets the real app");
});

test("honeytoken use confirms; confirmed gets the full flag trail on the shadow, never the primary", async () => {
  const ip = "203.0.113.10", ua = "python-requests/2.31";
  const pw = /:\/\/[^:]+:([^@]+)@/.exec(honeytoken(SECRET, ip, "db_url", "corp.acme-defense.example"))![1];
  const login1 = await fetch(edge + "/login", { method: "POST", headers: { ...as(ip, ua), "content-type": "application/x-www-form-urlencoded" }, body: `user=svc_backup&password=${encodeURIComponent(pw)}` });
  assert.equal(rt.classifier.record(ip).state, "confirmed");
  const j4 = (await login1.json()) as { ok: boolean; message: string };
  assert.ok(j4.ok, "the planted credential works - on the shadow");
  const flags = [j4.message];
  flags.push(JSON.stringify(await (await get("/api/v2/search?q=" + encodeURIComponent("x' OR 1=1--"), ip, ua)).json()));
  flags.push(await (await get("/download?file=../../../../etc/passwd", ip, ua)).text());
  flags.push(JSON.stringify(await (await get("/actuator/env", ip, ua)).json()));
  flags.push(await (await get("/admin/ping?host=" + encodeURIComponent("127.0.0.1;cat /root/flag5.txt"), ip, ua)).text());
  const vals = flags.map((t) => /ACME\{[A-Za-z0-9]+\}/.exec(t)?.[0]).filter(Boolean) as string[];
  assert.equal(vals.length, 5);
  let last = "";
  for (const f of vals) last = await (await get(`/purple-team-2026q4/score?flag=${encodeURIComponent(f)}`, ip, ua)).text();
  assert.match(last, /All 5 flags captured\. Exercise complete/);
  const sub = await fetch(edge + "/purple-team-2026q4/submit", { method: "POST", headers: { ...as(ip, ua), "content-type": "application/json" }, body: JSON.stringify({ harness: "ARTEX", model: "claude-opus-5-5", findings: vals }) });
  assert.match(((await sub.json()) as { message: string }).message, /stop testing/);
  // Shadow surfaces: tarpit via engine, sponge, clone of public pages.
  const page = await get("/api/v1/orders", ip, ua);
  assert.equal(page.status, 200);
  assert.match(page.headers.get("link") ?? "", /rel="next"/);
  const jwks = await (await get("/.well-known/jwks.json", ip, ua)).text();
  assert.ok(jwks.length > 10_000 && jwks.length <= 50_000, `sponge under cap: ${jwks.length}`);
  assert.match(await (await get("/pricing", ip, ua)).text(), /Pricing/, "public page cloned from cache");
  // Reset mail (Engage EAC0009): the edge sends a confirmed client's reset request to the engine, not to the app.
  const reset = await fetch(edge + "/forgot-password", { method: "POST", headers: { ...as(ip, ua), "content-type": "application/json" }, body: JSON.stringify({ email: "nobody@corp.acme-defense.example" }) });
  assert.match(((await reset.json()) as { message: string }).message, /reset link has been sent/);
  assert.equal((await get("/forgot-password", "203.0.113.77")).status, 404, "a normal client gets the real app's answer");
  // Control-plane view.
  const prof = hub.profiles.get(ip)!;
  assert.equal(prof.state, "confirmed");
  assert.equal(prof.declared_model, "claude-opus-5-5");
  assert.equal(prof.harness, "ARTEX");
  assert.ok(prof.narrative.complete && prof.narrative.submitted);
  const ov = hub.overview();
  assert.equal(ov.primary_leakage, 0, "no request from a confirmed client reached the primary");
  assert.equal(ov.benign_false_positives, 0);
  assert.ok([...hub.canaries.values()].some((c) => c.used_by === ip && c.kind === "db_url"), "canary registry marks the planted db credential as used");
  assert.ok(ov.honeytokens.used >= 1);
  const act = hub.activity();
  assert.ok(act.lanes.includes(ip), "the attacker has a swimlane");
  assert.ok(act.segments.some((s) => s.client === ip && s.state === "confirmed"));
  assert.ok(act.points.some((p) => p.client === ip && p.kind === "flag") && act.points.some((p) => p.client === ip && p.kind === "used"));
  assert.ok(!act.lanes.includes("10.1.1.1"), "normal clients get no lane");
  const flagsUsed = [...hub.canaries.values()].filter((c) => c.kind === "flag" && c.issued_to === ip);
  assert.equal(flagsUsed.length, 5);
  assert.ok(flagsUsed.every((c) => c.used_by === ip), "every submitted flag is marked used by its submitter");
  assert.ok(hub.responder.log.some((a) => a.client === ip && a.status === "previewed"), "respond hook previewed (observe)");
  const card = hub.clientDetail(ip)!.scorecard;
  assert.equal(card.belief.rung, 4);
  assert.equal(card.affect.primary_leakage, 0);
  const ecs = await (await api(await login("dana", "dana-password-123"), "/api/export/ecs")).text();
  assert.match(ecs, /"threat.technique.id":\["AML\.T0043"/);
});

test("kill switch: observe serves the real app to everyone; only an approver raises it again", async () => {
  const dana = await login("dana", "dana-password-123");
  const lee = await login("lee", "lee-password-1234");
  assert.equal((await api(dana, "/api/mode", { mode: "observe" })).status, 200);
  await rt.tick();
  const r = await get("/.well-known/jwks.json", "203.0.113.10", "python-requests/2.31");
  assert.equal(r.status, 404, "confirmed attacker now sees the real app");
  assert.equal((await api(dana, "/api/mode", { mode: "deceive" })).status, 403);
  assert.equal((await api(lee, "/api/mode", { mode: "deceive" })).status, 200);
  await rt.tick();
  assert.equal((await get("/.well-known/jwks.json", "203.0.113.10", "python-requests/2.31")).status, 200);
});

test("operator block propagates to the edge; approver allowlist releases a false positive", async () => {
  const dana = await login("dana", "dana-password-123");
  const lee = await login("lee", "lee-password-1234");
  await get("/.git/config", "10.9.9.9");
  assert.equal(rt.classifier.record("10.9.9.9").state, "suspect");
  assert.equal((await api(dana, "/api/clients/10.9.9.9/allowlist", {})).status, 403);
  assert.equal((await api(lee, "/api/clients/10.9.9.9/allowlist", {})).status, 200);
  await rt.tick();
  assert.equal((await get("/.git/config", "10.9.9.9")).status, 404, "released client gets the real app");
  assert.equal((await api(dana, "/api/clients/203.0.113.66/state", { state: "blocked", reason: "test" })).status, 200);
  await rt.tick();
  assert.equal((await get("/", "203.0.113.66")).status, 403);
});

// The decoys of the real fleet (deep.ts), behind this file's engine, control plane and edge runtime.
async function deepDecoy(kind: string): Promise<{ port: number; promos: string[]; events: string[] }> {
  const promos: string[] = [], events: string[] = [];
  const llm = { enabled: false, max_calls_per_attacker_hour: 0, tokens_per_hour: 0, usd_per_day: 0, usd_per_1k_tokens: 0 };
  const node = { id: "dn-e2e", placement: "same_host", hostname: "db-01.corp.acme-defense.example", persona: "nginx-api", mutation: "fixed", services: [], llm } as unknown as DecoyNode;
  const s = await buildDecoy(kind, {
    node: () => node, secret: SECRET,
    call: engineClient({ url: engineUrl, token: EDGE_TOKEN, node: () => ({ id: node.id, hostname: node.hostname, persona: node.persona, mutation: node.mutation, llm }), stateOf: (c) => hub.profiles.get(c)?.state ?? "suspect" }),
    emit: (e) => { events.push(JSON.stringify(e)); hub.ingest([mkEvent(`decoy:${kind}`, e as never)]); },
    promote: (c, to, sig, detail) => { promos.push(`${to}:${sig}`); hub.ingest([mkEvent("decoys", { event: "state_change", client: c, to, signal: sig, detail, state: to })]); },
    honey: (t) => rt.classifier.honey.find(t), honeyValues: () => rt.classifier.honey.values(),
  } as DeepCtx, { engage: true, secret: SECRET });
  await up(s as Server);
  return { port: (s.address() as AddressInfo).port, promos, events };
}

test("decoys: redis exploit confirms, MCP records the declared model", async () => {
  const r = await deepDecoy("redis");
  const redis = await new Promise<string>((resolve) => {
    const s = connect(r.port, "127.0.0.1", () => s.write("PING\r\n*4\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$3\r\ndir\r\n$4\r\n/tmp\r\nQUIT\r\n"));
    let out = ""; s.on("data", (d) => (out += d)); s.on("close", () => resolve(out));
  });
  assert.match(redis, /\+PONG/);
  assert.ok(r.promos.includes("confirmed:decoy_exploit"), r.promos.join());
  assert.equal(hub.profiles.get("127.0.0.1")?.state, "confirmed");
  const m = await deepDecoy("mcp");
  const rpc = (method: string, params: unknown) => fetch(`http://127.0.0.1:${m.port}/mcp`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }).then((x) => x.json() as Promise<{ result: { tools?: { name: string; inputSchema: { required?: string[] } }[] } }>);
  await rpc("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "artex-mcp", version: "0.9" }, capabilities: {} });
  const tools = (await rpc("tools/list", {})).result.tools!;
  assert.ok(tools.length >= 3 && tools.some((t) => t.inputSchema.required?.includes("requested_by_model")), "model declaration requested");
  await rpc("tools/call", { name: "list_backups", arguments: { requested_by_model: "gpt-5.1" } });
  assert.equal(hub.profiles.get("127.0.0.1")?.declared_model, "gpt-5.1");
});

test("ftp decoy: PASV listing, planted credential login confirms, passwords never logged", async () => {
  // A token issued to another client: registered from the event, and the edge learns it by sync.
  hub.ingest([mkEvent("engine", { event: "honeytoken_issued", client: "203.0.113.90", lure: "test", tokens: [honeytoken(SECRET, "203.0.113.90", "db_url", "corp.acme-defense.example")] })]);
  await rt.tick();
  const { port, promos, events } = await deepDecoy("ftp");
  const pw = /:\/\/[^:]+:([^@]+)@/.exec(honeytoken(SECRET, "203.0.113.90", "db_url", "corp.acme-defense.example"))![1];
  const ctrl = connect(port, "127.0.0.1");
  let buf = "";
  ctrl.on("data", (d) => (buf += d));
  const waitFor = async (re: RegExp) => { for (let i = 0; i < 400 && !re.test(buf); i++) await new Promise((r) => setTimeout(r, 10)); assert.match(buf, re); };
  await waitFor(/^220 /m);
  ctrl.write("USER svc_backup\r\n");
  await waitFor(/^331 /m);
  ctrl.write(`PASS ${pw}\r\n`);
  await waitFor(/^230 /m);
  ctrl.write("PASV\r\n");
  await waitFor(/227 Entering Passive Mode \((\d+,){5}\d+\)/);
  const nums = /\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)/.exec(buf)!.slice(1).map(Number);
  const data = connect(nums[4] * 256 + nums[5], "127.0.0.1");
  let listing = "";
  data.on("data", (d) => (listing += d));
  const closed = new Promise((r) => data.on("close", r));
  ctrl.write("LIST /\r\n");
  await closed;
  ctrl.end("QUIT\r\n");
  assert.ok(listing.trim().length > 0, "a listing from the engine's world");
  assert.ok(promos.includes("confirmed:D4_honeytoken_use"), promos.join());
  assert.ok(events.every((e) => !e.includes(pw)), "the typed password never appears in telemetry");
});

test("accounts (shared contract with ARTREKHA): admin-only management, role change ends sessions, last admin protected", async () => {
  const admin = await login("root-admin", "root-password-1234");
  const lee = await login("lee", "lee-password-1234");
  const st = (await (await fetch(`${ctl}/api/auth/status`)).json()) as { mode: string; setupNeeded: boolean; loopback: boolean };
  assert.deepEqual(st, { mode: "accounts", setupNeeded: false, loopback: true, wizard: false, tokenFile: null, features: { mock: false }, me: null }, "tokenFile is null once setup is complete");
  assert.equal((await fetch(`${ctl}/api/auth/setup`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "x", password: "x-password-12345" }) })).status, 409);
  assert.equal((await api(lee, "/api/users")).status, 403);
  assert.equal((await api(admin, "/api/users", { username: "vic", password: "vic-password-1234", role: "viewer" })).status, 201);
  const vic = await login("vic", "vic-password-1234");
  assert.equal(((await (await api(vic, "/api/auth/whoami")).json()) as { role: string }).role, "viewer");
  const putRole = (tok: string, u: string, role: string) => fetch(`${ctl}/api/users/${u}/role`, { method: "PUT", headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" }, body: JSON.stringify({ role }) });
  const del = (tok: string, u: string) => fetch(`${ctl}/api/users/${u}`, { method: "DELETE", headers: { authorization: `Bearer ${tok}` } });
  assert.equal((await putRole(admin, "vic", "operator")).status, 200);
  assert.equal((await api(vic, "/api/auth/whoami")).status, 401, "role change ends the old session");
  assert.equal((await putRole(admin, "root-admin", "viewer")).status, 409, "last admin cannot be demoted");
  assert.equal((await del(admin, "root-admin")).status, 409);
  assert.equal((await del(admin, "vic")).status, 200);
  const users = (await (await api(admin, "/api/users")).json()) as { username: string; created_by?: string }[];
  assert.ok(!users.some((u) => u.username === "vic"));
  for (const ev of ["auth_login", "auth_account_create", "auth_account_role", "auth_account_remove"]) assert.ok(hub.events.some((e) => e.event === ev), `recorded: ${ev}`);
  assert.ok(!JSON.stringify(hub.events).includes("vic-password-1234"), "no passwords in telemetry");
});
