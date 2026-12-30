// First-run wizard: token gate off-loopback, 410 after completion, generated policy validates, never deceive.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import { IncomingMessage, ServerResponse, type Server } from "node:http";
import { Socket } from "node:net";
import { Hub } from "../src/control/hub.ts";
import { createControl } from "../src/control/server.ts";
import { buildPolicyYaml, parseSetup } from "../src/control/setup.ts";
import { parsePolicy, validate } from "../src/shared/policy.ts";

const dir = mkdtempSync(join(tmpdir(), "antex-setup-"));
let hub: Hub, server: Server, base = "", token = "";
const NAT = { "x-forwarded-for": "192.0.2.50" }; // simulates a non-loopback client (Docker bridge / NAS LAN)
const j = { "content-type": "application/json" };
const call = (path: string, body?: unknown, headers: Record<string, string> = {}) =>
  fetch(base + path, body === undefined ? { headers } : { method: "POST", headers: { ...j, ...headers }, body: JSON.stringify(body) });
const answers = (over: Record<string, unknown> = {}) => ({
  engagement: "home-nas", owned_domains: ["lab.example.com"], roe_ack: true,
  origin: { name: "app", upstream: "http://192.0.2.20:8080", listen: "0.0.0.0:8080", trusted_xff: ["172.18.0.1"] },
  decoys: [{ kind: "redis", port: 6379 }, { kind: "ftp", port: 2121 }, { kind: "ssh", port: 2222 }, { kind: "mcp", port: 8931 }],
  ...over,
});

before(async () => {
  hub = new Hub(dir);
  const c = createControl(hub, { dataDir: dir, ingestToken: "setup-ingest-token-0123456789", features: [] });
  token = c.ensureSetupToken()!;
  server = c.server;
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => { server.closeAllConnections?.(); server.close(); rmSync(dir, { recursive: true, force: true }); });

test("setup token is written to the data dir and gates non-loopback clients", async () => {
  assert.match(token, /^[A-Za-z0-9_-]{20,}$/);
  assert.equal(readFileSync(join(dir, "setup-token"), "utf8").trim(), token);
  const st = (await (await call("/api/auth/status", undefined, NAT)).json()) as { wizard: boolean; loopback: boolean; features: { mock: boolean } };
  assert.equal(st.wizard, true);
  assert.equal(st.loopback, false);
  assert.equal(st.features.mock, false, "no flag: no way into mock");
  assert.equal((await call("/api/setup/state", undefined, NAT)).status, 403, "token required off-loopback");
  assert.equal((await call("/api/setup/state", undefined, { ...NAT, "x-setup-token": "wrong-token" })).status, 403);
  assert.equal((await call("/api/setup/admin", { username: "admin", password: "admin-password-123" }, NAT)).status, 403);
  assert.equal((await call("/api/setup/state", undefined, { ...NAT, "x-setup-token": token })).status, 200);
  assert.equal((await call("/api/setup/state")).status, 200, "loopback needs no token");
});

// Drives the request handler directly with a fake peer address (a real non-loopback socket is not
// available on a workstation): no forwarding headers, no token, remote address 192.0.2.50.
function fakeRemote(method: string, url: string, remote: string, headers: Record<string, string> = {}, payload?: unknown): Promise<number> {
  const sock = new Socket();
  Object.defineProperty(sock, "remoteAddress", { value: remote });
  const req = new IncomingMessage(sock);
  req.method = method; req.url = url; req.headers = payload === undefined ? headers : { "content-type": "application/json", ...headers };
  if (payload !== undefined) req.push(JSON.stringify(payload));
  req.push(null);
  const res = new ServerResponse(req);
  return new Promise((resolve) => {
    res.writeHead = ((code: number) => { resolve(code); return res; }) as never;
    res.end = (() => res) as never;
    server.emit("request", req, res);
  });
}

test("non-loopback peer without a token is refused (403) on every setup route", async () => {
  const peer = "192.0.2.50";
  assert.equal(await fakeRemote("GET", "/api/setup/state", peer), 403);
  assert.equal(await fakeRemote("POST", "/api/setup/admin", peer, {}, { username: "intruder", password: "intruder-password-1" }), 403);
  assert.equal(await fakeRemote("POST", "/api/setup/preview", peer, {}, answers()), 403);
  assert.equal(await fakeRemote("POST", "/api/setup/complete", peer, {}, answers()), 403);
  assert.equal(await fakeRemote("POST", "/api/auth/setup", peer, {}, { username: "intruder", password: "intruder-password-1" }), 403);
  assert.equal(await fakeRemote("GET", "/api/setup/state", peer, { "x-setup-token": "nope" }), 403, "wrong token");
  assert.equal(await fakeRemote("GET", "/api/setup/state", "127.0.0.1"), 200, "loopback (control) still allowed");
  assert.equal(await fakeRemote("GET", "/api/setup/state", peer, { "x-setup-token": token }), 200, "right token");
});

test("wizard end to end: draft only, mode observe, validated, 410 afterwards", async () => {
  const T = { ...NAT, "x-setup-token": token };
  assert.equal((await call("/api/setup/admin", { username: "admin", password: "admin-password-123" }, T)).status, 201);
  assert.equal((await call("/api/setup/admin", { username: "other", password: "other-password-123" }, T)).status, 409);
  assert.equal((await call("/api/setup/approver", { username: "admin", password: "admin-password-123" }, T)).status, 400, "same person as the admin");
  assert.equal((await call("/api/setup/approver", { username: "lee", password: "lee-password-1234" }, T)).status, 201);
  const pv = (await (await call("/api/setup/preview", answers(), T)).json()) as { yaml: string; errors: string[]; hash: string; mode: string };
  assert.deepEqual(pv.errors, []);
  assert.equal(pv.mode, "observe");
  assert.match(pv.yaml, /mode: observe/);
  assert.equal((await call("/api/setup/complete", answers({ roe_ack: false }), T)).status, 400, "RoE acknowledgement required");
  assert.equal((await call("/api/setup/complete", { ...answers(), confirm_hash: "0".repeat(64) }, T)).status, 409, "reviewed hash must match");
  const done = await call("/api/setup/complete", { ...answers(), confirm_hash: pv.hash }, T);
  assert.equal(done.status, 201);
  const out = (await done.json()) as { hash: string; drafter: string; mode: string };
  assert.equal(out.hash, pv.hash);
  assert.equal(out.drafter, "admin");
  assert.equal(out.mode, "observe");
  const d = hub.drafts.find((x) => x.hash === out.hash)!;
  assert.equal(d.drafter, "admin");
  assert.deepEqual(d.errors, []);
  assert.equal(hub.active, null, "nothing is signed: deception cannot go live yet");
  assert.equal(hub.effectiveMode(), "off");
  assert.equal(existsSync(join(dir, "setup-token")), false, "token deleted on completion");
  assert.equal(existsSync(join(dir, "engine.json")), true);
  assert.deepEqual(JSON.parse(readFileSync(join(dir, "setup.json"), "utf8")).trust_xff, ["172.18.0.1"]);
  // 410 on every setup route, with or without the token, from anywhere.
  for (const p of ["/api/setup/state", "/api/setup/admin", "/api/setup/approver", "/api/setup/preview", "/api/setup/complete"]) {
    const r = p.endsWith("state") ? await call(p, undefined, T) : await call(p, answers(), T);
    assert.equal(r.status, 410, p);
    assert.equal((await call(p, undefined)).status === 410 || p !== "/api/setup/state", true);
  }
  assert.equal(((await (await call("/api/auth/status")).json()) as { wizard: boolean }).wizard, false);
});

test("auth status reports the session (no 401 probe) and the histogram route exists", async () => {
  assert.equal(((await (await call("/api/auth/status")).json()) as { me: unknown }).me, null);
  assert.equal((await fetch(base + "/api/events/histogram")).status, 401);
  const lg = await call("/api/auth/login", { username: "admin", password: "admin-password-123" });
  const tok = ((await lg.json()) as { token: string }).token;
  const auth = { authorization: `Bearer ${tok}` };
  const st = (await (await call("/api/auth/status", undefined, auth)).json()) as { me: { username: string; role: string } };
  assert.deepEqual(st.me, { username: "admin", role: "admin" });
  const h = await fetch(base + "/api/events/histogram?hours=1&bucket=300", { headers: auth });
  assert.equal(h.status, 200);
  assert.ok(Array.isArray(((await h.json()) as { buckets: unknown[] }).buckets));
});

test("generated policy validates for every decoy mix and never starts in deceive", () => {
  for (const decoys of [[], [{ kind: "ssh", port: 2222 }], answers().decoys, [...answers().decoys, { kind: "http", port: 8082 }]]) {
    const p = parsePolicy(buildPolicyYaml(parseSetup(answers({ decoys }))));
    assert.deepEqual(validate(p), []);
    assert.equal(p.mode, "observe");
    assert.notEqual(p.mode as string, "deceive");
    assert.equal(p.decoy_nodes[0]?.services.length ?? 0, decoys.length);
    assert.equal(p.protected_apps.length, 1);
  }
  // Inline protection is optional: a decoy-only deployment has no protected app, but needs a decoy.
  const decoyOnly = parsePolicy(buildPolicyYaml(parseSetup(answers({ inline: false, origin: undefined, mutation: "dynamic", decoy_llm: { enabled: true, usd_per_day: 3 } }))));
  assert.deepEqual(validate(decoyOnly), []);
  assert.equal(decoyOnly.protected_apps.length, 0);
  assert.equal(decoyOnly.decoy_nodes[0].mutation, "dynamic");
  assert.deepEqual([decoyOnly.decoy_nodes[0].llm.enabled, decoyOnly.decoy_nodes[0].llm.usd_per_day], [true, 3]);
  assert.throws(() => parseSetup(answers({ inline: false, decoys: [] })), /inline protection of an application, at least one decoy, or both/);
  assert.equal(parseSetup(answers({ advertise_host: "192.0.2.130" })).advertise_host, "192.0.2.130");
  assert.equal(parseSetup(answers()).advertise_host, null);
  assert.throws(() => parseSetup(answers({ advertise_host: "http://x/y" })), /advertise_host/);
  assert.throws(() => parseSetup(answers({ owned_domains: [] })), /owned_domains/);
  assert.throws(() => parseSetup(answers({ origin: { upstream: "ftp://x" } })), /upstream/);
  assert.throws(() => parseSetup(answers({ decoys: [{ kind: "redis", port: 8080 }] })), /distinct/);
});

test("the mock feature flag is reported only when enabled", async () => {
  const d2 = mkdtempSync(join(tmpdir(), "antex-feat-"));
  const c = createControl(new Hub(d2), { dataDir: d2, ingestToken: "x".repeat(20), features: ["mock"] });
  await new Promise<void>((r) => c.server.listen(0, "127.0.0.1", () => r()));
  const st = (await (await fetch(`http://127.0.0.1:${(c.server.address() as AddressInfo).port}/api/auth/status`)).json()) as { features: { mock: boolean } };
  assert.equal(st.features.mock, true);
  c.server.close();
  rmSync(d2, { recursive: true, force: true });
});
