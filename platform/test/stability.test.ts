// Stability edge cases: bounded per-client state under address/UA rotation, the promotion log window,
// a corrupt control-state.json, one ingest POST in flight, and UTF-8 split across body chunks.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer, request, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { BoundedMap, addCapped, capFrom } from "../../engine/src/bounded.ts";
import { Classifier } from "../src/edge/classifier.ts";
import { Hub } from "../src/control/hub.ts";
import { createControl } from "../src/control/server.ts";
import { HttpLink } from "../src/shared/link.ts";
import { mkEvent } from "../src/shared/events.ts";
import { parsePolicy } from "../src/shared/policy.ts";
import { createEdge } from "../src/edge/edge.ts";
import { Learner } from "../src/learn/learn.ts";
import { createHash } from "node:crypto";

const policyText = readFileSync(fileURLToPath(new URL("../../config/antex.local.yaml", import.meta.url)), "utf8");
const tmp = (p: string) => mkdtempSync(join(tmpdir(), `antex-${p}-`));
const listenOn = (s: Server) => new Promise<string>((r) => s.listen(0, "127.0.0.1", () => r(`http://127.0.0.1:${(s.address() as AddressInfo).port}`)));

test("BoundedMap: oldest evicted first, protected entries kept, hard ceiling, amortised cost", () => {
  const m = new BoundedMap<string, { keep: boolean }>(100, (v) => v.keep);
  m.set("vip", { keep: true });
  for (let i = 0; i < 1_000; i++) m.set(`c${i}`, { keep: false });
  assert.ok(m.size <= 100, `size ${m.size}`);
  assert.ok(m.has("vip"), "protected entry survives");
  assert.ok(m.has("c999") && !m.has("c0"), "newest kept, oldest gone");
  m.set("c999", { keep: false }); // update of an existing key never evicts
  assert.ok(m.has("c999"));

  const all = new BoundedMap<number, boolean>(1_000, () => true); // everything protected
  const t0 = performance.now();
  for (let i = 0; i < 50_000; i++) all.set(i, true);
  assert.equal(all.size, all.hardMax, "hard ceiling holds even for protected entries");
  assert.ok(performance.now() - t0 < 2_000, "no full rescan per insert");

  assert.equal(capFrom("250", 9), 250);
  for (const bad of [undefined, "", "0", "-3", "abc"]) assert.equal(capFrom(bad, 9), 9);
  const s = new Set<number>();
  for (let i = 0; i < 100; i++) addCapped(s, i, 32);
  assert.equal(s.size, 32);
});

test("classifier: address and UA rotation stay bounded; a confirmed client is never evicted", () => {
  const c = new Classifier(parsePolicy(policyText), { maxClients: 200 });
  c.promote("203.0.113.9", "confirmed", "test", "pinned");
  const facts = (client: string, ua: string) => ({ client, method: "GET", path: "/", query: "", ua, headers: { "user-agent": ua }, body: "" });
  for (let i = 0; i < 5_000; i++) c.observe(facts(`2001:db8::${i.toString(16)}`, "Mozilla/5.0"));
  assert.ok(c.clients.size <= 200, `clients ${c.clients.size}`);
  assert.equal(c.clients.get("203.0.113.9")?.state, "confirmed");
  for (let i = 0; i < 500; i++) c.observe(facts("198.51.100.7", `agent-${i}/1.0`));
  const r = c.clients.get("198.51.100.7")!;
  assert.equal(r.uas.size, 32, "per-client UA set capped");
  assert.ok(r.hdrPrints.size <= 32 && r.families.size <= 32);
});

test("hub: profiles bounded (kept: non-normal); edges behind the promotion window get a snapshot", () => {
  const dir = tmp("stab-hub");
  const prev = process.env.ANTEX_MAX_PROFILES;
  process.env.ANTEX_MAX_PROFILES = "100";
  try {
    const hub = new Hub(dir, { promoKeep: 10 });
    hub.promote("203.0.113.50", "confirmed", "test", "first");
    hub.ingest(Array.from({ length: 2_000 }, (_, i) => mkEvent("edge", { event: "request", client: `10.9.${i >> 8}.${i & 255}`, route: "real" })));
    assert.ok(hub.profiles.size <= 100, `profiles ${hub.profiles.size}`);
    assert.equal(hub.profiles.get("203.0.113.50")?.state, "confirmed", "confirmed profile kept");

    for (let i = 0; i < 30; i++) hub.promote(`198.51.100.${i}`, "suspect", "test", "rotation");
    const head = hub.sync({ promotions: 0, honeytokens: 0 });
    assert.equal(head.cursor.promotions, 31, "cursor counts every promotion, not the retained window");
    assert.ok(hub.promotions.length <= 11, `retained ${hub.promotions.length}`);
    const states = new Map(head.promotions.map((p) => [p.client, p.to]));
    assert.equal(states.get("203.0.113.50"), "confirmed", "a stale cursor still learns the early confirmation");
    for (let i = 0; i < 30; i++) assert.equal(states.get(`198.51.100.${i}`), "suspect");
    assert.equal(hub.sync({ promotions: 31, honeytokens: 0 }).promotions.length, 0);
    assert.deepEqual(hub.sync({ promotions: 28, honeytokens: 0 }).promotions.map((p) => p.seq), [29, 30, 31]);
  } finally {
    if (prev === undefined) delete process.env.ANTEX_MAX_PROFILES; else process.env.ANTEX_MAX_PROFILES = prev;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("hub: a corrupt control-state.json is moved aside and the signed policy comes back from the archive", () => {
  const dir = tmp("stab-state");
  try {
    const a = new Hub(dir);
    const d = a.draft(policyText, "dana");
    a.sign(d.hash, "lee");
    writeFileSync(join(dir, "control-state.json"), "{ torn");
    const b = new Hub(dir);
    assert.match(b.stateWarning ?? "", /unreadable/);
    assert.equal(b.active, d.hash, "active policy restored from the archive");
    assert.equal(b.policy()?.engagement, "local-lab");
    assert.ok(readdirSync(dir).some((f) => f.startsWith("control-state.json.corrupt-")), "torn file kept for inspection");
    assert.ok(existsSync(join(dir, "control-state.json")), "a fresh state file is written");
    const c = new Hub(dir); // and the next start is clean
    assert.equal(c.stateWarning, null);
    assert.equal(c.active, d.hash);

    writeFileSync(join(dir, "control-state.json"), "[1,2]"); // valid JSON, wrong shape
    assert.match(new Hub(dir).stateWarning ?? "", /not a JSON object/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("http link: one ingest POST in flight, events arrive in order, outage logged once", async () => {
  let inflight = 0, peak = 0, fail = 3;
  const got: number[] = [];
  const srv = createServer((req, res) => {
    inflight++; peak = Math.max(peak, inflight);
    const parts: Buffer[] = [];
    req.on("data", (c: Buffer) => parts.push(c));
    req.on("end", () => setTimeout(() => {
      inflight--;
      if (fail-- > 0) { res.writeHead(503); return res.end(); }
      for (const e of (JSON.parse(Buffer.concat(parts).toString("utf8")) as { events: { n: number }[] }).events) got.push(e.n);
      res.writeHead(200); res.end("{}");
    }, 30));
  });
  const url = await listenOn(srv);
  const logs: string[] = [];
  const link = new HttpLink(url, "tok", (s) => logs.push(s));
  try {
    for (let i = 0; i < 12_000; i++) link.send({ ...mkEvent("edge", { event: "request", client: "x" }), n: i });
    await Promise.all([link.flush(), link.flush(), link.flush()]);
    const deadline = Date.now() + 20_000;
    while (got.length < 12_000 && Date.now() < deadline) { await new Promise((r) => setTimeout(r, 50)); void link.flush(); }
    assert.equal(peak, 1, "never two POSTs at once");
    assert.equal(got.length, 12_000);
    assert.ok(got.every((n, i) => n === i), "order preserved across retries");
    assert.equal(logs.filter((l) => l.startsWith("ingest failed")).length, 1, "one line per outage");
    assert.ok(logs.includes("ingest recovered"));
  } finally { srv.close(); }
});

test("control: a UTF-8 character split across body chunks still logs in", async () => {
  const dir = tmp("stab-utf8");
  const hub = new Hub(dir);
  const control = createControl(hub, { dataDir: dir, ingestToken: "ingest-token-0123456789" });
  const pw = "pässwört-ünïcode-1";
  control.accounts.create("ute", pw, "viewer");
  const url = new URL(await listenOn(control.server));
  try {
    const body = Buffer.from(JSON.stringify({ username: "ute", password: pw }), "utf8");
    const cut = body.indexOf(0xc3) + 1; // inside the first two-byte character
    const status = await new Promise<number>((resolve, reject) => {
      const r = request({ host: url.hostname, port: url.port, path: "/api/auth/login", method: "POST", headers: { "content-type": "application/json", "content-length": body.length } }, (res) => { res.resume(); resolve(res.statusCode ?? 0); });
      r.on("error", reject);
      r.write(body.subarray(0, cut));
      setTimeout(() => r.end(body.subarray(cut)), 30);
    });
    assert.equal(status, 200);
  } finally { control.server.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("edge: a normal client's large upload reaches the real origin whole (length and chunked)", async () => {
  const origin = createServer((req, res) => {
    const h = createHash("sha256"); let n = 0;
    req.on("data", (c: Buffer) => { h.update(c); n += c.length; });
    req.on("end", () => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ n, sha: h.digest("hex"), te: req.headers["transfer-encoding"] ?? null })); });
  });
  const policy = parsePolicy(policyText);
  const edge = createEdge({ app: { name: "up", listen: "", real_origin: await listenOn(origin) }, policy: () => policy, secret: "stab-secret-0123456789", engineUrl: "http://127.0.0.1:9", edgeToken: "stab-edge-token-0123456789", sink: () => {}, classifier: new Classifier(policy), learner: new Learner("stab-secret-0123456789") });
  const url = new URL(await listenOn(edge.server));
  const blob = Buffer.alloc(1_048_576 + 333, 7);
  for (let i = 0; i < blob.length; i += 4096) blob[i] = i & 255;
  const want = createHash("sha256").update(blob).digest("hex");
  const post = (chunked: boolean) => new Promise<{ n: number; sha: string; te: string | null }>((resolve, reject) => {
    const r = request({ host: url.hostname, port: url.port, path: "/upload", method: "POST", headers: { "content-type": "application/octet-stream", "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/130", ...(chunked ? {} : { "content-length": blob.length }) } }, (res) => {
      const parts: Buffer[] = []; res.on("data", (c: Buffer) => parts.push(c)); res.on("end", () => resolve(JSON.parse(Buffer.concat(parts).toString("utf8"))));
    });
    r.on("error", reject);
    for (let i = 0; i < blob.length; i += 100_000) r.write(blob.subarray(i, i + 100_000));
    r.end();
  });
  try {
    const a = await post(false);
    assert.equal(a.n, blob.length); assert.equal(a.sha, want);
    const b = await post(true);
    assert.equal(b.n, blob.length); assert.equal(b.sha, want); assert.equal(b.te, "chunked");
  } finally { edge.server.closeAllConnections(); edge.server.close(); origin.close(); }
});

test("honeytokens live 30 days from their last issuance, manual canaries from their last registration", () => {
  const dir = tmp("stab-ttl"), legacy = tmp("stab-ttl-legacy");
  const DAY = 86_400_000;
  let now = Date.parse("2026-12-01T00:00:00Z");
  try {
    const hub = new Hub(dir, { now: () => now });
    const issue = (tok: string, client: string) => hub.ingest([{ ...mkEvent("engine", { event: "honeytoken_issued", client, tokens: [tok] }), ts: new Date(now).toISOString() }]);
    const A = "AKIAQX7RTW2Z9KD4MNP8", B = "postgres://svc:Zx9Qw7Er5Ty3Ui1Op2@db.int.example.test/ledger";
    issue(A, "203.0.113.7");
    issue(B, "203.0.113.8");
    const manual = hub.addManualCanary("aws_key", "AKIAMANUAL0123456789", "desk drawer", "dana");
    assert.equal(manual.expires_at, new Date(now + 30 * DAY).toISOString());
    const first = hub.sync({ promotions: 0, honeytokens: 0 }).honeytokens;
    assert.equal(first.find((h) => h.token === A)?.expires, now + 30 * DAY);
    assert.equal(first.find((h) => h.token === manual.value)?.expires, now + 30 * DAY, "manual: same lifetime");

    now += 20 * DAY; issue(B, "203.0.113.8"); // served again: extended to day 50
    const again = hub.addManualCanary("aws_key", manual.value, "desk drawer", "dana"); // registered again: day 50
    assert.equal(again.id, manual.id, "re-registering extends the existing canary");
    now += 11 * DAY; // day 31
    assert.equal(hub.pruneHoneytokens(true), 1, "A expired");
    assert.equal(hub.canaryHit(A, "198.51.100.1", "dns").matched, false, "an expired token confirms nobody");
    assert.ok(hub.canaries.has(B) && hub.canaries.has(manual.value));
    const live = hub.sync({ promotions: 0, honeytokens: 0 }).honeytokens.map((h) => h.token);
    assert.ok(!live.includes(A) && live.includes(B) && live.includes(manual.value));
    assert.ok(hub.events.some((e) => e.event === "honeytokens_expired"));

    const replay = new Hub(dir, { now: () => now }); // the 31-day-old issuance event does not resurrect A
    assert.ok(!replay.canaries.has(A) && replay.canaries.has(B));
    assert.equal(replay.canaries.get(manual.value)?.expires_at, new Date(Date.parse("2026-12-01T00:00:00Z") + 50 * DAY).toISOString(), "extension persisted");
    now += 20 * DAY; // day 51
    assert.equal(hub.pruneHoneytokens(true), 2, "B and the manual canary expired");
    assert.ok(!new Hub(dir, { now: () => now }).canaries.has(manual.value), "expired manual canary removed from saved state");

    // A manual canary saved before expiry existed: its lifetime starts at upgrade, it is not dropped at once.
    writeFileSync(join(legacy, "control-state.json"), JSON.stringify({ canaries: [{ id: "C-old", kind: "aws_key", value: "AKIALEGACY0123456789", issued_to: "manual", source: "manual", lure: "x", created_at: "2025-01-01T00:00:00Z" }] }));
    const up = new Hub(legacy, { now: () => now });
    assert.equal(up.canaries.get("AKIALEGACY0123456789")?.expires_at, new Date(now + 30 * DAY).toISOString());

    // Edge registry: same rule, expired tokens never match.
    const c = new Classifier(parsePolicy(policyText), { now: () => now });
    c.honey.add(A, "203.0.113.7", now + DAY);
    c.honey.add(manual.value, "manual", Infinity);
    assert.equal(c.honey.find(`key=${A}`)?.issuedTo, "203.0.113.7");
    now += 2 * DAY;
    assert.equal(c.honey.find(`key=${A}`), null);
    assert.ok(c.honey.find(`id ${manual.value}`));
    assert.ok(!c.honey.values().some((v) => A.includes(v)));
    c.honey.prune();
    assert.equal(c.honey.size, 1, "only the manual canary is left (find() already pruned A)");
  } finally { rmSync(dir, { recursive: true, force: true }); rmSync(legacy, { recursive: true, force: true }); }
});

test("control: an unreadable users.json fails closed (no reopened wizard)", () => {
  const dir = tmp("stab-users");
  try {
    writeFileSync(join(dir, "users.json"), "{ torn");
    assert.throws(() => createControl(new Hub(dir), { dataDir: dir, ingestToken: "ingest-token-0123456789" }), /unreadable.*refusing to start/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
