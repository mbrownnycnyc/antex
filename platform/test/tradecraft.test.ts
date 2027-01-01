// The intel cycle with ARTREKHA (docs/INTEL-CYCLE.md): drafts go out when a policy is signed, drafts come in and change nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parsePolicy } from "../src/shared/policy.ts";
import { Hub } from "../src/control/hub.ts";
import { createControl } from "../src/control/server.ts";
import { checkDraft, draftsInForce, TECHNIQUE_NOTES, Tradecraft } from "../src/control/tradecraft.ts";

const text = readFileSync(fileURLToPath(new URL("../../config/antex.local.yaml", import.meta.url)), "utf8");
const deceive = text.replace(/^mode:.*$/m, "mode: deceive"), observe = text.replace(/^mode:.*$/m, "mode: observe");
const code = (n: number) => (e: unknown) => (e as { code?: number; status?: number }).code === n || (e as { status?: number }).status === n;
const incoming = (x: Record<string, unknown> = {}) => ({
  format: "aof-tradecraft-1", id: "artrekha:antex:tool:nuclei@000000000000", from: "artrekha", to: "antex", status: "draft",
  ref: "tool:nuclei", title: "Tool in use: nuclei", summary: "The test fleet uses it.", signals: ["Many probes of the same shape."], ...x,
});

test("only techniques that a deceiving policy uses leave, without anything about the protected applications", () => {
  assert.deepEqual(draftsInForce(null), []);
  assert.deepEqual(draftsInForce(parsePolicy(observe)), []);
  const p = parsePolicy(deceive), d = draftsInForce(p);
  const want = Object.entries(p.techniques).filter(([k, t]) => t.mode === "deceive" && k in TECHNIQUE_NOTES).map(([k]) => `technique:${k}`);
  assert.ok(want.length >= 5); assert.deepEqual(d.map((x) => x.ref), want);
  const all = JSON.stringify(d);
  for (const secret of [p.engagement, ...p.owned_domains, ...p.protected_apps.map((a) => a.name), ...p.classification.suspect.sentinel_paths, ...p.engine.decoy_domains]) assert.ok(!all.includes(secret), secret);
  assert.doesNotMatch(all, /[^\x20-\x7e]/);
  assert.deepEqual(draftsInForce(p).map((x) => x.id), d.map((x) => x.id));
});

test("an incoming draft is checked and keeps only known fields", () => {
  const d = checkDraft(incoming({ extra: 1, constraints: ["x"] }));
  assert.ok(!("extra" in d) && !("constraints" in d)); assert.notEqual(d.id, incoming().id);
  for (const bad of [{ from: "gtfo" }, { to: "gtfo" }, { status: "signed" }, { ref: "x" }, { signals: [] }, { signals: ["a\nb"] }, { title: "" }, { format: 1 }]) assert.throws(() => checkDraft(incoming(bad)), code(400), JSON.stringify(bad));
  assert.throws(() => checkDraft(null), code(400));
});

test("sent once per content, again after an outage, a refusal is kept across a restart", async () => {
  const dir = mkdtempSync(join(tmpdir(), "antex-tc-")), path = join(dir, "tradecraft.json"), calls: string[] = [];
  let answer: () => Response = () => { throw new Error("ECONNREFUSED"); };
  const o = { path, policy: () => parsePolicy(deceive), peer: { url: "https://artrekha", token: "t" }, fetch: (async (u: string, i: RequestInit) => { const r = answer(); calls.push(`${u} ${JSON.parse(String(i.body)).ref}`); return r; }) as typeof fetch };
  const t = new Tradecraft(o), n = t.view().outbox.length;
  await t.sync(); assert.ok(t.view().outbox.every((x) => x.sent === null));
  answer = () => Response.json({ error: "AUTH_REQUIRED" }, { status: 401 });
  await t.sync(); assert.ok(t.view().outbox.every((x) => x.sent === null), "a wrong token is no refusal of the draft");
  calls.length = 0; answer = () => Response.json({ error: "title" }, { status: 400 });
  await Promise.all([t.sync(), t.sync()]);
  assert.equal(calls.length, n); assert.ok(calls.every((c) => c.startsWith("https://artrekha/api/tradecraft/inbox technique:")));
  const again = new Tradecraft(o); await again.sync();
  assert.equal(calls.length, n); assert.equal(again.view().outbox[0].sent?.refused, "title");
  rmSync(dir, { recursive: true, force: true });
});

test("over HTTP: signing sends drafts; the inbox token opens only the inbox; accepting a draft leaves the policy alone", async () => {
  const dir = mkdtempSync(join(tmpdir(), "antex-tc-")), hub = new Hub(dir), sent: string[] = [], token = "tradecraft-token-0123";
  const tradecraft = new Tradecraft({ path: join(dir, "tradecraft.json"), policy: () => hub.policy(), peer: { url: "https://artrekha", token: "t" }, fetch: (async (_u: string, i: RequestInit) => { sent.push(JSON.parse(String(i.body)).ref); return Response.json({}); }) as typeof fetch });
  const { server, accounts } = createControl(hub, { dataDir: dir, ingestToken: "machine-token-0123456", tradecraft, tradecraftToken: token });
  for (const [n, r] of [["dana", "operator"], ["lee", "approver"], ["vic", "viewer"]] as const) accounts.create(n, `password-of-${n}`, r);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const call = async (method: string, path: string, bearer: string, body?: unknown) => {
    const r = await fetch(base + path, { method, headers: { "content-type": "application/json", authorization: `Bearer ${bearer}` }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: r.status, body: await r.json() as Record<string, any> };
  };
  try {
    const [dana, lee, vic] = await Promise.all(["dana", "lee", "vic"].map(async (u) => {
      const r = await fetch(base + "/api/auth/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: u, password: `password-of-${u}` }) });
      return ((await r.json()) as { token?: string }).token ?? /antex_session=([^;]+)/.exec(r.headers.get("set-cookie") ?? "")![1];
    }));
    const d = await call("POST", "/api/policy/drafts", dana, { text: deceive });
    assert.equal(d.status, 201, JSON.stringify(d.body)); assert.equal(sent.length, 0, "a draft policy is not in force");
    assert.equal((await call("POST", `/api/policy/drafts/${d.body.hash}/sign`, lee)).status, 200);
    await tradecraft.sync(); assert.ok(sent.includes("technique:tarpit")); assert.equal(new Set(sent).size, sent.length);

    assert.equal((await call("POST", "/api/tradecraft/inbox", "nope", incoming())).status, 401);
    assert.equal((await call("POST", "/api/tradecraft/inbox", vic, incoming())).status, 403);
    const got = await call("POST", "/api/tradecraft/inbox", token, incoming());
    assert.deepEqual([got.status, got.body.result], [200, "received"]);
    assert.equal((await call("POST", "/api/tradecraft/inbox", token, incoming())).body.result, "known");
    for (const [m, p] of [["GET", "/api/tradecraft"], ["GET", "/api/policy"], ["GET", "/api/edge/sync"], ["POST", "/api/ingest"], ["POST", "/api/tradecraft/inbox/review"]]) assert.equal((await call(m, p, token, m === "POST" ? {} : undefined)).status, 401, p);

    const before = JSON.stringify([hub.active, hub.policy()]), review = { id: got.body.id, decision: "accepted", note: "covered by the tempo signals" };
    assert.equal((await call("POST", "/api/tradecraft/inbox/review", dana, review)).status, 403);
    assert.equal((await call("POST", "/api/tradecraft/inbox/review", lee, review)).body.status, "accepted");
    assert.equal((await call("POST", "/api/tradecraft/inbox/review", lee, review)).status, 409);
    assert.equal(JSON.stringify([hub.active, hub.policy()]), before);
    const v = (await call("GET", "/api/tradecraft", vic)).body;
    assert.equal(v.inbox[0].by, "lee"); assert.ok(v.outbox.every((x: { sent: unknown }) => x.sent));
  } finally { server.close(); rmSync(dir, { recursive: true, force: true }); }
});
