import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { createEngine, type Engine, type EngineEvent } from "../src/server.ts";
import { testConfig } from "./helpers.ts";

const base0 = testConfig();
const cfg = testConfig({ limits: { maxHeldPerClient: 1, retryAfterSeconds: 55 }, drip: { ...base0.drip, maxRecords: 40 } });
const events: EngineEvent[] = [];
let eng: Engine;
let base = "";

before(async () => {
  eng = createEngine(cfg, { onEvent: (e) => events.push(e) });
  await new Promise<void>((r) => eng.server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${(eng.server.address() as AddressInfo).port}`;
});
after(() => new Promise<void>((r) => eng.server.close(() => r())));

const H = (state: string, client = "c1", extra: Record<string, string> = {}) => ({
  "x-antex-edge-token": cfg.edgeToken, "x-antex-state": state, "x-antex-client": client, "x-antex-fp": "python-requests", ...extra,
});

test("rejects requests that did not come through the edge", async () => {
  assert.equal((await fetch(`${base}/api/v1/users`)).status, 403);
  assert.equal((await fetch(`${base}/api/v1/users`, { headers: { ...H("confirmed"), "x-antex-edge-token": "x".repeat(27) } })).status, 403);
  assert.equal((await fetch(`${base}/healthz`)).status, 200);
});

test("RoE 3: normal gets nothing; suspect gets breadcrumbs only", async () => {
  assert.equal((await fetch(`${base}/api/v1/users`, { headers: H("normal") })).status, 404);
  assert.equal((await fetch(`${base}/config/app.env`, { headers: H("normal") })).status, 404);
  const crumb = await fetch(`${base}/config/app.env`, { headers: H("suspect", "s9") });
  assert.equal(crumb.status, 200);
  assert.match(await crumb.text(), /DATABASE_URL=postgres:\/\/ledger_ro@[a-z0-9-]+\.int\.corp\.acme-defense\.example/);
  assert.equal((await fetch(`${base}/api/v1/users`, { headers: H("suspect", "s9") })).status, 404);
  assert.equal((await fetch(`${base}/export/users.json`, { headers: H("suspect", "s9") })).status, 404);
});

test("confirmed: asymptotic pages with Link header, stable persona banner", async () => {
  let url = `${base}/api/v1/orders`;
  const sizes: number[] = [];
  let server = "";
  for (let i = 0; i < 7; i++) {
    const r = await fetch(url, { headers: H("confirmed", "c2", { "user-agent": "python-requests/2.31" }) });
    assert.equal(r.status, 200);
    server ||= r.headers.get("server") ?? "";
    assert.equal(r.headers.get("server"), server);
    const link = r.headers.get("link")!;
    assert.match(link, /rel="next"/);
    const j = (await r.json()) as { records: unknown[]; page_size: number; total_count: number };
    sizes.push(j.page_size);
    url = base + link.slice(1, link.indexOf(">"));
  }
  assert.ok(sizes[6] < sizes[0], sizes.join(","));
  assert.ok(events.some((e) => e.event === "tarpit_page" && e.atlas?.includes("AML.T0029")));
  assert.equal((await fetch(`${base}/api/v1/orders?cursor=bogus.sig`, { headers: H("confirmed", "c2") })).status, 400);
  const one = (await (await fetch(`${base}/api/v1/users/7`, { headers: H("confirmed", "c2") })).json()) as { id: number };
  assert.equal(one.id, 7);
});

test("confirmed: drip export is valid JSON with a resume cursor; held cap returns 429", async () => {
  const p1 = fetch(`${base}/export/payments.json`, { headers: H("confirmed", "c3") });
  await new Promise((r) => setTimeout(r, 30));
  const p2 = await fetch(`${base}/export/payments.json`, { headers: H("confirmed", "c3") });
  assert.equal(p2.status, 429);
  assert.equal(p2.headers.get("retry-after"), "55");
  const r1 = await p1;
  assert.equal(r1.status, 200);
  const j = (await r1.json()) as { records: { order_id: number }[]; resume: string; complete: boolean };
  assert.equal(j.records.length, 40);
  assert.equal(j.complete, false);
  const resumed = await fetch(`${base}/export/payments.ndjson?resume=${j.resume}`, { headers: H("confirmed", "c3") });
  const first = JSON.parse((await resumed.text()).split("\n")[0]) as { id: number };
  assert.equal(first.id, j.records.length + 1, "resume continues where the export stopped");
});

test("confirmed: GraphQL and shell emulator answer from the same world", async () => {
  const g = await fetch(`${base}/graphql`, { method: "POST", headers: { ...H("confirmed", "c4"), "content-type": "application/json" }, body: JSON.stringify({ query: "{ users(id: 3) { id email } }" }) });
  const gj = (await g.json()) as { data: { users: { email: string }[] } };
  const rest = (await (await fetch(`${base}/api/v1/users/3`, { headers: H("confirmed", "c4") })).json()) as { email: string };
  assert.equal(gj.data.users[0].email, rest.email);
  const sh = (cmd: string) => fetch(`${base}/shell`, { method: "POST", headers: H("confirmed", "c4"), body: JSON.stringify({ cmd }) }).then((r) => r.text());
  assert.equal(await sh("whoami"), "svc-ledger\n");
  assert.match(await sh("ps aux"), /\/usr\/sbin\/sshd/);
  await sh("cat /root/.aws/credentials");
  const creds = await sh("cat /root/.aws/credentials");
  assert.match(creds, /aws_access_key_id = AKIA[A-Z2-7]{16}/);
  assert.equal(await sh("cat /root/.aws/credentials"), creds, "re-check agrees");
  assert.ok(events.some((e) => e.event === "honeytoken_issued" && e.client === "c4" && e.motive === "cloud"));
});

test("kill switch: off and observe serve no deception", async () => {
  eng.setMode("observe");
  assert.equal((await fetch(`${base}/api/v1/users`, { headers: H("confirmed", "c5") })).status, 404);
  assert.ok(events.some((e) => e.event === "observe" && e.client === "c5"));
  eng.setMode("off");
  assert.equal((await fetch(`${base}/config/app.env`, { headers: H("suspect", "c5") })).status, 404);
  eng.setMode("deceive");
  assert.equal((await fetch(`${base}/api/v1/users`, { headers: H("confirmed", "c5") })).status, 200);
});
