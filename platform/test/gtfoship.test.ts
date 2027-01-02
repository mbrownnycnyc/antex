// The event record on its way to GTFO: nothing lost or repeated across outages, restarts and rotation.
import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, existsSync, mkdtempSync, renameSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { GtfoShipper, tailNote } from "../src/control/gtfoship.ts";
import { GtfoHook, Hub } from "../src/control/hub.ts";

type Batch = { batch: string; events: { n: number; path?: string; tokens?: string[] }[]; lost_bytes: number };
function setup() {
  const eventsPath = join(mkdtempSync(join(tmpdir(), "antex-ship-")), "events.jsonl");
  const got: Batch[] = [], log: string[] = [], s = { status: 200 };
  const make = (chunk?: number) => new GtfoShipper({ url: "http://gtfo.test/", token: "t", eventsPath, log: (x) => log.push(x), chunk, fetch: (async (u: string, i: RequestInit) => {
    assert.equal(u, "http://gtfo.test/api/ingest/antex");
    if (s.status === 200 || s.status === 599) got.push(JSON.parse(String(i.body)) as Batch);
    if (s.status === 599) throw new Error("answer lost");
    return new Response(null, { status: s.status });
  }) as typeof fetch });
  const add = (from: number, to: number) => { for (let n = from; n <= to; n++) appendFileSync(eventsPath, JSON.stringify({ n, event: "x" }) + "\n"); };
  const seen = () => { const ids = new Set<string>(); return got.filter((b) => !ids.has(b.batch) && ids.add(b.batch)).flatMap((b) => b.events.map((e) => e.n)); };
  return { eventsPath, got, log, s, make, add, seen };
}
const upTo = (n: number) => Array.from({ length: n }, (_, i) => i + 1);

test("an outage and a restart lose nothing and repeat nothing", async () => {
  const t = setup();
  t.add(1, 5); await t.make().flush();
  t.s.status = 503; t.add(6, 10); const a = t.make(); await a.flush(); await a.flush();
  assert.equal(t.log.length, 1, "one line per outage");
  t.s.status = 200; t.add(11, 12); await t.make().flush();
  assert.deepEqual(t.seen(), upTo(12));
  const n = t.got.length; await t.make().flush(); assert.equal(t.got.length, n);
});

test("a batch whose answer got lost is repeated with the same id and content, although the log grew", async () => {
  const t = setup();
  t.add(1, 3); t.s.status = 599; await t.make().flush();
  t.s.status = 200; t.add(4, 6); await t.make().flush();
  assert.equal(t.got[0].batch, t.got[1].batch);
  assert.deepEqual(t.got[0].events, t.got[1].events);
  assert.deepEqual(t.seen(), upTo(6));
});

test("rotation: the rest of the old file first, a copied tail is not sent again, a double rotation is reported", async () => {
  const t = setup();
  t.add(1, 4); await t.make().flush();
  t.add(5, 8); renameSync(t.eventsPath, t.eventsPath + ".1");
  const tail = [7, 8].map((n) => JSON.stringify({ n, event: "x" })).join("\n") + "\n";
  writeFileSync(t.eventsPath, tail);
  writeFileSync(tailNote(t.eventsPath), JSON.stringify({ head: createHash("sha256").update(tail.split("\n")[0]).digest("hex").slice(0, 16), bytes: tail.length }));
  t.add(9, 10); await t.make().flush();
  assert.deepEqual(t.seen(), upTo(10));
  writeFileSync(t.eventsPath + ".1", ""); writeFileSync(t.eventsPath, ""); t.add(21, 22); await t.make().flush();
  assert.deepEqual(t.seen().slice(-2), [21, 22]);
  assert.ok(t.got.at(-1)!.lost_bytes > 0);
});

test("planted secrets are masked, links with a token are redacted, a half-written line waits", async () => {
  const t = setup(), secret = "postgres://svc:Zk39vbn2MMqpLw81xx@db.example/x", reset = "a".repeat(40);
  appendFileSync(t.eventsPath, JSON.stringify({ n: 1, tokens: [secret], path: `/reset/${reset}` }) + "\n" + '{"n":2');
  const a = t.make(); await a.flush();
  assert.ok(!JSON.stringify(t.got).includes("Zk39vbn2") && !JSON.stringify(t.got).includes(reset));
  appendFileSync(t.eventsPath, "}\n"); await a.flush();
  assert.deepEqual(t.seen(), [1, 2]);
});

test("small chunks and a line longer than a chunk do not stop the rest", async () => {
  const t = setup();
  t.add(1, 3); appendFileSync(t.eventsPath, JSON.stringify({ n: 0, x: "y".repeat(300) }) + "\n"); t.add(4, 6);
  await t.make(100).flush();
  assert.deepEqual(t.seen(), upTo(6));
  assert.ok(t.got.some((b) => b.lost_bytes > 0));
});

test("a containment signal is repeated after an outage, unless it is stale or the client was cleared", async () => {
  const sent: { client: string; stage?: string }[] = [], log: string[] = [], s = { status: 503 };
  const hook = new GtfoHook({ url: "http://gtfo.test", token: "t" }, { flush: () => [] }, (async (_u: string, i: RequestInit) => { if (s.status === 200) sent.push(JSON.parse(String(i.body))); return new Response(null, { status: s.status }); }) as typeof fetch, (x) => log.push(x));
  await hook.onStateChange("192.0.2.1", "suspect", "x", []); await hook.onStateChange("192.0.2.1", "confirmed", "x", []);
  await hook.onStateChange("192.0.2.2", "confirmed", "x", []); hook.forget("192.0.2.2");
  s.status = 200; await hook.retry();
  assert.deepEqual(sent.map((x) => [x.client, x.stage]), [["192.0.2.1", "contain"]]);
  s.status = 503; await hook.onStateChange("192.0.2.3", "confirmed", "x", []);
  s.status = 200; await hook.retry(Date.now() + 601_000);
  assert.equal(sent.length, 1);
  assert.match(log.at(-1)!, /gave up on 1 message/);
});

test("the rotation that ANTEX does at a start: nothing lost, nothing twice", async () => {
  const t = setup(), pad = "p".repeat(1_250);
  const lines = Array.from({ length: 54_000 }, (_, i) => JSON.stringify({ n: i + 1, event: "x", client: "192.0.2.1", ts: new Date().toISOString(), pad }));
  writeFileSync(t.eventsPath, lines.join("\n") + "\n");
  new Hub(dirname(t.eventsPath));
  assert.ok(existsSync(t.eventsPath + ".1") && existsSync(tailNote(t.eventsPath)), "rotated");
  const size = lines.slice(0, 53_000).join("\n").length + 1, head = createHash("sha256").update(lines[0]).digest("hex").slice(0, 16);
  writeFileSync(t.eventsPath + ".gtfo", JSON.stringify({ head, offset: size, lost: 0 })); // had sent 53,000
  t.add(54_001, 54_003); await t.make().flush();
  assert.deepEqual(t.seen(), Array.from({ length: 1_003 }, (_, i) => 53_001 + i));
});
