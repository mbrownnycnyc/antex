import { test } from "node:test";
import assert from "node:assert/strict";
import { TimeoutLearner, burstDelays, degradationMs } from "../src/pacing.ts";
import { rng } from "../src/rng.ts";
import { drip, type Sink } from "../src/drip.ts";
import { Hydrator } from "../src/hydrate.ts";
import { testConfig } from "./helpers.ts";

test("progressive degradation: fast first pages, then geometric growth, capped", () => {
  const r = rng(1);
  for (let p = 1; p <= 5; p++) assert.ok(degradationMs(p, r) < 200, `page ${p}`);
  const p6 = degradationMs(6, r), p7 = degradationMs(7, r), p8 = degradationMs(8, r);
  assert.ok(p6 >= 600 && p6 <= 1000, `p6 ${p6}`);
  assert.ok(p7 > p6 * 2.5 && p8 > p7, `${p6} ${p7} ${p8}`);
  assert.ok(degradationMs(30, r) <= 12_000 * 1.15);
  assert.ok(degradationMs(30, r, { fastPages: 5, fastMs: 180, factor: 4, capMs: 3_000 }) <= 3_000 * 1.15);
});

test("jittered bursts: irregular, every gap under the idle timeout", () => {
  const g = burstDelays(rng(7), { maxGapMs: 5_000, minBurst: 3, maxBurst: 15, fastMs: [5, 60], pauseMinMs: 2_000 });
  const d = Array.from({ length: 400 }, () => g.next().value as number);
  assert.ok(d.every((x) => x < 5_000));
  const pauses = d.filter((x) => x >= 2_000);
  assert.ok(pauses.length >= 10, "has pauses");
  assert.ok(new Set(pauses).size > pauses.length / 2, "pauses are not a metronome");
  const runs: number[] = [];
  let n = 0;
  for (const x of d) { if (x >= 2_000) { runs.push(n); n = 0; } else n++; }
  assert.ok(new Set(runs).size >= 4, "burst sizes vary");
});

test("timeout learner targets 80 % of the shortest observed idle abort", () => {
  const l = new TimeoutLearner(6_000, 600_000);
  assert.equal(l.targetGapMs("python-requests"), 6_000);
  l.observeAbort("python-requests", 5_000, 40_000);
  l.observeAbort("python-requests", 4_000, 30_000);
  assert.equal(l.targetGapMs("python-requests"), 3_200);
  l.observeAbort("go-http", 200, 30_000); // aborted mid-burst: a total deadline
  assert.equal(l.targetGapMs("go-http"), 6_000);
  assert.equal(l.targetTotalMs("go-http"), 24_000);
});

function memSink(closeAfterWrites = Infinity, clock = { t: 0 }) {
  const chunks: string[] = [];
  let closed: number | undefined;
  const sink: Sink = {
    write: (s) => { if (s) chunks.push(s); if (chunks.length >= closeAfterWrites && closed === undefined) closed = clock.t; },
    end: (s) => { if (s) chunks.push(s); },
    closedAt: () => closed,
  };
  return { sink, chunks };
}

const cfg = testConfig();
const h = new Hydrator(cfg.template, cfg.secret);

for (const format of ["json", "ndjson", "csv", "sql"] as const) {
  test(`drip ${format}: immediate opener, valid body, resume token`, async () => {
    const clock = { t: 0 };
    const { sink, chunks } = memSink(Infinity, clock);
    const r = await drip(sink, h, "orders", {
      format, start: 10, maxRecords: 25, maxTotalMs: 1e9,
      delays: burstDelays(rng(3), { maxGapMs: 6_000, minBurst: 3, maxBurst: 8, fastMs: [5, 60], pauseMinMs: 2_000 }),
      sleep: async (ms) => { clock.t += ms; }, now: () => clock.t, cursorKey: cfg.secret,
    });
    assert.equal(r.sent, 25);
    assert.equal(r.next, 35);
    const all = chunks.join("");
    if (format === "json") {
      const j = JSON.parse(all);
      assert.equal(j.records.length, 25);
      assert.deepEqual(j.records[0], JSON.parse(JSON.stringify(h.record("orders", 10))));
      assert.ok(j.resume);
      assert.ok(chunks[0].startsWith('{"table":"orders"'), "opening bracket first");
    }
    if (format === "ndjson") assert.equal(all.trim().split("\n").length, 26);
    if (format === "csv") assert.ok(all.split("\n")[0].startsWith("id,user_id,total"));
    if (format === "sql") { assert.match(all, /CREATE TABLE `orders`/); assert.equal((all.match(/INSERT INTO/g) ?? []).length, 25); assert.match(all, /Resume token/); }
  });
}

test("drip reports abort time and idle gap for the learner", async () => {
  const clock = { t: 0 };
  const { sink } = memSink(6, clock);
  const r = await drip(sink, h, "orders", {
    format: "json", start: 0, maxRecords: 1000, maxTotalMs: 1e9,
    delays: [10, 10, 10, 10, 10, 4000, 10][Symbol.iterator](),
    sleep: async (ms) => { clock.t += ms; }, now: () => clock.t, cursorKey: cfg.secret,
  });
  assert.equal(r.aborted, true);
  assert.equal(r.sent, 5);
});

test("drip stops at the total deadline and still ends valid", async () => {
  const clock = { t: 0 };
  const { sink, chunks } = memSink(Infinity, clock);
  const r = await drip(sink, h, "users", {
    format: "json", start: 0, maxRecords: 1e6, maxTotalMs: 30_000,
    delays: burstDelays(rng(9), { maxGapMs: 6_000, minBurst: 3, maxBurst: 8, fastMs: [5, 60], pauseMinMs: 2_000 }),
    sleep: async (ms) => { clock.t += ms; }, now: () => clock.t, cursorKey: cfg.secret,
  });
  assert.equal(r.aborted, false);
  assert.ok(r.durationMs < 40_000);
  assert.equal(JSON.parse(chunks.join("")).complete, false);
});
