import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Hub } from "../src/control/hub.ts";
import { ENGAGE_ACTIVITIES, ENGAGE_APPROACHES, ENGAGE_EVENTS, engageBucket, engageFor } from "../src/shared/engage.ts";
import { mkEvent, type AntexEvent } from "../src/shared/events.ts";

// Minimal CSV reader for docs/engage-coverage.csv (quoted fields, no embedded newlines).
function csvRows(text: string): string[][] {
  return text.trim().split(/\r?\n/).map((line) => {
    const out: string[] = []; let cur = "", q = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (q) { if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; } else if (ch === '"') q = false; else cur += ch; }
      else if (ch === '"') q = true; else if (ch === ",") { out.push(cur); cur = ""; } else cur += ch;
    }
    out.push(cur);
    return out;
  });
}

test("engage: activity table matches docs/engage-coverage.csv", () => {
  const rows = csvRows(readFileSync(fileURLToPath(new URL("../../docs/engage-coverage.csv", import.meta.url)), "utf8")).slice(1);
  assert.equal(ENGAGE_ACTIVITIES.length, rows.length);
  rows.forEach(([goal, approach, id, name, coverage, mechanism], i) => {
    assert.deepEqual(ENGAGE_ACTIVITIES[i], { goal, approach, id, name, coverage, mechanism }, `row ${i + 1} (${id})`);
  });
  assert.ok(ENGAGE_APPROACHES.length >= 9);
});

test("engage: every mapped activity id exists, and only attacker-facing events map", () => {
  const ids = new Set(ENGAGE_ACTIVITIES.map((a) => a.id));
  for (const [ev, list] of Object.entries(ENGAGE_EVENTS)) for (const id of list) assert.ok(ids.has(id), `${ev} -> ${id}`);
  assert.deepEqual(engageFor("respond_sent"), ["EAC0018"]);
  assert.deepEqual(engageFor("respond_previewed"), []);
  for (const ev of ["policy_signed", "listener_up", "operator_allowlist", "mode_change"]) assert.deepEqual(engageFor(ev), [], ev);
  assert.equal(engageBucket("blocked"), "confirmed");
  assert.equal(engageBucket("normal"), null);
});

const ev = (component: string, e: Omit<AntexEvent, "ts" | "component">, ts: string): AntexEvent => ({ ...mkEvent(component, e), ts });

test("engage: hub counts suspect/confirmed activity, skips normal and allowlisted, survives restart", () => {
  const dir = mkdtempSync(join(tmpdir(), "antex-engage-"));
  try {
    const t = "2026-12-05T10:00:00.000Z";
    let hub = new Hub(dir);
    hub.ingest([
      ev("edge", { event: "request", client: "203.0.113.5", state: "normal" }, t),                     // normal: not counted
      ev("edge", { event: "state_change", client: "203.0.113.9", to: "suspect", signal: "s" }, t),     // EAC0004 suspect
      ev("edge", { event: "request", client: "203.0.113.9", state: "suspect" }, t),                    // EAC0002 suspect
      ev("edge", { event: "state_change", client: "203.0.113.9", to: "confirmed", signal: "s" }, t),   // EAC0004 confirmed
      ev("edge", { event: "breadcrumb", client: "203.0.113.9" }, t),                                    // EAC0005 + EAC0011 confirmed
      ev("decoy:redis", { event: "decoy_auth", client: "198.51.100.7" }, t),                            // decoy touch: suspect
      ev("control", { event: "policy_signed", client: "control" }, t),                                  // not an engagement
    ]);
    hub.allowlist("203.0.113.77", "op");
    hub.ingest([ev("edge", { event: "breadcrumb", client: "203.0.113.77", state: "suspect" }, t)]);  // allowlisted: not counted
    const v = hub.engageView();
    const life = v.windows.lifetime;
    assert.equal(life.EAC0002?.total, 1);
    assert.deepEqual([life.EAC0004?.suspect, life.EAC0004?.confirmed], [1, 1]);
    assert.equal(life.EAC0005?.confirmed, 1);
    assert.equal(life.EAC0011?.confirmed, 1);
    assert.equal(life.EAC0001?.suspect, 1);
    assert.equal(life.EAC0007?.suspect, 1);
    assert.equal(life.EAC0005?.total, 1, "allowlisted client must not count");
    assert.equal(v.since, t);
    assert.ok(v.activities.length > 0);
    hub.engage.flush();
    // Restart on the same data dir: counts come from the stats file, the replay does not add to them.
    hub = new Hub(dir);
    assert.deepEqual(hub.engageView().windows.lifetime, life);
    assert.equal(hub.engageView().seeded_from_log, true, "the first start had no stats file");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("engage: a missing stats file is seeded once from the event log", () => {
  const dir = mkdtempSync(join(tmpdir(), "antex-engage-seed-"));
  try {
    const t = "2026-12-01T08:00:00.000Z";
    const a = new Hub(dir);
    a.ingest([ev("decoy:ssh", { event: "decoy_command", client: "198.51.100.8" }, t)]);
    a.engage.flush();
    unlinkSync(join(dir, "engage-stats.json"));
    const b = new Hub(dir);
    assert.ok(existsSync(join(dir, "engage-stats.json")), "seeded file is written at start");
    const life = b.engageView().windows.lifetime;
    assert.equal(life.EAC0001?.suspect, 1);
    assert.equal(life.EAC0003?.suspect, 1);
    const c = new Hub(dir); // third start: no re-seeding
    assert.deepEqual(c.engageView().windows.lifetime, life);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("engage: windows only include recent days", () => {
  const dir = mkdtempSync(join(tmpdir(), "antex-engage-win-"));
  try {
    const now = Date.parse("2026-12-05T12:00:00.000Z");
    const hub = new Hub(dir, { now: () => now });
    hub.ingest([
      ev("decoy:ftp", { event: "decoy_listener", client: "198.51.100.9" }, "2026-12-05T09:00:00.000Z"),
      ev("decoy:ftp", { event: "decoy_listener", client: "198.51.100.9" }, "2026-11-20T09:00:00.000Z"),
      ev("decoy:ftp", { event: "decoy_listener", client: "198.51.100.9" }, "2026-08-01T09:00:00.000Z"),
    ]);
    const w = hub.engageView().windows;
    assert.equal(w["7d"].EAC0001?.total, 1);
    assert.equal(w["30d"].EAC0001?.total, 2);
    assert.equal(w["90d"].EAC0001?.total, 2);
    assert.equal(w.lifetime.EAC0001?.total, 3);
    assert.equal(w.lifetime.EAC0001?.last, "2026-12-05T09:00:00.000Z");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
