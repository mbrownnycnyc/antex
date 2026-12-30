// The Phase 0 range (tools/range): its policy, app catalogue and benign corpus stay valid without containers.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DECOY_PORTS, loadApps, rangePolicy } from "../../tools/range/range.ts";
import { parsePolicy, validate } from "../src/shared/policy.ts";

const json = (f: string) => JSON.parse(readFileSync(new URL(`../../tools/range/${f}`, import.meta.url), "utf8"));

test("range: the generated policy validates, with every app and every decoy kind", () => {
  const apps = loadApps(), p = parsePolicy(rangePolicy(apps));
  assert.deepEqual(validate(p), []);
  assert.ok(apps.length >= 10 && apps.length <= 15, "PLAN phase 0: 10 to 15 apps");
  assert.equal(p.protected_apps.length, apps.length);
  assert.equal(p.decoy_nodes[0].services.length, Object.keys(DECOY_PORTS).length);
  assert.equal(new Set(apps.map((a) => a.listen)).size, apps.length);
  for (const a of apps) assert.ok(new RegExp(a.expect) && a.steps.length && a.paths.length && a.image.includes("/"), a.name);
  assert.throws(() => loadApps("nope"), /unknown app nope/);
});

test("range: the benign corpus covers what PLAN section 6 lists, one address per session, known apps", () => {
  const { sessions, headers } = json("benign.json") as { sessions: { kind: string; app: string; ip?: string; headers?: string; name: string }[]; headers: Record<string, unknown> };
  const apps = new Set(loadApps().map((a) => a.name));
  for (const k of ["browser", "crawler", "monitor", "api", "tester"]) assert.ok(sessions.some((s) => s.kind === k), k);
  const ips = sessions.filter((s) => s.ip).map((s) => s.ip);
  assert.equal(new Set(ips).size, ips.length);
  for (const s of sessions) { assert.ok(s.app === "{app}" || apps.has(s.app), s.name); if (s.headers) assert.ok(headers[s.headers], s.name); }
});
