// New-policy wizard and policy history: YAML round-trip, wizard idempotence, two-person restore,
// durable archive (history survives a lost control-state.json).
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { AddressInfo } from "node:net";
import { Hub } from "../src/control/hub.ts";
import { createControl } from "../src/control/server.ts";
import { buildPolicyYaml, parseSetup } from "../src/control/setup.ts";
import { answersFrom, applyAnswers, parseAnswers, parseText, templateText } from "../src/control/policyWizard.ts";
import { canonicalYaml, parsePolicy, policyHash, validate } from "../src/shared/policy.ts";
import { parseYaml, toYaml } from "../src/shared/yaml.ts";

const example = readFileSync(fileURLToPath(new URL("../../config/antex.example.yaml", import.meta.url)), "utf8");
const setupText = buildPolicyYaml(parseSetup({
  engagement: "home-2026q4", owned_domains: "lab.example.com", roe_ack: true, inline: true,
  origin: { name: "app", upstream: "http://192.0.2.20:8080", listen: "0.0.0.0:8080" },
  decoys: [{ kind: "ssh", port: 2222 }, { kind: "mcp", port: 8931 }, { kind: "postgres", port: 5432 }],
  decoy_llm: { enabled: true, usd_per_day: 2 },
}));
const hashOf = (text: string) => policyHash(parsePolicy(text));
const dirs: string[] = [];
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

test("toYaml output parses back to the same value and the same policy hash", () => {
  for (const src of [example, setupText, templateText()]) {
    const raw = parseText(src);
    const y = toYaml(raw, { header: "note line 1\nline 2" });
    assert.deepEqual(parseYaml(y), raw);
    assert.equal(hashOf(y), hashOf(src));
  }
  const tricky = { s: "a: b # not a comment, \"quoted\" \\ back", list: [{ k: "x,y", n: 1 }, { e: [] }], nested: { deep: { deeper: { v: null } } }, "key with space": true };
  assert.deepEqual(parseYaml(toYaml(tricky)), tricky);
});

test("wizard with unchanged answers reproduces the base policy exactly", () => {
  for (const src of [setupText, example]) {
    const raw = parseText(src);
    const a = parseAnswers(JSON.parse(JSON.stringify(answersFrom(raw))));
    const out = applyAnswers(raw, a, "test");
    if (raw.decoy_listeners) continue; // legacy listeners become node "local": a deliberate change
    assert.equal(hashOf(out), hashOf(src), "no answer changed, so no policy change");
    assert.equal(canonicalYaml(out), canonicalYaml(src), "the review diff is empty");
  }
});

test("wizard edits only what it asks about and keeps the rest", () => {
  const raw = parseText(setupText);
  (raw.respond as Record<string, unknown>).hooks = [{ name: "edge", mode: "observe", actions: ["edge_block"] }];
  (raw.decoy_networks as unknown[]).push({ name: "lan", cidr: "10.0.1.0/24" });
  (raw.decoy_nodes as unknown[]).push({ id: "fin-01", placement: "adjacent", ip: "10.0.1.241", services: [{ kind: "smb", port: 445 }] });
  const a = answersFrom(raw);
  a.mode = "deceive";
  a.local.services = [...a.local.services.filter((s) => s.kind !== "postgres"), { kind: "redis", port: 6379 }];
  a.techniques.tarpit = { mode: "off", state: "confirmed" };
  a.classification.requests_per_minute = 40;
  const p = parsePolicy(applyAnswers(raw, parseAnswers(a), "test"));
  assert.deepEqual(validate(p), []);
  assert.equal(p.mode, "deceive");
  assert.equal(p.classification.suspect.requests_per_minute, 40);
  assert.equal(p.techniques.tarpit.mode, "off");
  assert.equal(p.techniques.narrative.flag_format, "HOME{%s}", "technique parameters are kept");
  const local = p.decoy_nodes.find((n) => n.id === "local")!;
  assert.deepEqual(local.services.map((s) => s.kind).sort(), ["mcp", "redis", "ssh"]);
  assert.equal(local.services.find((s) => s.kind === "mcp")!.require_model_declaration, true, "per-service extras kept");
  assert.ok(p.decoy_nodes.some((n) => n.id === "fin-01"), "other nodes kept");
  assert.equal(p.decoy_networks.length, 1, "networks kept");
  assert.equal(p.respond.hooks.length, 1, "respond hooks kept");
  assert.throws(() => parseAnswers({ ...a, techniques: { shadow: { mode: "deceive", state: "normal" } } }), /RoE 3/);
});

test("policy history: wizard drafts, two-person signing, restore, withdraw, durable archive", async () => {
  const dir = mkdtempSync(join(tmpdir(), "antex-polhist-"));
  dirs.push(dir);
  let clock = Date.parse("2026-12-01T10:00:00Z");
  const hub = new Hub(dir, { now: () => (clock += 1000) });
  const control = createControl(hub, { dataDir: dir, ingestToken: "polhist-ingest-0123456789" });
  await new Promise<void>((r) => control.server.listen(0, "127.0.0.1", () => r()));
  const ctl = `http://127.0.0.1:${(control.server.address() as AddressInfo).port}`;
  try {
    control.accounts.create("dana", "dana-password-123", "operator");
    control.accounts.create("lee", "lee-password-1234", "approver");
    const login = async (u: string, p: string) => ((await (await fetch(`${ctl}/api/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: u, password: p }) })).json()) as { token: string }).token;
    const dana = await login("dana", "dana-password-123"), lee = await login("lee", "lee-password-1234");
    const call = async (tok: string, path: string, body?: unknown) => {
      const r = await fetch(`${ctl}${path}`, body === undefined ? { headers: { authorization: `Bearer ${tok}` } } : { method: "POST", headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" }, body: JSON.stringify(body) });
      return { status: r.status, json: (await r.json()) as Record<string, any> };
    };

    // No policy yet: the wizard starts from the template.
    const w0 = await call(dana, "/api/policy/wizard");
    assert.equal(w0.json.base_kind, "template");
    const a0 = { ...w0.json.answers, engagement: "home-2026q4", owned_domains: ["lab.example.com"], decoy_domains: ["corp.lab.example.com"], canary_domain: "cnry.lab.example.com" };
    const pv0 = await call(dana, "/api/policy/wizard/preview", { base: "template", answers: a0 });
    assert.deepEqual(pv0.json.errors, []);
    assert.equal((await call(dana, "/api/policy/wizard/submit", { base: "template", answers: a0, confirm_hash: "0".repeat(64) })).status, 409, "hash pinned to the review");
    const d1 = await call(dana, "/api/policy/wizard/submit", { base: "template", answers: a0, confirm_hash: pv0.json.hash });
    assert.equal(d1.status, 201);
    const h1 = d1.json.hash as string;
    assert.equal((await call(lee, `/api/policy/drafts/${h1}/sign`, {})).status, 200);

    // Second policy from the active one: deceive mode.
    const w1 = await call(dana, "/api/policy/wizard");
    assert.equal(w1.json.base_kind, "active");
    assert.equal(w1.json.base, h1);
    const a1 = { ...w1.json.answers, mode: "deceive" };
    const pv1 = await call(dana, "/api/policy/wizard/preview", { answers: a1 });
    assert.equal(pv1.json.mode, "deceive");
    assert.equal((await call(dana, "/api/policy/wizard/submit", { answers: w1.json.answers, confirm_hash: h1 })).status, 409, "no change refused");
    const h2 = (await call(dana, "/api/policy/wizard/submit", { answers: a1, confirm_hash: pv1.json.hash })).json.hash as string;
    assert.equal((await call(lee, `/api/policy/drafts/${h2}/sign`, {})).status, 200);
    assert.equal((await call(lee, `/api/policy/drafts/${h2}/sign`, {})).status, 409, "already active");

    // History: newest first, with who/when, until, verified signatures; texts archived on disk.
    let h = (await call(dana, "/api/policy/history")).json.history as Record<string, any>[];
    assert.deepEqual(h.map((x) => [x.hash, x.active, x.verified, x.mode]), [[h2, true, true, "deceive"], [h1, false, true, "observe"]]);
    assert.equal(h[1].superseded_by, h2);
    assert.equal(h[1].until, h[0].signed_at);
    assert.ok(existsSync(join(dir, "policies", `${h1}.yaml`)) && existsSync(join(dir, "policies", "approvals.jsonl")));
    assert.equal((await call(dana, `/api/policy/versions/${h1}`)).json.mode, "observe");

    // Old signatures do not re-activate anything: restore makes a new draft a second person signs.
    assert.equal((await call(lee, `/api/policy/drafts/${h1}/sign`, {})).status, 409, "already signed once: restore first");
    assert.equal((await call(dana, `/api/policy/versions/${h2}/restore`, {})).status, 409, "active version");
    assert.equal((await call(dana, `/api/policy/versions/${h1}/restore`, {})).status, 201);
    let pol = (await call(dana, "/api/policy")).json;
    assert.equal(pol.drafts.find((d: { hash: string }) => d.hash === h1).awaiting, true);
    // Withdraw the restore request, then request again and sign.
    assert.equal((await call(dana, `/api/policy/drafts/${h1}/withdraw`, {})).status, 200);
    pol = (await call(dana, "/api/policy")).json;
    assert.equal(pol.drafts.find((d: { hash: string }) => d.hash === h1).awaiting, false);
    await call(dana, `/api/policy/versions/${h1}/restore`, {});
    assert.equal((await call(lee, `/api/policy/drafts/${h1}/sign`, {})).status, 200);
    h = (await call(dana, "/api/policy/history")).json.history;
    assert.deepEqual(h.map((x) => [x.hash, x.active]), [[h1, true], [h2, false], [h1, false]]);

    // An unsigned draft can be withdrawn and is gone; a signed one cannot be withdrawn.
    const junk = await call(dana, "/api/policy/drafts", { text: (await call(dana, `/api/policy/versions/${h2}`)).json.text.replace(/retain_days: \d+/, "retain_days: 91") });
    assert.notEqual(junk.json.hash, h2);
    assert.equal((await call(dana, `/api/policy/drafts/${junk.json.hash}/withdraw`, {})).status, 200);
    assert.ok(!(await call(dana, "/api/policy")).json.drafts.some((d: { hash: string }) => d.hash === junk.json.hash));
    assert.equal((await call(dana, `/api/policy/drafts/${h2}/withdraw`, {})).status, 409);
  } finally {
    control.server.closeAllConnections?.();
    control.server.close();
  }

  // Lose the state file: the history (and the policy texts) come back from the archive.
  const before = hub.history().map((x) => [x.hash, x.signed_at]);
  unlinkSync(join(dir, "control-state.json"));
  const fresh = new Hub(dir);
  assert.deepEqual(fresh.history().map((x) => [x.hash, x.signed_at]), before);
  assert.deepEqual(fresh.history().map((x) => [x.verified, x.text_available]), before.map(() => [true, true]));
  assert.equal(fresh.active, null, "nothing is re-activated without the state: signing stays a deliberate act");
});
