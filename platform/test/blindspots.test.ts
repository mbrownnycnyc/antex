// Blind-spot hardening for the ANTEX edge: N1 allowlist lifecycle, N4 composite identity.
// ASCII-only (workspace rule).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Classifier, type RequestFacts } from "../src/edge/classifier.ts";
import { parsePolicy, validate, decoyEgress, type DecoyNode } from "../src/shared/policy.ts";
import { Learner } from "../src/learn/learn.ts";
import { redactSecrets, withinRetention } from "../src/shared/capture.ts";
import { jitter, jitterInt } from "../../engine/src/rng.ts";
import type { AntexEvent } from "../src/shared/events.ts";
import { computeReadiness, shouldFailOpen } from "../src/shared/readiness.ts";

const text = readFileSync(fileURLToPath(new URL("../../config/antex.local.yaml", import.meta.url)), "utf8");
const facts = (client: string, ua: string, extra: Partial<RequestFacts> = {}): RequestFacts =>
  ({ client, method: "GET", path: "/", query: "", ua, headers: {}, body: "", ...extra });

test("N1: allowlist health reports review age, shared entries, and deceived-then-legit releases", () => {
  const base = parsePolicy(text);
  const policy = {
    ...base,
    classification: { ...base.classification, allowlist: { verified_crawlers: [], cidrs: ["10.0.0.0/16"], review_by: "2020-01-01T00:00:00Z" } },
  };
  const c = new Classifier(policy);
  // A client is deceived (promoted), then released as a benign false positive.
  const v = c.observe(facts("3.3.3.3", "sqlmap/1.7", { query: "x=' or 1=1--" }));
  assert.notEqual(v.state, "normal", "attack traffic promotes past normal");
  c.allow("3.3.3.3");
  const h = c.allowlistHealth();
  assert.equal(h.benignFpReleases, 1);
  assert.equal(h.deceivedThenLegit, 1);
  assert.equal(h.reviewOverdue, true);
  assert.deepEqual(h.sharedEntries, ["10.0.0.0/16"]);
});

test("N4: a rotated source IP with the same JA4 is linked and raised to suspect", () => {
  const base = parsePolicy(text);
  const policy = { ...base, identity: { keys: ["ip", "ja4"] } };
  const c = new Classifier(policy);
  const ja4 = "t13d1234h2_aaaabbbbcccc_ddddeeeeffff";
  // First actor becomes suspect (scanner UA) and is indexed under its JA4.
  const v1 = c.observe(facts("1.1.1.1", "nuclei/3", { headers: { "x-ja4": ja4 } }));
  assert.notEqual(v1.state, "normal");
  // Different IP, same JA4, innocuous UA -> linked and raised to suspect by identity rotation.
  const v2 = c.observe(facts("2.2.2.2", "Mozilla/5.0", { headers: { "x-ja4": ja4 } }));
  assert.ok(v2.reasons.some((r) => r.signal === "D2_identity_rotation"), "rotation linked by JA4");
  assert.ok(v2.record.linkedTo.has("1.1.1.1"));
});

test("N4: with default identity keys (ip only), JA4 rotation is not linked", () => {
  const c = new Classifier(parsePolicy(text)); // default identity.keys = ["ip"]
  const ja4 = "t13d1234h2_aaaabbbbcccc_ddddeeeeffff";
  c.observe(facts("1.1.1.1", "nuclei/3", { headers: { "x-ja4": ja4 } }));
  const v2 = c.observe(facts("2.2.2.2", "Mozilla/5.0", { headers: { "x-ja4": ja4 } }));
  assert.ok(!v2.reasons.some((r) => r.signal === "D2_identity_rotation"));
});

const ev = (client: string, event: string, extra: Partial<AntexEvent> = {}): AntexEvent =>
  ({ ts: new Date().toISOString(), event, component: "edge", client, ...extra });

test("N3: detectability rate rises with clients that signal they know it is fake", () => {
  const L = new Learner("k");
  L.observe(ev("1.1.1.1", "breadcrumb"));            // engaged (rung 1)
  L.observe(ev("1.1.1.1", "shadow_fingerprinting")); // D3 disbelief
  let d = L.detectability();
  assert.equal(d.engaged, 1);
  assert.equal(d.detected, 1);
  assert.equal(d.rate, 1);
  L.observe(ev("2.2.2.2", "breadcrumb"));            // engaged, no disbelief
  d = L.detectability();
  assert.equal(d.engaged, 2);
  assert.equal(d.detected, 1);
  assert.equal(d.rate, 0.5);
});

test("X6: capture redaction strips URL creds, bearer tokens, emails and high-entropy blobs", () => {
  assert.ok(!redactSecrets("mysql://root:Sup3rSecretPASS@db/app").includes("Sup3rSecretPASS"));
  assert.ok(!redactSecrets("Authorization: Bearer abcdef1234567890").includes("abcdef1234567890"));
  assert.ok(redactSecrets("contact victim@example.com").includes("{email}"));
  assert.ok(!redactSecrets("blob " + "A1b2C3d4".repeat(5)).includes("A1b2C3d4".repeat(5)));
  assert.equal(withinRetention(new Date().toISOString(), 30), true);
  assert.equal(withinRetention("2000-01-01T00:00:00Z", 30), false);
  assert.equal(withinRetention("2000-01-01T00:00:00Z", 0), true); // 0 = keep forever
});

test("X8: per-deployment jitter is deterministic, bounded, off at 0, and differs per deployment", () => {
  assert.equal(jitter("seedA", "rpm", 15), jitter("seedA", "rpm", 15));
  const j = jitter("seedA", "rpm", 15);
  assert.ok(j >= 0.85 && j <= 1.15);
  assert.notEqual(jitter("seedA", "rpm", 15), jitter("seedB", "rpm", 15));
  assert.equal(jitter("seedA", "rpm", 0), 1);
  const n = jitterInt("seedA", "rpm", 20, 15, 1);
  assert.ok(n >= 17 && n <= 23);
});

test("X5: a burst of distinct-client confirmations is flagged as a verdict storm", () => {
  let now = 1_000_000;
  const c = new Classifier(parsePolicy(text), { now: () => now });
  for (let i = 0; i < 25; i++) c.promote(`10.0.0.${i}`, "confirmed", "test", "forced");
  const vs = c.verdictStorm(60_000, 20);
  assert.equal(vs.count, 25);
  assert.equal(vs.storm, true);
  now += 120_000; // all fall out of the window
  assert.equal(c.verdictStorm(60_000, 20).storm, false);
});

test("N2: fail_mode is validated per protected service", () => {
  const p = parsePolicy(text);
  const bad = { ...p, protected_apps: [{ ...p.protected_apps[0], fail_mode: "nope" as never }] };
  assert.ok(validate(bad).some((e) => e.includes("fail_mode must be open or safe")));
  const ok = { ...p, protected_apps: [{ ...p.protected_apps[0], fail_mode: "safe" as const }] };
  assert.ok(!validate(ok).some((e) => e.includes("fail_mode")));
});

test("X7: until every dependency is loaded, the edge fails open with a degraded banner", () => {
  const full = { policyLoaded: true, allowlistLoaded: true, signerReady: true, telemetryReady: true };
  const r = computeReadiness(full);
  assert.equal(r.ready, true);
  assert.equal(r.mode, "ready");
  assert.equal(shouldFailOpen(full), false);
  const partial = { ...full, allowlistLoaded: false, policyLoaded: false };
  const d = computeReadiness(partial);
  assert.equal(d.ready, false);
  assert.equal(d.mode, "degraded-failopen"); // never fail-closed: the real app is never broken
  assert.ok(d.missing.includes("client allowlist") && d.missing.includes("signed policy"));
  assert.ok(d.banner.includes("fail-open"));
  assert.equal(shouldFailOpen(partial), true);
});

test("X4: decoy nodes are egress-denied by default", () => {
  const node = { id: "d1", enabled: true, placement: "same_host", ip: "0.0.0.0", services: [], mutation: "fixed", llm: {} } as unknown as DecoyNode;
  assert.equal(decoyEgress(node), "deny");
  assert.equal(decoyEgress({ ...node, egress_policy: "allow" }), "allow");
});
