// Tests for ANTEX <-> GTFO integration contracts (spec 3.1, Q2, 5.4).
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { parsePolicy, policyHash, validate } from "../src/shared/policy.ts";
import { Classifier, LeadupBuffer } from "../src/edge/classifier.ts";
import { GtfoHook, Hub } from "../src/control/hub.ts";
import { createControl } from "../src/control/server.ts";

const localPolicyText = readFileSync(fileURLToPath(new URL("../../config/antex.local.yaml", import.meta.url)), "utf8");

describe("Policy gtfo.trigger_on", () => {
  it("preserves policyHash when gtfo block is omitted", () => {
    const p1 = parsePolicy(localPolicyText);
    assert.equal(p1.gtfo, undefined);
    assert.deepEqual(validate(p1), []);
    assert.equal(policyHash(p1), policyHash(parsePolicy(localPolicyText)));
  });

  it("validates gtfo.trigger_on values", () => {
    const pSuspect = parsePolicy(localPolicyText + "\ngtfo:\n  trigger_on: suspect\n");
    assert.equal(pSuspect.gtfo?.trigger_on, "suspect");
    assert.deepEqual(validate(pSuspect), []);

    const pBad = parsePolicy(localPolicyText + "\ngtfo:\n  trigger_on: invalid\n");
    assert.ok(validate(pBad).some((e) => e.includes("gtfo.trigger_on")));
  });
});

describe("LeadupBuffer & Classifier pre-suspect capture", () => {
  it("preserves wire header order, JA3/JA4/JARM, and enforces LEADUP_MAX=50", () => {
    const p = parsePolicy(localPolicyText);
    const cls = new Classifier(p);

    for (let i = 0; i < 55; i++) {
      cls.observe({
        client: "203.0.113.50",
        method: "GET",
        path: `/page/${i}`,
        query: "b=2&a=1",
        headers: {
          host: "example.local",
          "user-agent": "Mozilla/5.0 Chrome/130",
          "accept-language": "en-US",
          "accept-encoding": "gzip",
          "sec-ch-ua": "\"Chromium\";v=\"130\"",
          "sec-fetch-mode": "navigate",
          "x-ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
          "x-ja3-string": "771,10794-4865-4866,0-23,29-23,0",
          "x-jarm": "11111111111111111111111111111111111111111111111111111111111111",
          accept: "text/html",
        },
        ua: "Mozilla/5.0 Chrome/130",
        body: "",
      });
    }

    const peek = cls.leadup.peek("203.0.113.50");
    assert.equal(peek.length, 50);
    assert.equal(peek[0].path, "/page/5");
    assert.deepEqual(peek[0].headerNames.slice(0, 3), ["user-agent", "accept-language", "accept-encoding"]);
    assert.ok(peek[0].hdrPrint);
    assert.equal(peek[0].ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1");
    assert.ok(peek[0].ja3);
    assert.ok(peek[0].jarm);

    const flushed = cls.leadup.flush("203.0.113.50");
    assert.equal(flushed.length, 50);
    assert.equal(cls.leadup.peek("203.0.113.50").length, 0);
  });
});

describe("GtfoHook two-stage & policy override", () => {
  it("sends watch + leadup on suspect and contain on confirmed by default", async () => {
    const calls: { url: string; body: Record<string, unknown> }[] = [];
    const leadup = new LeadupBuffer();
    leadup.push("203.0.113.9", {
      ts: new Date().toISOString(),
      method: "GET",
      path: "/login",
      queryKeys: [],
      headerNames: ["user-agent", "accept"],
      ua: "scanner/1.0",
      status: 200,
      bytes: 100,
    });
    const mockFetch = (async (url: string, init?: RequestInit) => {
      calls.push({ url, body: JSON.parse(String(init?.body ?? "{}")) });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as typeof fetch;

    const hook = new GtfoHook({ url: "http://127.0.0.1:8960", token: "tok" }, leadup, mockFetch);
    await hook.onStateChange("203.0.113.9", "suspect", "D1_tempo", [{ signal: "D1_tempo" }], "confirmed");
    assert.equal(calls.length, 2);
    assert.ok(calls[0].url.endsWith("/api/signals/antex"));
    assert.equal(calls[0].body.stage, "watch");
    assert.equal(calls[0].body.antex_state, "suspect");
    assert.ok(calls[1].url.endsWith("/api/ingest/leadup"));
    assert.equal((calls[1].body.entries as unknown[]).length, 1);

    await hook.onStateChange("203.0.113.9", "confirmed", "D4_honeytoken", [{ signal: "D4_honeytoken" }], "confirmed");
    assert.equal(calls.length, 3);
    assert.equal(calls[2].body.stage, "contain");
    assert.equal(calls[2].body.antex_state, "confirmed");
  });

  it("fences immediately on suspect when gtfo.trigger_on is suspect", async () => {
    const calls: { url: string; body: Record<string, unknown> }[] = [];
    const leadup = new LeadupBuffer();
    const mockFetch = (async (url: string, init?: RequestInit) => {
      calls.push({ url, body: JSON.parse(String(init?.body ?? "{}")) });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as typeof fetch;

    const hook = new GtfoHook({ url: "http://127.0.0.1:8960", token: "tok" }, leadup, mockFetch);
    await hook.onStateChange("203.0.113.10", "suspect", "D2_ja4", [{ signal: "D2_ja4" }], "suspect");
    assert.equal(calls.length, 1);
    assert.equal(calls[0].body.stage, "contain");
    assert.equal(calls[0].body.antex_state, "suspect");
    assert.deepEqual(calls[0].body.indicators, ["203.0.113.10"]);
  });
});

describe("ANTEX POST /api/gtfo/profile-candidates", () => {
  const TOKEN = "antex-machine-token-16chars";
  let dataDir: string;
  let hub: Hub;
  let server: ReturnType<typeof createControl>["server"];
  let base: string;

  before(async () => {
    dataDir = mkdtempSync(join(tmpdir(), "antex-gtfo-test-"));
    hub = new Hub(dataDir);
    const ctrl = createControl(hub, { dataDir, ingestToken: TOKEN });
    server = ctrl.server;
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  });

  after(() => {
    server.close();
    rmSync(dataDir, { recursive: true, force: true });
  });

  it("requires machine token", async () => {
    const resp = await fetch(`${base}/api/gtfo/profile-candidates`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(resp.status, 401);
  });

  it("rejects candidates that failed 0-FP replay", async () => {
    const resp = await fetch(`${base}/api/gtfo/profile-candidates`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${TOKEN}` },
      body: JSON.stringify({
        candidate_id: "synth-bad",
        client: "198.51.100.5",
        profile: { tls: { ja4: "t13d_x" } },
        replay: { passed: false, false_positives: 2 },
        signature: "sig",
        key_fingerprint: "fp",
        submitted_by: "alice",
      }),
    });
    assert.equal(resp.status, 422);
  });

  it("enqueues valid candidate and allows two-person signCandidate with SoD", async () => {
    const resp = await fetch(`${base}/api/gtfo/profile-candidates`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${TOKEN}` },
      body: JSON.stringify({
        candidate_id: "synth-good-1",
        client: "198.51.100.6",
        profile: { tls: { ja4: "t13d_good" }, http: { missingBrowserHeaders: ["accept-language"] } },
        replay: { passed: true, false_positives: 0, benign_window_days: 14 },
        signature: "sig-good",
        key_fingerprint: "fp-good",
        submitted_by: "alice",
      }),
    });
    assert.equal(resp.status, 201);
    const body = await resp.json() as { ok: boolean; antex_candidate_id: string };
    assert.equal(body.ok, true);
    assert.ok(body.antex_candidate_id.startsWith("V-"));

    // SoD refuses same actor prefixed with gtfo:
    assert.throws(() => hub.signCandidate(body.antex_candidate_id, "gtfo:alice"), /SOD_VIOLATION/);

    // Different approver succeeds
    const signed = hub.signCandidate(body.antex_candidate_id, "bob");
    assert.ok(signed.signed);
  });
});
