// Policy, evidence, baseline, templates, limits and what the control plane keeps for stream apps.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, connect } from "node:net";
import { parsePolicy, policyHash, validate, appOrigin } from "../src/shared/policy.ts";
import { Evidence } from "../src/edge/stream/evidence.ts";
import { Baseline } from "../src/edge/stream/baseline.ts";
import { Profiler, emptyProfile, render, template } from "../src/edge/stream/profile.ts";
import { parseProxyHeader, proxyHeader } from "../src/edge/stream/wire.ts";
import { Hub } from "../src/control/hub.ts";
import { mkEvent } from "../src/shared/events.ts";
import { EdgeRuntime } from "../src/edge/runtime.ts";
import { LocalLink } from "../src/shared/link.ts";
import { Peer, bench, listenOn, smtpOrigin, until, wait } from "./support/stream.ts";

const withApp = (a: Record<string, unknown>) => validate(parsePolicy(JSON.stringify({ engagement: "t", mode: "observe", owned_domains: ["t.example"], protected_apps: [{ name: "svc", listen: "0.0.0.0:2200", ...a }] })));

test("policy: reasonable services are accepted, the others are told to close", () => {
  for (const o of ["ssh://10.0.0.1:22", "sftp://files.test", "rdp://10.0.0.2", "smtp://10.0.0.3", "submission://m:587", "submissions://m", "imap://m", "imaps://m:993", "sip://pbx:5060", "http://x:1"]) assert.deepEqual(withApp({ real_origin: o }), [], o);
  for (const o of ["redis://x", "mysql://x", "telnet://x", "smb://x", "mqtt://x", "ftp://x", "postgres://x"]) assert.match(withApp({ real_origin: o }).join(), /close it there and use the port for a decoy/, o);
  assert.match(withApp({ real_origin: "gopher://x" }).join(), /must be one of/);
  for (const bad of [{ tls: "terminate" }, { shadow_origin: "http://x" }, { auth_failures: 1 }, { shadow_node: "nope" }, { require_nla: true }, { calibration: { cidrs: ["0.0.0.0/0"], until: "2027-01-01" } }, { calibration: { cidrs: ["10.0.0.1/32"] } }]) assert.ok(withApp({ real_origin: "ssh://x:22", ...bad }).length, JSON.stringify(bad));
  assert.deepEqual(withApp({ real_origin: "ssh://x:22", calibration: { cidrs: ["10.0.0.1/32"], until: "2027-02-01T00:00:00Z" } }), []);
  assert.deepEqual([appOrigin({ name: "a", listen: "", real_origin: "submissions://[2001:db8::1]" })!.host, appOrigin({ name: "a", listen: "", real_origin: "imaps://m" })!.port], ["2001:db8::1", 993]);
});
test("policy: the hash of an http policy does not change", () => {
  const p = parsePolicy('{"engagement":"t","mode":"observe","protected_apps":[{"name":"shop","listen":"0.0.0.0:443","real_origin":"http://x:1"}]}');
  assert.deepEqual(Object.keys(p.protected_apps[0]).sort(), ["listen", "name", "real_origin"]);
  assert.equal(policyHash(p), policyHash(structuredClone(p)));
});
test("PROXY header: v1 and v2 round trip, in any split", () => {
  for (const v of ["v1", "v2"] as const) for (const [src, dst] of [["203.0.113.9", "198.51.100.1"], ["2001:db8::9", "2001:db8::1"]]) {
    const h = proxyHeader(v, { src, srcPort: 1234, dst, dstPort: 25 });
    for (let i = 1; i < h.length; i++) assert.equal(parseProxyHeader(h.subarray(0, i)), null, `${v} ${i}`);
    const r = parseProxyHeader(Buffer.concat([h, Buffer.from("EHLO")]));
    assert.ok(r && r !== "bad");
    assert.deepEqual([r.size, r.from?.port], [h.length, 1234]);
  }
  assert.equal(parseProxyHeader(Buffer.from("EHLO x\r\n")), "bad");
});
test("evidence: one weak signal is nothing, two kinds are a suspicion, a known user is forgiven", () => {
  const got: string[] = [], e = new Evidence({ secret: "0123456789abcdef", promote: (_c, s) => got.push(s), now: () => 1_000_000 });
  for (let i = 0; i < 20; i++) e.weak("a", "x", "d", 1);
  assert.deepEqual(got, []);
  e.weak("a", "y", "d", 2);
  assert.deepEqual(got, ["D2_combined_weak_signals"]);
  e.success("b");
  for (let i = 0; i < 20; i++) e.failure("b", 10, "bob");
  assert.equal(got.length, 1);
});
test("baseline: silent until it knows enough, then names what is new", () => {
  let t = Date.parse("2026-06-01T09:00:00Z");
  const b = new Baseline({ secret: "0123456789abcdef", now: () => t });
  assert.deepEqual(b.novelty({ client: "198.51.100.1", fp: "x", bytes: 1 }), []);
  for (let d = 0; d < 10; d++) { for (let i = 0; i < 8; i++) { t += 60_000; b.learn({ client: `203.0.113.${i}`, fp: "openssh", bytes: 20_000 }); } t += 86_400_000 - 480_000; }
  assert.ok(b.ready);
  assert.deepEqual(b.novelty({ client: "203.0.113.200", fp: "openssh", bytes: 20_000 }), []);
  const n = b.novelty({ client: "198.51.100.1", fp: "paramiko", bytes: 20_000 });
  assert.ok(n.includes("client_software") && n.includes("network"), String(n));
  const c = new Baseline({ secret: "0123456789abcdef", now: () => t });
  assert.ok(c.restore(JSON.parse(JSON.stringify(b.export()))) && c.ready);
  assert.equal(new Baseline({ secret: "s" }).restore({ v: 1, fps: 3 }), false);
});
test("templates: what changes becomes a placeholder and is made up again in the same shape", () => {
  const t = template({ text: "250 mx Hello one.test, id 4Fa9 {x}\r\n", vars: { arg: "one.test" } }, { text: "250 mx Hello two.test, id 7Bc2 {x}\r\n", vars: { arg: "two.test" } });
  const r = render(t, { arg: "evil.test" });
  assert.match(r, /^250 mx Hello evil\.test, id [0-9][A-Z0-9][a-z0-9][0-9] \{x\}\r\n$/);
  const p = new Profiler("smtp");
  p.set({ ...emptyProfile("smtp"), replies: { greeting: { text: "220 mx ESMTP Postfix\r\n", ms: 1 } } });
  p.observed("greeting", "220 mx ESMTP Postfix\r\n", {}, 1);
  assert.equal(p.stale, false);
  p.observed("greeting", "220 mx ESMTP Exim 4.98\r\n", {}, 1);
  assert.equal(p.stale, true, "an upgraded server is noticed");
});
test("edge: limits, half-close, kill switch, unreachable origin, large transfer", async () => {
  const o = createServer({ allowHalfOpen: true }, (s) => { const c: Buffer[] = []; s.on("data", (b) => c.push(b)); s.on("end", () => s.end(Buffer.concat(c))); s.on("error", () => {}); }), port = await listenOn(o);
  const b = await bench({ real_origin: `ssh://127.0.0.1:${port}`, max_connections_per_client: 3 }, { mode: "off" });
  const big = Buffer.alloc(8_000_000, "x");
  const back = await new Promise<number>((r) => { let n = 0; const s = connect({ port: b.port, host: "127.0.0.1", allowHalfOpen: true }); s.on("data", (d) => { n += d.length; }); s.on("end", () => { s.destroy(); r(n); }); s.end(big); });
  assert.equal(back, big.length, "everything arrives after the client closed its side");
  assert.deepEqual(b.events, [], "off: a plain pipe that records nothing");
  const held = await Promise.all([1, 2, 3].map(() => Peer.open(b.port, "127.0.0.80"))), fourth = await Peer.open(b.port, "127.0.0.80");
  await until(() => fourth.closed, "fourth refused");
  assert.equal(b.of("connection_limit").length, 1);
  for (const h of held) h.close();
  b.close(); o.close();
  const dead = await bench({ real_origin: `ssh://127.0.0.1:${port}` }), p = await Peer.open(dead.port);
  await until(() => p.closed, "closed");
  assert.equal(dead.of("origin_unreachable").length, 1);
  dead.close();
});
test("edge: an open connection ends when its client is confirmed", async () => {
  const o = await smtpOrigin(), b = await bench({ real_origin: `smtp://127.0.0.1:${o.port}` }), p = await Peer.open(b.port, "127.0.0.81");
  await p.ask(null, /220/);
  b.classifier.promote("127.0.0.81", "confirmed", "test", "t");
  await until(() => p.closed, "cut");
  b.close(); o.close();
});
test("control plane keeps baseline and profile over restarts of both sides, outside the event log", async () => {
  const dir = mkdtempSync(join(tmpdir(), "antex-stream-"));
  try {
    const hub = new Hub(dir), d = hub.draft(JSON.stringify({ engagement: "t", mode: "observe", owned_domains: ["t.example"], protected_apps: [{ name: "gate", listen: "0.0.0.0:2200", real_origin: "ssh://127.0.0.1:1" }] }), "op");
    hub.sign(d.hash, "ap");
    const b1 = await bench({ name: "gate", real_origin: "ssh://127.0.0.1:1" });
    b1.edge.core.profiler.banner("SSH-2.0-OpenSSH_9.9");
    hub.ingest([mkEvent("edge", { event: "stream_state", client: "control", app: "gate", state: b1.edge.core.snapshot() }), mkEvent("edge", { event: "app_calibration", client: "control", app: "gate", ready: false, missing: ["test attack"], next_step: "Run ARTREKHA once" })]);
    assert.match(JSON.stringify(hub.overview()), /Run ARTREKHA once/);
    const again = new Hub(dir), rt = new EdgeRuntime(new LocalLink(again), "0123456789abcdef"), b2 = await bench({ name: "gate", real_origin: "ssh://127.0.0.1:1" });
    await rt.addStreams([b2.edge.core]);
    assert.equal(b2.edge.core.profiler.profile.ssh?.banner, "SSH-2.0-OpenSSH_9.9");
    assert.equal(again.sync({ promotions: 0, honeytokens: 0 }).stream, undefined, "sent only when asked for");
    b1.close(); b2.close();
    await wait(10);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
