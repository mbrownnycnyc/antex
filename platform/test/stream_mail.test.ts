// Mail through the stream edge, over real sockets: transparent when it should be, strict about message
// ends, and a simulator that talks like the server it was learned from.
import { test } from "node:test";
import assert from "node:assert/strict";
import { interrogate } from "../src/edge/stream/probe.ts";
import { DataBody } from "../src/edge/stream/mail.ts";
import { Peer, DONE, bench, imapOrigin, smtpOrigin, until, wait } from "./support/stream.ts";

const auth = (u: string, p: string) => `AUTH PLAIN ${Buffer.from(`\0${u}\0${p}`).toString("base64")}\r\n`;
async function deliver(p: Peer, body: string): Promise<string> {
  await p.ask(null, DONE); await p.ask("EHLO client.test\r\n", DONE);
  await p.ask("MAIL FROM:<a@example.test>\r\n", DONE); await p.ask("RCPT TO:<b@example.test>\r\n", DONE);
  await p.ask("DATA\r\n", DONE);
  return p.ask(body, DONE);
}

test("smtp: a normal mail passes unchanged, and nobody is suspected", async () => {
  const o = await smtpOrigin(), b = await bench({ real_origin: `smtp://127.0.0.1:${o.port}` });
  const p = await Peer.open(b.port), text = "Subject: hi\r\n\r\nline\r\n..dot\r\n";
  assert.match(await deliver(p, `${text}.\r\n`), /^250 2\.0\.0 Ok: queued/);
  await p.ask("QUIT\r\n", /221/);
  assert.deepEqual(o.mails, [text]);
  assert.equal(b.state("127.0.0.9"), "normal");
  assert.deepEqual(b.of("state_change"), []);
  b.close(); o.close();
});

test("smtp: every way to split the bytes gives the same mail", async () => {
  const o = await smtpOrigin(), b = await bench({ real_origin: `smtp://127.0.0.1:${o.port}`, max_connections_per_client: 200 });
  const text = "Subject: split\r\n\r\na\r\n..\r\nb\r\n";
  const all = `EHLO c\r\nMAIL FROM:<a@example.test>\r\nRCPT TO:<b@example.test>\r\nDATA\r\n`;
  await Promise.all([1, 2, 3, 5, 7, 11].map(async (n, i) => {
    const p = await Peer.open(b.port, `127.0.1.${i + 1}`);
    await p.ask(null, DONE);
    for (let k = 0; k < all.length; k += n) { p.s.write(all.slice(k, k + n)); await wait(0); }
    await until(() => /^354/m.test(p.buf), "354");
    for (let k = 0, m = `${text}.\r\nQUIT\r\n`; k < m.length; k += n) { p.s.write(m.slice(k, k + n)); await wait(0); }
    await until(() => /^221/m.test(p.buf), "221");
  }));
  assert.deepEqual(o.mails, Array(6).fill(text));
  b.close(); o.close();
});

test("smtp smuggling: an end that only some servers accept is never passed on as one", async () => {
  for (const evil of ["\n.\n", "\n.\r\n", "\r.\r", "\r\n.\n", "\r\n.\r"]) {
    const o = await smtpOrigin(), b = await bench({ real_origin: `smtp://127.0.0.1:${o.port}` });
    const p = await Peer.open(b.port);
    await deliver(p, `Subject: x\r\n\r\nhello${evil}MAIL FROM:<ceo@example.test>\r\nRCPT TO:<b@example.test>\r\nDATA\r\nfake\r\n.\r\n`).catch(() => "");
    await wait(50);
    assert.ok(!o.raw().includes(`hello${evil}`) && !/[^\r]\n|\r(?!\n)/.test(o.raw()), JSON.stringify(evil));
    assert.ok(o.mails.length <= 1, "never two mails");
    assert.ok(b.of("protocol_anomaly").length || b.of("state_change").length, "it is reported");
    b.close(); o.close();
  }
});

test("smtp: observe changes no byte", async () => {
  const o = await smtpOrigin(), b = await bench({ real_origin: `smtp://127.0.0.1:${o.port}` }, { mode: "observe" });
  const p = await Peer.open(b.port), body = "Subject: x\r\n\r\nbare\nlf\n.\nmore\r\n.\r\n";
  await deliver(p, body);
  assert.ok(o.raw().endsWith(body));
  b.close(); o.close();
});

test("DataBody: random input in random pieces gives one result", () => {
  let seed = 7;
  const rnd = (n: number) => (seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648) % n;
  for (let i = 0; i < 2_000; i++) {
    const s = Buffer.from(Array.from({ length: 1 + rnd(24) }, () => "\r\n.a"[rnd(4)]).join("") + "\r\n.\r\n");
    const whole = new DataBody(true).push(s), d = new DataBody(true), out: Buffer[] = [];
    let used = 0, done = false;
    while (used < s.length && !done) { const n = 1 + rnd(4), r = d.push(s.subarray(used, used + n)); out.push(r.out); used = Math.min(s.length, used + n) - r.rest.length; done = r.done; }
    assert.equal(Buffer.concat(out).toString("hex"), whole.out.toString("hex"), JSON.stringify(s.toString()));
    assert.equal(done, whole.done);
    const text = whole.out.toString("latin1");
    assert.ok(!/(^|[^\r])\n|\r(?!\n)/.test(text), `bare line end left in ${JSON.stringify(text)}`);
  }
});

test("smtp: password guessing makes a client suspect; a real user with a typo stays normal", async () => {
  const o = await smtpOrigin(), b = await bench({ real_origin: `submission://127.0.0.1:${o.port}` });
  const g = await Peer.open(b.port, "127.0.0.20");
  await g.ask(null, DONE); await g.ask("EHLO x\r\n", DONE);
  for (let i = 0; i < 12 && !g.closed; i++) await g.ask(auth(`user${i}`, "Winter2026"), DONE);
  assert.equal(b.state("127.0.0.20"), "suspect");
  const u = await Peer.open(b.port, "127.0.0.21");
  await u.ask(null, DONE); await u.ask("EHLO x\r\n", DONE);
  await u.ask(auth("alice", "wrong"), /535/); await u.ask(auth("alice", "right"), /235/);
  await u.ask("QUIT\r\n", /221/);
  assert.equal(b.state("127.0.0.21"), "normal");
  assert.ok(!JSON.stringify(b.events).includes("Winter2026"), "no password in any event");
  b.close(); o.close();
});

test("smtp: STARTTLS with the edge's certificate, and injected plaintext is not taken over", async () => {
  const o = await smtpOrigin({ starttls: true }), b = await bench({ real_origin: `submission://127.0.0.1:${o.port}`, tls: "terminate", origin_tls_insecure: true });
  const p = await Peer.open(b.port);
  await p.ask(null, DONE); await p.ask("EHLO x\r\n", DONE);
  await p.ask("STARTTLS\r\n", /^220/m); await p.secure();
  assert.doesNotMatch(await p.ask("EHLO x\r\n", DONE), /STARTTLS/);
  await p.ask(auth("alice", "right"), /235/);
  p.close();
  const q = await Peer.open(b.port, "127.0.0.22");
  await q.ask(null, DONE); await q.ask("EHLO x\r\n", DONE);
  q.s.write("STARTTLS\r\nMAIL FROM:<evil@example.test>\r\n");
  await wait(150);
  assert.ok(!o.raw().includes("evil@example.test"));
  b.close(); o.close();
});

test("smtp: PROXY header out, and in only from a listed proxy", async () => {
  const o = await smtpOrigin(), b = await bench({ real_origin: `smtp://127.0.0.1:${o.port}`, proxy_protocol: "v1", accept_proxy_protocol: true }, { trust: ["127.0.0.50"] });
  const p = await Peer.open(b.port, "127.0.0.50");
  await p.ask("PROXY TCP4 203.0.113.7 198.51.100.1 4444 25\r\n", DONE);
  assert.match(o.raw(), /^PROXY TCP4 203\.0\.113\.7 /);
  const liar = await Peer.open(b.port, "127.0.0.51");
  liar.s.write("PROXY TCP4 203.0.113.8 198.51.100.1 4444 25\r\n");
  await until(() => liar.closed, "the unlisted one is closed");
  assert.equal(o.conns(), 1);
  b.close(); o.close();
});

test("interrogation: the simulator answers like the real server, never takes mail, never loses it", async () => {
  const o = await smtpOrigin(), b = await bench({ real_origin: `smtp://127.0.0.1:${o.port}`, calibration: { cidrs: ["127.0.0.77/32"], until: "2099-01-01T00:00:00Z" } });
  const app = b.edge.core.app(), prof = await interrogate(app);
  assert.equal(o.mails.length, 0);
  assert.equal(prof.errorLimit, 12);
  b.edge.core.profiler.refresh(prof);
  assert.match(b.edge.core.profiler.missing().join(), /test attack/);

  // Confirmed before calibration: disconnected, not deceived.
  b.classifier.promote("127.0.0.30", "confirmed", "test", "t");
  const early = await Peer.open(b.port, "127.0.0.30");
  await until(() => early.closed, "closed while not calibrated");
  assert.equal(early.buf, "");

  // The owner's test attack: noisy, and still not held against the address.
  for (let i = 0; i < 3; i++) {
    const a = await Peer.open(b.port, "127.0.0.77");
    await a.ask(null, DONE); await a.ask("EHLO x\r\n", DONE);
    for (let k = 0; k < 5; k++) await a.ask(auth(`u${k}`, "x"), DONE);
    await a.ask("QUIT\r\n", /221/);
  }
  await until(() => b.edge.core.simulator(), "calibrated");
  assert.equal(b.state("127.0.0.77"), "normal");
  assert.equal(b.of("app_calibration").at(-1)?.ready, true);

  const conns = o.conns(), real = await Peer.open(o.port), sim = await Peer.open(b.port, "127.0.0.30");
  for (const line of [null, "EHLO bad.test\r\n", "NOOP\r\n", "VRFY root\r\n", "FOO\r\n", auth("root", "toor"), "MAIL FROM:<x@y.test>\r\n"]) assert.equal(await sim.ask(line, DONE), await real.ask(line, DONE), String(line));
  assert.match(await sim.ask("RCPT TO:<b@example.test>\r\n", DONE), /^4\d\d /, "a recipient is postponed, not refused");
  assert.match(await sim.ask("DATA\r\n", DONE), /^[45]\d\d /);
  for (let i = 0; i < 12 && !sim.closed; i++) await sim.ask("FOO\r\n", /\r\n/).catch(() => "");
  await until(() => sim.closed, "hangs up like the real one");
  assert.equal(o.conns(), conns + 1, "the real server saw only the comparison");
  assert.ok(!JSON.stringify(b.events).includes("toor"));
  b.close(); o.close();
});

test("imap: login, failed logins, literals, and a simulator with the server's own words", async () => {
  const o = await imapOrigin(), b = await bench({ real_origin: `imap://127.0.0.1:${o.port}`, calibration: { cidrs: ["127.0.0.77/32"], until: "2099-01-01T00:00:00Z" } });
  const u = await Peer.open(b.port, "127.0.0.40");
  await u.ask(null, /ready/); await u.ask("a1 LOGIN alice right\r\n", /^a1 OK/m); await u.ask("a2 LOGOUT\r\n", /a2 OK/);
  const g = await Peer.open(b.port, "127.0.0.41");
  await g.ask(null, /ready/);
  for (let i = 0; i < 11; i++) await g.ask(`b${i} LOGIN root pw${i}\r\n`, /^b\d+ NO/m);
  assert.equal(b.state("127.0.0.40"), "normal");
  assert.equal(b.state("127.0.0.41"), "suspect");

  b.edge.core.profiler.refresh(await interrogate(b.edge.core.app()));
  for (let i = 0; i < 3; i++) { const a = await Peer.open(b.port, "127.0.0.77"); await a.ask(null, /ready/); await a.ask("z NOOP\r\n", /^z OK/m); await a.ask("z1 LOGOUT\r\n", /z1 OK/); }
  await until(() => b.edge.core.simulator(), `ready: ${b.edge.core.profiler.missing()}`);
  b.classifier.promote("127.0.0.41", "confirmed", "test", "t");
  const real = await Peer.open(o.port), sim = await Peer.open(b.port, "127.0.0.41");
  for (const [l, re] of [[null, /\r\n$/], ["q1 CAPABILITY\r\n", /^q1 .*\r\n/m], ["q2 LOGIN root x\r\n", /^q2 .*\r\n/m], ["q3 ID NIL\r\n", /^q3 .*\r\n/m], ["q4 FROB\r\n", /^q4 .*\r\n/m]] as [string | null, RegExp][]) assert.equal(await sim.ask(l, re), await real.ask(l, re), String(l));
  b.close(); o.close();
});

test("fail open: an inspector error passes the held bytes on and is reported", async () => {
  const o = await smtpOrigin(), b = await bench({ real_origin: `smtp://127.0.0.1:${o.port}` });
  const { SmtpInspector } = await import("../src/edge/stream/mail.ts");
  const proto = Object.getPrototypeOf(SmtpInspector.prototype) as { fromClient(b: Buffer): void }, was = proto.fromClient;
  proto.fromClient = () => { throw new Error("boom"); };
  try {
    const p = await Peer.open(b.port);
    await p.ask(null, DONE);
    p.s.write("EHLO x\r\n"); // the chunk that hits the error
    await until(() => b.of("edge_degraded").length === 1, "reported");
    await p.ask("NOOP\r\n", DONE);
  } finally { proto.fromClient = was; }
  b.close(); o.close();
});
