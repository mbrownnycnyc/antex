// SIP over UDP and TCP through the edge: relay, parser, forged sources, scanners, simulator.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createSocket, type Socket } from "node:dgram";
import { createServer } from "node:net";
import { createSipRelay, parseSip } from "../src/edge/stream/sip.ts";
import { interrogate } from "../src/edge/stream/probe.ts";
import { Peer, bench, listenOn, until, wait } from "./support/stream.ts";

const msg = (method: string, o: { user?: string; ua?: string; extra?: string[]; id?: string; seq?: number; to?: string } = {}) => {
  const id = o.id ?? Math.random().toString(36).slice(2), u = o.user ?? "100";
  return [`${method} sip:${o.to ?? "pbx.test"} SIP/2.0`, `Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK${id};rport`, `From: <sip:${u}@pbx.test>;tag=${id}`, `To: <sip:${u}@pbx.test>`, `Call-ID: ${id}`, `CSeq: ${o.seq ?? 1} ${method}`, "Max-Forwards: 70", `User-Agent: ${o.ua ?? "Yealink SIP-T46U"}`, ...(o.extra ?? []), "Content-Length: 0", "", ""].join("\r\n");
};
// A PBX like Asterisk: challenges with a nonce per source, accepts response=good.
async function pbx(): Promise<{ s: Socket; port: number; got: string[] }> {
  const s = createSocket("udp4"), got: string[] = [];
  s.on("message", (b, r) => {
    const t = b.toString("latin1"); got.push(t);
    const m = parseSip(b, true); if (!m || typeof m === "string") return;
    const h = (k: string) => m.h.get(k)![0], auth = m.h.get("authorization")?.[0] ?? "";
    const status = m.method === "OPTIONS" ? "200 OK" : !auth ? "401 Unauthorized" : /response="good"/.test(auth) ? "200 OK" : "403 Forbidden";
    const challenge = status.startsWith("401") ? `WWW-Authenticate: Digest realm="office",nonce="n${r.port}",algorithm=MD5\r\n` : "";
    s.send(`SIP/2.0 ${status}\r\nVia: ${h("via")}\r\nFrom: ${h("from")}\r\nTo: ${h("to")};tag=srv\r\nCall-ID: ${h("call-id")}\r\nCSeq: ${h("cseq")}\r\n${challenge}Server: FPBX-16.0(20.5)\r\nAllow: INVITE, ACK, BYE, OPTIONS\r\nContent-Length: 0\r\n\r\n`, r.port, r.address);
  });
  await new Promise<void>((r) => s.bind(0, "127.0.0.1", () => r()));
  return { s, port: s.address().port, got };
}
async function setup(app: Record<string, unknown> = {}) {
  const p = await pbx(), b = await bench({ real_origin: `sip://127.0.0.1:${p.port}`, ...app });
  const relay = createSipRelay(b.edge.core, (m, port, c) => b.edge.shadow.sipAnswer(m, port, c));
  await new Promise<void>((r) => relay.socket.bind(0, "127.0.0.1", () => r()));
  return { p, b, relay, port: relay.socket.address().port, close() { relay.close(); b.close(); p.s.close(); } };
}
class Phone {
  s = createSocket("udp4"); in: string[] = []; to: number;
  constructor(to: number) { this.to = to; this.s.on("message", (b) => this.in.push(b.toString("latin1"))); }
  static async at(ip: string, to: number): Promise<Phone> { const x = new Phone(to); await new Promise<void>((r) => x.s.bind(0, ip, () => r())); return x; }
  async ask(t: string, answer = true): Promise<string> { const n = this.in.length; this.s.send(t, this.to, "127.0.0.1"); if (!answer) { await wait(80); return this.in[n] ?? ""; } await until(() => this.in.length > n, `answer to ${t.slice(0, 40)}`); return this.in[n]; }
  async register(user: string, good: boolean): Promise<string> {
    const nonce = /nonce="([^"]+)"/.exec(await this.ask(msg("REGISTER", { user })))![1];
    return this.ask(msg("REGISTER", { user, seq: 2, extra: [`Authorization: Digest username="${user}",realm="office",nonce="${nonce}",response="${good ? "good" : "bad"}"`] }));
  }
}

test("sip parser: one reading or none", () => {
  const ok = msg("OPTIONS"), bad = (s: string) => typeof parseSip(Buffer.from(s), true) === "string";
  assert.equal(typeof parseSip(Buffer.from(ok), true), "object");
  assert.ok(bad(ok.replace("Content-Length: 0", "Content-Length: 0\r\nl: 5")), "two lengths, one compact");
  assert.ok(bad(ok.replace("Content-Length: 0", "Content-Length: 9")));
  assert.ok(bad(ok.replace("CSeq: 1 OPTIONS", "CSeq: 1 INVITE")));
  assert.ok(bad(ok.replace("\r\nFrom", "\nFrom")));
  assert.ok(bad("GET / HTTP/1.1\r\n\r\n"));
});

test("sip udp: a phone registers and stays normal; guessing makes a suspect", async () => {
  const x = await setup(), a = await Phone.at("127.0.0.70", x.port), g = await Phone.at("127.0.0.71", x.port);
  assert.match(await a.register("100", true), /^SIP\/2\.0 200/);
  for (let i = 0; i < 11; i++) await g.register(`2${i}`, false);
  assert.equal(x.b.state("127.0.0.70"), "normal");
  assert.equal(x.b.state("127.0.0.71"), "suspect");
  a.s.close(); g.s.close(); x.close();
});

test("sip udp: a forged source cannot frame its victim, and scanners are not passed on", async () => {
  const x = await setup(), v = await Phone.at("127.0.0.72", x.port);
  for (let i = 0; i < 15; i++) await v.ask(msg("REGISTER", { user: String(i), ua: "friendly-scanner", extra: ['Authorization: Digest username="1",nonce="guess",response="x"'] }), false);
  assert.equal(x.b.state("127.0.0.72"), "normal", "no answer was ever used, so the source is not proven");
  assert.equal(x.p.got.length, 0);
  assert.ok(x.b.of("protocol_anomaly").some((e) => e.kind === "sip_scanner" && e.source === "unverified"));
  v.s.close(); x.close();
});

test("sip udp: flood from one address is limited in flows and rate", async () => {
  const x = await setup(), many = await Promise.all(Array.from({ length: 40 }, () => Phone.at("127.0.0.73", x.port)));
  for (const p of many) p.s.send(msg("OPTIONS"), x.port, "127.0.0.1");
  await wait(150);
  assert.ok(x.relay.flows() <= 32, String(x.relay.flows()));
  const n = x.p.got.length, one = many[0];
  for (let i = 0; i < 200; i++) one.s.send(msg("OPTIONS"), x.port, "127.0.0.1");
  await wait(200);
  assert.ok(x.p.got.length - n < 40, String(x.p.got.length - n));
  for (const p of many) p.s.close();
  x.close();
});

test("sip: simulator with the PBX's headers, silent until calibrated, small answers", async () => {
  const x = await setup({ calibration: { cidrs: ["127.0.0.77/32"], until: "2099-01-01T00:00:00Z" } });
  x.b.classifier.promote("127.0.0.74", "confirmed", "test", "t");
  const c = await Phone.at("127.0.0.74", x.port);
  assert.equal(await c.ask(msg("OPTIONS"), false), "");
  const prof = await interrogate(x.b.edge.core.app());
  assert.deepEqual([prof.sip!.realm, prof.sip!.options, prof.sip!.refused], ["office", 200, 403]);
  x.b.edge.core.profiler.refresh(prof);
  for (let i = 0; i < 3; i++) x.b.edge.core.calibrationDone("127.0.0.77", null);
  const n = x.p.got.length;
  await wait(250);
  const r = await c.ask(msg("REGISTER"));
  assert.match(r, /^SIP\/2\.0 401 [\s\S]*realm="office"[\s\S]*Server: FPBX-16\.0\(20\.5\)/);
  assert.equal(x.p.got.length, n);
  c.s.close(); x.close();
});

test("sip tcp: framing by content-length, in pieces", async () => {
  const got: string[] = [], o = createServer((s) => { s.on("data", (d) => got.push(d.toString("latin1"))); s.on("error", () => {}); }), port = await listenOn(o);
  const b = await bench({ real_origin: `sip://127.0.0.1:${port}` }), p = await Peer.open(b.port), two = msg("OPTIONS", { id: "a1" }) + msg("OPTIONS", { id: "a2" });
  for (let i = 0; i < two.length; i += 37) { p.s.write(two.slice(i, i + 37)); await wait(0); }
  await until(() => got.join("") === two, "both, unchanged");
  p.s.write("OPTIONS nonsense\r\n\r\n");
  await until(() => p.closed, "closed");
  assert.equal(got.join(""), two);
  b.close(); o.close();
});
