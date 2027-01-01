// Interrogates a real service to learn how it talks (profile.ts). Only the owner's own origin, named in the
// signed policy, is asked. Everything happens before a login: greetings, capabilities, malformed commands,
// and at most two failed logins with a name that does not exist (one for SSH, see below). No message is
// sent: the one recipient that is tried is at example.invalid, which can never be delivered.
//   node platform/src/edge/stream/probe.ts ssh://host:22     prints what would be learned
import { createSocket } from "node:dgram";
import { connect, isIP, type Socket } from "node:net";
import { connect as tlsConnect, type TLSSocket } from "node:tls";
import { createHash, randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { der, findNtlm } from "../../decoys/ntlm.ts";
import { loadSsh2 } from "../../decoys/sshd.ts";
import { appOrigin, type ProtectedApp } from "../../shared/policy.ts";
import { emptyProfile, template, type Profile, type Vars } from "./profile.ts";
import { parseSip, type SipMsg } from "./sip.ts";
import { sshGaps } from "./sim.ts";
import { kexLists } from "./ssh.ts";
import { proxyHeader } from "./wire.ts";

type Origin = NonNullable<ReturnType<typeof appOrigin>>;
const STEP_MS = 15_000;
const nobody = () => `antex-probe-${randomBytes(3).toString("hex")}`;

// One conversation with the service: say something, collect the complete answer, time it.
class Talk {
  sock: Socket | TLSSocket;
  closed = false;
  private buf = Buffer.alloc(0);
  private wake: (() => void) | null = null;
  constructor(s: Socket | TLSSocket) { this.sock = s; this.listen(); }
  private listen(): void {
    this.sock.on("data", (b: Buffer) => { this.buf = Buffer.concat([this.buf, b]); this.wake?.(); });
    for (const ev of ["end", "close", "error"]) this.sock.on(ev, () => { this.closed = true; this.wake?.(); });
  }
  static async open(o: Origin, app: ProtectedApp, ms = 10_000): Promise<Talk> {
    const s = connect({ host: o.host, port: o.port });
    await new Promise<void>((ok, no) => { const t = setTimeout(() => { s.destroy(); no(new Error("connect timeout")); }, ms); s.once("connect", () => { clearTimeout(t); ok(); }); s.once("error", (e) => { clearTimeout(t); no(e); }); });
    if (app.proxy_protocol) s.write(proxyHeader(app.proxy_protocol, { src: s.localAddress!, srcPort: s.localPort!, dst: s.remoteAddress!, dstPort: s.remotePort! }));
    const t = new Talk(s);
    if (o.implicitTls) await t.secure(o.host);
    return t;
  }
  async secure(host: string): Promise<void> {
    this.sock.removeAllListeners("data"); this.sock.removeAllListeners("end");
    this.buf = Buffer.alloc(0);
    // The certificate is not checked: nothing secret is ever sent, only what strangers may send.
    const t = tlsConnect({ socket: this.sock, servername: isIP(host) ? undefined : host, rejectUnauthorized: false });
    await new Promise<void>((ok, no) => { const x = setTimeout(() => no(new Error("TLS timeout")), STEP_MS); t.once("secureConnect", () => { clearTimeout(x); ok(); }); t.once("error", (e) => { clearTimeout(x); no(e); }); });
    this.sock = t;
    this.closed = false;
    this.listen();
  }
  async ask(send: Buffer | string | null, whole: (b: Buffer) => number, ms = STEP_MS): Promise<{ data: Buffer; ms: number } | null> {
    const t0 = performance.now(), end = t0 + ms;
    if (send !== null) this.sock.write(send);
    for (;;) {
      const n = whole(this.buf);
      if (n > 0) { const data = this.buf.subarray(0, n); this.buf = this.buf.subarray(n); return { data, ms: Math.round(performance.now() - t0) }; }
      const left = end - performance.now();
      if (this.closed || left <= 0) return null;
      await new Promise<void>((r) => { const t = setTimeout(r, left); this.wake = () => { clearTimeout(t); r(); }; });
      this.wake = null;
    }
  }
  close(): void { this.sock.destroy(); }
}
const smtpReply = (b: Buffer): number => { const m = /^(?:\d{3}-[^\n]*\n)*\d{3}(?: [^\n]*)?\r?\n/.exec(b.toString("latin1")); return m ? m[0].length : 0; };
const imapReply = (tag: string) => (b: Buffer): number => {
  const s = b.toString("latin1"), m = new RegExp(`^(?:[^\\n]*\\n)*?(?:${tag} |\\+ ?|\\* BYE)[^\\n]*\\n`).exec(s);
  return m ? m[0].length : 0;
};
const oneLine = (b: Buffer): number => b.indexOf(10) + 1;

// ---------------- mail ----------------
type Raw = Map<string, { text: string; vars: Vars; ms: number }>;
async function smtpPass(o: Origin, app: ProtectedApp, login: boolean): Promise<{ r: Raw; starttls: boolean }> {
  const r: Raw = new Map(), me = nobody();
  const t = await Talk.open(o, app);
  const client = t.sock.localAddress?.replace(/^::ffff:/, "");
  let pre = "", auth = false, starttls = false;
  const say = async (key: string, line: string | null, vars: Vars = {}) => {
    const a = await t.ask(line === null ? null : `${line}\r\n`, smtpReply);
    if (a) r.set(pre + key, { text: a.data.toString("latin1"), vars: { ...vars, client }, ms: a.ms });
    return a?.data.toString("latin1") ?? "";
  };
  const round = async () => {
    const e = await say("EHLO", `EHLO ${me}.invalid`, { arg: `${me}.invalid` });
    auth = /^250[- ]AUTH /im.test(e);
    starttls ||= /^250[- ]STARTTLS/im.test(e);
    if (auth && login) {
      if (/^250[- ]AUTH .*\bPLAIN\b/im.test(e)) await say("AUTH", `AUTH PLAIN ${Buffer.from(`\0${me}\0${randomBytes(9).toString("base64url")}`).toString("base64")}`);
      login = false;
    }
  };
  try {
    await say("greeting", null);
    await say("HELO", `HELO ${me}.invalid`, { arg: `${me}.invalid` });
    await round();
    await say("NOOP", "NOOP");
    await say("DATA", "DATA"); // no recipient yet: an error, never a message
    await say("VRFY", `VRFY ${me}`, { arg: me });
    await say("?", me.toUpperCase().replace(/-/g, ""), { arg: me.toUpperCase().replace(/-/g, "") });
    await say("MAIL", `MAIL FROM:<${me}@example.invalid>`);
    await say("RCPT", `RCPT TO:<${me}@example.invalid>`, { arg: `${me}@example.invalid` });
    await say("RSET", "RSET");
    if (starttls && /^220/.test(await say("STARTTLS", "STARTTLS"))) { await t.secure(o.host); pre = "tls:"; await round(); pre = ""; }
    await say("QUIT", "QUIT");
  } finally { t.close(); }
  return { r, starttls };
}
async function imapPass(o: Origin, app: ProtectedApp, login: boolean): Promise<{ r: Raw; starttls: boolean }> {
  const r: Raw = new Map(), t = await Talk.open(o, app), client = t.sock.localAddress?.replace(/^::ffff:/, "");
  let pre = "", starttls = false;
  const say = async (key: string, cmd: string) => {
    const tag = `x${randomBytes(3).toString("hex")}`, a = await t.ask(`${tag} ${cmd}\r\n`, imapReply(tag));
    if (a) r.set(pre + key, { text: a.data.toString("latin1"), vars: { tag, client }, ms: a.ms });
    return a?.data.toString("latin1") ?? "";
  };
  const round = async () => {
    const c = await say("CAPABILITY", "CAPABILITY");
    starttls ||= /\bSTARTTLS\b/i.test(c);
    if (login && !/\bLOGINDISABLED\b/i.test(c)) { await say("LOGIN", `LOGIN ${nobody()} ${randomBytes(9).toString("base64url")}`); login = false; }
  };
  try {
    const g = await t.ask(null, oneLine);
    if (g) r.set("greeting", { text: g.data.toString("latin1"), vars: { client }, ms: g.ms });
    await round();
    await say("NOOP", "NOOP");
    await say("ID", "ID NIL");
    await say("?", "ANTEXPROBE");
    if (starttls && / OK /i.test(await say("STARTTLS", "STARTTLS"))) { await t.secure(o.host); pre = "tls:"; await round(); pre = ""; }
    await say("LOGOUT", "LOGOUT");
  } finally { t.close(); }
  return { r, starttls };
}
// How many bad commands the service puts up with, and its last words.
async function errorLimit(o: Origin, app: ProtectedApp, imap: boolean): Promise<{ n: number; last: string } | null> {
  const t = await Talk.open(o, app), end = performance.now() + 45_000;
  try {
    await t.ask(null, imap ? oneLine : smtpReply);
    for (let n = 1; n <= 40 && performance.now() < end; n++) {
      const a = await t.ask(imap ? "x1 ANTEXPROBE\r\n" : "ANTEXPROBE\r\n", imap ? oneLine : smtpReply);
      const text = a?.data.toString("latin1") ?? "";
      if (!a || /^421|^\* BYE/i.test(text)) return { n, last: text };
      if (imap) { const more = await t.ask(null, oneLine, 30); if (more && /^\* BYE/i.test(more.data.toString("latin1"))) return { n, last: text + more.data.toString("latin1") }; }
    }
    return null;
  } finally { t.close(); }
}
async function mail(p: Profile, o: Origin, app: ProtectedApp, imap: boolean): Promise<void> {
  const pass = imap ? imapPass : smtpPass;
  const a = await pass(o, app, true), b = await pass(o, app, true);
  for (const [k, x] of a.r) p.replies[k] = { text: template(x, b.r.get(k)), ms: Math.min(x.ms, b.r.get(k)?.ms ?? x.ms) };
  const l = await errorLimit(o, app, imap).catch(() => null);
  if (l) { p.errorLimit = l.n; if (l.last) p.replies.limit = { text: template({ text: l.last, vars: {} }), ms: 0, close: true }; }
  if (a.starttls && app.tls !== "terminate") p.gaps.push("offers STARTTLS: without tls: terminate the simulator has to say that TLS is unavailable");
}

// ---------------- SSH ----------------
async function ssh(p: Profile, o: Origin, app: ProtectedApp): Promise<void> {
  const t = await Talk.open(o, app);
  try {
    let id = "";
    for (let i = 0; i < 50 && !id.startsWith("SSH-"); i++) { const l = await t.ask(null, oneLine); if (!l) throw new Error("no SSH identification"); id = l.data.toString("latin1").trimEnd(); }
    const k = await t.ask("SSH-2.0-OpenSSH_9.9\r\n", (b) => (b.length >= 4 && b.length >= 4 + b.readUInt32BE(0) ? 4 + b.readUInt32BE(0) : 0));
    const lists = k ? kexLists(k.data.subarray(5, k.data.length - k.data[4])) : null;
    p.ssh = { banner: id, kex: lists ?? [], methods: [], failMs: 0 };
  } finally { t.close(); }
  // One failed login only. OpenSSH 9.8+ adds up failures per source address (PerSourcePenalties) and would
  // soon refuse the edge, and with it every user behind it.
  const lib = (await loadSsh2()) as unknown as { Client: new () => { on(e: string, f: (...a: never[]) => void): void; connect(c: object): void; end(): void; destroy(): void } } | null;
  if (!lib) return;
  await new Promise<void>((done) => {
    const c = new lib.Client();
    let asked = 0, step = 0;
    const end = () => { clearTimeout(timer); try { c.end(); c.destroy(); } catch { /* gone */ } done(); };
    const timer = setTimeout(end, STEP_MS);
    c.on("error", end as never); c.on("close", end as never); c.on("ready", end as never);
    c.connect({
      host: o.host, port: o.port, username: nobody(), readyTimeout: STEP_MS, hostVerifier: () => true,
      authHandler: (left: string[] | null, _partial: boolean, next: (x: unknown) => void) => {
        if (left) p.ssh!.methods = left;
        if (step++ === 0) return next({ type: "none", username: "antex-probe" });
        if (step === 2 && left?.includes("password")) { asked = performance.now(); return next({ type: "password", username: "antex-probe", password: randomBytes(9).toString("base64url") }); }
        if (asked) p.ssh!.failMs = Math.round(performance.now() - asked);
        end();
      },
    });
  });
  const gaps = sshGaps(p.ssh!.kex);
  p.gaps.push("the host key is the decoy's own: a client that knows the real one is warned");
  if (gaps.length) p.gaps.push(`algorithms the simulator cannot offer: ${gaps.join(", ")}`);
}

// ---------------- RDP ----------------
const request = (protocols: number) => { const b = Buffer.from([3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0]); b.writeUInt32LE(protocols, 15); return b; };
const tpkt = (b: Buffer) => (b.length >= 4 && b[0] === 3 && b.length >= b.readUInt16BE(2) ? b.readUInt16BE(2) : 0);
async function rdp(p: Profile, o: Origin, app: ProtectedApp): Promise<void> {
  const old = await Talk.open(o, app);
  const legacy = await old.ask(request(0), tpkt).catch(() => null);
  old.close();
  const t = await Talk.open(o, app);
  try {
    const cc = await t.ask(request(3), tpkt);
    const d = cc?.data, ok = !!d && d.length >= 19 && d[11] === 2;
    p.rdp = { flags: ok ? d[12] : 0x1f, refusal: legacy && legacy.data[11] === 3 ? legacy.data.toString("hex") : "", names: null, cn: "" };
    if (!p.rdp.refusal) p.gaps.push("the real server accepts clients without NLA; the simulator refuses them (consider require_nla)");
    if (!ok || !(d.readUInt32LE(15) & 2)) { p.gaps.push("no Network Level Authentication: the names of the server were not learned"); return; }
    await t.secure(o.host);
    const cn = (t.sock as TLSSocket).getPeerCertificate().subject?.CN;
    p.rdp.cn = String(Array.isArray(cn) ? cn[0] : (cn ?? "")).slice(0, 64);
    const neg = Buffer.alloc(40); neg.write("NTLMSSP\0", 0, "latin1"); neg.writeUInt32LE(1, 8); neg.writeUInt32LE(0xe2088297, 12); neg[32] = 10; neg[39] = 15;
    const ts = der(0x30, Buffer.concat([der(0xa0, der(2, Buffer.from([6]))), der(0xa1, der(0x30, der(0x30, der(0xa0, der(4, neg)))))]));
    const a = await t.ask(ts, (b) => { const n = findNtlm(b); return n && n.length >= 48 && n.length >= n.readUInt32LE(44) + n.readUInt16LE(40) ? b.length : 0; });
    const n = a && findNtlm(a.data);
    if (n) {
      const av = new Map<number, string>(), info = n.subarray(n.readUInt32LE(44), n.readUInt32LE(44) + n.readUInt16LE(40));
      for (let i = 0; i + 4 <= info.length && info.readUInt16LE(i); i += 4 + info.readUInt16LE(i + 2)) av.set(info.readUInt16LE(i), info.subarray(i + 4, i + 4 + info.readUInt16LE(i + 2)).toString("utf16le"));
      p.rdp.names = { netbiosHost: av.get(1) ?? "", netbiosDomain: av.get(2) ?? "", dnsHost: av.get(3) ?? "", dnsDomain: av.get(4) ?? "" };
    }
    p.gaps.push("the TLS certificate has the real name but the decoy's own key");
  } finally { t.close(); }
}

// ---------------- SIP ----------------
async function sip(p: Profile, o: Origin): Promise<void> {
  const s = createSocket(isIP(o.host) === 6 ? "udp6" : "udp4");
  try {
    await new Promise<void>((r) => s.bind(0, () => r()));
    const me = nobody(), port = (s.address() as { port: number }).port;
    const ask = async (method: string, cseq: number, extra: string[] = []): Promise<SipMsg | null> => {
      const id = randomBytes(8).toString("hex");
      const text = [`${method} sip:${o.host} SIP/2.0`, `Via: SIP/2.0/UDP ${isIP(o.host) === 6 ? "[::1]" : "127.0.0.1"}:${port};branch=z9hG4bK${id};rport`, "Max-Forwards: 70", `From: <sip:${me}@${o.host}>;tag=${id}`, `To: <sip:${me}@${o.host}>`, `Call-ID: ${id}`, `CSeq: ${cseq} ${method}`, `Contact: <sip:${me}@127.0.0.1:${port}>`, ...extra, "Content-Length: 0", "", ""].join("\r\n");
      for (let i = 0; i < 3; i++) {
        const got = await new Promise<SipMsg | null>((r) => {
          const t = setTimeout(() => { s.off("message", on); r(null); }, 2_000);
          const on = (b: Buffer) => { const m = parseSip(b, true); if (!m || typeof m === "string" || m.status < 200 || m.h.get("call-id")![0] !== id) return; clearTimeout(t); s.off("message", on); r(m); };
          s.on("message", on);
          s.send(text, o.port, o.host, () => {});
        });
        if (got) return got;
      }
      return null;
    };
    const opt = await ask("OPTIONS", 1), reg = await ask("REGISTER", 1);
    if (!opt && !reg) throw new Error("no answer over UDP");
    const www = reg?.h.get("www-authenticate")?.[0] ?? "", get = (k: string) => new RegExp(`\\b${k}\\s*=\\s*"?([^",]+)"?`, "i").exec(www)?.[1] ?? "";
    const headers: [string, string][] = [];
    for (const [k, name] of [["server", "Server"], ["user-agent", "User-Agent"], ["allow", "Allow"], ["supported", "Supported"], ["accept", "Accept"]]) { const v = (opt ?? reg)!.h.get(k); if (v) headers.push([name, v.join(", ")]); }
    let refused = 403;
    if (www) {
      const md5 = (x: string) => createHash("md5").update(x).digest("hex"), uri = `sip:${o.host}`;
      const bad = await ask("REGISTER", 2, [`Authorization: Digest username="${me}",realm="${get("realm")}",nonce="${get("nonce")}",uri="${uri}",response="${md5(randomBytes(8).toString("hex"))}",algorithm=MD5`]);
      if (bad) refused = bad.status;
    }
    p.sip = { headers, realm: get("realm") || "asterisk", algorithm: get("algorithm") || "MD5", options: opt?.status ?? 200, refused };
  } finally { s.close(); }
}

export async function interrogate(app: ProtectedApp, now = Date.now()): Promise<Profile> {
  const o = appOrigin(app);
  if (!o || o.kind === "http") throw new Error(`${app.real_origin} is not a stream app`);
  const p = emptyProfile(o.kind, now);
  if (o.kind === "ssh") await ssh(p, o, app);
  else if (o.kind === "rdp") await rdp(p, o, app);
  else if (o.kind === "sip") await sip(p, o);
  else await mail(p, o, app, o.service === "imap");
  return p;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const url = process.argv[2] ?? "";
  try { process.stdout.write(JSON.stringify(await interrogate({ name: "probe", listen: "", real_origin: url }), null, 2) + "\n"); process.exit(0); }
  catch (e) { process.stderr.write(`cannot interrogate ${url || "(give an origin URL, e.g. ssh://host:22)"}: ${(e as Error).message}\n`); process.exit(1); }
}
