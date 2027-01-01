// Real sockets for the stream edge: an origin that behaves like Postfix or Dovecot, and an edge in front.
import { createServer, connect, type Server, type Socket } from "node:net";
import { TLSSocket, createSecureContext, connect as tlsConnect } from "node:tls";
import { Classifier, type EdgeState } from "../../src/edge/classifier.ts";
import { createStreamEdge, type StreamEdge } from "../../src/edge/stream/edge.ts";
import { rdpCertificate } from "../../src/decoys/rdp.ts";
import { parsePolicy, type Policy, type ProtectedApp } from "../../src/shared/policy.ts";
import type { AntexEvent } from "../../src/shared/events.ts";

export const CERT = rdpCertificate("stream-test-secret-0123456789", "t", "mail.example.test");
export const wait = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
export async function until(ok: () => boolean, what: string, ms = 5_000): Promise<void> {
  for (const end = Date.now() + ms; !ok(); await wait(10)) if (Date.now() > end) throw new Error(`timed out: ${what}`);
}
export const portOf = (s: Server) => (s.address() as { port: number }).port;
export const listenOn = (s: Server) => new Promise<number>((r) => s.listen(0, "127.0.0.1", () => r(portOf(s))));

export type Origin = { server: Server; port: number; mails: string[]; raw: () => string; conns: () => number; close(): void };
function lineServer(hello: string, on: (line: string, say: (s: string) => void, st: State) => void, conns: Count): Server {
  return createServer((sock) => {
    conns.n++;
    conns.open.add(sock);
    sock.on("close", () => conns.open.delete(sock));
    const st: State = { sock, s: sock, tls: false, data: null, bad: 0, user: "" };
    let buf = "";
    const say = (s: string) => { if (!st.s.destroyed) st.s.write(s, "latin1"); };
    const attach = () => st.s.on("data", (b: Buffer) => {
      conns.raw += b.toString("latin1");
      buf += b.toString("latin1");
      for (let nl = buf.indexOf("\n"); nl >= 0; nl = buf.indexOf("\n")) { const l = buf.slice(0, nl + 1); buf = buf.slice(nl + 1); on(l, say, st); }
    });
    st.upgrade = () => { st.s.removeAllListeners("data"); buf = ""; st.tls = true; st.s = new TLSSocket(sock, { isServer: true, secureContext: createSecureContext(CERT) }); st.s.on("error", () => sock.destroy()); attach(); };
    sock.on("error", () => sock.destroy());
    attach();
    say(hello);
  });
}
type Count = { n: number; raw: string; open: Set<Socket> };
type State = { sock: Socket; s: Socket; tls: boolean; data: string | null; bad: number; user: string; upgrade?: () => void };
const wrap = async (server: Server, mails: string[], c: Count): Promise<Origin> => ({ server, port: await listenOn(server), mails, raw: () => c.raw, conns: () => c.n, close: () => { server.close(); for (const x of c.open) x.destroy(); } });

// user "alice" with password "right" can log in
export async function smtpOrigin(o: { starttls?: boolean; name?: string } = {}): Promise<Origin> {
  const mails: string[] = [], c: Count = { n: 0, raw: "", open: new Set() }, name = o.name ?? "mx7.example.test";
  const srv = lineServer(`220 ${name} ESMTP Postfix (Debian/GNU)\r\n`, (raw, say, st) => {
    const l = raw.replace(/\r?\n$/, "");
    if (st.data !== null) { if (raw === ".\r\n") { mails.push(st.data); st.data = null; say(`250 2.0.0 Ok: queued as ${Math.random().toString(16).slice(2, 12).toUpperCase()}\r\n`); } else st.data += raw; return; }
    const v = l.split(/[ :]/)[0].toUpperCase();
    if (v === "EHLO") say(`250-${name}\r\n250-PIPELINING\r\n250-SIZE 31457280\r\n250-ETRN\r\n${o.starttls && !st.tls ? "250-STARTTLS\r\n" : ""}250-AUTH PLAIN LOGIN\r\n250-ENHANCEDSTATUSCODES\r\n250 CHUNKING\r\n`);
    else if (v === "HELO") say(`250 ${name}\r\n`);
    else if (v === "STARTTLS") { say("220 2.0.0 Ready to start TLS\r\n"); st.upgrade!(); }
    else if (v === "AUTH") { const [, u, p] = Buffer.from(l.split(" ")[2] ?? "", "base64").toString().split("\0"); say(u === "alice" && p === "right" ? "235 2.7.0 Authentication successful\r\n" : "535 5.7.8 Error: authentication failed: UGFzc3dvcmQ6\r\n"); }
    else if (v === "MAIL" || v === "RSET" || v === "NOOP") say(`250 2.${v === "MAIL" ? "1" : "0"}.0 Ok\r\n`);
    else if (v === "RCPT") say(/example\.invalid|elsewhere/.test(l) ? `554 5.7.1 <${/<(.*)>/.exec(l)?.[1]}>: Relay access denied\r\n` : "250 2.1.5 Ok\r\n");
    else if (v === "DATA") { if (!/RCPT TO:<[^>]*example\.test>/i.test(c.raw)) say("503 5.5.1 Error: need RCPT command\r\n"); else { st.data = ""; say("354 End data with <CR><LF>.<CR><LF>\r\n"); } }
    else if (v === "QUIT") { say("221 2.0.0 Bye\r\n"); st.s.end(); }
    else if (++st.bad >= 12) { say(`421 4.7.0 ${name} Error: too many errors\r\n`); st.s.end(); }
    else say("502 5.5.2 Error: command not recognized\r\n");
  }, c);
  return wrap(srv, mails, c);
}
export async function imapOrigin(o: { starttls?: boolean } = {}): Promise<Origin> {
  const c: Count = { n: 0, raw: "", open: new Set() };
  const srv = lineServer("* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE AUTH=PLAIN] Dovecot (Debian) ready.\r\n", (raw, say, st) => {
    const m = /^(\S+) (\S+) ?(.*)\r?\n$/.exec(raw), t = m?.[1] ?? "*", v = (m?.[2] ?? "").toUpperCase();
    if (v === "CAPABILITY") say(`* CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE ${o.starttls && !st.tls ? "STARTTLS " : ""}AUTH=PLAIN\r\n${t} OK Pre-login capabilities listed, post-login capabilities have more.\r\n`);
    else if (v === "STARTTLS") { say(`${t} OK Begin TLS negotiation now.\r\n`); st.upgrade!(); }
    else if (v === "LOGIN") { if (/^"?alice"? "?right"?/.test(m![3])) { st.user = "alice"; say(`${t} OK [CAPABILITY IMAP4rev1] Logged in\r\n`); } else say(`${t} NO [AUTHENTICATIONFAILED] Authentication failed.\r\n`); }
    else if (v === "NOOP") say(`${t} OK NOOP completed (0.001 + 0.000 secs).\r\n`);
    else if (v === "ID") say(`* ID ("name" "Dovecot")\r\n${t} OK ID completed.\r\n`);
    else if (v === "LOGOUT") { say(`* BYE Logging out\r\n${t} OK Logout completed.\r\n`); st.s.end(); }
    else if (++st.bad >= 3) { say("* BYE Too many invalid IMAP commands.\r\n"); st.s.end(); }
    else say(`${t} BAD Error in IMAP command received by server.\r\n`);
  }, c);
  return wrap(srv, [], c);
}

export type Bench = { edge: StreamEdge; port: number; classifier: Classifier; events: AntexEvent[]; setMode(m: Policy["mode"] | null): void; of(e: string): AntexEvent[]; state(c: string): EdgeState; close(): void };
export async function bench(app: Partial<ProtectedApp> & { real_origin: string }, o: { mode?: Policy["mode"] | null; engineUrl?: string; token?: string; trust?: string[]; ready?: boolean; now?: () => number } = {}): Promise<Bench> {
  const full = { name: "svc", listen: "127.0.0.1:0", interrogate: "off", ...app } as ProtectedApp;
  const make = (mode: string) => parsePolicy(JSON.stringify({ engagement: "test", mode, protected_apps: [full], techniques: { shadow: { state: "confirmed", mode: "deceive" } } }));
  let p: Policy | null = o.mode === null ? null : make(o.mode ?? "deceive");
  const events: AntexEvent[] = [], classifier = new Classifier(make("deceive"));
  const edge = createStreamEdge({ app: full, policy: () => p, classifier, sink: (e) => events.push(e), secret: "stream-test-secret-0123456789", engineUrl: o.engineUrl ?? "http://127.0.0.1:9", edgeToken: o.token ?? "t", trustForwardedFrom: o.trust, now: o.now, ...(full.tls === "terminate" ? { tls: CERT } : {}) });
  const port = await listenOn(edge.server);
  return { edge, port, classifier, events, setMode(m) { p = m === null ? null : make(m); }, of: (e) => events.filter((x) => x.event === e), state: (c) => classifier.clients.get(c)?.state ?? "normal", close: () => edge.close() };
}

// A client that reads answers by pattern.
export class Peer {
  buf = ""; closed = false; s: Socket;
  constructor(s: Socket) { this.s = s; this.attach(); }
  private attach(): void { this.s.on("data", (b: Buffer) => { this.buf += b.toString("latin1"); }); this.s.on("close", () => { this.closed = true; }); this.s.on("error", () => {}); }
  static async open(port: number, from = "127.0.0.9"): Promise<Peer> {
    const s = connect({ port, host: "127.0.0.1", localAddress: from }), p = new Peer(s);
    await new Promise<void>((r, no) => { s.once("connect", () => r()); s.once("error", no); });
    return p;
  }
  async secure(): Promise<void> {
    this.s.removeAllListeners("data"); this.s.removeAllListeners("close");
    const t = tlsConnect({ socket: this.s, rejectUnauthorized: false });
    await new Promise<void>((r, no) => { t.once("secureConnect", () => r()); t.once("error", no); });
    this.s = t; this.attach();
  }
  async ask(line: string | null, re: RegExp, ms = 5_000): Promise<string> {
    if (line !== null) this.s.write(line, "latin1");
    await until(() => re.test(this.buf) || this.closed, `${JSON.stringify(line)} -> ${re}, got ${JSON.stringify(this.buf.slice(-300))}`, ms);
    const r = this.buf; this.buf = "";
    return r;
  }
  close(): void { this.s.destroy(); }
}
export const DONE = /^\d{3} .*\r\n$/m;
