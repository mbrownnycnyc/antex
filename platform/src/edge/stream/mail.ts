// SMTP (MX and submission) and IMAP inspectors. Both are line protocols that may turn opaque (STARTTLS
// without termination) and that attackers bend at the line endings. The strict reading here is the one the
// origin gets in deceive mode: CRLF ends a line, CRLF.CRLF ends a message, nothing else does.
import { attackSignature } from "../classifier.ts";
import { EMPTY, clientHello, safe } from "./wire.ts";
import type { Ctx, Inspector, Totals } from "./inspector.ts";

const LINE_MAX = 4_096, AUTH_LINE_MAX = 16_384, IMAP_LINE_MAX = 16_384, LITERAL_MAX = 16_384;
const CRLF = Buffer.from("\r\n");
const DOT = Buffer.from("..\r\n");

// Strings no mail client puts into a command. Exim expansion (CVE-2019-10149), Shellshock, and the web rules
// for command injection; "'" and "|" alone are legal in addresses and are not signatures.
export function mailSignature(line: string): string | null {
  if (/\$\{(run|readsocket|perl|dlfunc|lookup|readfile)\b/i.test(line)) return "exim_expansion";
  if (/\(\)\s*\{[^}]*\}\s*;/.test(line)) return "shellshock";
  const s = attackSignature(line);
  return s === "cmdi" || s === "template/jndi" || s === "traversal" ? s : null;
}
const BOT_HELO = /^(ylmf-pc|masscan|zgrab|nmap(\.scanme\.org|-ssl)?|openvasvt|sslv?scan)$/i;

// ---------------- message body ----------------
// Streams a DATA body up to its end. strict: the bytes as the origin should see them; raw: as they came.
export class DataBody {
  private held = EMPTY;
  private proper = true; // the current line began after CRLF (or is the first)
  private mid = false; // inside a line whose beginning was already passed on
  bare = false; // a lone CR or LF was seen
  smuggle = false; // ... around a line with a single dot
  private readonly strict: boolean;
  constructor(strict: boolean) { this.strict = strict; }
  get pending(): Buffer { return this.held; }

  push(chunk: Buffer): { out: Buffer; done: boolean; rest: Buffer } {
    const b = this.held.length ? Buffer.concat([this.held, chunk]) : chunk;
    this.held = EMPTY;
    const out: Buffer[] = [];
    let i = 0, from = 0; // from: start of bytes not yet emitted that need no change
    const fix = (upTo: number, insert: Buffer, next: number) => { if (upTo > from) out.push(b.subarray(from, upTo)); out.push(insert); from = next; };
    const finish = (end: number, done: boolean) => {
      if (end > from) out.push(b.subarray(from, end));
      const clean = this.strict ? Buffer.concat(out) : b.subarray(0, end);
      if (!done) { this.held = Buffer.from(b.subarray(end)); return { out: clean, done, rest: EMPTY }; }
      return { out: clean, done, rest: b.subarray(end) };
    };
    while (i < b.length) {
      let j = i;
      while (j < b.length && b[j] !== 10 && b[j] !== 13) j++;
      const dot = !this.mid && b[i] === 0x2e;
      // Not enough to tell: a dot that may be the end, or a CR whose LF is still to come.
      if (dot && j === i + 1 && (j === b.length || (b[j] === 13 && j + 1 === b.length))) return finish(i, false);
      if (j === b.length) {
        if (dot && !this.proper) fix(i, Buffer.from("."), i);
        this.mid = true;
        return finish(j, false);
      }
      if (b[j] === 13 && j + 1 === b.length) {
        if (j > i) { if (dot && !this.proper) fix(i, Buffer.from("."), i); this.mid = true; }
        return finish(j, false);
      }
      const crlf = b[j] === 13 && b[j + 1] === 10, next = crlf ? j + 2 : j + 1;
      if (dot && j === i + 1) {
        if (crlf && this.proper) return finish(next, true);
        this.smuggle = true; this.bare = true;
        fix(i, DOT, next); // a line holding one dot, which is what a strict reader sees here
      } else {
        if (dot && !this.proper) fix(i, Buffer.from("."), i);
        if (!crlf) { this.bare = true; fix(j, CRLF, next); }
      }
      this.proper = crlf;
      this.mid = false;
      i = next;
    }
    return finish(b.length, false);
  }
}

// ---------------- shared line handling ----------------
abstract class LineInspector implements Inspector {
  protected readonly ctx: Ctx;
  protected buf = EMPTY; // client bytes not yet handled
  protected opaque = false;
  protected peekTls = false;
  protected closed = false;
  private tls = EMPTY;
  private srv = "";
  constructor(ctx: Ctx) { this.ctx = ctx; }
  pending() { return { client: this.buf, server: EMPTY }; }

  fromClient(b: Buffer): void {
    if (this.closed) return;
    if (this.opaque) { if (this.peekTls) this.hello(b); return this.ctx.toServer(b); }
    this.buf = this.buf.length ? Buffer.concat([this.buf, b]) : b;
    this.work();
  }
  protected abstract work(): void;
  protected abstract reply(line: string): void;

  // The next client line, without its ending. null: incomplete. Handles over-long lines.
  protected line(max: number): { text: string; raw: Buffer; wire: Buffer } | null {
    const nl = this.buf.indexOf(10);
    if ((nl < 0 ? this.buf.length : nl) > max) {
      this.ctx.anomaly("long_line", `command line over ${max} bytes`);
      this.ctx.weak("malformed_command", "over-long command line", 2);
      if (this.ctx.enforce) { this.stop("long_line"); return null; }
      this.goOpaque();
      return null;
    }
    if (nl < 0) return null;
    const raw = this.buf.subarray(0, nl + 1), crlf = nl > 0 && raw[nl - 1] === 13;
    this.buf = this.buf.subarray(nl + 1);
    const body = raw.subarray(0, crlf ? nl - 1 : nl);
    const odd = !crlf || body.includes(13) || body.includes(0);
    if (odd) this.ctx.anomaly("bare_newline", "command line without a clean CRLF");
    const wire = odd && this.ctx.enforce ? Buffer.concat([Buffer.from(body.filter((c) => c !== 13 && c !== 0)), CRLF]) : raw;
    return { text: body.toString("latin1"), raw, wire };
  }
  protected stop(why: string): void { this.closed = true; this.buf = EMPTY; this.ctx.close(why); }
  // Far more data than belongs before the server's answer.
  protected impatient(): void { if (this.buf.length > 65_536) { if (this.ctx.enforce) this.stop("not_waiting"); else this.goOpaque(); } }
  protected goOpaque(): void { this.opaque = true; const b = this.buf; this.buf = EMPTY; if (b.length) this.ctx.toServer(b); }
  private hello(b: Buffer): void {
    this.tls = Buffer.concat([this.tls, b]);
    const h = clientHello(this.tls);
    if (h === null && this.tls.length < 16_384) return;
    this.peekTls = false; this.tls = EMPTY;
    if (h && h !== "bad") this.ctx.identify("", h.ja4);
  }

  fromServer(b: Buffer): void {
    if (this.opaque) return this.ctx.toClient(b);
    // Each line is understood before the client sees it, so the client's next bytes meet the right state.
    this.srv += b.toString("latin1");
    let out = 0;
    for (let nl = this.srv.indexOf("\n"); nl >= 0 && !this.opaque; nl = this.srv.indexOf("\n")) {
      const line = this.srv.slice(0, nl).replace(/\r$/, "");
      this.srv = this.srv.slice(nl + 1);
      out++;
      this.reply(line);
      if (this.upgrading) { this.upgrading = false; const end = b.length - this.srv.length; this.srv = ""; this.ctx.toClient(b.subarray(0, Math.max(0, end))); return this.ctx.startTls(); }
    }
    if (this.srv.length > 65_536) { this.srv = ""; this.goOpaque(); }
    this.ctx.toClient(b);
    if (out && !this.opaque && !this.closed && this.buf.length) this.work();
  }
  protected secured = false; // the edge has terminated STARTTLS
  private upgrading = false;
  // The server accepted STARTTLS. Whatever the client sent along with the command was meant to be executed
  // after the handshake as if it had been encrypted (CVE-2011-0411): it is dropped.
  protected starttls(): void {
    if (this.buf.length) {
      this.ctx.anomaly("starttls_injection", `${this.buf.length} bytes sent along with STARTTLS`);
      this.ctx.strong("attack_signature", "commands injected into STARTTLS");
      if (this.ctx.enforce || this.ctx.terminate) this.buf = EMPTY;
    }
    if (this.ctx.terminate) { this.upgrading = true; this.secured = true; this.reset(); return; }
    this.peekTls = true;
    this.goOpaque();
  }
  protected reset(): void {}
  abstract end(t: Totals): void;
}

const b64 = (s: string): string => { try { return Buffer.from(s, "base64").toString("utf8"); } catch { return ""; } };
// SASL PLAIN: authzid NUL user NUL password
function plain(ctx: Ctx, token: string): string {
  const p = b64(token).split("\0");
  if (p.length < 3) return "";
  ctx.honey(p[2]);
  return p[1];
}

// ---------------- SMTP ----------------
const KNOWN = /^(HELO|EHLO|MAIL|RCPT|DATA|RSET|NOOP|QUIT|VRFY|EXPN|HELP|AUTH|STARTTLS|BDAT|ETRN)$/;
type Wait = "data" | "auth" | "starttls" | null;
export class SmtpInspector extends LineInspector {
  private readonly mx: boolean;
  private greeted = false;
  private readonly sent: { verb: string; arg: string; t: number }[] = []; // verbs waiting for their reply, in order (PIPELINING)
  private wait: Wait = null; // the client has to let the server speak first
  private body: DataBody | null = null;
  private bdat = 0;
  private sasl = ""; // mechanism of the AUTH exchange
  private step = 0;
  private user = "";
  private spoke = false;
  private done = false;
  constructor(ctx: Ctx, mx: boolean) { super(ctx); this.mx = mx; }

  override pending() { return { client: this.body ? Buffer.concat([this.body.pending, this.buf]) : this.buf, server: EMPTY }; }
  protected override reset(): void { this.sent.length = 0; this.wait = null; this.greeted = true; this.sasl = ""; }

  protected work(): void {
    while (this.buf.length && !this.opaque && !this.closed) {
      if (!this.greeted && !this.spoke) {
        this.spoke = true;
        this.ctx.weak("early_talker", "spoke before the SMTP greeting", 2);
        this.ctx.anomaly("early_talker", "data before the greeting");
      }
      if (!this.greeted && this.ctx.enforce) { if (this.buf.length > LINE_MAX) this.stop("early_talker"); return; }
      if (this.bdat > 0) {
        const n = Math.min(this.bdat, this.buf.length);
        this.ctx.toServer(this.buf.subarray(0, n));
        this.buf = this.buf.subarray(n);
        this.bdat -= n;
        continue;
      }
      if (this.body) { this.content(this.body); continue; }
      if (this.wait) return this.impatient();
      const l = this.line(this.step ? AUTH_LINE_MAX : LINE_MAX);
      if (!l) return;
      if (this.step) { this.credential(l.text); this.wait = "auth"; this.ctx.toServer(l.wire); continue; }
      this.command(l.text, l.wire);
    }
  }
  private content(body: DataBody): void {
    const r = body.push(this.buf);
    if (r.out.length) this.ctx.toServer(r.out);
    this.buf = r.rest;
    if (body.bare) this.ctx.anomaly("bare_newline", "message with a bare CR or LF");
    if (body.smuggle) {
      this.ctx.anomaly("smtp_smuggling", "non-standard end-of-message sequence");
      // Weak on purpose: a relay can carry a sequence that one of its own users wrote.
      this.ctx.weak("smtp_smuggling", "non-standard end-of-message sequence", 2);
    }
    if (r.done) { this.body = null; this.sent.push({ verb: ".", arg: "", t: performance.now() }); }
  }

  private command(text: string, wire: Buffer): void {
    const verb = (/^[A-Za-z]+/.exec(text)?.[0] ?? "").toUpperCase(), arg = text.slice(verb.length).trim();
    const sig = mailSignature(text);
    if (sig) {
      this.ctx.strong("attack_signature", `${sig} in ${verb || "a command"}`);
      // Answered here, never seen by the origin. In a pipeline the answers would change order: close then.
      if (this.ctx.enforce) return this.sent.length ? this.stop("attack_signature") : this.ctx.toClient(Buffer.from("501 5.5.4 Syntax error in parameters\r\n"));
    }
    if (/^(GET|POST|HEAD|OPTIONS|CONNECT)$/.test(verb) && /HTTP\/|:\d/.test(arg)) {
      this.ctx.weak("port_probe", "HTTP on a mail port", 2);
      this.ctx.anomaly("not_smtp", "HTTP request");
      if (this.ctx.enforce) return this.stop("not_smtp");
    }
    switch (verb) {
      case "HELO": case "EHLO":
        this.ctx.identify(`${verb} ${arg}`.slice(0, 120), "");
        if (BOT_HELO.test(arg)) this.ctx.strong("D2_tool_ident", `${verb} ${safe(arg, 40)}`);
        break;
      case "VRFY": case "EXPN": {
        const { count } = this.ctx.tally("vrfy", arg);
        if (count >= 3) this.ctx.strong("D1_user_enumeration", `${count} VRFY/EXPN in 10 min`);
        break;
      }
      case "DATA": this.wait = "data"; break;
      case "STARTTLS": this.wait = "starttls"; break;
      case "BDAT": {
        const n = /^(\d{1,15})(\s+LAST)?$/i.exec(arg);
        if (n) { this.bdat = Number(n[1]); this.sent.push({ verb: n[2] ? "." : "BDAT", arg: "", t: performance.now() }); return this.ctx.toServer(wire); }
        this.ctx.anomaly("bad_bdat", safe(arg, 40));
        if (this.ctx.enforce) return this.stop("bad_bdat"); // the origin may count differently
        return (this.ctx.toServer(wire), this.goOpaque());
      }
      case "AUTH": {
        const [mech, initial] = arg.split(/\s+/);
        this.sasl = (mech ?? "").toUpperCase(); this.step = 0; this.user = "";
        this.wait = "auth";
        this.turn = 0;
        if (initial && initial !== "=") this.credential(initial);
      }
    }
    this.sent.push({ verb, arg: KNOWN.test(verb) ? arg : text, t: performance.now() });
    this.ctx.toServer(wire);
  }
  // Looked at only to recognise a planted credential and to count user names; never kept.
  private turn = 0;
  private credential(text: string): void {
    if (this.sasl === "PLAIN") this.user = plain(this.ctx, text);
    else if (this.sasl === "LOGIN") { if (this.turn++ === 0) this.user = b64(text); else this.ctx.honey(b64(text)); }
  }

  private answer = "";
  private readonly opened = performance.now();
  private tell(key: string, arg: string, since: number): void { this.ctx.observed(this.secured ? `tls:${key}` : key, this.answer, arg, "", performance.now() - since); }
  protected reply(line: string): void {
    const m = /^(\d{3})([ -])?(.*)$/.exec(line);
    if (this.answer.length < 8_192) this.answer += `${line}\r\n`;
    if (!m || m[2] === "-") return; // the last line of a reply decides
    try { this.replied(m); } finally { this.answer = ""; }
  }
  private replied(m: RegExpExecArray): void {
    const code = Number(m[1]), ok = code < 400;
    if (!this.greeted) { this.greeted = true; this.tell("greeting", "", this.opened); return; }
    if (this.wait === "auth" && code === 334) { this.wait = null; this.step++; return; }
    const was = this.sent.shift(), verb = was?.verb;
    if (was && verb !== "." && verb !== "BDAT") this.tell(KNOWN.test(was.verb) ? was.verb : "?", was.arg, was.t);
    switch (verb) {
      case "DATA": this.wait = null; if (code === 354) this.body = new DataBody(this.ctx.enforce); break;
      case "STARTTLS": this.wait = null; if (code === 220) this.starttls(); break;
      case "AUTH":
        this.wait = null; this.step = 0; this.turn = 0;
        if (code === 235) { this.done = true; this.ctx.success(); }
        else if (code === 535 || code === 530 || code === 454) this.ctx.failure(this.user);
        break;
      case "RCPT": this.recipient(ok, code, m[3]); break;
      case ".": if (ok && this.mx) { this.done = true; this.ctx.success(); }
    }
  }
  private recipient(ok: boolean, code: number, text: string): void {
    if (ok) { this.ctx.tally("rcpt_ok"); return; }
    if (code < 500) return; // greylisting
    if (/relay/i.test(text)) {
      if (this.ctx.tally("relay_denied").count >= 3) this.ctx.strong("D1_relay_probe", "3 relay attempts refused in 10 min");
      return;
    }
    const bad = this.ctx.tally("rcpt_bad").count, good = this.ctx.count("rcpt_ok");
    if (bad >= Math.max(10, this.ctx.maxFailures) && bad > good * 4) this.ctx.strong("D1_recipient_harvest", `${bad} recipients refused, ${good} accepted in 10 min`);
  }
  end(t: Totals): void { if (!this.done && !t.toServer) this.ctx.weak("port_probe", "connected without speaking"); }
}

// ---------------- IMAP (until login) ----------------
const unquote = (s: string): string => (s.startsWith('"') ? s.slice(1, -1).replace(/\\(.)/g, "$1") : s);
export class ImapInspector extends LineInspector {
  private literal = 0;
  private cmd = ""; // the command so far, literals included
  private readonly open = new Map<string, { verb: string; user: string }>();
  private readonly asked = new Map<string, { key: string; t: number }>();
  private answer = "";
  private greeted = false;
  private readonly opened = performance.now();
  private sasl: { tag: string; mech: string; turn: number } | null = null;
  private tlsTag = "";
  private done = false;

  protected override reset(): void { this.open.clear(); this.sasl = null; this.tlsTag = ""; this.cmd = ""; }
  protected work(): void {
    while (this.buf.length && !this.opaque && !this.closed) {
      if (this.literal > 0) {
        const n = Math.min(this.literal, this.buf.length), part = this.buf.subarray(0, n);
        this.cmd += part.toString("latin1").replace(/["\\]/g, "\\$&");
        this.buf = this.buf.subarray(n);
        this.literal -= n;
        this.ctx.toServer(part);
        if (!this.literal) this.cmd += '"';
        continue;
      }
      if (this.tlsTag) return this.impatient();
      const l = this.line(IMAP_LINE_MAX);
      if (!l) return;
      if (this.sasl) { this.credential(l.text); this.ctx.toServer(l.wire); continue; }
      const lit = /\{(\d{1,15})\+?\}$/.exec(l.text);
      if (lit) {
        const n = Number(lit[1]);
        if (n > LITERAL_MAX) {
          this.ctx.anomaly("large_literal", `${n} byte literal before login`);
          this.ctx.weak("malformed_command", "large literal before login", 2);
          if (this.ctx.enforce) { this.ctx.toClient(Buffer.from("* BYE literal too large\r\n")); return this.stop("large_literal"); }
          this.ctx.toServer(l.wire);
          return this.goOpaque();
        }
        this.cmd += l.text.slice(0, lit.index) + '"';
        if (this.cmd.length > 65_536) { if (this.ctx.enforce) return this.stop("long_command"); this.ctx.toServer(l.wire); return this.goOpaque(); }
        this.literal = n;
        if (!n) this.cmd += '"';
        this.ctx.toServer(l.wire);
        continue;
      }
      const text = this.cmd + l.text, split = this.cmd !== "";
      this.cmd = "";
      this.command(text, l.wire, split);
    }
  }
  private command(text: string, wire: Buffer, split: boolean): void {
    const m = /^(\S+) +([A-Za-z]+)(?: +([\s\S]*))?$/.exec(text);
    const verb = (m?.[2] ?? "").toUpperCase(), args = m?.[3] ?? "";
    const sig = verb === "LOGIN" ? null : mailSignature(text); // a password may look like anything
    if (sig) {
      this.ctx.strong("attack_signature", `${sig} in ${verb || "a command"}`);
      if (this.ctx.enforce) return this.stop("attack_signature");
    }
    if (/^(GET|POST|HEAD|OPTIONS) .*HTTP\//.test(text)) {
      this.ctx.weak("port_probe", "HTTP on a mail port", 2);
      this.ctx.anomaly("not_imap", "HTTP request");
      if (this.ctx.enforce) return this.stop("not_imap");
    }
    if (m && !split && !/^[\x21-\x7e]{1,64}$/.test(m[1])) this.ctx.anomaly("bad_tag", "invalid command tag");
    if (m) {
      const tag = m[1];
      if (this.open.size > 100) this.open.clear();
      if (this.asked.size > 100) this.asked.clear();
      this.asked.set(tag, { key: /^(CAPABILITY|NOOP|ID|LOGOUT|LOGIN|AUTHENTICATE|STARTTLS)$/.test(verb) ? verb : "?", t: performance.now() });
      if (verb === "LOGIN") {
        const [user = "", pass = ""] = args.match(/"(?:\\[\s\S]|[^"\\])*"|\S+/g)?.map(unquote) ?? [];
        if (pass) this.ctx.honey(pass);
        this.open.set(tag, { verb, user });
      } else if (verb === "AUTHENTICATE") {
        const [mech = "", initial] = args.split(/ +/);
        this.sasl = { tag, mech: mech.toUpperCase(), turn: 0 };
        this.open.set(tag, { verb, user: "" });
        if (initial) this.credential(initial);
      } else if (verb === "STARTTLS") { this.tlsTag = tag; this.open.set(tag, { verb, user: "" }); }
      else if (verb === "ID") this.ctx.identify(`ID ${args}`.slice(0, 120), "");
    }
    this.ctx.toServer(wire);
  }
  private credential(text: string): void {
    const s = this.sasl!, o = this.open.get(s.tag);
    if (s.mech === "PLAIN") { const u = plain(this.ctx, text); if (o && u) o.user = u; }
    else if (s.mech === "LOGIN") { if (s.turn++ === 0) { if (o) o.user = b64(text); } else this.ctx.honey(b64(text)); }
  }

  protected reply(line: string): void {
    if (/^\* PREAUTH/i.test(line)) { this.done = true; return this.goOpaque(); }
    if (this.answer.length < 8_192) this.answer += `${line}\r\n`;
    const m = /^(\S+) (OK|NO|BAD)\b/i.exec(line), a = m && this.asked.get(m[1]), pre = this.secured ? "tls:" : "";
    if (!this.greeted) { this.greeted = true; this.ctx.observed("greeting", this.answer, "", "", performance.now() - this.opened); this.answer = ""; }
    else if (m) { if (a) { this.asked.delete(m[1]); this.ctx.observed(pre + (a.key === "AUTHENTICATE" ? "LOGIN" : a.key), this.answer, "", m[1], performance.now() - a.t); } this.answer = ""; }
    const o = m && this.open.get(m[1]);
    if (!m || !o) return;
    this.open.delete(m[1]);
    const res = m[2].toUpperCase();
    if (this.sasl?.tag === m[1]) this.sasl = null;
    if (o.verb === "STARTTLS") { this.tlsTag = ""; if (res === "OK") this.starttls(); return; }
    if (o.verb !== "LOGIN" && o.verb !== "AUTHENTICATE") return;
    if (res === "OK") { this.done = true; this.ctx.success(); this.goOpaque(); } // the mailbox is private: nothing is read after login
    else if (res === "NO") this.ctx.failure(o.user);
  }
  end(t: Totals): void { if (!this.done && !t.toServer) this.ctx.weak("port_probe", "connected without speaking"); }
}

// ---------------- implicit TLS, not terminated ----------------
// Only the ClientHello and the volume are visible. Without a login a mail server has little to say.
export const TLS_MAIL_LOGIN_MIN = 32_768;
export class TlsInspector implements Inspector {
  private readonly ctx: Ctx;
  private buf = EMPTY;
  private open = false;
  private total = 0;
  private won = false;
  constructor(ctx: Ctx) { this.ctx = ctx; }
  pending() { return { client: this.buf, server: EMPTY }; }
  fromClient(b: Buffer): void {
    if (this.open) return this.ctx.toServer(b);
    this.buf = Buffer.concat([this.buf, b]);
    const h = clientHello(this.buf);
    if (h === null && this.buf.length < 65_536) return;
    if (h === null || h === "bad") {
      this.ctx.weak("port_probe", "not TLS on a TLS port", 2);
      this.ctx.anomaly("no_tls", safe(this.buf.toString("latin1"), 40));
      if (this.ctx.enforce) { this.buf = EMPTY; return this.ctx.close("no_tls"); }
    } else this.ctx.identify("", h.ja4);
    this.open = true;
    const held = this.buf;
    this.buf = EMPTY;
    this.ctx.toServer(held);
  }
  fromServer(b: Buffer): void {
    this.ctx.toClient(b);
    this.total += b.length;
    if (!this.won && this.total >= TLS_MAIL_LOGIN_MIN) { this.won = true; this.ctx.success(); }
  }
  end(t: Totals): void {
    if (this.won) return;
    if (!t.toServer) return this.ctx.weak("port_probe", "connected without speaking");
    if (this.ctx.tally("short_tls").count >= this.ctx.maxFailures * 3) this.ctx.weak("many_short_sessions", "many short TLS sessions, never a mailbox", 2);
  }
}
