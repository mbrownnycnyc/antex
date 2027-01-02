// Simulators built from a service profile: they answer, wait and hang up the way the real service did when
// it was asked. Two things are never imitated, whatever the profile says: taking a message, and refusing a
// recipient for good. A real mail server diverted by mistake has to keep its mail and try again.
import { createRequire } from "node:module";
import { render, type Profile, type Reply, type Vars } from "./profile.ts";
import type { SipMsg } from "./sip.ts";
import type { Ssh2 } from "../../decoys/sshd.ts";

export type Answer = { text: string; ms: number; close?: boolean; startTls?: boolean };
export type Sim = { profile: Profile; host: string; client: string; canTls: boolean; encrypted: boolean; saw: (command: string) => void; secret: (v: string) => void };
type Dialogue = { greeting(): Answer; answer(line: string): Answer };
const b64 = (s: string) => Buffer.from(s, "base64").toString("utf8");

// The recorded answer to a command, or the plain one of the protocol.
function speak(s: Sim, key: string, vars: Vars, fallback: string): Answer {
  const r: Reply | undefined = (s.encrypted ? s.profile.replies[`tls:${key}`] : undefined) ?? s.profile.replies[key];
  return r ? { text: render(r.text, { ...vars, client: s.client }), ms: Math.min(15_000, r.ms), close: r.close } : { text: fallback, ms: 40 };
}

export function smtpDialogue(s: Sim): Dialogue {
  let sasl = "", turn = 0, errors = 0;
  const limit = s.profile.errorLimit ?? 20;
  const fail = (): Answer => { sasl = ""; turn = 0; return counted(speak(s, "AUTH", {}, "535 5.7.8 Error: authentication failed\r\n")); };
  const counted = (a: Answer): Answer => {
    if (++errors < limit) return a;
    return { ...speak(s, "limit", {}, `421 4.7.0 ${s.host} Error: too many errors\r\n`), close: true };
  };
  const later = (a: Answer): Answer => (/^4\d\d/.test(a.text) ? a : { ...a, text: "451 4.3.0 Error: queue file write error\r\n" });
  return {
    greeting: () => speak(s, "greeting", {}, `220 ${s.host} ESMTP\r\n`),
    answer(line) {
      if (sasl) {
        if (line === "*") { sasl = ""; turn = 0; return { text: "501 5.7.0 Authentication aborted\r\n", ms: 40 }; }
        if (sasl === "PLAIN") { s.secret(b64(line).split("\0")[2] ?? ""); return fail(); }
        if (turn++ === 0) return { text: "334 UGFzc3dvcmQ6\r\n", ms: 40 };
        s.secret(b64(line));
        return fail();
      }
      const verb = (/^[A-Za-z]+/.exec(line)?.[0] ?? "").toUpperCase(), arg = line.slice(verb.length).trim();
      const known = /^(HELO|EHLO|MAIL|RCPT|DATA|RSET|NOOP|QUIT|VRFY|EXPN|HELP|AUTH|STARTTLS|BDAT|ETRN)$/.test(verb);
      s.saw(known ? verb : "?");
      switch (known ? verb : "") {
        case "EHLO": return speak(s, "EHLO", { arg }, `250-${s.host}\r\n250-SIZE 52428800\r\n250 8BITMIME\r\n`);
        case "HELO": return speak(s, "HELO", { arg }, `250 ${s.host}\r\n`);
        case "MAIL": return speak(s, "MAIL", {}, "250 2.1.0 Ok\r\n");
        case "RCPT": return later(speak(s, "RCPT", {}, ""));
        case "BDAT": return { text: "451 4.3.0 Error: queue file write error\r\n", ms: 40, close: true };
        case "DATA": { const a = speak(s, "DATA", {}, "503 5.5.1 Error: need RCPT command\r\n"); return /^[45]\d\d/.test(a.text) ? a : later(a); }
        case "RSET": case "NOOP": return speak(s, verb, {}, "250 2.0.0 Ok\r\n");
        case "QUIT": return { ...speak(s, "QUIT", {}, "221 2.0.0 Bye\r\n"), close: true };
        case "STARTTLS":
          if (!s.canTls) return { text: "454 4.7.0 TLS not available due to local problem\r\n", ms: 40 };
          return { ...speak(s, "STARTTLS", {}, "220 2.0.0 Ready to start TLS\r\n"), startTls: true };
        case "AUTH": {
          const [mech = "", initial] = arg.split(/\s+/);
          const m = mech.toUpperCase();
          if (m === "PLAIN" && initial) { s.secret(b64(initial).split("\0")[2] ?? ""); return fail(); }
          if (m === "PLAIN") { sasl = m; return { text: "334 \r\n", ms: 40 }; }
          if (m === "LOGIN") { sasl = m; turn = initial ? 1 : 0; return { text: initial ? "334 UGFzc3dvcmQ6\r\n" : "334 VXNlcm5hbWU6\r\n", ms: 40 }; }
          return counted({ text: "535 5.7.8 Error: authentication failed: Invalid authentication mechanism\r\n", ms: 40 });
        }
        default: return counted(speak(s, known ? verb : "?", { arg: known ? arg : line }, "502 5.5.2 Error: command not recognized\r\n"));
      }
    },
  };
}

export function imapDialogue(s: Sim): Dialogue {
  let sasl: { tag: string; mech: string; turn: number } | null = null, errors = 0;
  const caps = "IMAP4rev1 AUTH=PLAIN";
  const fail = (tag: string): Answer => speak(s, "LOGIN", { tag }, `${tag} NO [AUTHENTICATIONFAILED] Authentication failed.\r\n`);
  const counted = (a: Answer): Answer => (++errors < (s.profile.errorLimit ?? 10) ? a : { ...speak(s, "limit", {}, "* BYE Too many invalid IMAP commands.\r\n"), close: true });
  return {
    greeting: () => speak(s, "greeting", {}, `* OK [CAPABILITY ${caps}] ready.\r\n`),
    answer(line) {
      if (sasl) {
        const { tag, mech } = sasl;
        if (mech === "LOGIN" && sasl.turn++ === 0) return { text: "+ UGFzc3dvcmQ6\r\n", ms: 20 };
        s.secret(mech === "PLAIN" ? (b64(line).split("\0")[2] ?? "") : b64(line));
        sasl = null;
        return fail(tag);
      }
      const m = /^(\S{1,64}) +([A-Za-z]+) *(.*)$/.exec(line), tag = m?.[1] ?? "*", verb = (m?.[2] ?? "").toUpperCase(), args = m?.[3] ?? "";
      s.saw(/^[A-Z]{2,14}$/.test(verb) ? verb : "?");
      switch (verb) {
        case "CAPABILITY": return speak(s, verb, { tag }, `* CAPABILITY ${caps}\r\n${tag} OK Capability completed\r\n`);
        case "NOOP": return speak(s, verb, { tag }, `${tag} OK NOOP completed.\r\n`);
        case "ID": return speak(s, verb, { tag }, `* ID NIL\r\n${tag} OK ID completed.\r\n`);
        case "LOGOUT": return { ...speak(s, verb, { tag }, `* BYE Logging out\r\n${tag} OK Logout completed.\r\n`), close: true };
        case "STARTTLS":
          if (!s.canTls) return { text: `${tag} BAD TLS support isn't available.\r\n`, ms: 20 };
          return { ...speak(s, verb, { tag }, `${tag} OK Begin TLS negotiation now.\r\n`), startTls: true };
        case "LOGIN": {
          const w = args.match(/"(?:\\.|[^"\\])*"|\S+/g) ?? [];
          s.secret((w[1] ?? "").replace(/^"|"$/g, ""));
          return fail(tag);
        }
        case "AUTHENTICATE": {
          const [mech = "", initial] = args.split(/ +/), up = mech.toUpperCase();
          if (up !== "PLAIN" && up !== "LOGIN") return { text: `${tag} NO [AUTHENTICATIONFAILED] Unsupported authentication mechanism.\r\n`, ms: 20 };
          if (initial && up === "PLAIN") { s.secret(b64(initial).split("\0")[2] ?? ""); return fail(tag); }
          sasl = { tag, mech: up, turn: 0 };
          return { text: up === "LOGIN" ? "+ VXNlcm5hbWU6\r\n" : "+ \r\n", ms: 20 };
        }
        default: return counted(speak(s, "?", { tag }, `${tag} BAD Error in IMAP command received by server.\r\n`));
      }
    },
  };
}

// A PBX that challenges and then refuses, with the headers of the real one. Never bigger than twice the request.
export function sipReply(p: Profile, m: SipMsg, client: string, port: number): Buffer | null {
  const s = p.sip, method = m.method;
  if (!s || !method || method === "ACK") return null;
  const creds = m.h.has("authorization") || m.h.has("proxy-authorization");
  const options = method === "OPTIONS", status = options ? s.options : creds ? s.refused : 401;
  const reason = ({ 200: "OK", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 481: "Call/Transaction Does Not Exist" } as Record<number, string>)[status] ?? "Rejected";
  const vias = m.h.get("via")!, to = m.h.get("to")![0];
  const out = [`SIP/2.0 ${status} ${reason}`, `Via: ${vias[0].replace(/;rport(?=;|$)/i, `;rport=${port}`)};received=${client}`, ...vias.slice(1).map((v) => `Via: ${v}`),
    `Call-ID: ${m.h.get("call-id")![0]}`, `From: ${m.h.get("from")![0]}`, `To: ${/;tag=/i.test(to) ? to : `${to};tag=${render("{=xxxxxxxx}", {})}`}`, `CSeq: ${m.h.get("cseq")![0]}`];
  if (status === 401) out.push(`WWW-Authenticate: Digest realm="${s.realm}",nonce="${render("{=9999999999xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx}", {})}",algorithm=${s.algorithm}`);
  for (const [k, v] of s.headers) if (options || !/^allow|^accept|^supported/i.test(k)) out.push(`${k}: ${v}`);
  out.push("Content-Length: 0", "", "");
  return Buffer.from(out.join("\r\n"), "latin1");
}

// The real server's algorithm lists, reduced to what the decoy's SSH library can do.
const supported = (() => { try { return (createRequire(import.meta.url)("ssh2/lib/protocol/constants.js") as Record<string, string[]>); } catch { return {} as Record<string, string[]>; } })();
export function sshAlgorithms(lists: string[], _lib?: Ssh2): Record<string, string[]> | undefined {
  if (lists.length < 8) return undefined;
  const pick = (i: number, k: string) => lists[i].split(",").filter((a) => supported[k]?.includes(a));
  const a = { kex: pick(0, "SUPPORTED_KEX"), serverHostKey: pick(1, "SUPPORTED_SERVER_HOST_KEY").filter((x) => x === "ecdsa-sha2-nistp256"), cipher: pick(3, "SUPPORTED_CIPHER"), hmac: pick(5, "SUPPORTED_MAC"), compress: pick(7, "SUPPORTED_COMPRESSION") };
  return Object.values(a).every((x) => x.length) ? a : undefined;
}
export const sshGaps = (lists: string[]): string[] => (lists.length < 8 ? [] : ([[0, "SUPPORTED_KEX"], [3, "SUPPORTED_CIPHER"], [5, "SUPPORTED_MAC"]] as [number, string][]).flatMap(([i, k]) => lists[i].split(",").filter((a) => a && !a.startsWith("ext-info") && !a.startsWith("kex-strict") && !supported[k]?.includes(a))));
