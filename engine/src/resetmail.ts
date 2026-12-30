// Reset-mail sink (MITRE Engage EAC0009 Email Manipulation). A confirmed attacker that asks the shadow for
// a password reset gets the usual answer, and the message lands in the decoy mailbox of that person, where
// a shell, FTP or SFTP session on the same world finds it. Nothing is ever sent: the engine has no mail
// client. The link works on the shadow only, and its token is a canary (used elsewhere = D4).
// RoE: only addresses of the decoy cast get a message; for any other address only a hash is recorded; a
// new password typed into the form is never read into an event or stored.
import { createHash } from "node:crypto";
import { BoundedMap, capFrom } from "./bounded.ts";
import { hmac } from "./rng.ts";
import type { Mail } from "./activity.ts";
import type { Person } from "./people.ts";

const SESSION_CAP = capFrom(process.env.ANTEX_MAX_SESSIONS, 20_000);
const MAX_PER_SESSION = 20; // mail-bombing a decoy mailbox fills nothing
const TTL_MS = 3_600_000;

export const RESET_PATHS = /^\/(?:(?:account|password|users\/password|auth)\/)?(?:forgot|reset|forgot-password|reset-password|forgot_password|reset_password)$/;

export type ResetEvent = { event: string; [k: string]: unknown };
export type ResetReply = { status: number; html?: string; json?: unknown; events: ResetEvent[] };
type Pending = { mail: Mail; token: string; user: string; at: number; used: boolean };

export function formFields(body: string): Record<string, string> {
  try {
    const j = JSON.parse(body) as Record<string, unknown>;
    if (j && typeof j === "object" && !Array.isArray(j)) return Object.fromEntries(Object.entries(j).filter(([, v]) => typeof v === "string") as [string, string][]);
  } catch { /* a form */ }
  return Object.fromEntries(new URLSearchParams(body));
}

const page = (title: string, inner: string) => `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title></head><body><h1>${title}</h1>${inner}</body></html>\n`;

export class ResetMail {
  private readonly secret: string;
  private readonly now: () => number;
  private box = new BoundedMap<string, Pending[]>(SESSION_CAP);

  constructor(secret: string, now: () => number = Date.now) { this.secret = secret; this.now = now; }

  mails(sid: string): Mail[] { return (this.box.get(sid) ?? []).map((p) => p.mail); }

  handle(sid: string, q: { method: string; path: string; query: Record<string, string>; body: string; json: boolean }, cast: Person[], domain: string): ResetReply {
    const f = q.method === "POST" ? formFields(q.body) : {};
    const token = f.token ?? q.query.token ?? "";
    const done = (status: number, title: string, text: string, events: ResetEvent[], extra: Record<string, unknown> = {}): ResetReply =>
      q.json ? { status, json: { message: text, ...extra }, events } : { status, html: page(title, `<p>${text}</p>`), events };
    if (token) return this.redeem(sid, q, token, f, done);
    if (q.method !== "POST") return { status: 200, html: page("Reset your password", '<form method="post"><label>Email or username <input name="email"></label><button>Send reset link</button></form>'), events: [] };

    const asked = String(f.email ?? f.username ?? f.user ?? f.login ?? "").trim().toLowerCase().slice(0, 254);
    const who = cast.find((p) => p.email.toLowerCase() === asked || p.user === asked);
    const events: ResetEvent[] = [];
    const list = this.box.get(sid) ?? [];
    if (!who) events.push({ event: "reset_mail", known: false, address_sha256: createHash("sha256").update(asked).digest("hex") });
    else if (list.length >= MAX_PER_SESSION) events.push({ event: "reset_mail", known: true, user: who.user, dropped: "limit" });
    else {
      const at = this.now();
      const t = hmac(this.secret, `reset:${sid}:${who.user}:${list.length}`).replace(/[-_]/g, "x").slice(0, 32);
      const mail: Mail = { to: who.email, from: `Account Service <no-reply@${domain}>`, at, subject: "Reset your password", body: `Hello ${who.name.split(" ")[0]},\n\nuse this link within one hour to set a new password:\n\nhttps://app.${domain}/reset-password?token=${t}\n\nIf you did not ask for this, ignore this message.\n` };
      list.push({ mail, token: t, user: who.user, at, used: false });
      this.box.set(sid, list);
      events.push({ event: "reset_mail", known: true, user: who.user }, { event: "honeytoken_issued", lure: "reset_mail", tokens: [t] });
    }
    // The same answer for known and unknown accounts, like a well-built application.
    return done(200, "Check your mail", "If that account exists, a reset link has been sent.", events);
  }

  private redeem(sid: string, q: { method: string }, token: string, f: Record<string, string>, done: (s: number, t: string, x: string, e: ResetEvent[], extra?: Record<string, unknown>) => ResetReply): ResetReply {
    const p = (this.box.get(sid) ?? []).find((x) => x.token === token);
    if (!p || p.used || this.now() - p.at > TTL_MS) return done(400, "Link expired", "This reset link is invalid or has expired.", []);
    if (q.method !== "POST" || !Object.keys(f).some((k) => /pass/i.test(k)))
      return { status: 200, html: page("Choose a new password", `<form method="post"><input type="hidden" name="token" value="${p.token}"><label>New password <input name="password" type="password"></label><button>Save</button></form>`), events: [{ event: "reset_mail_opened", user: p.user }] };
    p.used = true;
    return done(200, "Password changed", "Your password has been changed. You are signed in.", [{ event: "reset_mail_used", user: p.user }], { ok: true, user: p.user, token: hmac(this.secret, `reset-session:${sid}:${p.user}`).slice(0, 32) });
  }
}
