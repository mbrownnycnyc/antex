// How the real service talks: taken from the service itself (probe.ts) and kept current from the traffic
// that passes (docs/PROTOCOL-FRONTING.md, 5). The simulator that a diverted client meets is built from
// this, not from canned text. Only what anybody sees before a login is recorded, never keys or user data.
import { randomBytes } from "node:crypto";
import { isIP } from "node:net";
import type { AppProtocol } from "../../shared/policy.ts";

export type Reply = { text: string; ms: number; close?: boolean };
export type Profile = {
  v: 1;
  kind: AppProtocol;
  taken: string; // ISO time
  replies: Record<string, Reply>; // SMTP/IMAP: command -> answer as a template. "tls:" prefix: after STARTTLS
  errorLimit?: number; // bad commands until the service hangs up
  ssh?: { banner: string; kex: string[]; methods: string[]; failMs: number };
  rdp?: { flags: number; refusal: string; names: { netbiosDomain: string; netbiosHost: string; dnsDomain: string; dnsHost: string } | null; cn: string };
  sip?: { headers: [string, string][]; realm: string; algorithm: string; options: number; refused: number };
  calibration?: { sessions: number; last: string; failedMax?: number; signals: Record<string, number> }; // the owner's test attack
  gaps: string[]; // what could not be learned or cannot be imitated
};
export const emptyProfile = (kind: AppProtocol, now = Date.now()): Profile => ({ v: 1, kind, taken: new Date(now).toISOString(), replies: {}, gaps: [] });

export type Vars = { tag?: string; arg?: string; client?: string };
const DATE = /(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} [+-]\d{4}/g;
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// "{" from the service is kept apart from the placeholders.
function fill(text: string, v: Vars): string {
  let s = text.replace(/[{}]/g, (c) => (c === "{" ? "\x01" : "\x02")).replace(DATE, "{date}");
  const put = (val: string | undefined, name: string) => { if (val && val.length > 1) s = s.replace(new RegExp(`(?<![A-Za-z0-9])${esc(val)}(?![A-Za-z0-9])`, "gi"), `{${name}}`); };
  put(v.tag, "tag"); put(v.arg, "arg"); put(v.client, "client");
  return s;
}
const shape = (tok: string) => tok.replace(/[0-9]/g, "9").replace(/[a-f]/g, "x").replace(/[g-z]/g, "z").replace(/[A-F]/g, "X").replace(/[G-Z]/g, "Z");

// Two answers to the same question, asked with different values: what differs is a placeholder.
export function template(a: { text: string; vars: Vars }, b?: { text: string; vars: Vars }): string {
  const x = fill(a.text, a.vars);
  if (!b) return x;
  const split = (s: string) => s.split(/(\{[a-z]+\}|[A-Za-z0-9]+)/);
  const p = split(x), q = split(fill(b.text, b.vars));
  if (p.length !== q.length) return x; // the structure itself changes: keep the first
  return p.map((t, i) => (t === q[i] || !t ? t : `{=${shape(t)}}`)).join("");
}
export function render(t: string, v: Vars, now = new Date()): string {
  const date = () => `${now.toUTCString().replace("GMT", "+0000")}`;
  const like = (s: string) => {
    const r = randomBytes(s.length);
    return [...s].map((c, i) => { const set = ({ 9: "0123456789", x: "0123456789abcdef", z: "abcdefghijklmnopqrstuvwxyz0123456789", X: "0123456789ABCDEF", Z: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" } as Record<string, string>)[c] ?? c; return set[r[i] % set.length]; }).join("");
  };
  return t.replace(/\{(date|tag|arg|client|=([0-9A-Za-z]+))\}/g, (_m, k: string, s?: string) => (s ? like(s) : k === "date" ? date() : (v[k as keyof Vars] ?? "")))
    .replace(/\x01/g, "{").replace(/\x02/g, "}");
}
// The fixed part of a template or an answer, to see whether the service still talks the same way.
export const skeleton = (t: string): string => t.replace(/\{[^}]*\}/g, "#").replace(/[A-Za-z0-9]*[0-9][A-Za-z0-9]*/g, "#");

export const CALIBRATION_SESSIONS = 3;
const KEYS_MAX = 64, TEXT_MAX = 8_192;
export function readProfile(x: unknown, kind: AppProtocol): Profile | null {
  const p = x as Profile;
  if (!p || p.v !== 1 || p.kind !== kind || typeof p.taken !== "string" || Number.isNaN(Date.parse(p.taken)) || !p.replies || typeof p.replies !== "object" || !Array.isArray(p.gaps)) return null;
  const rs = Object.entries(p.replies);
  if (rs.length > KEYS_MAX || rs.some(([, r]) => !r || typeof r.text !== "string" || r.text.length > TEXT_MAX || !Number.isFinite(r.ms))) return null;
  const c = p.calibration;
  if (c && (!Number.isFinite(c.sessions) || !c.signals || typeof c.signals !== "object")) return null;
  if (p.ssh && (typeof p.ssh.banner !== "string" || !Array.isArray(p.ssh.kex) || !Array.isArray(p.ssh.methods))) return null;
  return p;
}

// Holds the profile of one app. Traffic fills what the probe left open and shows when the service changed.
export class Profiler {
  profile: Profile;
  stale = false; // the service does not talk like its profile any more: interrogate it again
  dirty = false;
  constructor(kind: AppProtocol) { this.profile = { ...emptyProfile(kind), taken: new Date(0).toISOString() }; }
  // What is still needed before the simulator may stand in for the service. Empty: it is ready.
  missing(): string[] {
    const p = this.profile, k = p.kind, out: string[] = [], has = (x: string) => !!(p.replies[x] ?? p.replies[`tls:${x}`]);
    if (this.taken === 0) out.push("interrogation of the real service");
    if (k === "ssh" && !p.ssh?.kex.length) out.push("SSH identification and algorithms");
    if (k === "rdp" && !p.rdp) out.push("RDP negotiation");
    if (k === "sip" && !p.sip) out.push("SIP answers");
    for (const x of k === "imap" ? ["greeting", "CAPABILITY", "LOGIN", "?"] : k === "smtp" || k === "submission" ? ["greeting", "EHLO", "MAIL", "RCPT", "?"] : []) if (!has(x)) out.push(`the answer to ${x === "?" ? "an unknown command" : x}`);
    const c = p.calibration;
    if (!c || c.sessions < CALIBRATION_SESSIONS) out.push(`test attack from the calibration range (${c?.sessions ?? 0} of ${CALIBRATION_SESSIONS} sessions)`);
    else if (k === "ssh" && !c.failedMax) out.push("a refused SSH login from the calibration range");
    return out;
  }
  calibrated(failedBytes: number | null, signals: Iterable<string>, now: number): void {
    const c = this.profile.calibration ?? { sessions: 0, last: "", signals: {} };
    c.sessions++;
    c.last = new Date(now).toISOString();
    if (failedBytes) c.failedMax = Math.max(c.failedMax ?? 0, failedBytes);
    for (const s of signals) if (Object.keys(c.signals).length < 100 || s in c.signals) c.signals[s] = (c.signals[s] ?? 0) + 1;
    this.profile.calibration = c;
    this.dirty = true;
  }
  // A fresh interrogation replaces what it asked about and keeps the rest.
  refresh(p: Profile): void { this.set({ ...p, replies: { ...this.profile.replies, ...p.replies }, calibration: this.profile.calibration }); }
  get taken(): number { return Date.parse(this.profile.taken); }
  set(p: Profile, learned = true): void { this.profile = p; this.stale = false; this.dirty = learned; }

  // An answer the real service gave to a normal client, before any login.
  observed(key: string, text: string, v: Vars, ms: number): void {
    if (!key || text.length > TEXT_MAX) return;
    const t = template({ text, vars: { ...v, client: v.client && isIP(v.client) ? v.client : undefined } }), known = this.profile.replies[key];
    if (known) { if (key === "greeting" && skeleton(known.text) !== skeleton(t)) this.stale = true; return; }
    if (Object.keys(this.profile.replies).length >= KEYS_MAX) return;
    this.profile.replies[key] = { text: t, ms: Math.min(10_000, Math.round(ms)) };
    this.dirty = true;
  }
  banner(b: string): void {
    const s = this.profile.ssh;
    if (s?.banner === b) return;
    if (s) this.stale = true;
    this.profile.ssh = { kex: [], methods: [], failMs: 0, ...s, banner: b };
    this.dirty = true;
  }
}
