// What is normal for one app, learned from successful sessions only, so nobody without a login can teach
// it. Reports novelty; never a verdict (docs/PROTOCOL-FRONTING.md, 2.3 and 2.4).
import { createHmac } from "node:crypto";
import { isIP } from "node:net";

export type Session = { client: string; fp: string; bytes: number };
type Seen = { days: number[]; srcs: string[]; last: number }; // days and sources are capped: enough to decide "known"
export type BaselineData = { v: 1; since: number; sessions: number; fps: Record<string, Seen>; nets: Record<string, Seen>; hours: number[]; volume: number[]; fails: number[] };
export type BaselineOpts = { secret: string; now?: () => number; minDays?: number; minSessions?: number };
export type AppAnomaly = { failures: number; expected: number };

const DAY = 86_400_000, BUCKET = 5 * 60_000, KEYS_MAX = 2_000, FORGET = 90 * DAY, PER_CLIENT_DAY = 5;
const fresh = (t: number): BaselineData => ({ v: 1, since: t, sessions: 0, fps: {}, nets: {}, hours: Array(24).fill(0), volume: Array(48).fill(0), fails: Array(24).fill(0) });
const log2 = (n: number) => Math.min(47, Math.floor(Math.log2(Math.max(1, n))));
// Upper bound of the histogram bucket that holds the 99th percentile.
function p99(h: number[]): number {
  const total = h.reduce((a, b) => a + b, 0);
  let n = 0;
  for (let i = 0; i < h.length; i++) { n += h[i]; if (n >= total * 0.99) return i; }
  return 0;
}

export class Baseline {
  private d: BaselineData;
  private readonly o: BaselineOpts;
  private readonly now: () => number;
  private readonly taught = new Map<string, number>(); // client -> sessions used today
  private taughtDay = 0;
  private bucket = 0;
  private failures = 0;
  dirty = false;
  constructor(o: BaselineOpts) { this.o = o; this.now = o.now ?? Date.now; this.d = fresh(this.now()); }

  configure(o: { min_days?: number; min_sessions?: number } | undefined): void { this.o.minDays = o?.min_days; this.o.minSessions = o?.min_sessions; }
  private net(client: string): string {
    const v = isIP(client);
    const n = v === 4 ? client.split(".").slice(0, 3).join(".") : v === 6 ? expand6(client).slice(0, 3).join(":") : client;
    return createHmac("sha256", this.o.secret).update(`net:${n}`).digest("hex").slice(0, 16);
  }
  get ready(): boolean { return this.d.sessions >= (this.o.minSessions ?? 50) && this.now() - this.d.since >= (this.o.minDays ?? 7) * DAY; }

  // Normal once it has come back on 3 days or from 2 networks.
  private known(s: Seen | undefined): boolean { return !!s && (s.days.length >= 3 || s.srcs.length >= 2); }

  // In what ways a session differs from what this app normally sees. Empty while still learning.
  novelty(s: Session, done = true): string[] {
    if (!this.ready) return [];
    const out: string[] = [], h = new Date(this.now()).getUTCHours(), d = this.d;
    if (s.fp && !this.known(d.fps[s.fp])) out.push("client_software");
    if (!this.known(d.nets[this.net(s.client)])) out.push("network");
    if ([-1, 0, 1].reduce((n, x) => n + d.hours[(h + x + 24) % 24], 0) < d.sessions * 0.01) out.push("hour");
    if (done && log2(s.bytes) > p99(d.volume) + 3) out.push("volume"); // more than 8 times the usual maximum
    return out;
  }

  learn(s: Session): void {
    const t = this.now(), day = Math.floor(t / DAY);
    if (day !== this.taughtDay) { this.taughtDay = day; this.taught.clear(); this.forget(t); }
    const used = this.taught.get(s.client) ?? 0;
    if (used >= PER_CLIENT_DAY || this.taught.size > 50_000) return;
    this.taught.set(s.client, used + 1);
    const net = this.net(s.client);
    const add = (m: Record<string, Seen>, k: string, src: string) => {
      if (!Object.hasOwn(m, k)) { if (Object.keys(m).length >= KEYS_MAX) return; m[k] = { days: [], srcs: [], last: t }; }
      const x = m[k];
      x.last = t;
      if (!x.days.includes(day) && x.days.length < 3) x.days.push(day);
      if (!x.srcs.includes(src) && x.srcs.length < 2) x.srcs.push(src);
    };
    if (s.fp) add(this.d.fps, s.fp, net);
    add(this.d.nets, net, net); // one source by definition: a network needs the days
    this.d.sessions++;
    this.d.hours[new Date(t).getUTCHours()]++;
    this.d.volume[log2(s.bytes)]++;
    this.dirty = true;
  }
  private forget(t: number): void { for (const m of [this.d.fps, this.d.nets]) for (const [k, v] of Object.entries(m)) if (v.last < t - FORGET) delete m[k]; }

  // Failures over all clients per 5 minutes: shows an attack spread over many addresses. Returns an anomaly
  // once per bucket. Its bucket is learned at the usual maximum, so an attack does not become normal quickly.
  failure(): AppAnomaly | null { this.roll(); this.failures++; return this.check(); }
  private alerted = false;
  private expected(): number { return 2 ** (p99(this.d.fails) + 1); }
  private check(): AppAnomaly | null {
    const limit = Math.max(20, this.expected() * 4);
    if (!this.ready || this.alerted || this.failures <= limit) return null;
    this.alerted = true;
    return { failures: this.failures, expected: this.expected() };
  }
  roll(): void {
    const b = Math.floor(this.now() / BUCKET);
    if (!this.bucket) { this.bucket = b; return; }
    if (b === this.bucket) return;
    const cap = p99(this.d.fails) + 1, i = Math.min(23, Math.floor(Math.log2(this.failures + 1)));
    this.d.fails[this.alerted ? Math.min(i, cap) : i]++;
    this.d.fails[0] += Math.min(288, b - this.bucket - 1); // quiet buckets in between
    this.bucket = b; this.failures = 0; this.alerted = false; this.dirty = true;
  }

  export(): BaselineData { this.dirty = false; return structuredClone(this.d); }
  // Takes over what the control plane kept. Sessions of this run are few and are dropped.
  restore(x: unknown): boolean {
    const d = x as BaselineData;
    const nums = (a: unknown, n: number) => Array.isArray(a) && a.length === n && a.every((v) => Number.isFinite(v) && v >= 0);
    const seen = (m: unknown) => !!m && typeof m === "object" && Object.values(m).every((s: Seen) => s && Array.isArray(s.days) && Array.isArray(s.srcs) && Number.isFinite(s.last));
    if (!d || d.v !== 1 || !Number.isFinite(d.since) || !Number.isFinite(d.sessions) || !nums(d.hours, 24) || !nums(d.volume, 48) || !nums(d.fails, 24) || !seen(d.fps) || !seen(d.nets)) return false;
    this.d = structuredClone(d);
    return true;
  }
}

function expand6(ip: string): string[] {
  const [a, b] = ip.split("%")[0].split("::");
  const h = a ? a.split(":") : [], t = b ? b.split(":") : [];
  return [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t].map((w) => w.toLowerCase().replace(/^0+(?=.)/, ""));
}
