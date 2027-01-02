// Evidence per client for the stream edges. Strong signals promote at once; weak ones must add up from
// different directions; counted failures need a threshold. A client that has had a successful session is
// trusted: weak signals and failure counts no longer promote it (docs/PROTOCOL-FRONTING.md, 3).
import { createHmac } from "node:crypto";
import { BoundedMap, addCapped } from "../../../../engine/src/bounded.ts";

export const WINDOW_MS = 10 * 60_000, TRUST_MS = 30 * 86_400_000;
const WEAK_NEEDED = 3, TALLY_MAX = 500;
type Rec = { weak: Map<string, { t: number; pts: number }>; tallies: Map<string, { t: number; v: string }[]>; trustedUntil: number };
export type Promote = (client: string, signal: string, detail: string) => void;

export class Evidence {
  private readonly m: BoundedMap<string, Rec>;
  private readonly secret: string;
  private readonly promote: Promote;
  private readonly now: () => number;
  constructor(o: { secret: string; promote: Promote; now?: () => number; max?: number }) {
    this.secret = o.secret; this.promote = o.promote; this.now = o.now ?? Date.now;
    this.m = new BoundedMap(o.max ?? 50_000, (r) => r.trustedUntil > this.now());
  }
  private rec(client: string): Rec {
    let r = this.m.get(client);
    if (!r) { r = { weak: new Map(), tallies: new Map(), trustedUntil: 0 }; this.m.set(client, r); }
    return r;
  }

  strong(client: string, signal: string, detail: string): void { this.promote(client, signal, detail); }

  weak(client: string, signal: string, detail: string, pts = 1): void {
    const r = this.rec(client), t = this.now();
    r.weak.set(signal, { t, pts });
    for (const [k, v] of r.weak) if (v.t < t - WINDOW_MS) r.weak.delete(k);
    if (this.trusted(client) || r.weak.size < 2) return;
    const sum = [...r.weak.values()].reduce((n, v) => n + v.pts, 0);
    if (sum >= WEAK_NEEDED) this.promote(client, "D2_combined_weak_signals", `${[...r.weak.keys()].join(" + ")}: ${detail}`);
  }

  // Count one occurrence; `value` is stored only as a keyed hash, to count distinct ones.
  tally(client: string, key: string, value = ""): { count: number; distinct: number } {
    const r = this.rec(client), t = this.now();
    let list = r.tallies.get(key);
    if (!list) { list = []; r.tallies.set(key, list); }
    list.push({ t, v: value ? createHmac("sha256", this.secret).update(value.toLowerCase()).digest("hex").slice(0, 16) : "" });
    while (list.length && (list[0].t < t - WINDOW_MS || list.length > TALLY_MAX)) list.shift();
    const seen = new Set<string>();
    for (const x of list) if (x.v) addCapped(seen, x.v, TALLY_MAX);
    return { count: list.length, distinct: seen.size };
  }
  count(client: string, key: string): number {
    const since = this.now() - WINDOW_MS;
    return this.m.get(client)?.tallies.get(key)?.filter((x) => x.t >= since).length ?? 0;
  }

  // A failed login. Many of them, or many user names, is guessing; not for a client that has logged in before.
  failure(client: string, max: number, user = "", what = "login"): void {
    const { count, distinct } = this.tally(client, "auth_failure", user);
    if (this.trusted(client)) return;
    if (distinct >= Math.max(3, Math.ceil(max / 2))) this.promote(client, "D1_credential_spray", `${distinct} user names failed in 10 min`);
    else if (count >= max) this.promote(client, "auth_failure_burst", `${count} failed ${what}s in 10 min`);
  }
  success(client: string): void {
    const r = this.rec(client);
    r.trustedUntil = this.now() + TRUST_MS;
    r.weak.clear(); r.tallies.delete("auth_failure");
  }
  trusted(client: string): boolean { return (this.m.get(client)?.trustedUntil ?? 0) > this.now(); }
}
