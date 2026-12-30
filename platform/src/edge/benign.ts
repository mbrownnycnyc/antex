// Benign history for GTFO's false-positive replay (opt-in, ANTEX_BENIGN_SAMPLE on the control plane): the
// same sanitized entries as the lead-up, of clients that are normal, without their address. An entry is
// held back and only leaves if its client is still normal then.
import { createHash } from "node:crypto";
import { BoundedMap } from "../../../engine/src/bounded.ts";
import type { LeadupEntry } from "./classifier.ts";

// One entry per fingerprint and hour, so a small site reaches GTFO's minimum (100 records) in days. The
// daily cap keeps 14 days of a busy site under the 50000 records one replay can read.
const HOLD_MS = 10 * 60_000, AGAIN_MS = 3_600_000, DAY_MS = 86_400_000, PENDING_MAX = 500, PER_DAY = 3_000;

export class BenignSampler {
  private readonly pending = new Map<string, { client: string; at: number; entry: LeadupEntry }>();
  private readonly taken = new BoundedMap<string, number>(5_000);
  private day = 0;
  private today = 0;
  private readonly now: () => number;
  constructor(now: () => number = Date.now) { this.now = now; }

  offer(client: string, entry: LeadupEntry): void {
    const t = this.now(), day = Math.floor(t / DAY_MS);
    if (day !== this.day) { this.day = day; this.today = 0; }
    if (this.today + this.pending.size >= PER_DAY || this.pending.size >= PENDING_MAX) return;
    const key = createHash("sha256").update(JSON.stringify([entry.headerNames, entry.ua, entry.ja3, entry.ja4])).digest("hex");
    if (this.pending.has(key) || (this.taken.get(key) ?? 0) > t - AGAIN_MS) return;
    this.pending.set(key, { client, at: t, entry });
  }
  due(stillNormal: (client: string) => boolean): LeadupEntry[] {
    const out: LeadupEntry[] = [];
    for (const [key, p] of this.pending) {
      if (p.at > this.now() - HOLD_MS) continue;
      this.pending.delete(key);
      if (stillNormal(p.client)) { this.taken.set(key, p.at); this.today++; out.push(p.entry); }
    }
    return out;
  }
}
