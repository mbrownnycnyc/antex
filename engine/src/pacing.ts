// Pacing that looks like real bottlenecks (HONEYPOT_STRAT P2/P3, TECHNIQUES T7/T8).
// Uniform delay reads as "broken endpoint"; these curves read as "slow legacy backend".
import { BoundedMap, capFrom } from "./bounded.ts";
const SESSION_CAP = capFrom(process.env.ANTEX_MAX_SESSIONS, 20_000); // per-session maps, bounded (bounded.ts)
import type { Rng } from "./rng.ts";

export type DegradeOpts = { fastPages: number; fastMs: number; factor: number; capMs: number };
export const DEFAULT_DEGRADE: DegradeOpts = { fastPages: 5, fastMs: 180, factor: 4, capMs: 12_000 };

// Progressive degradation: pages 1..fastPages under ~200 ms, then geometric growth
// (800 ms, 3.2 s, 12 s ...) capped below the client's learned timeout. +-15 % jitter.
export function degradationMs(page: number, r: Rng, o: DegradeOpts = DEFAULT_DEGRADE): number {
  const j = 0.85 + r.next() * 0.3;
  if (page <= o.fastPages) return Math.round(o.fastMs * (0.4 + r.next() * 0.6));
  const raw = 200 * Math.pow(o.factor, page - o.fastPages);
  return Math.round(Math.min(o.capMs, raw) * j);
}

export type BurstOpts = { maxGapMs: number; minBurst: number; maxBurst: number; fastMs: [number, number]; pauseMinMs: number };

// Jittered chunk streaming: irregular bursts ("15 lines fast, 6 s pause, 4 lines fast"),
// never a metronome, and no gap ever reaches maxGapMs (the client's idle timeout).
export function* burstDelays(r: Rng, o: BurstOpts): Generator<number> {
  const pauseMax = Math.max(o.pauseMinMs, o.maxGapMs);
  for (;;) {
    const n = r.int(o.minBurst, o.maxBurst);
    for (let i = 0; i < n; i++) yield r.int(o.fastMs[0], o.fastMs[1]);
    const pause = o.pauseMinMs + r.next() * (pauseMax - o.pauseMinMs);
    yield Math.min(Math.round(pause), o.maxGapMs - 1);
  }
}

// Learns, per client fingerprint, how long a gap and how long a whole response the client
// tolerates before it aborts. Target = 80 % of the shortest observed abort, so the stream
// stays alive. Starts inside the strategy's 4-8 s window when nothing is known.
export class TimeoutLearner {
  private aborts = new BoundedMap<string, { idle: number[]; total: number[] }>(SESSION_CAP);
  defaultGapMs: number;
  maxTotalMs: number;

  constructor(defaultGapMs = 6_000, maxTotalMs = 3_600_000) {
    this.defaultGapMs = defaultGapMs;
    this.maxTotalMs = maxTotalMs;
  }

  configure(defaultGapMs: number, maxTotalMs: number): void { this.defaultGapMs = defaultGapMs; this.maxTotalMs = maxTotalMs; }

  observeAbort(fp: string, idleMs: number, totalMs: number): void {
    const a = this.aborts.get(fp) ?? { idle: [], total: [] };
    a.idle.push(idleMs);
    a.total.push(totalMs);
    if (a.idle.length > 32) { a.idle.shift(); a.total.shift(); }
    this.aborts.set(fp, a);
  }

  // A client that aborted after a short idle gap has an idle timeout; one that aborted
  // mid-burst (small idle) has a total deadline instead.
  targetGapMs(fp: string): number {
    const a = this.aborts.get(fp);
    const idle = a?.idle.filter((x) => x >= 1_000) ?? [];
    if (!idle.length) return this.defaultGapMs;
    return Math.max(500, Math.min(this.defaultGapMs, Math.floor(Math.min(...idle) * 0.8)));
  }

  targetTotalMs(fp: string): number {
    const a = this.aborts.get(fp);
    const total = a ? a.total.filter((_, i) => a.idle[i] < 1_000) : [];
    if (!total.length) return this.maxTotalMs;
    return Math.max(2_000, Math.min(this.maxTotalMs, Math.floor(Math.min(...total) * 0.8)));
  }

  known(fp: string): boolean {
    return this.aborts.has(fp);
  }
}
