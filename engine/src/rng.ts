// Seeded, deterministic randomness. Every generated value is a pure function of
// (engine secret, attacker session, table, index), so re-visits always agree.
import { createHash, createHmac } from "node:crypto";

export type Rng = {
  next(): number;
  int(min: number, max: number): number;
  pick<T>(xs: readonly T[]): T;
  chance(p: number): boolean;
};

export function seedOf(...parts: (string | number)[]): number {
  return createHash("sha256").update(parts.join("\x1f")).digest().readUInt32LE(0);
}

// mulberry32: tiny, fast, good enough for decoy data (not for secrets).
export function rng(seed: number): Rng {
  let a = seed >>> 0;
  const next = (): number => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    int: (min, max) => min + Math.floor(next() * (max - min + 1)),
    pick: (xs) => xs[Math.floor(next() * xs.length)],
    chance: (p) => next() < p,
  };
}

export function rngFor(...parts: (string | number)[]): Rng {
  return rng(seedOf(...parts));
}

// X8 -- the full-knowledge adversary. The mechanism (TTLs, promotion thresholds, hydration) is public
// in the papers; the per-site PARAMETERS must not be. jitter() returns a deterministic multiplier
// around 1.0 in +/- pct, seeded by the deployment secret plus a label, so a reader of the design still
// cannot predict a given deployment's exact numbers. Stable per (secret,label): same input, same jitter.
export function jitter(secret: string, label: string, pct: number): number {
  if (!(pct > 0)) return 1;
  const u = seedOf(secret, "jitter", label) / 0x100000000; // 0..1
  return 1 + (u * 2 - 1) * (pct / 100);
}

// A published integer parameter, jittered per deployment and clamped to [min, max].
export function jitterInt(secret: string, label: string, base: number, pct: number, min = 1, max = Number.MAX_SAFE_INTEGER): number {
  return Math.max(min, Math.min(max, Math.round(base * jitter(secret, label, pct))));
}

export function hmac(key: string, data: string): string {
  return createHmac("sha256", key).update(data).digest("base64url");
}

export function hex(r: Rng, bytes: number): string {
  let s = "";
  for (let i = 0; i < bytes; i++) s += r.int(0, 255).toString(16).padStart(2, "0");
  return s;
}
