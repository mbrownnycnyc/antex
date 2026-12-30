// Size-capped Map for per-client / per-session state that an attacker can grow by rotating addresses,
// user agents or session ids. Over `max`, the oldest entries (insertion order) are evicted down to 90%,
// skipping entries `keep` protects (suspect/confirmed clients). Kept entries are still evicted past
// `hardMax` (default 4 x max), so memory stays bounded whatever the input.
export class BoundedMap<K, V> extends Map<K, V> {
  readonly max: number;
  readonly hardMax: number;
  evicted = 0;
  private readonly keep: ((v: V, k: K) => boolean) | undefined;
  constructor(max: number, keep?: (v: V, k: K) => boolean, hardMax?: number) {
    super();
    this.max = Math.max(1, Math.floor(max));
    this.hardMax = Math.max(this.max, Math.floor(hardMax ?? this.max * 4));
    this.keep = keep;
  }
  // A scan that could not get below max (everything kept) is not repeated until the map has grown by
  // another 10% of max: eviction stays amortised O(1) per insert even when every entry is protected.
  private nextScan = 0;
  override set(k: K, v: V): this {
    const fresh = !super.has(k);
    super.set(k, v);
    if (fresh && this.size > this.max) this.evict(k);
    return this;
  }
  private evict(newest: K): void {
    if (this.size >= this.nextScan) {
      const target = Math.floor(this.max * 0.9);
      for (const [k, v] of this) {
        if (this.size <= target) break;
        if (k === newest || this.keep?.(v, k)) continue;
        super.delete(k); this.evicted++;
      }
      this.nextScan = this.size + Math.max(1, Math.ceil(this.max * 0.1));
    }
    if (this.size <= this.hardMax) return;
    for (const k of this.keys()) {
      if (this.size <= this.hardMax) break;
      if (k === newest) continue;
      super.delete(k); this.evicted++;
    }
  }
}

// Positive integer from an env-style string, else the default.
export const capFrom = (v: string | undefined, d: number): number => {
  const n = Number(v);
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : d;
};

// Add to a Set only while it is below `max` (per-client UA / fingerprint lists).
export function addCapped<T>(s: Set<T>, v: T, max: number): void {
  if (s.size < max || s.has(v)) s.add(v);
}
