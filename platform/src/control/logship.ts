// Optional log shipping to Loki (ANTEX_LOKI_URL), so the record of an incident is not only on the box it
// happened on. Best effort and bounded: events.jsonl stays the record, a Loki outage never slows ingest.
import { toEcs, type AntexEvent } from "../shared/events.ts";
import { mask } from "./hub.ts";

type Line = { labels: Record<string, string>; ts: number; line: string };
export type ShipperOpts = { url: string; engagement: () => string; fetch?: typeof fetch; log?: (s: string) => void; now?: () => number; maxQueue?: number; intervalMs?: number };
const BATCH = 1_000;

// Planted secrets are live detection material: whoever reads the logs must not learn them.
export function masked(e: AntexEvent): AntexEvent {
  const out = { ...e };
  if (Array.isArray(e.tokens)) out.tokens = e.tokens.map((t) => mask(String(t)));
  for (const k of ["token_hint", "flag"]) if (typeof e[k] === "string") out[k] = mask(e[k] as string);
  return out;
}

export class LogShipper {
  private q: Line[] = [];
  private timer: NodeJS.Timeout | null = null;
  private inflight: Promise<void> | null = null;
  private failing = false;
  private dropped = 0;
  private readonly o: ShipperOpts;
  constructor(o: ShipperOpts) { this.o = { ...o, url: o.url.replace(/\/+$/, "") }; }

  event(e: AntexEvent): void {
    const engagement = this.o.engagement();
    // Low-cardinality labels only; the client address stays in the line.
    this.add({ labels: { service: "antex", engagement, component: String(e.component ?? "unknown"), antex_state: String(e.state ?? "none") }, ts: Date.parse(e.ts), line: JSON.stringify(toEcs(masked(e), engagement)) });
  }
  private add(l: Line): void {
    if (!Number.isFinite(l.ts)) l.ts = (this.o.now ?? Date.now)();
    this.q.push(l);
    this.trim();
    this.schedule();
  }
  private trim(): void {
    const over = this.q.length - (this.o.maxQueue ?? 20_000);
    if (over > 0) { this.q.splice(0, over); this.dropped += over; }
  }
  private schedule(): void {
    this.timer ??= setTimeout(() => { this.timer = null; void this.flush(); }, this.o.intervalMs ?? 2_000);
    this.timer.unref();
  }
  flush(): Promise<void> {
    this.inflight ??= this.once().finally(() => { this.inflight = null; if (this.q.length) this.schedule(); });
    return this.inflight;
  }
  private async once(): Promise<void> {
    if (!this.q.length) return;
    const batch = this.q.splice(0, BATCH);
    const streams = new Map<string, { stream: Record<string, string>; values: [string, string][] }>();
    for (const l of batch) {
      const k = JSON.stringify(l.labels);
      if (!streams.has(k)) streams.set(k, { stream: l.labels, values: [] });
      streams.get(k)!.values.push([`${l.ts}000000`, l.line]);
    }
    const log = this.o.log ?? (() => {});
    try {
      const r = await (this.o.fetch ?? fetch)(`${this.o.url}/loki/api/v1/push`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ streams: [...streams.values()] }), signal: AbortSignal.timeout(10_000) });
      // A batch Loki refuses (too old, malformed) would be refused forever: drop it and say so.
      if (r.status >= 400 && r.status < 500 && r.status !== 429) { log(`log shipping: Loki refused ${batch.length} lines (${r.status}); they stay in events.jsonl only`); return; }
      if (!r.ok) throw new Error(`push ${r.status}`);
      if (this.failing) { log(`log shipping recovered${this.dropped ? ` (${this.dropped} lines dropped meanwhile)` : ""}`); this.failing = false; this.dropped = 0; }
    } catch (e) {
      this.q.unshift(...batch);
      this.trim();
      if (!this.failing) log(`log shipping failed: ${(e as Error).message} (retrying, up to ${this.o.maxQueue ?? 20_000} lines queued)`);
      this.failing = true; // one line per outage
    }
  }
}
