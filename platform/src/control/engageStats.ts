// Lifetime MITRE Engage activity counts for one ANTEX instance (the heatmap's "seen" layer).
// events.jsonl rotates at 64 MB, so counts cannot be recomputed from the log: they are kept here,
// per UTC day (pruned after KEEP_DAYS) plus a lifetime total that is never pruned.
// <data>/engage-stats.json, written atomically. A missing file is seeded once from the event log
// replay at start (marked seeded_from_log); after that only live events are counted.
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";

export type EngageCount = { total: number; suspect: number; confirmed: number; last?: string };
export type EngageWindow = "7d" | "30d" | "90d" | "lifetime";
export type EngageStatsView = { since: string | null; seeded_from_log: boolean; windows: Record<EngageWindow, Record<string, EngageCount>> };
type FileShape = { version: 1; since: string | null; seeded_from_log: boolean; lifetime: Record<string, EngageCount>; days: Record<string, Record<string, EngageCount>> };

const KEEP_DAYS = 400;
const DAY_MS = 86_400_000;

function add(map: Record<string, EngageCount>, id: string, bucket: "suspect" | "confirmed", ts: string): void {
  const c = (map[id] ??= { total: 0, suspect: 0, confirmed: 0 });
  c.total++;
  c[bucket]++;
  if (!c.last || ts > c.last) c.last = ts;
}

export class EngageStats {
  private data: FileShape = { version: 1, since: null, seeded_from_log: false, lifetime: {}, days: {} };
  private dirty = false;
  private timer: NodeJS.Timeout | null = null;
  // True when there was no file at start: the event log replay seeds the counts once.
  readonly seeding: boolean;
  private readonly file: string;
  private readonly opts: { flushMs?: number };

  constructor(file: string, opts: { flushMs?: number } = {}) {
    this.file = file;
    this.opts = opts;
    let loaded = false;
    if (existsSync(file)) {
      try {
        const d = JSON.parse(readFileSync(file, "utf8")) as Partial<FileShape>;
        if (d && d.version === 1 && d.lifetime && d.days) { this.data = { version: 1, since: d.since ?? null, seeded_from_log: !!d.seeded_from_log, lifetime: d.lifetime, days: d.days }; loaded = true; }
      } catch { /* unreadable: start again and seed from the log */ }
    }
    this.seeding = !loaded;
    if (this.seeding) this.data.seeded_from_log = true;
  }

  record(ids: string[], bucket: "suspect" | "confirmed", ts: string): void {
    if (!ids.length) return;
    if (!this.data.since || ts < this.data.since) this.data.since = ts;
    const day = ts.slice(0, 10);
    const d = (this.data.days[day] ??= {});
    for (const id of ids) { add(this.data.lifetime, id, bucket, ts); add(d, id, bucket, ts); }
    this.dirty = true;
    this.schedule();
  }

  view(now: number): EngageStatsView {
    const win = (days: number): Record<string, EngageCount> => {
      const from = new Date(now - (days - 1) * DAY_MS).toISOString().slice(0, 10);
      const out: Record<string, EngageCount> = {};
      for (const [day, m] of Object.entries(this.data.days)) {
        if (day < from) continue;
        for (const [id, c] of Object.entries(m)) {
          const o = (out[id] ??= { total: 0, suspect: 0, confirmed: 0 });
          o.total += c.total; o.suspect += c.suspect; o.confirmed += c.confirmed;
          if (c.last && (!o.last || c.last > o.last)) o.last = c.last;
        }
      }
      return out;
    };
    return { since: this.data.since, seeded_from_log: this.data.seeded_from_log, windows: { "7d": win(7), "30d": win(30), "90d": win(90), lifetime: structuredClone(this.data.lifetime) } };
  }

  private schedule(): void {
    if (this.timer) return;
    this.timer = setTimeout(() => { this.timer = null; this.flush(); }, this.opts.flushMs ?? 10_000);
    this.timer.unref?.();
  }

  // Prune old days and write atomically. Called by the timer, after seeding, and on shutdown.
  flush(now = Date.now(), force = false): void {
    if (!this.dirty && !force) return;
    const cut = new Date(now - KEEP_DAYS * DAY_MS).toISOString().slice(0, 10);
    for (const day of Object.keys(this.data.days)) if (day < cut) delete this.data.days[day];
    try {
      const tmp = this.file + ".tmp";
      writeFileSync(tmp, JSON.stringify(this.data), { mode: 0o600 });
      renameSync(tmp, this.file);
      this.dirty = false;
    } catch { /* disk full: keep counting in memory, retry on the next record */ }
  }
}
