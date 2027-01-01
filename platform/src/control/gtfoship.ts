// Sends ANTEX's event record to GTFO (POST /api/ingest/antex), which keeps it in the log store its
// detection rules run on. The cache is events.jsonl itself plus a saved read position, so an outage of GTFO
// or a restart of ANTEX loses nothing until the log has rotated twice; then the gap is reported.
import { createHash } from "node:crypto";
import { closeSync, existsSync, fstatSync, openSync, readFileSync, readSync, renameSync, writeFileSync } from "node:fs";
import type { AntexEvent } from "../shared/events.ts";
import { redactTokens } from "../edge/classifier.ts";
import { masked } from "./logship.ts";

type Cursor = { head: string; offset: number; /** End of a batch on its way: a repeat must carry the same bytes. */ end?: number; lost: number };
export type GtfoShipOpts = { url: string; token: string; eventsPath: string; fetch?: typeof fetch; log?: (s: string) => void; intervalMs?: number; chunk?: number };

/** Rotation at a start of ANTEX copies the tail into the new file; its length is noted here so it is not sent twice. */
export const tailNote = (eventsPath: string): string => `${eventsPath}.tail`;

// What leaves: planted secrets masked, long random strings in a path (reset links, session ids) removed.
function outgoing(line: string): AntexEvent | null {
  try {
    const e = masked(JSON.parse(line) as AntexEvent);
    return typeof e.path === "string" ? { ...e, path: redactTokens(e.path) } : e;
  } catch { return null; }
}

/** A file is known by its first line: inodes are reused. */
function headOf(path: string): string | null {
  if (!existsSync(path)) return null;
  const fd = openSync(path, "r");
  try {
    const b = Buffer.alloc(4096), n = readSync(fd, b, 0, b.length, 0), nl = b.subarray(0, n).indexOf(10);
    return nl < 0 && n < b.length ? null : createHash("sha256").update(b.subarray(0, nl < 0 ? n : nl)).digest("hex").slice(0, 16);
  } finally { closeSync(fd); }
}

export class GtfoShipper {
  private readonly o: GtfoShipOpts;
  private readonly statePath: string;
  private cur: Cursor | null = null;
  private timer: NodeJS.Timeout | null = null;
  private running: Promise<void> | null = null;
  private failures = 0;
  constructor(o: GtfoShipOpts) {
    this.o = { ...o, url: o.url.replace(/\/+$/, "") };
    this.statePath = `${o.eventsPath}.gtfo`;
    try { this.cur = JSON.parse(readFileSync(this.statePath, "utf8")) as Cursor; } catch { /* first run: from the start of the log */ }
  }

  start(): this { this.arm(this.o.intervalMs ?? 2_000); return this; }
  stop(): void { if (this.timer) clearTimeout(this.timer); this.timer = null; }
  private arm(ms: number): void {
    this.timer = setTimeout(() => void this.flush().finally(() => { if (this.timer) this.arm(Math.min(60_000, (this.o.intervalMs ?? 2_000) * 2 ** Math.min(this.failures, 5))); }), ms);
    this.timer.unref();
  }

  /** Sends everything that is in the log now. */
  flush(): Promise<void> {
    return this.running ??= this.drain().catch((e: Error) => this.fail(e.message)).finally(() => { this.running = null; });
  }

  private save(c: Cursor): void {
    this.cur = c;
    writeFileSync(this.statePath + ".tmp", JSON.stringify(c), { mode: 0o600 });
    renameSync(this.statePath + ".tmp", this.statePath);
  }
  private fail(why: string): void {
    if (!this.failures++) (this.o.log ?? (() => {}))(`GTFO telemetry failed: ${why} (events.jsonl keeps the events; retrying)`);
  }

  /** Which file the position is in now; moves to the next file at the end of a rotated one. */
  private locate(): { path: string; c: Cursor } | null {
    const now = this.o.eventsPath, old = `${now}.1`, head = headOf(now), oldHead = headOf(old);
    let c = this.cur;
    if (!c) return head ? { path: now, c: { head, offset: 0, lost: 0 } } : null;
    if (c.head === head) return { path: now, c };
    if (c.head === oldHead) {
      const fd = openSync(old, "r");
      const size = fstatSync(fd).size;
      closeSync(fd);
      if (c.offset < size) return { path: old, c };
      if (!head) return null;
      let skip = 0;
      try { const t = JSON.parse(readFileSync(tailNote(now), "utf8")) as { head: string; bytes: number }; if (t.head === head) skip = t.bytes; } catch { /* a plain rotation */ }
      c = { head, offset: skip, lost: c.lost };
      return { path: now, c };
    }
    // The file it was reading is gone: rotated twice while GTFO was away. How much is unknown, at least one byte.
    const next = oldHead ?? head;
    return next ? { path: oldHead ? old : now, c: { head: next, offset: 0, lost: c.lost + 1 } } : null;
  }

  private async drain(): Promise<void> {
    for (;;) {
      const at = this.locate();
      if (!at) return;
      const max = this.o.chunk ?? 1024 * 1024, fd = openSync(at.path, "r");
      let buf: Buffer;
      try {
        const size = fstatSync(fd).size;
        buf = Buffer.alloc(Math.max(0, Math.min(at.c.end !== undefined ? at.c.end - at.c.offset : max, size - at.c.offset)));
        readSync(fd, buf, 0, buf.length, at.c.offset);
      } finally { closeSync(fd); }
      // Whole lines only, at most 1000 a batch.
      let used = 0, lost = at.c.lost;
      const events: AntexEvent[] = [];
      while (events.length < 1_000) {
        const nl = buf.indexOf(10, used);
        if (nl < 0) break;
        const line = buf.toString("utf8", used, nl);
        if (line.trim()) { const e = outgoing(line); if (e) events.push(e); else lost += line.length; }
        used = nl + 1;
      }
      if (!used && buf.length === max) { used = max; lost += max; } // one line longer than a batch
      if (!used) { if (at.path !== this.o.eventsPath && buf.length) { this.save({ ...at.c, offset: at.c.offset + buf.length, lost: lost + buf.length }); continue; } return; }
      const end = at.c.offset + used;
      if (at.c.end !== end || this.cur?.head !== at.c.head) this.save({ ...at.c, end });
      if (events.length || lost) {
        const r = await (this.o.fetch ?? fetch)(`${this.o.url}/api/ingest/antex`, {
          method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${this.o.token}` },
          body: JSON.stringify({ batch: `${at.c.head}:${at.c.offset}-${end}`, events, lost_bytes: lost }), signal: AbortSignal.timeout(20_000),
        });
        if (r.status === 400 || r.status === 413) { // would be refused forever
          (this.o.log ?? (() => {}))(`GTFO telemetry: a batch of ${events.length} events was refused (${r.status}); they stay in events.jsonl only`);
          this.save({ head: at.c.head, offset: end, lost: lost + used });
          continue;
        }
        if (!r.ok) { this.fail(`HTTP ${r.status}`); return; }
        if (this.failures) { this.failures = 0; (this.o.log ?? (() => {}))("GTFO telemetry recovered"); }
      }
      this.save({ head: at.c.head, offset: end, lost: 0 });
    }
  }
}
