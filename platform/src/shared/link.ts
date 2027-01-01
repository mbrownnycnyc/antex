// Link between data-plane components (edge, engine, decoys) and the control plane: either in-process
// (role "all") or HTTP with a machine token. Events are batched; sync is a pull every 2 s.
import type { AntexEvent } from "./events.ts";
import type { Hub, SyncState } from "../control/hub.ts";

export type Cursor = { promotions: number; honeytokens: number; stream?: boolean }; // stream: also the kept state of the stream apps
export interface Link {
  send(e: AntexEvent): void;
  sync(c: Cursor): Promise<SyncState>;
  flush(): Promise<void>;
}

// fetch() reports every network problem as "fetch failed"; the reason (ECONNREFUSED, an untrusted
// certificate, a name that does not match) is in the cause.
export function errorText(e: unknown): string {
  const c = (e as { cause?: { code?: string; message?: string } }).cause;
  return (e as Error).message + (c ? `: ${c.code ?? ""} ${c.message ?? ""}`.trimEnd() : "");
}

export class LocalLink implements Link {
  private readonly hub: Hub;
  constructor(hub: Hub) { this.hub = hub; }
  send(e: AntexEvent): void { this.hub.ingest([e]); }
  async sync(c: Cursor): Promise<SyncState> { return this.hub.sync(c); }
  async flush(): Promise<void> {}
}

export class HttpLink implements Link {
  private q: AntexEvent[] = [];
  private timer: NodeJS.Timeout | null = null;
  private readonly url: string;
  private readonly token: string;
  private readonly log: (s: string) => void;
  constructor(url: string, token: string, log: (s: string) => void = () => {}) { this.url = url.replace(/\/+$/, ""); this.token = token; this.log = log; }
  send(e: AntexEvent): void {
    this.q.push(e);
    if (this.q.length > 50_000) this.q.splice(0, this.q.length - 50_000); // bounded if control is down
    this.timer ??= setTimeout(() => { this.timer = null; void this.flush(); }, 500);
  }
  // One POST in flight at a time: overlapping flushes would reorder events and hammer a slow control plane.
  private inflight: Promise<void> | null = null;
  private failing = false;
  flush(): Promise<void> {
    this.inflight ??= this.flushOnce().finally(() => { this.inflight = null; });
    return this.inflight;
  }
  private async flushOnce(): Promise<void> {
    if (!this.q.length) return;
    const batch = this.q.splice(0, 5000);
    let ok = false;
    try {
      const r = await fetch(`${this.url}/api/ingest`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${this.token}` }, body: JSON.stringify({ events: batch }), signal: AbortSignal.timeout(10_000) });
      if (!r.ok) throw new Error(`ingest ${r.status}`);
      ok = true;
      if (this.failing) { this.failing = false; this.log("ingest recovered"); }
    } catch (e) {
      this.q.unshift(...batch);
      if (this.q.length > 50_000) this.q.splice(0, this.q.length - 50_000); // oldest dropped, still bounded
      if (!this.failing) this.log(`ingest failed: ${errorText(e)} (retrying every 2 s, ${this.q.length} queued)`);
      this.failing = true; // one log line per outage, not one every 2 s
    }
    if (this.q.length) this.timer ??= setTimeout(() => { this.timer = null; void this.flush(); }, ok ? 50 : 2_000);
  }
  async sync(c: Cursor): Promise<SyncState> {
    const r = await fetch(`${this.url}/api/edge/sync?p=${c.promotions}&h=${c.honeytokens}${c.stream ? "&s=1" : ""}`, { headers: { authorization: `Bearer ${this.token}` }, signal: AbortSignal.timeout(10_000) });
    if (!r.ok) throw new Error(`sync ${r.status}`);
    return (await r.json()) as SyncState;
  }
}
