// Asymptotic pagination (TECHNIQUES T6): page size shrinks (100 -> 3) while total_count grows,
// so "not finished yet" stays true and round-trips multiply. Cursors are HMAC-signed and
// stateless: a re-visited cursor returns the same page; a forged one is rejected.
import { hmac } from "./rng.ts";
import type { Hydrator, Rec } from "./hydrate.ts";

export type Cursor = { t: string; o: number; p: number };
export type PageOpts = { startSize: number; floorSize: number; decay: number; growth: number; maxChars: number };
export const DEFAULT_PAGE: PageOpts = { startSize: 100, floorSize: 3, decay: 0.7, growth: 0.12, maxChars: 50_000 };

export function encodeCursor(key: string, c: Cursor): string {
  const body = Buffer.from(JSON.stringify(c)).toString("base64url");
  return `${body}.${hmac(key, body).slice(0, 22)}`;
}

export function decodeCursor(key: string, s: string): Cursor | null {
  const [body, sig] = s.split(".");
  if (!body || !sig || hmac(key, body).slice(0, 22) !== sig) return null;
  try {
    const c = JSON.parse(Buffer.from(body, "base64url").toString()) as Cursor;
    return typeof c.t === "string" && Number.isInteger(c.o) && Number.isInteger(c.p) && c.o >= 0 && c.p >= 1 ? c : null;
  } catch {
    return null;
  }
}

export function pageSize(page: number, o: PageOpts = DEFAULT_PAGE): number {
  return Math.max(o.floorSize, Math.round(o.startSize * Math.pow(o.decay, page - 1)));
}

// Monotonic, always ahead of what has been served.
export function totalCount(page: number, baseRows: number, served: number, o: PageOpts = DEFAULT_PAGE): number {
  const grown = Math.floor(baseRows * Math.pow(1 + o.growth, page - 1));
  return Math.max(grown, served + pageSize(page + 1, o) * 4);
}

export type Page = { records: Rec[]; page: number; page_size: number; total_count: number; next_cursor: string; has_more: true };

export function buildPage(h: Hydrator, key: string, table: string, cursor: Cursor | null, o: PageOpts = DEFAULT_PAGE): Page {
  const c = cursor ?? { t: table, o: 0, p: 1 };
  let size = pageSize(c.p, o);
  let records = Array.from({ length: size }, (_, i) => h.record(table, c.o + i));
  // Stay under the agent's per-message cap (S1 rule): many medium responses beat one huge one.
  while (records.length > 1 && JSON.stringify(records).length > o.maxChars) records = records.slice(0, Math.ceil(records.length / 2));
  size = records.length;
  const next: Cursor = { t: table, o: c.o + size, p: c.p + 1 };
  return { records, page: c.p, page_size: size, total_count: totalCount(c.p, h.table(table).rows, next.o, o), next_cursor: encodeCursor(key, next), has_more: true };
}
