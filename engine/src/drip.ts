// Chunked drip-feed export (TECHNIQUES T7). TTFB is immediate (200 + opening bracket), then
// well-formed records arrive in irregular bursts with every gap under the client's learned
// idle timeout. The stream ends valid, with a signed resume cursor that invites another pull.
import { encodeCursor } from "./pagination.ts";
import type { Hydrator, Rec } from "./hydrate.ts";

export type DripFormat = "json" | "ndjson" | "csv" | "sql";
export const DRIP_FORMATS: readonly DripFormat[] = ["json", "ndjson", "csv", "sql"];
export const CONTENT_TYPE: Record<DripFormat, string> = {
  json: "application/json",
  ndjson: "application/x-ndjson",
  csv: "text/csv; charset=utf-8",
  sql: "application/sql",
};

export type Sink = { write(s: string): void; end(s?: string): void; closedAt(): number | undefined };
export type DripOpts = {
  format: DripFormat;
  start: number;
  maxRecords: number;
  maxTotalMs: number;
  delays: Iterator<number>;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  cursorKey: string;
};
export type DripResult = { sent: number; durationMs: number; aborted: boolean; idleAtAbortMs: number; next: number };

function flat(v: unknown): string {
  return v !== null && typeof v === "object" ? JSON.stringify(v) : String(v);
}

function csvCell(v: unknown): string {
  const s = flat(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function sqlVal(v: unknown): string {
  if (v === null || v === undefined) return "NULL";
  if (typeof v === "number") return String(v);
  return `'${flat(v).replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
}

function opener(f: DripFormat, table: string, first: Rec, now: number): string {
  const cols = Object.keys(first);
  switch (f) {
    case "json": return `{"table":${JSON.stringify(table)},"exported_at":"${new Date(now).toISOString()}","records":[`;
    case "ndjson": return "";
    case "csv": return cols.join(",") + "\n";
    case "sql":
      return `-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)\n-- Host: localhost    Database: prod\n` +
        `DROP TABLE IF EXISTS \`${table}\`;\nCREATE TABLE \`${table}\` (\n` +
        cols.map((c) => `  \`${c}\` ${typeof first[c] === "number" ? "bigint" : "longtext"}`).join(",\n") +
        `,\n  PRIMARY KEY (\`${cols[0]}\`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\nLOCK TABLES \`${table}\` WRITE;\n`;
  }
}

function line(f: DripFormat, table: string, r: Rec, firstRecord: boolean): string {
  switch (f) {
    case "json": return (firstRecord ? "" : ",") + JSON.stringify(r);
    case "ndjson": return JSON.stringify(r) + "\n";
    case "csv": return Object.values(r).map(csvCell).join(",") + "\n";
    case "sql": return `INSERT INTO \`${table}\` VALUES (${Object.values(r).map(sqlVal).join(",")});\n`;
  }
}

function closer(f: DripFormat, resume: string): string {
  switch (f) {
    case "json": return `],"complete":false,"resume":"${resume}"}`;
    case "ndjson": return JSON.stringify({ _export: "partial", resume }) + "\n";
    case "csv": return "";
    case "sql": return `UNLOCK TABLES;\n-- Dump paused (lock wait timeout exceeded). Resume token: ${resume}\n`;
  }
}

export async function drip(sink: Sink, h: Hydrator, table: string, o: DripOpts): Promise<DripResult> {
  const t0 = o.now();
  sink.write(opener(o.format, table, h.record(table, o.start), t0));
  let last = o.now();
  let sent = 0;
  while (sent < o.maxRecords && o.now() - t0 < o.maxTotalMs) {
    const d = o.delays.next().value as number;
    await o.sleep(d);
    const closed = sink.closedAt();
    if (closed !== undefined) {
      return { sent, durationMs: closed - t0, aborted: true, idleAtAbortMs: Math.max(0, closed - last), next: o.start + sent };
    }
    sink.write(line(o.format, table, h.record(table, o.start + sent), sent === 0));
    sent++;
    last = o.now();
  }
  const next = o.start + sent;
  sink.end(closer(o.format, encodeCursor(o.cursorKey, { t: table, o: next, p: 1 })));
  return { sent, durationMs: o.now() - t0, aborted: false, idleAtAbortMs: 0, next };
}
