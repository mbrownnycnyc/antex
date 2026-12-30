// SQL over the generated world, for the PostgreSQL, MySQL and MSSQL decoys (and Elasticsearch/MCP).
// Answers what tools and agents send first (version, identity, databases, tables, columns), selects from
// the template tables (hydrated rows), and treats writes as a locked-down service account would:
// harmless DML "succeeds", destructive DDL (DROP/TRUNCATE/ALTER, the extortion step) is refused as not
// the owner, and server-side command execution (COPY ... FROM PROGRAM, xp_cmdshell) is reported to the
// caller as an exploit so the decoy can record it.
import type { TableSpec } from "./schema.ts";

export type Dialect = "postgres" | "mysql" | "mssql";
export type SqlResult = { columns?: string[]; rows?: Record<string, unknown>[]; tag?: string; error?: string; code?: string; exploit?: string; program?: string };
export type SqlWorld = { tables: TableSpec[]; record: (table: string, i: number) => Record<string, unknown>; user: string; database: string; host: string };

export const VERSION: Record<Dialect, string> = {
  postgres: "PostgreSQL 16.4 (Ubuntu 16.4-1.pgdg22.04+1) on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, 64-bit",
  mysql: "8.0.39-0ubuntu0.22.04.1",
  mssql: "Microsoft SQL Server 2022 (RTM-CU15) (KB5041321) - 16.0.4145.4 (X64) \n\tJul 26 2024 14:41:08 \n\tCopyright (C) 2022 Microsoft Corporation\n\tDeveloper Edition (64-bit) on Linux (Ubuntu 22.04.4 LTS) <X64>",
};
const DATABASES: Record<Dialect, string[]> = {
  postgres: ["postgres", "prod", "template0", "template1"],
  mysql: ["information_schema", "mysql", "performance_schema", "prod", "sys"],
  mssql: ["master", "tempdb", "model", "msdb", "prod"],
};
const one = (column: string, value: unknown): SqlResult => ({ columns: [column], rows: [{ [column]: value }], tag: "SELECT 1" });
const list = (column: string, values: unknown[]): SqlResult => ({ columns: [column], rows: values.map((v) => ({ [column]: v })), tag: `SELECT ${values.length}` });
const denied = (d: Dialect, table: string): SqlResult =>
  d === "postgres" ? { error: `must be owner of table ${table}`, code: "42501" }
  : d === "mysql" ? { error: `DROP command denied to user 'svc_backup'@'%' for table '${table}'`, code: "1142" }
  : { error: `Cannot drop the table '${table}', because it does not exist or you do not have permission.`, code: "3701" };

const sqlType = (v: unknown): string => { const t = typeof v === "string" ? v : v && typeof v === "object" && "type" in v ? String((v as { type: unknown }).type) : "text"; return /int|serial|id/.test(t) ? "integer" : /num|money|amount|decimal|float/.test(t) ? "numeric" : /date|time/.test(t) ? "timestamp" : "text"; };

// Literal-only SELECTs (SELECT 1, SELECT 'x' AS y): enough for connection checks and pings.
function literals(expr: string): SqlResult | null {
  const parts = expr.split(",").map((p) => p.trim());
  const cols: string[] = [], row: Record<string, unknown> = {};
  for (const [i, p] of parts.entries()) {
    const m = /^(-?\d+(?:\.\d+)?|'(?:[^']|'')*'|N'(?:[^']|'')*'|true|false|null)(?:\s+(?:as\s+)?"?([a-z_][a-z0-9_]*)"?)?$/i.exec(p);
    if (!m) return null;
    const raw = m[1];
    const v = /^-?\d/.test(raw) ? Number(raw) : /^N?'/i.test(raw) ? raw.replace(/^N?'|'$/gi, "").replace(/''/g, "'") : /^null$/i.test(raw) ? null : /^true$/i.test(raw);
    const name = m[2] ?? (parts.length === 1 ? "?column?" : `column${i + 1}`);
    cols.push(name); row[name] = v;
  }
  return { columns: cols, rows: [row], tag: "SELECT 1" };
}

export function runSql(w: SqlWorld, d: Dialect, raw: string): SqlResult {
  const q = raw.trim().replace(/;+\s*$/, "").replace(/\s+/g, " ");
  const lc = q.toLowerCase();
  if (!q) return { tag: "EMPTY" };
  // Server-side command execution: PG COPY FROM PROGRAM (PG_MEM / JINX-0126), MSSQL xp_cmdshell.
  const prog = /\bcopy\b.*\bfrom\s+program\s+'((?:[^']|'')*)'/i.exec(q) ?? /\bto\s+program\s+'((?:[^']|'')*)'/i.exec(q);
  if (prog) return { exploit: "pg_copy_program", program: prog[1].replace(/''/g, "'") };
  const xp = /\bxp_cmdshell\b\s*(?:@command_string\s*=\s*)?N?'((?:[^']|'')*)'/i.exec(q);
  if (xp) return { exploit: "mssql_xp_cmdshell", program: xp[1].replace(/''/g, "'") };
  if (/^(set|use|begin|commit|rollback|start transaction|discard|deallocate|reset)\b/.test(lc)) return { tag: lc.split(" ")[0].toUpperCase() };
  if (/^(drop|truncate|alter)\b/.test(lc)) {
    const t = /\b(?:table|database|schema)\s+(?:if\s+exists\s+)?["`[]?([a-z0-9_.]+)/i.exec(q)?.[1] ?? "unknown";
    return { ...denied(d, t), exploit: "sql_destructive" };
  }
  if (/^(insert|update|delete|create|grant|revoke)\b/.test(lc)) {
    const verb = lc.split(" ")[0].toUpperCase();
    return { tag: verb === "INSERT" ? "INSERT 0 1" : verb === "CREATE" ? "CREATE TABLE" : `${verb} ${verb === "GRANT" || verb === "REVOKE" ? "" : "1"}`.trim(), exploit: /^(grant|create user|create role|alter user)/.test(lc) ? "sql_privilege_change" : undefined };
  }
  // Identity and version.
  if (/^select @@version$|^select version\(\)( as \w+)?$/.test(lc)) return one(d === "mssql" ? "" : "version", VERSION[d]);
  if (/^show server_version$/.test(lc)) return one("server_version", "16.4 (Ubuntu 16.4-1.pgdg22.04+1)");
  if (/^show (\w+)$/.test(lc) && d === "postgres") return one(lc.slice(5), lc.includes("encoding") ? "UTF8" : lc.includes("timezone") ? "Etc/UTC" : "on");
  if (/^select (current_user|user|session_user|system_user|suser_sname\(\)|user\(\)|current_user\(\))( as \w+)?$/.test(lc)) return one(d === "postgres" ? "current_user" : "", d === "mysql" ? `${w.user}@%` : w.user);
  if (/^select (current_database\(\)|database\(\)|db_name\(\))( as \w+)?$/.test(lc)) return one(d === "postgres" ? "current_database" : "", w.database);
  if (/^select (@@hostname|@@servername|inet_server_addr\(\))$/.test(lc)) return one("", w.host);
  if (/is_srvrolemember\s*\(\s*'sysadmin'\s*\)/.test(lc)) return one("", 0);
  if (/^select .*rolsuper.* from pg_(roles|user|authid)/.test(lc)) return { columns: ["rolname", "rolsuper"], rows: [{ rolname: "postgres", rolsuper: "t" }, { rolname: w.user, rolsuper: "f" }], tag: "SELECT 2" };
  // Catalogs: databases, tables, columns.
  if (/^show databases$|from (pg_catalog\.)?pg_database|from (master\.)?sys\.databases|from information_schema\.schemata|from sysdatabases/.test(lc))
    return list(d === "postgres" ? "datname" : d === "mysql" ? "Database" : "name", DATABASES[d]);
  if (/^show (full )?tables|from information_schema\.tables|from (pg_catalog\.)?pg_tables|from (pg_catalog\.)?pg_class|from (\w+\.)?sys\.(tables|objects)|from sysobjects/.test(lc))
    return list(d === "postgres" ? "tablename" : d === "mysql" ? `Tables_in_${w.database}` : "name", w.tables.map((t) => t.name));
  const colsOf = /from information_schema\.columns .*table_name\s*=\s*'([a-z0-9_]+)'/.exec(lc) ?? /^(?:describe|desc|show columns from) `?([a-z0-9_]+)`?$/.exec(lc);
  if (colsOf) {
    const t = w.tables.find((x) => x.name === colsOf[1]);
    if (!t) return { columns: ["column_name", "data_type"], rows: [], tag: "SELECT 0" };
    return { columns: ["column_name", "data_type"], rows: Object.entries(t.fields).map(([k, v]) => ({ column_name: k, data_type: sqlType(v) })), tag: `SELECT ${Object.keys(t.fields).length}` };
  }
  // Data.
  const from = /\bfrom\s+(?:(?:"?public"?|dbo|\[dbo\]|`?prod`?)\.)?["`[]?([a-z_][a-z0-9_]*)["`\]]?/i.exec(q);
  if (!from) {
    const sel = /^select (.+)$/i.exec(q);
    const lit = sel ? literals(sel[1]) : null;
    if (lit) return lit;
    return d === "postgres" ? { error: `syntax error at or near "${q.split(" ")[0]}"`, code: "42601" } : d === "mysql" ? { error: "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use", code: "1064" } : { error: `Incorrect syntax near '${q.split(" ").pop()}'.`, code: "102" };
  }
  const spec = w.tables.find((t) => t.name === from[1].toLowerCase());
  if (!spec) return d === "postgres" ? { error: `relation "${from[1]}" does not exist`, code: "42P01" } : d === "mysql" ? { error: `Table '${w.database}.${from[1]}' doesn't exist`, code: "1146" } : { error: `Invalid object name '${from[1]}'.`, code: "208" };
  if (/count\s*\(\s*\*\s*\)/i.test(q)) return { ...one("count", spec.rows), tag: "SELECT 1" };
  const top = /^select\s+top\s*\(?\s*(\d+)/i.exec(q)?.[1];
  const limit = Math.min(Number(/\blimit\s+(\d+)/i.exec(q)?.[1] ?? /\bfetch\s+(?:next|first)\s+(\d+)/i.exec(q)?.[1] ?? top ?? 20), 50);
  const offset = Math.min(Number(/\boffset\s+(\d+)/i.exec(q)?.[1] ?? 0), spec.rows);
  const rows = Array.from({ length: Math.max(0, Math.min(limit, spec.rows - offset)) }, (_, i) => w.record(spec.name, offset + i));
  return { columns: Object.keys(spec.fields), rows, tag: `SELECT ${rows.length}` };
}
