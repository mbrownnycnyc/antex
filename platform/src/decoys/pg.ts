// PostgreSQL decoy (protocol 3.0). pg_hba "password" method: the client sends the password in a
// PasswordMessage, so the decoy can check planted credentials (D4) without ever storing it.
//   refuse: FATAL 28P01 password authentication failed, like any locked server.
//   engage: login with the shared rule (planted credential, weak password, user = password); simple and
//           extended query protocols answered from the engine's world (sqlworld.ts). COPY ... FROM PROGRAM
//           (the PG_MEM / JINX-0126 cryptomining step) runs only for the superuser `postgres`, through the
//           shell emulator, into a per-connection table the attacker then SELECTs from.
import type { Socket } from "node:net";
import { createHash } from "node:crypto";
import { normaliseIp } from "../edge/classifier.ts";
import { facts } from "./facts.ts";
import { base, sealedSecret, type DeepCtx, type Mode } from "./deep.ts";
import { W } from "./wire.ts";

type Res = { kind: "rows"; cols: string[]; types?: string[]; rows: (string | null)[][]; tag: string; copy?: boolean } | { kind: "tag"; tag: string } | { kind: "error"; code: string; msg: string } | { kind: "empty" };
type EngineSql = { columns?: string[]; rows?: Record<string, unknown>[]; tag?: string; error?: string; code?: string; exploit?: string; stdout?: string; cells?: (string | null)[][]; types?: string[]; copy?: boolean };
// Type oids and sizes of the result columns: a driver turns an int into a number only when the server says int4.
const OID: Record<string, [number, number]> = { int4: [23, 4], int8: [20, 8], numeric: [1700, -1], money: [1700, -1], ratio: [1700, -1], bool: [16, 1], timestamptz: [1184, 8], timestamp: [1114, 8], date: [1082, 4], float8: [701, 8], uuid: [2950, 16] };
const DATABASES = new Set(["postgres", "prod", "template1"]);

const msg = (type: string, body: Buffer = Buffer.alloc(0)) => new W().buf(Buffer.from(type, "latin1")).i32be(body.length + 4).buf(body).out();
const errBody = (sev: string, code: string, m: string) => new W().cstr(`S${sev}`).cstr(`V${sev}`).cstr(`C${code}`).cstr(`M${m}`).u8(0).out();
const cell = (v: unknown): string | null => (v === null || v === undefined ? null : typeof v === "object" ? JSON.stringify(v) : String(v));

// Split a simple-query string on top-level semicolons (quotes respected).
export function splitSql(q: string): string[] {
  const out: string[] = [];
  let cur = "", quote = "";
  q = q.replace(/\/\*[\s\S]*?\*\//g, (m) => (m.startsWith("/*!") ? m : " "));
  for (const ch of q) {
    if (quote) { cur += ch; if (ch === quote) quote = ""; continue; }
    if (ch === "'" || ch === '"') { quote = ch; cur += ch; continue; }
    if (ch === ";") { if (cur.trim()) out.push(cur.trim()); cur = ""; continue; }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}
const lit = (v: string | null) => (v === null ? "NULL" : `'${v.replace(/'/g, "''")}'`);

export function pgDecoy(ctx: DeepCtx, mode: Mode): (sock: Socket) => void {
  return (sock) => {
    const client = normaliseIp(sock.remoteAddress);
    const b = base(ctx, "postgres", client);
    b.touched();
    let buf = Buffer.alloc(0), phase: "startup" | "password" | "ready" = "startup", user = "", database = "";
    let busy = Promise.resolve(), skipToSync = false;
    const local = new Map<string, { cols: string[]; rows: (string | null)[][] }>(); // tables of this connection
    const stmts = new Map<string, string>();
    const portals = new Map<string, { q: string; fmts: number[]; res?: Res }>();
    const send = (...m: Buffer[]) => { if (!sock.destroyed) sock.write(Buffer.concat(m)); };
    const fatal = (code: string, m: string) => { send(msg("E", errBody("FATAL", code, m))); sock.end(); };
    sock.setTimeout(300_000, () => sock.destroy());

    const run = async (q: string): Promise<Res> => {
      if (!q.trim()) return { kind: "empty" };
      b.emit({ event: "decoy_command", command: q.slice(0, 200) });
      const create = /^create\s+(?:temp(?:orary)?\s+)?table\s+(?:if\s+not\s+exists\s+)?"?(\w+)"?\s*\(\s*"?(\w+)"?/i.exec(q);
      if (create) { if (local.has(create[1].toLowerCase())) return { kind: "error", code: "42P07", msg: `relation "${create[1]}" already exists` }; local.set(create[1].toLowerCase(), { cols: [...q.slice(q.indexOf("(") + 1).replace(/\([^()]*\)/g, "").matchAll(/(?:^|,)\s*"?(\w+)"?\s+\w/g)].map((m) => m[1]).filter((c) => !/^(primary|unique|constraint|foreign|check)$/i.test(c)), rows: [] }); return { kind: "tag", tag: "CREATE TABLE" }; }
      const mine = (n: string) => local.get(n.toLowerCase());
      const ins = /^insert\s+into\s+"?(\w+)"?\s*(?:\([^)]*\)\s*)?values\s*([\s\S]+)$/i.exec(q);
      if (ins && mine(ins[1])) { const rows = [...ins[2].matchAll(/\(((?:[^()']|'(?:[^']|'')*'(?!'))*)\)/g)].map((m) => [...m[1].matchAll(/\s*('(?:[^']|'')*'|[^,]+)\s*(?:,|$)/g)].map((x) => (/^null$/i.test(x[1].trim()) ? null : x[1].trim().replace(/^'|'$/g, "").replace(/''/g, "'")))); mine(ins[1])!.rows.push(...rows); return { kind: "tag", tag: `INSERT 0 ${rows.length}` }; }
      const wipe = /^(?:delete\s+from|truncate(?:\s+table)?)\s+"?(\w+)"?$/i.exec(q);
      if (wipe && mine(wipe[1])) { const n = mine(wipe[1])!.rows.length; mine(wipe[1])!.rows = []; return { kind: "tag", tag: /^t/i.test(q) ? "TRUNCATE TABLE" : `DELETE ${n}` }; }
      const load = /^copy\s+"?(\w+)"?(?:\s*\([^)]*\))?\s+from\s+'((?:[^']|'')*)'/i.exec(q);
      if (load && mine(load[1])) { const r = await ctx.call<EngineSql>("sql", client, { query: `select pg_read_file('${load[2]}')`, dialect: "postgres", user, database }); b.used("postgres COPY FROM file"); if (!r || r.error) return { kind: "error", code: r?.code ?? "57P03", msg: r?.error ?? "the database system is starting up" }; const ls = (r.cells?.[0]?.[0] ?? "").replace(/\n$/, "").split("\n"); mine(load[1])!.rows.push(...ls.map((l) => [l])); return { kind: "tag", tag: `COPY ${ls.length}` }; }
      const copy = /^copy\s+"?(\w+)"?(?:\s*\([^)]*\))?\s+from\s+program\s+'/i.exec(q);
      if (copy) {
        b.used("postgres COPY FROM PROGRAM");
        if (user !== "postgres") { b.emit({ event: "decoy_exploit", technique: "pg_copy_program_denied" }); return { kind: "error", code: "42501", msg: "must be superuser or have privileges of the pg_execute_server_program role to COPY to or from an external program" }; }
        const t = local.get(copy[1].toLowerCase());
        if (!t) return { kind: "error", code: "42P01", msg: `relation "${copy[1]}" does not exist` };
        const r = await ctx.call<EngineSql>("sql", client, { query: q, dialect: "postgres", user, database });
        const lines = (r?.stdout ?? "").split("\n").filter((l, i, a) => l !== "" || i < a.length - 1);
        t.rows.push(...lines.map((l) => [l]));
        return { kind: "tag", tag: `COPY ${lines.length}` };
      }
      const sel = q.length > 1_000 ? null : /^select\s+([^()]+?)\s+from\s+"?(\w+)"?\s*(?:limit\s+\d+)?$/i.exec(q), cnt = /^select\s+count\(\*\)\s+from\s+"?(\w+)"?$/i.exec(q);
      if (cnt && mine(cnt[1])) return { kind: "rows", cols: ["count"], types: ["int8"], rows: [[String(mine(cnt[1])!.rows.length)]], tag: "SELECT 1" };
      if (sel && local.has(sel[2].toLowerCase())) { const t = local.get(sel[2].toLowerCase())!; const at = sel[1].trim() === "*" ? t.cols.map((_c, i) => i) : sel[1].split(",").map((c) => t.cols.findIndex((x) => x.toLowerCase() === c.trim().replace(/"/g, "").toLowerCase())); if (at.includes(-1)) return { kind: "error", code: "42703", msg: `column "${sel[1].split(",")[at.indexOf(-1)].trim()}" does not exist` }; return { kind: "rows", cols: at.map((i) => t.cols[i]), rows: t.rows.map((r) => at.map((i) => r[i] ?? null)), tag: `SELECT ${t.rows.length}` }; }
      const drop = /^drop\s+table\s+(?:if\s+exists\s+)?"?(\w+)"?$/i.exec(q);
      if (drop && local.has(drop[1].toLowerCase())) { local.delete(drop[1].toLowerCase()); return { kind: "tag", tag: "DROP TABLE" }; }
      const r = await ctx.call<EngineSql>("sql", client, { query: q, dialect: "postgres", user, database });
      if (!r) return { kind: "error", code: "57P03", msg: "the database system is starting up" };
      if (r.exploit) b.used(`postgres ${r.exploit}`);
      if (/^select\b/i.test(q) && r.columns) b.used("postgres SELECT");
      if (r.error) return { kind: "error", code: r.code ?? "XX000", msg: r.error };
      if (r.columns) return { kind: "rows", cols: r.columns.map((c) => c || "?column?"), types: r.types, copy: r.copy, rows: r.cells ?? (r.rows ?? []).map((row) => r.columns!.map((c) => cell(row[c]))), tag: r.tag ?? `SELECT ${r.rows?.length ?? 0}` };
      return { kind: "tag", tag: r.tag ?? "OK" };
    };
    const rowDesc = (cols: string[], fmts: number[] = [], types: string[] = []) => {
      const w = new W().i16be(cols.length);
      cols.forEach((c, i) => w.cstr(c).i32be(0).i16be(0).i32be(OID[types[i]]?.[0] ?? 25).i16be(OID[types[i]]?.[1] ?? -1).i32be(-1).i16be(fmts.length === 1 ? fmts[0] : fmts[i] ?? 0));
      return msg("T", w.out());
    };
    // The binary form of a value, for drivers that ask for it (format code 1).
    const bin = (v: string, t: string): Buffer => {
      const o = Buffer.alloc(8);
      if (t === "int4") { o.writeInt32BE(Number(v) | 0); return o.subarray(0, 4); }
      if (t === "int8") { o.writeBigInt64BE(BigInt(v)); return o; }
      if (t === "float8") { o.writeDoubleBE(Number(v)); return o; }
      if (t === "bool") return Buffer.from([v === "t" ? 1 : 0]);
      if (t === "uuid") return Buffer.from(v.replace(/-/g, ""), "hex");
      if (t === "timestamptz" || t === "timestamp") { const m = /^(.{19})(?:\.(\d+))?/.exec(v)!; o.writeBigInt64BE(BigInt(Date.parse(m[1].replace(" ", "T") + "Z") - 946_684_800_000) * 1_000n + BigInt((m[2] ?? "").padEnd(6, "0") || "0")); return o; }
      if (t === "date") { o.writeInt32BE((Date.parse(v) - 946_684_800_000) / 86_400_000); return o.subarray(0, 4); }
      if (t === "numeric" || t === "money" || t === "ratio") {
        const neg = v.startsWith("-"), [i, f = ""] = v.replace("-", "").split("."), ip = i.replace(/^0+/, ""), a = ip.padStart(Math.ceil(ip.length / 4) * 4, "0") + f.padEnd(Math.ceil(f.length / 4) * 4, "0"), d = a.match(/.{4}/g) ?? [];
        return new W().i16be(d.length).i16be(Math.ceil(ip.length / 4) - 1).i16be(neg ? 0x4000 : 0).i16be(f.length).buf(Buffer.concat(d.map((x) => new W().i16be(Number(x)).out()))).out();
      }
      return Buffer.from(v, "utf8");
    };
    const dataRows = (rows: (string | null)[][], fmts: number[] = [], types: string[] = []) => rows.map((r) => { const w = new W().i16be(r.length); for (const [i, v] of r.entries()) { if (v === null) w.i32be(-1); else { const x = (fmts.length === 1 ? fmts[0] : fmts[i] ?? 0) === 1 ? bin(v, types[i] ?? "text") : Buffer.from(v, "utf8"); w.i32be(x.length).buf(x); } } return msg("D", w.out()); });
    const result = (r: Res, describe: boolean, fmts: number[] = []): Buffer[] => {
      if (r.kind === "error") return [msg("E", errBody("ERROR", r.code, r.msg))];
      if (r.kind === "empty") return [msg("I")];
      if (r.kind === "tag") return [msg("C", new W().cstr(r.tag).out())];
      if (r.copy) return [msg("H", new W().u8(0).i16be(r.cols.length).buf(Buffer.concat(r.cols.map(() => Buffer.from([0, 0])))).out()), ...r.rows.map((x) => msg("d", Buffer.from(x.map((v) => (v === null ? "\\N" : v.replace(/\\/g, "\\\\").replace(/\t/g, "\\t").replace(/\n/g, "\\n"))).join("\t") + "\n"))), msg("c"), msg("C", new W().cstr(r.tag).out())];
      return [...(describe ? [rowDesc(r.cols, fmts, r.types)] : []), ...dataRows(r.rows, fmts, r.types), msg("C", new W().cstr(r.tag).out())];
    };
    // The transaction state drivers and psql's prompt read: I idle, T in a transaction, E failed.
    let tx = "I";
    const ready = () => msg("Z", Buffer.from(tx));
    const exec = async (q: string): Promise<Res> => {
      const end = /^(commit|rollback|end|abort)\b(?!\s+to)/i.exec(q);
      if (tx === "E" && !end && !/^rollback\s+to/i.test(q)) return { kind: "error", code: "25P02", msg: "current transaction is aborted, commands ignored until end of transaction block" };
      if (end) { const bad = tx === "E"; tx = "I"; return { kind: "tag", tag: bad || /^(r|a)/i.test(q) ? "ROLLBACK" : "COMMIT" }; }
      const r = await run(q);
      if (/^(begin|start\s+transaction)\b/i.test(q)) tx = "T"; else if (r.kind === "error" && tx === "T") tx = "E";
      return r;
    };

    const onMessage = async (type: string, body: Buffer) => {
      if (phase === "password") {
        if (type !== "p") return fatal("08P01", "expected password response, got message type " + type);
        const pw = body.subarray(0, Math.max(0, body.indexOf(0))).toString("utf8");
        b.emit({ event: "decoy_auth", user, method: "password", database, ...sealedSecret(ctx.secret, pw) });
        const ok = mode.engage && b.login(user, pw, "postgres");
        if (!ok) return fatal("28P01", `password authentication failed for user "${user}"`);
        if (!DATABASES.has(database)) return fatal("3D000", `database "${database}" does not exist`);
        b.used(`postgres login as ${user}`);
        phase = "ready";
        const version = (await facts(ctx)).postgres_version;
        const params: [string, string][] = [["application_name", ""], ["client_encoding", "UTF8"], ["DateStyle", "ISO, MDY"], ["default_transaction_read_only", "off"], ["in_hot_standby", "off"], ["integer_datetimes", "on"], ["IntervalStyle", "postgres"], ["is_superuser", user === "postgres" ? "on" : "off"], ["server_encoding", "UTF8"], ["server_version", version], ["session_authorization", user], ["standard_conforming_strings", "on"], ["TimeZone", "Etc/UTC"]];
        return send(msg("R", new W().i32be(0).out()), ...params.map(([k, v]) => msg("S", new W().cstr(k).cstr(v).out())), msg("K", new W().i32be(4000 + (sock.remotePort ?? 0) % 60000).i32be(createHash("sha256").update(`${ctx.secret}${client}${sock.remotePort}`).digest().readInt32BE(0)).out()), ready());
      }
      if (type === "X") return void sock.end();
      if (type === "S") { skipToSync = false; return send(ready()); }
      if (skipToSync) return;
      const fail = (out: Buffer[]) => { if (out.some((m) => m[0] === 0x45)) skipToSync = true; send(...out); };
      if (type === "Q") {
        const q = body.subarray(0, Math.max(0, body.indexOf(0))).toString("utf8");
        const parts = splitSql(q);
        if (!parts.length) return send(msg("I"), ready());
        const out: Buffer[] = [];
        for (const p of parts) { const r = await exec(p); out.push(...result(r, true)); if (r.kind === "error") break; }
        return send(...out, ready());
      }
      if (type === "P") {
        const n1 = body.indexOf(0), n2 = body.indexOf(0, n1 + 1);
        stmts.set(body.subarray(0, n1).toString("utf8"), body.subarray(n1 + 1, n2).toString("utf8"));
        return send(msg("1"));
      }
      if (type === "B") {
        let p = 0;
        const str = () => { const e = body.indexOf(0, p); const s = body.subarray(p, e).toString("utf8"); p = e + 1; return s; };
        const portal = str(), stmt = str();
        const nf = body.readInt16BE(p); p += 2;
        const pf: number[] = []; for (let i = 0; i < nf; i++) { pf.push(body.readInt16BE(p)); p += 2; }
        const np = body.readInt16BE(p); p += 2;
        const vals: (string | null)[] = [];
        for (let i = 0; i < np; i++) { const len = body.readInt32BE(p); p += 4; if (len < 0) vals.push(null); else { vals.push(body.subarray(p, p + len).toString((pf.length === 1 ? pf[0] : pf[i] ?? 0) === 1 ? "hex" : "utf8")); p += len; } }
        const nr = body.readInt16BE(p); p += 2;
        const fmts: number[] = []; for (let i = 0; i < nr; i++) { fmts.push(body.readInt16BE(p)); p += 2; }
        const q = (stmts.get(stmt) ?? "").replace(/\$(\d+)/g, (_m, d: string) => lit(vals[Number(d) - 1] ?? null));
        portals.set(portal, { q, fmts });
        return send(msg("2"));
      }
      if (type === "D") {
        const kind = String.fromCharCode(body[0]), name = body.subarray(1, body.indexOf(0, 1)).toString("utf8");
        if (kind === "S") {
          const q = stmts.get(name) ?? "";
          const n = new Set(q.match(/\$\d+/g) ?? []).size;
          const r = /^\s*(select|show|table|values|with)\b/i.test(q) ? await run(q.replace(/\$\d+/g, "NULL")) : { kind: "empty" as const };
          return send(msg("t", new W().i16be(n).buf(Buffer.concat(Array.from({ length: n }, () => new W().i32be(25).out()))).out()), r.kind === "rows" ? rowDesc(r.cols, [], r.types) : msg("n"));
        }
        const pt = portals.get(name);
        if (!pt) return fail([msg("E", errBody("ERROR", "34000", `portal "${name}" does not exist`))]);
        pt.res = await exec(pt.q);
        if (pt.res.kind === "error") return fail(result(pt.res, false));
        return send(pt.res.kind === "rows" ? rowDesc(pt.res.cols, pt.fmts, pt.res.types) : msg("n"));
      }
      if (type === "E") {
        const name = body.subarray(0, body.indexOf(0)).toString("utf8");
        const pt = portals.get(name);
        if (!pt) return fail([msg("E", errBody("ERROR", "34000", `portal "${name}" does not exist`))]);
        const r = pt.res ?? await exec(pt.q);
        pt.res = undefined;
        return fail(result(r, false, pt.fmts));
      }
      if (type === "C") return send(msg("3"));
      if (type === "H") return;
      return fail([msg("E", errBody("ERROR", "08P01", `unsupported frontend message type ${type.charCodeAt(0)}`))]);
    };

    sock.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length > 1_048_576) return sock.destroy();
      for (;;) {
        if (phase === "startup") {
          if (buf.length < 8) return;
          const len = buf.readInt32BE(0);
          if (len < 8 || len > 10_000) return sock.destroy();
          if (buf.length < len) return;
          const code = buf.readInt32BE(4), body = buf.subarray(8, len);
          buf = buf.subarray(len);
          if (code === 80877103 || code === 80877104) { send(Buffer.from("N")); continue; }
          if (code === 80877102) return void sock.end();
          if (code !== 196608) return fatal("0A000", `unsupported frontend protocol ${code >> 16}.${code & 0xffff}: server supports 3.0 to 3.0`);
          const kv = body.toString("utf8").split("\0");
          const params: Record<string, string> = {};
          for (let i = 0; i + 1 < kv.length; i += 2) if (kv[i]) params[kv[i]] = kv[i + 1];
          user = (params.user ?? "").slice(0, 63);
          database = (params.database ?? user).slice(0, 63);
          b.emit({ event: "decoy_listener", client_software: (params.application_name ?? "").slice(0, 80), user, database });
          if (!user) return fatal("28000", "no PostgreSQL user name specified in startup packet");
          phase = "password";
          send(msg("R", new W().i32be(3).out()));
          continue;
        }
        if (buf.length < 5) return;
        const len = buf.readInt32BE(1);
        if (len < 4 || len > 1_048_576) return sock.destroy();
        if (buf.length < len + 1) return;
        const type = String.fromCharCode(buf[0]), body = buf.subarray(5, len + 1);
        buf = buf.subarray(len + 1);
        busy = busy.then(() => onMessage(type, body)).catch(() => fatal("XX000", "internal error"));
      }
    });
    sock.on("error", () => sock.destroy());
  };
}
