// MySQL decoy (protocol 10, mysql_native_password). The password never crosses the wire, so the decoy
// checks the client's scramble against the candidates it would accept (weak passwords, user = password,
// planted credentials); a planted one is a D4 honeytoken hit.
//   refuse: ERROR 1045 Access denied, like a locked server.
//   engage: COM_QUERY answered from the engine's world (sqlworld.ts, mysql dialect), text result sets.
import type { Socket } from "node:net";
import { randomBytes } from "node:crypto";
import { normaliseIp } from "../edge/classifier.ts";
import { facts } from "./facts.ts";
import { base, sealedSecret, type DeepCtx, type Mode } from "./deep.ts";
import { W, WEAK_PASSWORDS, mysqlScramble } from "./wire.ts";
import { splitSql } from "./pg.ts";

type EngineSql = { columns?: string[]; rows?: Record<string, unknown>[]; tag?: string; error?: string; code?: string; exploit?: string; cells?: (string | null)[][]; types?: string[] };
// Column type codes and lengths of the protocol, by the engine's type names.
const TYPE: Record<string, [number, number, number, number, number]> = { int4: [3, 63, 11, 0x8000, 0], int8: [8, 63, 21, 0x8001, 0], numeric: [246, 63, 14, 0x8080, 4], ratio: [246, 63, 14, 0x8080, 4], money: [246, 63, 14, 0x8080, 2], bool: [3, 63, 1, 0x8081, 0], timestamptz: [12, 63, 19, 0x80, 0], date: [10, 63, 10, 0x80, 0], float8: [5, 63, 23, 0x8081, 31] };
const CAPS = 0x00000001 | 0x00000002 | 0x00000004 | 0x00000008 | 0x00000200 | 0x00002000 | 0x00008000 | 0x00010000 | 0x00020000 | 0x00080000 | 0x00200000;

const STATE: Record<string, string> = { 1044: "42000", 1045: "28000", 1046: "3D000", 1051: "42S02", 1054: "42S22", 1064: "42000", 1142: "42000", 1146: "42S02", 1222: "21000", 1227: "42000", 1305: "42000" };
const lenenc = (n: number) => (n < 251 ? new W().u8(n) : n < 65536 ? new W().u8(0xfc).u16(n) : new W().u8(0xfd).u8(n & 0xff).u8((n >> 8) & 0xff).u8((n >> 16) & 0xff)).out();
const lstr = (s: string) => { const b = Buffer.from(s, "utf8"); return Buffer.concat([lenenc(b.length), b]); };

export function mysqlDecoy(ctx: DeepCtx, mode: Mode): (sock: Socket) => void {
  return (sock) => {
    const client = normaliseIp(sock.remoteAddress);
    const b = base(ctx, "mysql", client);
    b.touched();
    const nonce = Buffer.from(randomBytes(20).map((x) => (x % 94) + 33)); // printable, no NUL
    const connId = 10_000 + Math.floor(Math.random() * 50_000);
    let buf = Buffer.alloc(0), authed = false, user = "", database = "", busy = Promise.resolve();
    const packet = (seq: number, body: Buffer) => { const h = Buffer.alloc(4); h.writeUIntLE(body.length, 0, 3); h[3] = seq & 0xff; return Buffer.concat([h, body]); };
    const send = (...p: Buffer[]) => { if (!sock.destroyed) sock.write(Buffer.concat(p)); };
    const ok = (seq: number) => packet(seq, new W().u8(0).u8(0).u8(0).u16(0x0002).u16(0).out());
    const err = (seq: number, code: number, state: string, m: string) => packet(seq, new W().u8(0xff).u16(code).buf(Buffer.from("#" + state)).buf(Buffer.from(m, "utf8")).out());
    const eof = (seq: number) => packet(seq, new W().u8(0xfe).u16(0).u16(0x0002).out());
    sock.setTimeout(300_000, () => sock.destroy());

    // Server greeting.
    const started = facts(ctx).then((f) => send(packet(0, new W().u8(10).cstr(f.mysql_version).u32(connId).buf(nonce.subarray(0, 8)).u8(0).u16(CAPS & 0xffff).u8(255).u16(0x0002).u16(CAPS >>> 16).u8(21).zero(10).buf(nonce.subarray(8)).u8(0).cstr("mysql_native_password").out())));
    busy = started;

    const resultSet = (seq: number, cols: string[], rows: (string | null)[][], types: string[] = []) => {
      const out: Buffer[] = [packet(seq++, lenenc(cols.length))];
      for (const [i, c] of cols.entries()) { const [t, cs, len, fl, dec] = TYPE[types[i]] ?? [0xfd, 255, 1_020, 0, 0]; out.push(packet(seq++, Buffer.concat([lstr("def"), lstr(""), lstr(""), lstr(""), lstr(c), lstr(""), new W().u8(0x0c).u16(cs).u32(len).u8(t).u16(fl).u8(dec).u16(0).out()]))); }
      out.push(eof(seq++));
      for (const r of rows) out.push(packet(seq++, Buffer.concat(r.map((v) => (v === null ? Buffer.from([0xfb]) : lstr(v))))));
      out.push(eof(seq++));
      return out;
    };
    const DBS = new Set(["information_schema", "mysql", "performance_schema", "prod", "sys"]);
    const enter = (seq: number, db: string): Buffer[] => { if (!DBS.has(db.toLowerCase())) return [err(seq, 1049, "42000", `Unknown database '${db}'`)]; database = db; return [ok(seq)]; };
    const query = async (seq: number, q: string): Promise<Buffer[]> => {
      b.emit({ event: "decoy_command", command: q.slice(0, 200) });
      const use = /^use\s+`?(\w+)`?$/i.exec(q.trim());
      if (use) return enter(seq, use[1]);
      const r = await ctx.call<EngineSql>("sql", client, { query: q, dialect: "mysql", user, database });
      if (!r) return [err(seq, 2013, "HY000", "Lost connection to MySQL server during query")];
      if (r.exploit) b.used(`mysql ${r.exploit}`);
      if (r.error) return [err(seq, Number(r.code ?? 1064), STATE[r.code ?? ""] ?? "HY000", r.error)];
      if (r.columns) {
        if (/^select\b/i.test(q.trim())) b.used("mysql SELECT");
        return resultSet(seq, r.columns.map((c) => c || "?"), r.cells ?? (r.rows ?? []).map((row) => r.columns!.map((c) => (row[c] === null || row[c] === undefined ? null : String(row[c])))), r.types);
      }
      return [ok(seq)];
    };
    const onPacket = async (seq: number, body: Buffer) => {
      if (!authed) {
        // HandshakeResponse41.
        const caps = body.readUInt32LE(0);
        let p = 32;
        const z = body.indexOf(0, p); user = body.subarray(p, z).toString("utf8").slice(0, 32); p = z + 1;
        let alen = 0;
        if (caps & 0x00200000) { alen = body[p]; p += 1; } else if (caps & 0x00008000) { alen = body[p]; p += 1; }
        const auth = body.subarray(p, p + alen); p += alen;
        if (caps & 0x00000008 && p < body.length) { const e = body.indexOf(0, p); if (e > p) database = body.subarray(p, e).toString("utf8").slice(0, 64); }
        const candidates = [...WEAK_PASSWORDS, user, ...(ctx.honeyValues?.() ?? [])];
        const match = alen === 0 ? null : candidates.find((c) => mysqlScramble(c, nonce).equals(auth)) ?? null;
        const honey = match ? b.credential(match, "mysql") : false;
        b.emit({ event: "decoy_auth", user, method: "mysql_native_password", database, ...(match ? sealedSecret(ctx.secret, match) : { secret_hmac: null, secret_len: null }), matched: match ? (honey ? "planted" : "weak") : "none" });
        if (!mode.engage || !match) { send(err(seq + 1, 1045, "28000", `Access denied for user '${user}'@'${client}' (using password: ${alen ? "YES" : "NO"})`)); return void sock.end(); }
        if (database && !DBS.has(database.toLowerCase())) { send(err(seq + 1, 1049, "42000", `Unknown database '${database}'`)); return void sock.end(); }
        authed = true;
        b.used(`mysql login as ${user}`);
        return send(ok(seq + 1));
      }
      const cmd = body[0];
      if (cmd === 0x01) return void sock.end();
      if (cmd === 0x0e) return send(ok(1));
      if (cmd === 0x02) return send(...enter(1, body.subarray(1).toString("utf8").slice(0, 64)));
      if (cmd === 0x09) { const up = Math.max(60, Math.floor((Date.now() - (await facts(ctx)).boot) / 1_000) - 11), n = Math.floor(up * 0.259); return send(packet(1, Buffer.from(`Uptime: ${up}  Threads: 4  Questions: ${n}  Slow queries: 0  Opens: 912  Flush tables: 3  Open tables: 806  Queries per second avg: ${(n / up).toFixed(3)}`))); }
      if (cmd === 0x04) return send(eof(1));
      if (cmd === 0x03) {
        const parts = splitSql(body.subarray(1).toString("utf8"));
        const out: Buffer[] = [];
        for (const q of parts.length ? parts.slice(0, 1) : [""]) out.push(...(q ? await query(1, q) : [err(1, 1065, "42000", "Query was empty")]));
        return send(...out);
      }
      return send(err(1, 1047, "08S01", "Unknown command"));
    };
    sock.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length > 1_048_576) return sock.destroy();
      while (buf.length >= 4) {
        const len = buf.readUIntLE(0, 3);
        if (buf.length < 4 + len) return;
        const seq = buf[3], body = buf.subarray(4, 4 + len);
        buf = buf.subarray(4 + len);
        busy = busy.then(() => onPacket(seq, body)).catch(() => { sock.destroy(); });
      }
    });
    sock.on("error", () => sock.destroy());
  };
}
