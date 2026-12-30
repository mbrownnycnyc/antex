// Microsoft SQL Server decoy (TDS 7.4). PRELOGIN answers "encryption not supported", so LOGIN7 arrives in
// the clear with the password only obfuscated (nibble swap + XOR 0xA5): the decoy recovers it to check the
// shared login rule and planted credentials, and stores only a keyed hash.
//   refuse: error 18456 "Login failed for user", like a locked server.
//   engage: SQL batches from the engine's world (sqlworld.ts, mssql dialect). The ransomware path is real:
//           xp_cmdshell is off until sp_configure 'show advanced options' / 'xp_cmdshell' + RECONFIGURE
//           (sysadmin `sa` only), then commands run through the shell emulator, one row per output line.
import type { Socket } from "node:net";
import { normaliseIp } from "../edge/classifier.ts";
import { base, sealedSecret, type DeepCtx, type Mode } from "./deep.ts";
import { W } from "./wire.ts";

type EngineSql = { columns?: string[]; rows?: Record<string, unknown>[]; tag?: string; error?: string; code?: string; exploit?: string; stdout?: string };
const SERVER = "DB-01";
const COLLATION = Buffer.from([0x09, 0x04, 0xd0, 0x00, 0x34]); // SQL_Latin1_General_CP1_CI_AS

export const decodeTdsPassword = (b: Buffer) => Buffer.from(b.map((x) => { const y = x ^ 0xa5; return ((y << 4) & 0xf0) | (y >> 4); })).toString("utf16le");
const bvar = (s: string) => new W().u8(s.length).ucs2(s).out();
const usvar = (s: string) => new W().u16(s.length).ucs2(s).out();
function token(type: number, body: Buffer): Buffer { return new W().u8(type).u16(body.length).buf(body).out(); }
const message = (type: 0xaa | 0xab, number: number, state: number, cls: number, text: string) => token(type, new W().u32(number).u8(state).u8(cls).buf(usvar(text)).buf(bvar(SERVER)).buf(bvar("")).u32(1).out());
const done = (status: number, cmd: number, rows = 0) => new W().u8(0xfd).u16(status).u16(cmd).u64(rows).out();
const envchange = (type: number, nv: string, ov: string) => token(0xe3, new W().u8(type).buf(bvar(nv)).buf(bvar(ov)).out());

function packets(type: number, payload: Buffer): Buffer {
  const out: Buffer[] = [];
  const max = 4096 - 8;
  let id = 1;
  for (let i = 0; i < payload.length || i === 0; i += max) {
    const part = payload.subarray(i, i + max);
    const last = i + max >= payload.length;
    out.push(new W().u8(type).u8(last ? 0x01 : 0x00).u16be(part.length + 8).u16be(0x0034).u8(id++ & 0xff).u8(0).buf(part).out());
    if (last) break;
  }
  return Buffer.concat(out);
}
function rows(cols: string[], data: (string | null)[][]): Buffer {
  const w = new W().u8(0x81).u16(cols.length);
  for (const c of cols) w.u32(0).u16(0x0001).u8(0xe7).u16(8000).buf(COLLATION).buf(bvar(c));
  for (const r of data) { w.u8(0xd1); for (const v of r) { if (v === null) w.u16(0xffff); else { const x = Buffer.from(v.slice(0, 4000), "utf16le"); w.u16(x.length).buf(x); } } }
  return w.buf(done(0x0010, 0xc1, data.length)).out();
}

export function mssqlDecoy(ctx: DeepCtx, mode: Mode): (sock: Socket) => void {
  return (sock) => {
    const client = normaliseIp(sock.remoteAddress);
    const b = base(ctx, "mssql", client);
    b.touched();
    let buf = Buffer.alloc(0), msgType = 0, msgBody: Buffer[] = [], user = "", database = "master", authed = false;
    let advanced = false, xpOn = false, pendingAdvanced = false, pendingXp = false, busy = Promise.resolve();
    const send = (type: number, payload: Buffer) => { if (!sock.destroyed) sock.write(packets(type, payload)); };
    sock.setTimeout(300_000, () => sock.destroy());

    const prelogin = () => {
      const opts: [number, Buffer][] = [[0x00, Buffer.from([16, 0, 0x10, 0x31, 0, 0])], [0x01, Buffer.from([0x02])], [0x02, Buffer.from([0])], [0x03, Buffer.alloc(4)], [0x04, Buffer.from([0])]];
      const head = new W(), data = new W();
      let off = opts.length * 5 + 1;
      for (const [t, v] of opts) { head.u8(t).u16be(off).u16be(v.length); data.buf(v); off += v.length; }
      send(0x04, Buffer.concat([head.u8(0xff).out(), data.out()]));
    };
    const login = (p: Buffer) => {
      const str = (at: number) => { const o = p.readUInt16LE(at), n = p.readUInt16LE(at + 2); return p.subarray(o, o + n * 2); };
      const host = str(36).toString("utf16le"), app = str(48).toString("utf16le");
      user = str(40).toString("utf16le").slice(0, 64);
      const pw = decodeTdsPassword(str(44));
      const db = str(68).toString("utf16le");
      if (db) database = db.slice(0, 64);
      const sspi = p.readUInt16LE(80);
      b.emit({ event: "decoy_listener", client_software: app.slice(0, 80), workstation: host.slice(0, 64) });
      b.emit({ event: "decoy_auth", user, method: sspi ? "sspi" : "sql", database, ...(sspi ? {} : sealedSecret(ctx.secret, pw)) });
      if (!mode.engage || sspi || !b.login(user, pw, "mssql")) {
        return send(0x04, Buffer.concat([message(0xaa, 18456, 1, 14, `Login failed for user '${user}'.`), done(0x0002, 0, 0)]));
      }
      authed = true;
      b.used(`mssql login as ${user}`);
      const loginack = token(0xad, new W().u8(1).u32be(0x74000004).buf(bvar("Microsoft SQL Server")).u8(16).u8(0).u8(0x10).u8(0x31).out());
      send(0x04, Buffer.concat([
        envchange(1, database, "master"), message(0xab, 5701, 2, 0, `Changed database context to '${database}'.`),
        token(0xe3, new W().u8(7).u8(5).buf(COLLATION).u8(0).out()),
        envchange(2, "us_english", ""), message(0xab, 5703, 1, 0, "Changed language setting to us_english."),
        loginack, envchange(4, "4096", "4096"), done(0x0000, 0, 0),
      ]));
    };
    const batch = async (sql: string): Promise<Buffer> => {
      const q = sql.trim();
      b.emit({ event: "decoy_command", command: q.slice(0, 200) });
      const sa = user.toLowerCase() === "sa";
      const cfg = /sp_configure\s+N?'([\w ]+)'\s*,\s*(\d)/i.exec(q);
      if (cfg) {
        if (!sa) return Buffer.concat([message(0xaa, 15247, 1, 16, "User does not have permission to perform this action."), done(0x0002, 0xe0)]);
        const name = cfg[1].toLowerCase(), v = cfg[2] === "1";
        if (name === "xp_cmdshell" && !advanced && !pendingAdvanced) return Buffer.concat([message(0xaa, 15123, 1, 16, "The configuration option 'xp_cmdshell' does not exist, or it may be an advanced option."), done(0x0002, 0xe0)]);
        if (name === "show advanced options") pendingAdvanced = v; else if (name === "xp_cmdshell") { pendingXp = v; b.used("mssql enable xp_cmdshell"); b.emit({ event: "decoy_exploit", technique: "mssql_enable_xp_cmdshell" }); }
        const out = [message(0xab, 15457, 1, 0, `Configuration option '${cfg[1]}' changed from ${name === "xp_cmdshell" ? Number(xpOn) : Number(advanced)} to ${cfg[2]}. Run the RECONFIGURE statement to install.`), done(0x0000, 0xe0)];
        if (/\breconfigure\b/i.test(q)) { advanced = pendingAdvanced; xpOn = pendingXp; }
        return Buffer.concat(out);
      }
      if (/^reconfigure(\s+with\s+override)?$/i.test(q)) { advanced = pendingAdvanced; xpOn = pendingXp; return done(0x0000, 0xe0); }
      if (/\bxp_cmdshell\b/i.test(q)) {
        b.used("mssql xp_cmdshell");
        if (!xpOn) return Buffer.concat([message(0xaa, 15281, 1, 16, "SQL Server blocked access to procedure 'sys.xp_cmdshell' of component 'xp_cmdshell' because this component is turned off as part of the security configuration for this server. A system administrator can enable this component by using sp_configure. For more information about enabling 'xp_cmdshell', search for 'xp_cmdshell' in SQL Server Books Online."), done(0x0002, 0xe0)]);
        const r = await ctx.call<EngineSql>("sql", client, { query: q, dialect: "mssql", user, database });
        const lines = (r?.stdout ?? "").replace(/\n$/, "").split("\n");
        return rows(["output"], [...lines.map((l) => [l === "" ? null : l]), [null]]);
      }
      if (/^use\s+\[?(\w+)\]?$/i.test(q)) { const nd = /^use\s+\[?(\w+)\]?$/i.exec(q)![1]; const old = database; database = nd; return Buffer.concat([envchange(1, nd, old), message(0xab, 5701, 2, 0, `Changed database context to '${nd}'.`), done(0x0000, 0xe2)]); }
      const r = await ctx.call<EngineSql>("sql", client, { query: q, dialect: "mssql", user, database });
      if (!r) return Buffer.concat([message(0xaa, 233, 0, 20, "A transport-level error has occurred."), done(0x0002, 0)]);
      if (r.exploit) b.used(`mssql ${r.exploit}`);
      if (r.error) return Buffer.concat([message(0xaa, Number(r.code ?? 102), 1, 16, r.error), done(0x0002, 0xc1)]);
      if (r.columns) { if (/^select\b/i.test(q)) b.used("mssql SELECT"); return rows(r.columns, (r.rows ?? []).map((row) => r.columns!.map((c) => (row[c] === null || row[c] === undefined ? null : String(row[c]))))); }
      return done(0x0010, /^insert/i.test(q) ? 0xc3 : /^update/i.test(q) ? 0xc5 : /^delete/i.test(q) ? 0xc4 : 0xc1, 1);
    };
    const onMessage = async (type: number, p: Buffer) => {
      if (type === 0x12) return prelogin();
      if (type === 0x10) return login(p);
      if (!authed) return void sock.destroy();
      if (type === 0x06) return send(0x04, done(0x0020, 0));
      if (type === 0x01) {
        const skip = p.length >= 4 ? p.readUInt32LE(0) : 0;
        const sql = p.subarray(skip > 0 && skip < p.length ? skip : 0).toString("utf16le");
        return send(0x04, await batch(sql));
      }
      if (type === 0x0e) return send(0x04, done(0x0000, 0)); // transaction manager request
      return send(0x04, Buffer.concat([message(0xaa, 8009, 1, 16, "The incoming tabular data stream (TDS) remote procedure call (RPC) protocol stream is incorrect."), done(0x0002, 0)]));
    };
    sock.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length > 1_048_576) return sock.destroy();
      while (buf.length >= 8) {
        const len = buf.readUInt16BE(2);
        if (len < 8) return sock.destroy();
        if (buf.length < len) return;
        const type = buf[0], status = buf[1];
        msgType = type; msgBody.push(buf.subarray(8, len));
        buf = buf.subarray(len);
        if (status & 0x01) {
          const body = Buffer.concat(msgBody), t = msgType;
          msgBody = [];
          busy = busy.then(() => onMessage(t, body)).catch(() => { sock.destroy(); });
        }
      }
    });
    sock.on("error", () => sock.destroy());
  };
}
