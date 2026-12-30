// Minimal spec-following clients for the protocols without a real client on the build workstation
// (PostgreSQL, MySQL, SMB2, RDP/CredSSP). The NTLMv2 client side is computed here independently.
import { connect, type Socket } from "node:net";
import { connect as tlsConnect, type TLSSocket } from "node:tls";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { md4 } from "../../src/decoys/ntlm.ts";

export class Conn {
  buf = Buffer.alloc(0);
  closed = false;
  s: Socket | TLSSocket;
  constructor(s: Socket | TLSSocket) { this.s = s; s.on("data", (d: Buffer) => { this.buf = Buffer.concat([this.buf, d]); }); s.on("close", () => { this.closed = true; }); s.on("error", () => { this.closed = true; }); }
  static async open(port: number): Promise<Conn> { const s = connect(port, "127.0.0.1"); await new Promise<void>((r, j) => { s.once("connect", () => r()); s.once("error", j); }); return new Conn(s); }
  async need(n: number, ms = 5_000): Promise<void> { const t = Date.now(); while (this.buf.length < n) { if (this.closed || Date.now() - t > ms) throw new Error(`short read: have ${this.buf.length}, need ${n}`); await new Promise((r) => setTimeout(r, 10)); } }
  async take(n: number): Promise<Buffer> { await this.need(n); const out = this.buf.subarray(0, n); this.buf = this.buf.subarray(n); return out; }
  write(b: Buffer): void { this.s.write(b); }
  async waitClosed(ms = 3_000): Promise<boolean> { const t = Date.now(); while (!this.closed && Date.now() - t < ms) await new Promise((r) => setTimeout(r, 10)); return this.closed; }
}

// ---------------- PostgreSQL ----------------
const pgMsg = (type: string, body: Buffer) => { const h = Buffer.alloc(5); h.write(type, 0, "latin1"); h.writeInt32BE(body.length + 4, 1); return Buffer.concat([h, body]); };
export type PgResult = { cols: string[]; rows: (string | null)[][]; tags: string[]; error?: string; code?: string };
async function pgRead(c: Conn): Promise<{ type: string; body: Buffer }> { const h = await c.take(5); return { type: String.fromCharCode(h[0]), body: await c.take(h.readInt32BE(1) - 4) }; }
const pgErr = (b: Buffer) => { const f: Record<string, string> = {}; for (const part of b.toString("utf8").split("\0")) if (part) f[part[0]] = part.slice(1); return f; };
export async function pgConnect(port: number, user: string, password: string, database = "prod"): Promise<{ c: Conn; error?: string; code?: string; params: Record<string, string> }> {
  const c = await Conn.open(port);
  c.write(Buffer.from([0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])); // SSLRequest
  if ((await c.take(1)).toString() !== "N") throw new Error("expected N");
  const kv = Buffer.from(`user\0${user}\0database\0${database}\0application_name\0psql\0\0`);
  const st = Buffer.alloc(8); st.writeInt32BE(8 + kv.length); st.writeInt32BE(196608, 4);
  c.write(Buffer.concat([st, kv]));
  const params: Record<string, string> = {};
  for (;;) {
    const m = await pgRead(c);
    if (m.type === "R" && m.body.readInt32BE(0) === 3) c.write(pgMsg("p", Buffer.from(password + "\0")));
    else if (m.type === "E") { const f = pgErr(m.body); return { c, error: f.M, code: f.C, params }; }
    else if (m.type === "S") { const [k, v] = m.body.toString("utf8").split("\0"); params[k] = v; }
    else if (m.type === "Z") return { c, params };
  }
}
async function pgCollect(c: Conn): Promise<PgResult> {
  const r: PgResult = { cols: [], rows: [], tags: [] };
  for (;;) {
    const m = await pgRead(c);
    if (m.type === "T") { const n = m.body.readInt16BE(0); let p = 2; for (let i = 0; i < n; i++) { const e = m.body.indexOf(0, p); r.cols.push(m.body.subarray(p, e).toString("utf8")); p = e + 1 + 18; } }
    else if (m.type === "D") { const n = m.body.readInt16BE(0); let p = 2; const row: (string | null)[] = []; for (let i = 0; i < n; i++) { const l = m.body.readInt32BE(p); p += 4; if (l < 0) row.push(null); else { row.push(m.body.subarray(p, p + l).toString("utf8")); p += l; } } r.rows.push(row); }
    else if (m.type === "C") r.tags.push(m.body.subarray(0, m.body.length - 1).toString("utf8"));
    else if (m.type === "E") { const f = pgErr(m.body); r.error = f.M; r.code = f.C; }
    else if (m.type === "Z") return r;
  }
}
export async function pgQuery(c: Conn, q: string): Promise<PgResult> { c.write(pgMsg("Q", Buffer.from(q + "\0"))); return pgCollect(c); }
// Extended protocol with text parameters, the way psycopg / node-postgres send them.
export async function pgExtended(c: Conn, q: string, params: string[]): Promise<PgResult> {
  const i16 = (n: number) => { const b = Buffer.alloc(2); b.writeInt16BE(n); return b; }, i32 = (n: number) => { const b = Buffer.alloc(4); b.writeInt32BE(n); return b; };
  const bind = Buffer.concat([Buffer.from("\0\0"), i16(0), i16(params.length), ...params.flatMap((p) => [i32(Buffer.byteLength(p)), Buffer.from(p)]), i16(0)]);
  c.write(Buffer.concat([pgMsg("P", Buffer.concat([Buffer.from(`\0${q}\0`), i16(0)])), pgMsg("B", bind), pgMsg("D", Buffer.from("P\0")), pgMsg("E", Buffer.concat([Buffer.from("\0"), i32(0)])), pgMsg("S", Buffer.alloc(0))]));
  return pgCollect(c);
}

// ---------------- MySQL ----------------
async function myPacket(c: Conn): Promise<{ seq: number; body: Buffer }> { const h = await c.take(4); return { seq: h[3], body: await c.take(h.readUIntLE(0, 3)) }; }
const myWrite = (c: Conn, seq: number, body: Buffer) => { const h = Buffer.alloc(4); h.writeUIntLE(body.length, 0, 3); h[3] = seq; c.write(Buffer.concat([h, body])); };
export async function myConnect(port: number, user: string, password: string): Promise<{ c: Conn; version: string; error?: string; code?: number }> {
  const c = await Conn.open(port);
  const g = (await myPacket(c)).body;
  const vEnd = g.indexOf(0, 1), version = g.subarray(1, vEnd).toString();
  let p = vEnd + 1 + 4;
  const n1 = g.subarray(p, p + 8); p += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
  const nonce = Buffer.concat([n1, g.subarray(p, p + 12)]);
  const s1 = createHash("sha1").update(password).digest(), s2 = createHash("sha1").update(s1).digest(), s3 = createHash("sha1").update(Buffer.concat([nonce, s2])).digest();
  const scramble = password ? Buffer.from(s1.map((x, i) => x ^ s3[i])) : Buffer.alloc(0);
  const caps = Buffer.alloc(4); caps.writeUInt32LE(0x0000_0200 | 0x0000_8000 | 0x0008_0000 | 0x0000_0008);
  myWrite(c, 1, Buffer.concat([caps, Buffer.from([0, 0, 0, 1]), Buffer.from([255]), Buffer.alloc(23), Buffer.from(user + "\0"), Buffer.from([scramble.length]), scramble, Buffer.from("prod\0mysql_native_password\0")]));
  const r = (await myPacket(c)).body;
  if (r[0] === 0xff) return { c, version, code: r.readUInt16LE(1), error: r.subarray(9).toString() };
  return { c, version };
}
export async function myQuery(c: Conn, q: string): Promise<{ cols: string[]; rows: (string | null)[][]; error?: string; code?: number }> {
  myWrite(c, 0, Buffer.concat([Buffer.from([3]), Buffer.from(q)]));
  const first = (await myPacket(c)).body;
  if (first[0] === 0xff) return { cols: [], rows: [], code: first.readUInt16LE(1), error: first.subarray(9).toString() };
  if (first[0] === 0x00) return { cols: [], rows: [] };
  const lenenc = (b: Buffer, p: number): [number, number] => (b[p] < 251 ? [b[p], p + 1] : b[p] === 0xfc ? [b.readUInt16LE(p + 1), p + 3] : [b.readUIntLE(p + 1, 3), p + 4]);
  const n = first[0], cols: string[] = [];
  for (let i = 0; i < n; i++) { const b = (await myPacket(c)).body; let p = 0; const parts: string[] = []; for (let k = 0; k < 5; k++) { const [l, q2] = lenenc(b, p); parts.push(b.subarray(q2, q2 + l).toString()); p = q2 + l; } cols.push(parts[4]); }
  await myPacket(c); // EOF
  const rows: (string | null)[][] = [];
  for (;;) {
    const b = (await myPacket(c)).body;
    if (b[0] === 0xfe && b.length < 9) break;
    const row: (string | null)[] = []; let p = 0;
    for (let i = 0; i < n; i++) { if (b[p] === 0xfb) { row.push(null); p++; continue; } const [l, q2] = lenenc(b, p); row.push(b.subarray(q2, q2 + l).toString()); p = q2 + l; }
    rows.push(row);
  }
  return { cols, rows };
}

// ---------------- NTLMv2 (client side) ----------------
const hm = (k: Buffer, ...d: Buffer[]) => { const h = createHmac("md5", k); for (const x of d) h.update(x); return h.digest(); };
export const NTLM_NEGOTIATE = Buffer.concat([Buffer.from("NTLMSSP\0", "latin1"), Buffer.from([1, 0, 0, 0]), Buffer.from([0x15, 0x82, 0x08, 0x60]), Buffer.alloc(16)]);
export function ntlmAuthenticate(challengeMsg: Buffer, user: string, domain: string, password: string): { msg: Buffer; sessionKey: Buffer; targetInfo: Buffer } {
  const chal = challengeMsg.subarray(24, 32);
  const tiLen = challengeMsg.readUInt16LE(40), tiOff = challengeMsg.readUInt32LE(44);
  const targetInfo = challengeMsg.subarray(tiOff, tiOff + tiLen);
  const key = hm(md4(Buffer.from(password, "utf16le")), Buffer.from(user.toUpperCase() + domain, "utf16le"));
  const ts = Buffer.alloc(8); ts.writeBigUInt64LE(BigInt(Date.now()) * 10_000n + 116_444_736_000_000_000n);
  const blob = Buffer.concat([Buffer.from([1, 1, 0, 0, 0, 0, 0, 0]), ts, randomBytes(8), Buffer.alloc(4), targetInfo, Buffer.alloc(4)]);
  const proof = hm(key, chal, blob);
  const nt = Buffer.concat([proof, blob]);
  const sessionKey = hm(key, proof);
  const u = Buffer.from(user, "utf16le"), dm = Buffer.from(domain, "utf16le"), ws = Buffer.from("KALI", "utf16le"), lm = Buffer.alloc(24);
  let off = 72;
  const field = (b: Buffer) => { const f = Buffer.alloc(8); f.writeUInt16LE(b.length, 0); f.writeUInt16LE(b.length, 2); f.writeUInt32LE(off, 4); off += b.length; return f; };
  const fields = [field(lm), field(nt), field(dm), field(u), field(ws), field(Buffer.alloc(0))];
  const flags = Buffer.alloc(4); flags.writeUInt32LE(0x60088215);
  const msg = Buffer.concat([Buffer.from("NTLMSSP\0", "latin1"), Buffer.from([3, 0, 0, 0]), ...fields, flags, Buffer.alloc(8), lm, nt, dm, u, ws]);
  return { msg, sessionKey, targetInfo };
}
export function avPairs(ti: Buffer): Record<number, string> {
  const out: Record<number, string> = {};
  for (let p = 0; p + 4 <= ti.length;) { const id = ti.readUInt16LE(p), l = ti.readUInt16LE(p + 2); if (id === 0) break; if (id !== 7) out[id] = ti.subarray(p + 4, p + 4 + l).toString("utf16le"); p += 4 + l; }
  return out;
}

// ---------------- SMB2 ----------------
export class Smb {
  msgId = 0n; sessionId = 0n; tree = 0; key: Buffer | null = null;
  c: Conn;
  constructor(c: Conn) { this.c = c; }
  static async open(port: number): Promise<Smb> { return new Smb(await Conn.open(port)); }
  async call(cmd: number, body: Buffer, o: { flags?: number } = {}): Promise<{ status: number; body: Buffer; hdr: Buffer; raw: Buffer }> {
    const h = Buffer.alloc(64);
    h.write("\xfeSMB", 0, "latin1"); h.writeUInt16LE(64, 4); h.writeUInt16LE(cmd, 12); h.writeUInt16LE(31, 14); h.writeUInt32LE(o.flags ?? 0, 16);
    h.writeBigUInt64LE(this.msgId++, 24); h.writeUInt32LE(this.tree, 36); h.writeBigUInt64LE(this.sessionId, 40);
    const msg = Buffer.concat([h, body]);
    const nb = Buffer.alloc(4); nb.writeUInt32BE(msg.length);
    this.c.write(Buffer.concat([nb, msg]));
    const len = (await this.c.take(4)).readUInt32BE(0);
    const raw = await this.c.take(len);
    return { status: raw.readUInt32LE(8), body: raw.subarray(64), hdr: raw.subarray(0, 64), raw };
  }
  async negotiate(): Promise<number> {
    const b = Buffer.alloc(36 + 4); b.writeUInt16LE(36, 0); b.writeUInt16LE(2, 2); b.writeUInt16LE(1, 4); b.writeUInt16LE(0x0202, 36); b.writeUInt16LE(0x0210, 38);
    return (await this.call(0, b)).body.readUInt16LE(4);
  }
  async sessionSetup(token: Buffer, requireSigning = false): Promise<{ status: number; token: Buffer; signed: boolean; raw: Buffer }> {
    const b = Buffer.alloc(24); b.writeUInt16LE(25, 0); b[3] = requireSigning ? 0x02 : 0x01; b.writeUInt16LE(64 + 24, 12); b.writeUInt16LE(token.length, 14);
    const r = await this.call(1, Buffer.concat([b, token]));
    this.sessionId = r.hdr.readBigUInt64LE(40);
    const off = r.body.readUInt16LE(4), len = r.body.readUInt16LE(6);
    return { status: r.status, token: r.raw.subarray(off, off + len), signed: (r.hdr.readUInt32LE(16) & 8) !== 0, raw: r.raw };
  }
  async login(user: string, domain: string, password: string, requireSigning = false): Promise<{ status: number; sessionKey: Buffer; challenge: Buffer; signed: boolean; raw: Buffer }> {
    const ch = await this.sessionSetup(NTLM_NEGOTIATE);
    const a = ntlmAuthenticate(ch.token, user, domain, password);
    const r = await this.sessionSetup(a.msg, requireSigning);
    if (r.status === 0) this.key = a.sessionKey;
    return { status: r.status, sessionKey: a.sessionKey, challenge: ch.token, signed: r.signed, raw: r.raw };
  }
  async treeConnect(path: string): Promise<number> {
    const p = Buffer.from(path, "utf16le"), b = Buffer.alloc(8); b.writeUInt16LE(9, 0); b.writeUInt16LE(72, 4); b.writeUInt16LE(p.length, 6);
    const r = await this.call(3, Buffer.concat([b, p]));
    if (r.status === 0) this.tree = r.hdr.readUInt32LE(36);
    return r.status;
  }
  async create(name: string, disposition = 1): Promise<{ status: number; fid: Buffer }> {
    const n = Buffer.from(name, "utf16le"), b = Buffer.alloc(56); b.writeUInt16LE(57, 0); b.writeUInt32LE(0x0012019f, 24); b.writeUInt32LE(7, 32); b.writeUInt32LE(disposition, 36); b.writeUInt16LE(120, 44); b.writeUInt16LE(n.length, 46);
    const r = await this.call(5, Buffer.concat([b, n.length ? n : Buffer.alloc(1)]));
    return { status: r.status, fid: r.status === 0 ? r.body.subarray(64, 80) : Buffer.alloc(16) };
  }
  async write(fid: Buffer, data: Buffer): Promise<number> { const b = Buffer.alloc(48); b.writeUInt16LE(49, 0); b.writeUInt16LE(112, 2); b.writeUInt32LE(data.length, 4); fid.copy(b, 16); return (await this.call(9, Buffer.concat([b, data]))).status; }
  async read(fid: Buffer, len = 65_536, offset = 0): Promise<{ status: number; data: Buffer }> {
    const b = Buffer.alloc(49); b.writeUInt16LE(49, 0); b.writeUInt32LE(len, 4); b.writeBigUInt64LE(BigInt(offset), 8); fid.copy(b, 16);
    const r = await this.call(8, b);
    return { status: r.status, data: r.status === 0 ? r.raw.subarray(r.body[2], r.body[2] + r.body.readUInt32LE(4)) : Buffer.alloc(0) };
  }
  async list(fid: Buffer): Promise<string[]> {
    const pat = Buffer.from("*", "utf16le"), b = Buffer.alloc(32); b.writeUInt16LE(33, 0); b[2] = 0x25; b[3] = 0x01; fid.copy(b, 8); b.writeUInt16LE(96, 24); b.writeUInt16LE(pat.length, 26); b.writeUInt32LE(65_536, 28);
    const r = await this.call(14, Buffer.concat([b, pat]));
    if (r.status !== 0) return [];
    const data = r.raw.subarray(r.body.readUInt16LE(2), r.body.readUInt16LE(2) + r.body.readUInt32LE(4));
    const names: string[] = [];
    for (let p = 0; ;) { const next = data.readUInt32LE(p), nl = data.readUInt32LE(p + 60); names.push(data.subarray(p + 104, p + 104 + nl).toString("utf16le")); if (!next) break; p += next; }
    return names;
  }
  async close(fid: Buffer): Promise<void> { const b = Buffer.alloc(24); b.writeUInt16LE(24, 0); fid.copy(b, 8); await this.call(6, b); }
}
export function dceBind(): Buffer {
  const srvsvc = Buffer.from("c84f324b7016d30112785a47bf6ee18803000000", "hex"), ndr = Buffer.from("045d888aeb1cc9119fe808002b10486002000000", "hex");
  const body = Buffer.concat([Buffer.from([0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0]), srvsvc, ndr]);
  const h = Buffer.from([5, 0, 11, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]); h.writeUInt16LE(16 + body.length, 8);
  return Buffer.concat([h, body]);
}
export function dceShareEnum(): Buffer {
  const server = Buffer.from("\\\\fs\0", "utf16le");
  const stub = Buffer.concat([Buffer.from([0, 0, 2, 0]), Buffer.from([5, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0]), server, Buffer.alloc((4 - (server.length % 4)) % 4), Buffer.from([1, 0, 0, 0, 1, 0, 0, 0, 4, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 8, 0, 2, 0, 0, 0, 0, 0])]);
  const h = Buffer.from([5, 0, 0, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0]); h.writeUInt16LE(24 + stub.length, 8);
  const r = Buffer.alloc(8); r.writeUInt32LE(stub.length, 0); r.writeUInt16LE(0, 4); r.writeUInt16LE(15, 6);
  return Buffer.concat([h, r, stub]);
}
export function shareNames(resp: Buffer): string[] {
  const out: string[] = [];
  for (let p = 24; p + 12 < resp.length; p++) {
    const max = resp.readUInt32LE(p), off = resp.readUInt32LE(p + 4), act = resp.readUInt32LE(p + 8);
    if (off !== 0 || max !== act || max < 2 || max > 40 || p + 12 + max * 2 > resp.length) continue;
    const s = resp.subarray(p + 12, p + 12 + max * 2).toString("utf16le");
    if (s.endsWith("\0") && /^[\w$ -]+$/.test(s.slice(0, -1))) { out.push(s.slice(0, -1)); p += 11 + max * 2; }
  }
  return out;
}

// ---------------- RDP (X.224 + TLS + CredSSP) ----------------
const derL = (n: number) => (n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]));
const der = (t: number, b: Buffer) => Buffer.concat([Buffer.from([t]), derL(b.length), b]);
export const tsReq = (token: Buffer) => der(0x30, Buffer.concat([der(0xa0, der(0x02, Buffer.from([6]))), der(0xa1, der(0x30, der(0x30, der(0xa0, der(0x04, token)))))]));
export async function rdpOpen(port: number, protocols = 3): Promise<{ c: Conn; tls?: TLSSocket; neg: Buffer; read: () => Promise<Buffer> }> {
  const c = await Conn.open(port);
  const neg = Buffer.from([1, 0, 8, 0, protocols, 0, 0, 0]), cookie = Buffer.from("Cookie: mstshash=administrator\r\n");
  const x224 = Buffer.concat([Buffer.from([6 + cookie.length + neg.length, 0xe0, 0, 0, 0x12, 0x34, 0]), cookie, neg]);
  const tp = Buffer.from([3, 0, 0, 0]); tp.writeUInt16BE(4 + x224.length, 2);
  c.write(Buffer.concat([tp, x224]));
  const hdr = await c.take(4), pdu = await c.take(hdr.readUInt16BE(2) - 4);
  const negRsp = pdu.subarray(7);
  if (negRsp[0] !== 2) return { c, neg: negRsp, read: async () => Buffer.alloc(0) };
  c.s.removeAllListeners("data");
  const tls = tlsConnect({ socket: c.s as Socket, rejectUnauthorized: false });
  await new Promise<void>((r, j) => { tls.once("secureConnect", () => r()); tls.once("error", j); });
  const t = new Conn(tls);
  const read = async () => { await t.need(2); let len = t.buf[1], hdr2 = 2; if (len & 0x80) { const n = len & 0x7f; await t.need(2 + n); len = 0; for (let i = 0; i < n; i++) len = len * 256 + t.buf[2 + i]; hdr2 = 2 + n; } return t.take(hdr2 + len); };
  return { c: t, tls, neg: negRsp, read };
}
export const tsErrorCode = (b: Buffer): number | null => { const i = b.indexOf(Buffer.from([0xa4, 0x07, 0x02, 0x05, 0x00])); return i < 0 ? null : b.readUInt32BE(i + 5); };
