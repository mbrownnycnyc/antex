// Byte-level helpers for the binary decoy protocols (PostgreSQL, MySQL, TDS, SMB2, RDP) and the shared
// login rule for every decoy that has passwords.
import { createHash, createHmac } from "node:crypto";

// Growable little/big-endian writer.
export class W {
  private parts: Buffer[] = [];
  get length(): number { return this.parts.reduce((n, p) => n + p.length, 0); }
  buf(b: Buffer | Uint8Array): this { this.parts.push(Buffer.from(b)); return this; }
  u8(n: number): this { const b = Buffer.alloc(1); b.writeUInt8(n & 0xff); return this.buf(b); }
  u16(n: number): this { const b = Buffer.alloc(2); b.writeUInt16LE(n & 0xffff); return this.buf(b); }
  u16be(n: number): this { const b = Buffer.alloc(2); b.writeUInt16BE(n & 0xffff); return this.buf(b); }
  i16be(n: number): this { const b = Buffer.alloc(2); b.writeInt16BE(n); return this.buf(b); }
  u32(n: number): this { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return this.buf(b); }
  u32be(n: number): this { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return this.buf(b); }
  i32be(n: number): this { const b = Buffer.alloc(4); b.writeInt32BE(n); return this.buf(b); }
  u64(n: bigint | number): this { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return this.buf(b); }
  zero(n: number): this { return this.buf(Buffer.alloc(n)); }
  cstr(s: string): this { return this.buf(Buffer.from(s + "\0", "utf8")); }
  ucs2(s: string): this { return this.buf(Buffer.from(s, "utf16le")); }
  out(): Buffer { return Buffer.concat(this.parts); }
}

// UTC FILETIME (100 ns since 1601) for SMB and NTLM.
export const filetime = (ms = Date.now()): bigint => BigInt(ms) * 10_000n + 116_444_736_000_000_000n;

// Weak credentials a badly run server accepts (what brute forcers and agents try first). Anything else
// fails like a real server, so an agent testing a random password learns nothing; planted credentials
// (honeytokens) always work and confirm the client (D4).
export const WEAK_PASSWORDS = new Set([
  "password", "Password1", "Password123", "P@ssw0rd", "Passw0rd!", "123456", "12345678", "123456789", "qwerty",
  "admin", "admin123", "administrator", "root", "toor", "changeme", "welcome1", "letmein", "secret", "s3cret",
  "test", "guest", "postgres", "mysql", "sa", "minioadmin", "tomcat", "jenkins", "elastic", "changeit", "default",
]);
export function weakLogin(user: string, password: string): boolean {
  return !!password && (WEAK_PASSWORDS.has(password) || password.toLowerCase() === user.toLowerCase());
}

// MySQL mysql_native_password: SHA1(pw) XOR SHA1(nonce + SHA1(SHA1(pw))). The server never sees the
// password, so the decoy checks the scramble against candidate passwords.
export function mysqlScramble(password: string, nonce: Buffer): Buffer {
  const s1 = createHash("sha1").update(password).digest();
  const s2 = createHash("sha1").update(s1).digest();
  const s3 = createHash("sha1").update(Buffer.concat([nonce, s2])).digest();
  return Buffer.from(s1.map((b, i) => b ^ s3[i]));
}

export const hmacMd5 = (key: Buffer, ...data: Buffer[]) => { const h = createHmac("md5", key); for (const d of data) h.update(d); return h.digest(); };

// One Redis command (RESP array or inline) from the front of the buffer; null while it is incomplete.
export function parseResp(buf: string): { args: string[]; rest: string } | null {
  if (!buf.length) return null;
  if (buf[0] !== "*") {
    const nl = buf.indexOf("\n");
    if (nl < 0) return null;
    return { args: buf.slice(0, nl).trim().split(/\s+/).filter(Boolean), rest: buf.slice(nl + 1) };
  }
  let i = buf.indexOf("\r\n");
  if (i < 0) return null;
  const n = Number(buf.slice(1, i));
  let p = i + 2;
  const args: string[] = [];
  for (let k = 0; k < n; k++) {
    if (buf[p] !== "$") return null;
    i = buf.indexOf("\r\n", p);
    if (i < 0) return null;
    const len = Number(buf.slice(p + 1, i));
    if (buf.length < i + 2 + len + 2) return null;
    args.push(buf.slice(i + 2, i + 2 + len));
    p = i + 2 + len + 2;
  }
  return { args, rest: buf.slice(p) };
}
