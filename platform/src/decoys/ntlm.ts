// NTLM (MS-NLMP) and SPNEGO pieces for the SMB and RDP decoys. The server never learns the password, but
// NTLMv2 lets it test candidates: NTProofStr = HMAC-MD5(NTOWFv2(pw, user, domain), challenge || blob). A
// match with a weak or planted password logs the client in (and gives the real session key, so SMB
// signing works); anything else is STATUS_LOGON_FAILURE. MD4 and RC4 are implemented here because
// OpenSSL 3 hides them behind the legacy provider.
import { randomBytes } from "node:crypto";
import { W, filetime, hmacMd5 } from "./wire.ts";

export function md4(input: Buffer): Buffer {
  const msg = Buffer.concat([input, Buffer.from([0x80]), Buffer.alloc(((55 - input.length) % 64 + 64) % 64)]);
  const len = Buffer.alloc(8); len.writeBigUInt64LE(BigInt(input.length) * 8n);
  const m = Buffer.concat([msg, len]);
  let a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
  const rotl = (x: number, n: number) => (x << n) | (x >>> (32 - n));
  const F = (x: number, y: number, z: number) => (x & y) | (~x & z);
  const G = (x: number, y: number, z: number) => (x & y) | (x & z) | (y & z);
  const H = (x: number, y: number, z: number) => x ^ y ^ z;
  for (let off = 0; off < m.length; off += 64) {
    const X = Array.from({ length: 16 }, (_, i) => m.readUInt32LE(off + i * 4));
    const [aa, bb, cc, dd] = [a, b, c, d];
    const r1 = [3, 7, 11, 19], r2 = [3, 5, 9, 13], r3 = [3, 9, 11, 15];
    for (let i = 0; i < 16; i++) { const t = (a + F(b, c, d) + X[i]) | 0; a = d; d = c; c = b; b = rotl(t, r1[i % 4]); }
    for (let i = 0; i < 16; i++) { const k = (i % 4) * 4 + Math.floor(i / 4); const t = (a + G(b, c, d) + X[k] + 0x5a827999) | 0; a = d; d = c; c = b; b = rotl(t, r2[i % 4]); }
    const o3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
    for (let i = 0; i < 16; i++) { const t = (a + H(b, c, d) + X[o3[i]] + 0x6ed9eba1) | 0; a = d; d = c; c = b; b = rotl(t, r3[i % 4]); }
    a = (a + aa) | 0; b = (b + bb) | 0; c = (c + cc) | 0; d = (d + dd) | 0;
  }
  const out = Buffer.alloc(16);
  [a, b, c, d].forEach((v, i) => out.writeInt32LE(v, i * 4));
  return out;
}
export function rc4(key: Buffer, data: Buffer): Buffer {
  const s = Array.from({ length: 256 }, (_, i) => i);
  for (let i = 0, j = 0; i < 256; i++) { j = (j + s[i] + key[i % key.length]) & 255; [s[i], s[j]] = [s[j], s[i]]; }
  const out = Buffer.alloc(data.length);
  for (let k = 0, i = 0, j = 0; k < data.length; k++) { i = (i + 1) & 255; j = (j + s[i]) & 255; [s[i], s[j]] = [s[j], s[i]]; out[k] = data[k] ^ s[(s[i] + s[j]) & 255]; }
  return out;
}
export const ntowfv2 = (pw: string, user: string, domain: string) => hmacMd5(md4(Buffer.from(pw, "utf16le")), Buffer.from(user.toUpperCase() + domain, "utf16le"));

export type Identity = { netbiosDomain: string; netbiosHost: string; dnsDomain: string; dnsHost: string };
export const NTLMSSP_OID = Buffer.from([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a]);
const FLAGS = 0xe2898215;

export function challengeMessage(id: Identity, challenge: Buffer): Buffer {
  const av = new W();
  const pair = (t: number, s: string) => { const v = Buffer.from(s, "utf16le"); av.u16(t).u16(v.length).buf(v); };
  pair(2, id.netbiosDomain); pair(1, id.netbiosHost); pair(4, id.dnsDomain); pair(3, id.dnsHost); pair(5, id.dnsDomain);
  av.u16(7).u16(8).u64(filetime()).u16(0).u16(0);
  const target = Buffer.from(id.netbiosDomain, "utf16le"), info = av.out();
  const head = 56;
  return new W().buf(Buffer.from("NTLMSSP\0", "latin1")).u32(2)
    .u16(target.length).u16(target.length).u32(head)
    .u32(FLAGS).buf(challenge).zero(8)
    .u16(info.length).u16(info.length).u32(head + target.length)
    .u8(10).u8(0).u16(17763).zero(3).u8(15)
    .buf(target).buf(info).out();
}

export type Authenticate = { user: string; domain: string; workstation: string; ntResponse: Buffer; encryptedKey: Buffer; flags: number; anonymous: boolean };
export function parseAuthenticate(m: Buffer): Authenticate | null {
  if (m.length < 64 || m.subarray(0, 8).toString("latin1") !== "NTLMSSP\0" || m.readUInt32LE(8) !== 3) return null;
  const field = (at: number) => { const len = m.readUInt16LE(at), off = m.readUInt32LE(at + 4); return m.subarray(off, off + len); };
  const flags = m.readUInt32LE(60);
  const str = (b: Buffer) => (flags & 1 ? b.toString("utf16le") : b.toString("latin1"));
  const nt = field(20), user = str(field(36));
  return { ntResponse: nt, domain: str(field(28)).slice(0, 64), user: user.slice(0, 64), workstation: str(field(44)).slice(0, 64), encryptedKey: field(52), flags, anonymous: !user && nt.length === 0 };
}
// The password (from the candidates) that produced this NTLMv2 response, and the session key it yields.
export function verifyNtlmv2(a: Authenticate, challenge: Buffer, candidates: Iterable<string>): { password: string; sessionKey: Buffer } | null {
  if (a.ntResponse.length < 48) return null; // NTLMv1 / LM: not accepted
  const proof = a.ntResponse.subarray(0, 16), blob = a.ntResponse.subarray(16);
  for (const pw of candidates) {
    const k = ntowfv2(pw, a.user, a.domain);
    if (!hmacMd5(k, challenge, blob).equals(proof)) continue;
    const base = hmacMd5(k, proof);
    const sessionKey = a.flags & 0x40000000 && a.encryptedKey.length === 16 ? rc4(base, a.encryptedKey) : base;
    return { password: pw, sessionKey };
  }
  return null;
}
export const newChallenge = () => randomBytes(8);

// Minimal DER for SPNEGO (RFC 4178) tokens.
const derLen = (n: number) => (n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]));
export const der = (tag: number, body: Buffer) => Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
export function spnegoInit(): Buffer {
  const mechs = der(0xa0, der(0x30, NTLMSSP_OID));
  const hint = der(0xa3, der(0x30, der(0xa0, der(0x1b, Buffer.from("not_defined_in_RFC4178@please_ignore")))));
  return der(0x60, Buffer.concat([Buffer.from([0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]), der(0xa0, der(0x30, Buffer.concat([mechs, hint])))]));
}
export function spnegoResp(state: 0 | 1 | 2, token?: Buffer): Buffer {
  const parts = [der(0xa0, der(0x0a, Buffer.from([state])))];
  if (state === 1) parts.push(der(0xa1, NTLMSSP_OID));
  if (token) parts.push(der(0xa2, der(0x04, token)));
  return der(0xa1, der(0x30, Buffer.concat(parts)));
}
// The NTLMSSP message inside whatever wrapping the client used (raw, SPNEGO init or response).
export function findNtlm(b: Buffer): Buffer | null {
  const i = b.indexOf("NTLMSSP\0", 0, "latin1");
  return i < 0 ? null : b.subarray(i);
}
