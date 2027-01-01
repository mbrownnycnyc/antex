// Byte-level pieces shared by the stream edges: PROXY protocol, TLS ClientHello (JA4), line splitting.
import { createHash } from "node:crypto";
import { isIP } from "node:net";

export const EMPTY: Buffer = Buffer.alloc(0);

// ---------------- PROXY protocol ----------------
export type Endpoints = { src: string; srcPort: number; dst: string; dstPort: number };
const V2_SIG = Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a]);

function ipBytes(ip: string): Buffer {
  if (isIP(ip) === 4) return Buffer.from(ip.split(".").map(Number));
  const [a, b] = ip.split("%")[0].split("::");
  const words = (s: string | undefined) => (s ? s.split(":") : []).flatMap((w) => {
    if (!w.includes(".")) return [parseInt(w, 16)];
    const o = w.split(".").map(Number);
    return [o[0] * 256 + o[1], o[2] * 256 + o[3]];
  });
  const head = words(a), tail = words(b);
  const out = Buffer.alloc(16);
  [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill(0), ...tail].slice(0, 8).forEach((w, i) => out.writeUInt16BE(w, i * 2));
  return out;
}

export function proxyHeader(version: "v1" | "v2", e: Endpoints): Buffer {
  const fs = isIP(e.src), fd = isIP(e.dst);
  if (!fs || !fd || fs !== fd) { // mixed or unknown families cannot be expressed
    return version === "v1" ? Buffer.from("PROXY UNKNOWN\r\n") : Buffer.concat([V2_SIG, Buffer.from([0x20, 0x00, 0, 0])]);
  }
  if (version === "v1") return Buffer.from(`PROXY TCP${fs} ${e.src} ${e.dst} ${e.srcPort} ${e.dstPort}\r\n`);
  const ports = Buffer.alloc(4);
  ports.writeUInt16BE(e.srcPort, 0); ports.writeUInt16BE(e.dstPort, 2);
  const body = Buffer.concat([ipBytes(e.src), ipBytes(e.dst), ports]);
  const h = Buffer.from([0x21, fs === 4 ? 0x11 : 0x21, 0, 0]);
  h.writeUInt16BE(body.length, 2);
  return Buffer.concat([V2_SIG, h, body]);
}

// null: incomplete. "bad": not a PROXY header. from = null: the proxy's own connection (LOCAL / UNKNOWN).
export function parseProxyHeader(b: Buffer): { size: number; from: { ip: string; port: number } | null } | null | "bad" {
  const n = Math.min(b.length, 12);
  if (b.subarray(0, n).equals(V2_SIG.subarray(0, n))) {
    if (b.length < 16) return null;
    const len = b.readUInt16BE(14), size = 16 + len;
    if (b[12] >> 4 !== 2 || len > 2048) return "bad";
    if (b.length < size) return null;
    if ((b[12] & 15) === 0) return { size, from: null };
    if (b[13] === 0x11 && len >= 12) return { size, from: { ip: [...b.subarray(16, 20)].join("."), port: b.readUInt16BE(24) } };
    if (b[13] === 0x21 && len >= 36) return { size, from: { ip: Array.from({ length: 8 }, (_, i) => b.readUInt16BE(16 + i * 2).toString(16)).join(":"), port: b.readUInt16BE(48) } };
    return { size, from: null };
  }
  const head = b.subarray(0, 107).toString("latin1");
  if (!"PROXY ".startsWith(head.slice(0, 6))) return "bad";
  const end = head.indexOf("\r\n");
  if (end < 0) return b.length >= 107 ? "bad" : null;
  if (/^PROXY UNKNOWN/.test(head)) return { size: end + 2, from: null };
  const m = /^PROXY TCP[46] (\S+) (\S+) (\d{1,5}) (\d{1,5})$/.exec(head.slice(0, end));
  return m && isIP(m[1]) ? { size: end + 2, from: { ip: m[1], port: Number(m[3]) } } : "bad";
}

// ---------------- TLS ClientHello ----------------
export type Hello = { sni?: string; alpn: string[]; ja4: string };
const grease = (v: number) => (v & 0x0f0f) === 0x0a0a && v >> 8 === (v & 255);
const hex4 = (v: number) => v.toString(16).padStart(4, "0");
const sha12 = (s: string) => createHash("sha256").update(s).digest("hex").slice(0, 12);

// The ClientHello at the start of a TLS stream: null while incomplete, "bad" when it is something else.
export function clientHello(b: Buffer): Hello | null | "bad" {
  // Reassemble handshake bytes from one or more records.
  const parts: Buffer[] = [];
  let at = 0, have = 0, need = Infinity;
  while (have < need) {
    if (b.length > at && b[at] !== 22) return "bad";
    if (b.length > at + 1 && b[at + 1] !== 3) return "bad";
    if (b.length < at + 5) return null;
    const len = b.readUInt16BE(at + 3);
    if (!len || len > 16_640) return "bad";
    const part = b.subarray(at + 5, at + 5 + len);
    parts.push(part);
    have += part.length;
    const hs = Buffer.concat(parts);
    if (hs.length && hs[0] !== 1) return "bad";
    if (hs.length >= 4) { need = 4 + hs.readUIntBE(1, 3); if (need > 65_536) return "bad"; }
    if (part.length < len && have < need) return null;
    at += 5 + len;
  }
  const h = Buffer.concat(parts).subarray(4, need);
  try {
    let p = 34; // legacy_version + random
    const legacy = h.readUInt16BE(0);
    p += 1 + h[p];
    const cl = h.readUInt16BE(p);
    const ciphers: number[] = [];
    for (let i = p + 2; i < p + 2 + cl; i += 2) { const c = h.readUInt16BE(i); if (!grease(c)) ciphers.push(c); }
    p += 2 + cl;
    p += 1 + h[p];
    const exts: number[] = [], alpn: string[] = [], sigs: number[] = [];
    let sni: string | undefined, version = legacy;
    if (p + 2 <= h.length) {
      const end = p + 2 + h.readUInt16BE(p);
      p += 2;
      while (p + 4 <= end) {
        const t = h.readUInt16BE(p), l = h.readUInt16BE(p + 2), d = h.subarray(p + 4, p + 4 + l);
        p += 4 + l;
        if (grease(t)) continue;
        exts.push(t);
        if (t === 0 && d.length > 5) sni = d.subarray(5, 5 + d.readUInt16BE(3)).toString("latin1").slice(0, 253);
        else if (t === 16) for (let i = 2; i < d.length; i += 1 + d[i]) alpn.push(d.subarray(i + 1, i + 1 + d[i]).toString("latin1"));
        else if (t === 13) for (let i = 2; i + 1 < d.length; i += 2) { const s = d.readUInt16BE(i); if (!grease(s)) sigs.push(s); }
        else if (t === 43) for (let i = 1; i + 1 < d.length; i += 2) { const v = d.readUInt16BE(i); if (!grease(v) && v > version) version = v; }
      }
    }
    const ver = ({ 0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3" } as Record<number, string>)[version] ?? "00";
    const two = (n: number) => String(Math.min(99, n)).padStart(2, "0");
    const a = alpn[0], al = a ? (/^[0-9A-Za-z]$/.test(a[0]) && /^[0-9A-Za-z]$/.test(a.at(-1)!) ? a[0] + a.at(-1) : Buffer.from(a[0], "latin1").toString("hex")[0] + Buffer.from(a.at(-1)!, "latin1").toString("hex")[1]) : "00";
    const c = ciphers.length ? sha12(ciphers.map(hex4).sort().join(",")) : "000000000000";
    const e = exts.filter((x) => x !== 0 && x !== 16).map(hex4).sort().join(",");
    const x = exts.length ? sha12(sigs.length ? `${e}_${sigs.map(hex4).join(",")}` : e) : "000000000000";
    return { sni, alpn, ja4: `t${ver}${sni ? "d" : "i"}${two(ciphers.length)}${two(exts.length)}${al}_${c}_${x}` };
  } catch { return "bad"; }
}

// Printable, bounded text for events: attacker input never reaches a log raw.
export const safe = (s: string, max = 120): string => s.replace(/[^\x20-\x7e]/g, "?").slice(0, max);
