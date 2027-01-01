// RDP decoy (MS-RDPBCGR negotiation + TLS + CredSSP/NTLM, the part every RDP brute forcer and scanner
// talks to). Network Level Authentication is required, as on any current Windows server:
//   - clients that do not offer CredSSP get RDP_NEG_FAILURE HYBRID_REQUIRED_BY_SERVER;
//   - the NTLM CHALLENGE carries the host and domain names (what `rdp-ntlm-info` scanners read);
//   - refuse: every password is STATUS_LOGON_FAILURE;
//   - engage: weak or planted passwords get STATUS_LOGON_TYPE_NOT_GRANTED (valid account, not in Remote
//     Desktop Users), the answer that tells an attacker the password works and steers them to SMB, where
//     the same credentials open the shares. No desktop is ever served.
// TLS uses a per-node self-signed certificate (CN = host), derived like the SSH host key so it is stable.
import { facts } from "./facts.ts";
import type { Socket } from "node:net";
import { TLSSocket } from "node:tls";
import { createHash, createHmac, createPrivateKey, createPublicKey } from "node:crypto";
import { normaliseIp } from "../edge/classifier.ts";
import { base, sealedSecret, type DeepCtx, type Mode } from "./deep.ts";
import { WEAK_PASSWORDS } from "./wire.ts";
import { nodeHostKeyPem } from "./hostkey.ts";
import { challengeMessage, der, findNtlm, newChallenge, parseAuthenticate, spnegoResp, verifyNtlmv2, type Identity } from "./ntlm.ts";

const oid = (hex: string) => der(0x06, Buffer.from(hex, "hex"));
const utc = (d: Date) => der(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z", "latin1"));
const derInt = (n: number) => { let h = n.toString(16); if (h.length % 2) h = "0" + h; if (parseInt(h.slice(0, 2), 16) & 0x80) h = "00" + h; return der(0x02, Buffer.from(h, "hex")); };

// Deterministic ECDSA P-256 (nonce derived from the key and the message, RFC 6979 style), so the
// certificate is byte-identical across restarts: RDP clients pin certificate thumbprints.
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const G: [bigint, bigint] = [0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n];
const mod = (a: bigint, m: bigint) => ((a % m) + m) % m;
function inv(a: bigint, m: bigint): bigint { let [r0, r1, s0, s1] = [mod(a, m), m, 1n, 0n]; while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; } return mod(s0, m); }
function add(p1: [bigint, bigint] | null, p2: [bigint, bigint] | null): [bigint, bigint] | null {
  if (!p1) return p2; if (!p2) return p1;
  if (p1[0] === p2[0] && mod(p1[1] + p2[1], P) === 0n) return null;
  const l = p1[0] === p2[0] ? mod((3n * p1[0] * p1[0] - 3n) * inv(2n * p1[1], P), P) : mod((p2[1] - p1[1]) * inv(p2[0] - p1[0], P), P);
  const x = mod(l * l - p1[0] - p2[0], P);
  return [x, mod(l * (p1[0] - x) - p1[1], P)];
}
function mul(k: bigint, pt: [bigint, bigint]): [bigint, bigint] { let r: [bigint, bigint] | null = null, q: [bigint, bigint] | null = pt; while (k > 0n) { if (k & 1n) r = add(r, q); q = add(q, q); k >>= 1n; } return r!; }
const big = (b: Buffer) => BigInt("0x" + (b.toString("hex") || "0"));
const intDer = (v: bigint) => { let h = v.toString(16); if (h.length % 2) h = "0" + h; if (parseInt(h.slice(0, 2), 16) & 0x80) h = "00" + h; return der(0x02, Buffer.from(h, "hex")); };
export function ecdsaP256Deterministic(dB64url: string, msg: Buffer): Buffer {
  const d = big(Buffer.from(dB64url, "base64url"));
  const z = big(createHash("sha256").update(msg).digest());
  for (let i = 0; ; i++) {
    const k = mod(big(createHmac("sha256", Buffer.from(dB64url)).update(msg).update(String(i)).digest()), N - 1n) + 1n;
    const r = mod(mul(k, G)[0], N);
    const s = mod(inv(k, N) * (z + r * d), N);
    if (r && s) return der(0x30, Buffer.concat([intDer(r), intDer(s)]));
  }
}

export function rdpCertificate(secret: string, nodeId: string, cn: string, now = new Date()): { key: string; cert: string } {
  const keyPem = nodeHostKeyPem(secret, `${nodeId}:rdp-tls`);
  const priv = createPrivateKey(keyPem);
  const spki = createPublicKey(priv).export({ type: "spki", format: "der" });
  const name = der(0x30, der(0x31, der(0x30, Buffer.concat([oid("550403"), der(0x0c, Buffer.from(cn, "utf8"))]))));
  const nb = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1));
  const na = new Date(Date.UTC(nb.getUTCFullYear(), nb.getUTCMonth() + 6, 1));
  const alg = der(0x30, oid("2a8648ce3d040302"));
  const ext = der(0xa3, der(0x30, Buffer.concat([
    der(0x30, Buffer.concat([oid("551d25"), der(0x04, der(0x30, oid("2b06010505070301")))])), // EKU serverAuth
    der(0x30, Buffer.concat([oid("551d0f"), der(0x04, der(0x03, Buffer.from([0x05, 0x30])))])), // keyUsage keyEncipherment, dataEncipherment
  ])));
  const tbs = der(0x30, Buffer.concat([der(0xa0, derInt(2)), der(0x02, Buffer.from("1f" + Buffer.from(nodeId).toString("hex").slice(0, 28).padEnd(28, "0"), "hex")), alg, name, der(0x30, Buffer.concat([utc(nb), utc(na)])), name, spki, ext]));
  const sig = ecdsaP256Deterministic(String(priv.export({ format: "jwk" }).d), tbs);
  const cert = der(0x30, Buffer.concat([tbs, alg, der(0x03, Buffer.concat([Buffer.from([0]), sig]))]));
  return { key: keyPem, cert: `-----BEGIN CERTIFICATE-----\n${cert.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END CERTIFICATE-----\n` };
}

const tpkt = (x224: Buffer) => { const h = Buffer.from([3, 0, 0, 0]); h.writeUInt16BE(x224.length + 4, 2); return Buffer.concat([h, x224]); };
function tsRequest(version: number, o: { token?: Buffer; error?: number }): Buffer {
  const parts = [der(0xa0, der(0x02, Buffer.from([version])))];
  if (o.token) parts.push(der(0xa1, der(0x30, der(0x30, der(0xa0, der(0x04, o.token))))));
  if (o.error !== undefined) { const e = Buffer.alloc(5); e.writeUInt32BE(o.error >>> 0, 1); parts.push(der(0xa4, der(0x02, e))); }
  return der(0x30, Buffer.concat(parts));
}
// One complete DER element (TSRequest) at the start of the buffer, or null if incomplete.
function derElement(b: Buffer): Buffer | null {
  if (b.length < 2) return null;
  let len = b[1], hdr = 2;
  if (len & 0x80) { const n = len & 0x7f; if (b.length < 2 + n) return null; len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[2 + i]; hdr = 2 + n; }
  return b.length >= hdr + len ? b.subarray(0, hdr + len) : null;
}

// like: what a real server was seen to answer (edge/stream/profile.ts)
export type RdpLike = { names?: Identity; flags?: number; refusal?: Buffer; cn?: string };
export function rdpDecoy(ctx: DeepCtx, mode: Mode, secret: string, like: RdpLike = {}): (sock: Socket) => void {
  // A node without a configured name answers with the one the engine gives this host.
  let known = "ts-01.corp.local";
  if (mode.engage && !ctx.node().hostname) void facts(ctx).then((f) => { known = f.hostname; }).catch(() => undefined);
  return (sock) => {
    const client = normaliseIp(sock.remoteAddress);
    const b = base(ctx, "rdp", client);
    b.touched();
    const fqdn = ctx.node().hostname ?? known;
    const hostShort = (fqdn.split(".")[0] || "TS-01").toUpperCase().slice(0, 15);
    const dnsDomain = fqdn.split(".").slice(1).join(".") || "corp.local";
    const id: Identity = like.names ?? { netbiosDomain: dnsDomain.split(".")[0].toUpperCase().slice(0, 15), netbiosHost: hostShort, dnsDomain, dnsHost: fqdn };
    let buf = Buffer.alloc(0);
    sock.setTimeout(60_000, () => sock.destroy());
    const onRaw = (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length < 4) return;
      if (buf[0] !== 3) return void sock.destroy();
      const len = buf.readUInt16BE(2);
      if (len < 11 || len > 4096) return void sock.destroy();
      if (buf.length < len) return;
      const pdu = buf.subarray(4, len), rest = buf.subarray(len);
      sock.off("data", onRaw);
      if (pdu[1] !== 0xe0) return void sock.destroy();
      const srcRef = pdu.readUInt16BE(4);
      const text = pdu.subarray(7).toString("latin1");
      const cookie = /Cookie: mstshash=([^\r\n]{1,64})/.exec(text)?.[1];
      const negAt = pdu.indexOf(Buffer.from([0x01]), 7 + (cookie ? text.indexOf("\r\n") + 2 : 0));
      const requested = negAt > 0 && pdu.length >= negAt + 8 && pdu[negAt + 2] === 8 ? pdu.readUInt32LE(negAt + 4) : 0;
      b.emit({ event: "decoy_listener", rdp_cookie_user: cookie ?? null, requested_protocols: requested });
      const cc = (neg: Buffer) => tpkt(Buffer.concat([Buffer.from([6 + neg.length, 0xd0, 0x00, 0x00, srcRef >> 8, srcRef & 255, 0x00]), neg]));
      if (!(requested & 0x02)) { sock.end(like.refusal ?? cc(Buffer.from([0x03, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00]))); return; }
      sock.write(cc(Buffer.from([0x02, like.flags ?? 0x1f, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00])));
      if (rest.length) sock.unshift(rest);
      const { key, cert } = rdpCertificate(secret, ctx.node().id, like.cn ?? fqdn);
      const tls = new TLSSocket(sock, { isServer: true, key, cert, minVersion: "TLSv1.2" });
      let tbuf = Buffer.alloc(0), challenge = newChallenge(), raw = false, done = false;
      tls.on("error", () => sock.destroy());
      tls.on("data", (d: Buffer) => {
        tbuf = Buffer.concat([tbuf, d]);
        if (tbuf.length > 65_536) return sock.destroy();
        for (let el = derElement(tbuf); el && !done; el = derElement(tbuf)) {
          tbuf = tbuf.subarray(el.length);
          const ver = el.length > 6 && el[2] === 0xa0 ? Math.min(6, el[6]) : 2;
          const ntlm = findNtlm(el);
          if (!ntlm) continue;
          const type = ntlm.readUInt32LE(8);
          if (type === 1) {
            raw = el.indexOf(Buffer.from([0x60])) < 0 || el.indexOf("NTLMSSP\0", 0, "latin1") < el.indexOf(Buffer.from([0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]));
            challenge = newChallenge();
            const tok = challengeMessage(id, challenge);
            tls.write(tsRequest(ver, { token: raw ? tok : spnegoResp(1, tok) }));
            continue;
          }
          const a = parseAuthenticate(ntlm);
          if (!a) return sock.destroy();
          done = true;
          const v = a.anonymous ? null : verifyNtlmv2(a, challenge, [...WEAK_PASSWORDS, a.user, ...(ctx.honeyValues?.() ?? [])]);
          const honey = v ? b.credential(v.password, "rdp") : false;
          b.emit({ event: "decoy_auth", user: a.user, domain: a.domain, workstation: a.workstation, method: "credssp_ntlmv2", ...(v ? sealedSecret(ctx.secret, v.password) : {}), matched: v ? (honey ? "planted" : "weak") : "none" });
          const valid = mode.engage && !!v;
          if (valid) { b.used(`rdp valid credentials for ${a.domain ? a.domain + "\\" : ""}${a.user}`); b.emit({ event: "decoy_exploit", technique: "rdp_valid_credentials", command: a.user }); }
          tls.end(tsRequest(ver, { error: valid ? 0xc000015b : 0xc000006d }));
        }
      });
    };
    sock.on("data", onRaw);
    sock.on("error", () => sock.destroy());
  };
}
