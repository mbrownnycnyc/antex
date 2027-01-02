// Deterministic SSH host key per decoy node: ECDSA P-256 derived from the shared secret and the node id.
// A decoy whose host key changes on every restart is a honeypot tell (known_hosts mismatch); storing keys
// would need a writable volume on every decoy container. Deriving them needs neither.
import { checkPrime, createECDH, createHmac, createPrivateKey, createPublicKey } from "node:crypto";
import { promisify } from "node:util";

const P256_N = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");

function der(tag: number, body: Buffer): Buffer {
  if (body.length < 128) return Buffer.concat([Buffer.from([tag, body.length]), body]);
  return Buffer.concat([Buffer.from([tag, 0x81, body.length]), body]);
}

// SEC1 "EC PRIVATE KEY" PEM (RFC 5915), which ssh2 and OpenSSH both read.
export function nodeHostKeyPem(secret: string, nodeId: string): string {
  for (let i = 0; i < 16; i++) {
    const d = createHmac("sha256", secret).update(`ssh-hostkey:${nodeId}:${i}`).digest();
    const k = BigInt("0x" + d.toString("hex"));
    if (k === 0n || k >= P256_N) continue;
    const ecdh = createECDH("prime256v1");
    ecdh.setPrivateKey(d);
    const pub = ecdh.getPublicKey(); // 65 bytes, uncompressed
    const oid = Buffer.from([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]); // prime256v1
    const seq = der(0x30, Buffer.concat([
      Buffer.from([0x02, 0x01, 0x01]),
      der(0x04, d),
      der(0xa0, oid),
      der(0xa1, der(0x03, Buffer.concat([Buffer.from([0x00]), pub]))),
    ]));
    const b64 = seq.toString("base64").match(/.{1,64}/g)!.join("\n");
    return `-----BEGIN EC PRIVATE KEY-----\n${b64}\n-----END EC PRIVATE KEY-----\n`;
  }
  throw new Error("could not derive a host key");
}

// A server installed from packages has an RSA, an ECDSA and an Ed25519 key, and ssh-keyscan shows all three. They
// are derived the same way; the RSA primes are searched from seeded numbers, once per process and node.
const sshStr = (b: Buffer | string) => { const x = Buffer.from(b as string), n = Buffer.alloc(4); n.writeUInt32BE(x.length); return Buffer.concat([n, x]); };
const big = (b: Buffer) => BigInt("0x" + b.toString("hex"));
const bytesOf = (n: bigint) => { const h = n.toString(16); return Buffer.from(h.length % 2 ? "0" + h : h, "hex"); };
const int = (n: bigint) => { const b = bytesOf(n); return b[0] & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b; };
const derInt = (n: bigint) => { const b = int(n), l = b.length < 128 ? [b.length] : b.length < 256 ? [0x81, b.length] : [0x82, b.length >> 8, b.length & 255]; return Buffer.concat([Buffer.from([0x02, ...l]), b]); };
const stream = (secret: string, label: string, n: number) => Buffer.concat(Array.from({ length: Math.ceil(n / 64) }, (_x, i) => createHmac("sha512", secret).update(`${label}:${i}`).digest())).subarray(0, n);
const SMALL = (() => { const out: number[] = []; for (let i = 3; out.length < 400; i += 2) if (out.every((p) => i % p)) out.push(i); return out; })();
const isPrime = promisify(checkPrime) as (n: bigint) => Promise<boolean>;
async function prime(seed: Buffer): Promise<bigint> {
  seed[0] |= 0xc0; seed[seed.length - 1] |= 1;
  for (let n = big(seed); ; n += 2n) if (SMALL.every((p) => n % BigInt(p) !== 0n) && (n - 1n) % 65_537n !== 0n && (await isPrime(n))) return n;
}
const inverse = (a: bigint, m: bigint) => { let [r0, r1, s0, s1] = [m, a % m, 0n, 1n]; while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; } return ((s0 % m) + m) % m; };

export type HostKeys = { pems: string[]; lines: string[] }; // private keys for the server, public lines for /etc/ssh
const made = new Map<string, Promise<HostKeys>>();
export function nodeHostKeys(secret: string, nodeId: string): Promise<HostKeys> {
  const id = createHmac("sha256", secret).update(nodeId).digest("hex");
  let p = made.get(id);
  if (!p) made.set(id, (p = derive(secret, nodeId)));
  return p;
}
async function derive(secret: string, nodeId: string): Promise<HostKeys> {
  const ec = nodeHostKeyPem(secret, nodeId), ecPub = createPublicKey(ec).export({ format: "jwk" }), point = Buffer.concat([Buffer.from([4]), Buffer.from(ecPub.x!, "base64url"), Buffer.from(ecPub.y!, "base64url")]);
  const seed = stream(secret, `ssh-hostkey-ed25519:${nodeId}`, 32), edKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" }), edPub = Buffer.from(createPublicKey(edKey).export({ format: "jwk" }).x!, "base64url");
  const blob = Buffer.concat([sshStr("ssh-ed25519"), sshStr(edPub)]), check = stream(secret, `check:${nodeId}`, 4), body = Buffer.concat([check, check, blob, sshStr(Buffer.concat([seed, edPub])), sshStr("")]), pad = Buffer.from(Array.from({ length: (8 - (body.length % 8)) % 8 }, (_x, i) => i + 1));
  const ed = Buffer.concat([Buffer.from("openssh-key-v1\0"), sshStr("none"), sshStr("none"), sshStr(""), Buffer.from([0, 0, 0, 1]), sshStr(blob), sshStr(Buffer.concat([body, pad]))]);
  const [a, b] = await Promise.all([prime(stream(secret, `ssh-hostkey-rsa-p:${nodeId}`, 192)), prime(stream(secret, `ssh-hostkey-rsa-q:${nodeId}`, 192))]), [p, q] = a > b ? [a, b] : [b, a], n = p * q, e = 65_537n, d = inverse(e, (p - 1n) * (q - 1n));
  const seq = Buffer.concat([0n, n, e, d, p, q, d % (p - 1n), d % (q - 1n), inverse(q, p)].map(derInt)), rsa = Buffer.concat([Buffer.from([0x30, 0x82, seq.length >> 8, seq.length & 255]), seq]);
  const pem = (t: string, x: Buffer, w: number) => `-----BEGIN ${t}-----\n${x.toString("base64").match(new RegExp(`.{1,${w}}`, "g"))!.join("\n")}\n-----END ${t}-----\n`, line = (t: string, x: Buffer) => `${t} ${x.toString("base64")}`;
  return {
    pems: [pem("RSA PRIVATE KEY", rsa, 64), ec, pem("OPENSSH PRIVATE KEY", ed, 70)],
    lines: [line("ssh-rsa", Buffer.concat([sshStr("ssh-rsa"), sshStr(int(e)), sshStr(int(n))])), line("ecdsa-sha2-nistp256", Buffer.concat([sshStr("ecdsa-sha2-nistp256"), sshStr("nistp256"), sshStr(point)])), line("ssh-ed25519", blob)],
  };
}
