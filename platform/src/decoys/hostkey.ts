// Deterministic SSH host key per decoy node: ECDSA P-256 derived from the shared secret and the node id.
// A decoy whose host key changes on every restart is a honeypot tell (known_hosts mismatch); storing keys
// would need a writable volume on every decoy container. Deriving them needs neither.
import { createECDH, createHmac } from "node:crypto";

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
