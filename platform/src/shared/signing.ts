// Ed25519 signing of policy approvals (same scheme as ARTREKHA PolicySigner, no dependencies).
// A signature covers {hash, drafter, approver, signed_at}; the edge verifies it with the public key
// before it will serve anything from the policy.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { canonical } from "./policy.ts";

export type Approval = { hash: string; drafter: string; approver: string; signed_at: string };
export type SignedApproval = Approval & { signature: string; key_fingerprint: string };

export class Signer {
  readonly publicKeyPem: string;
  readonly fingerprint: string;
  private readonly priv: KeyObject;
  /** X2: when set and it returns false, signing fails closed (clock untrustworthy). */
  clockGuard?: () => boolean;
  /** X3: when set and it returns false, signing fails closed (this key is revoked/expired). */
  keyGuard?: () => boolean;

  constructor(keysDir?: string) {
    const privPath = keysDir ? join(keysDir, "policy-signing.pem") : "";
    if (keysDir && existsSync(privPath)) {
      this.priv = createPrivateKey(readFileSync(privPath, "utf8"));
    } else {
      this.priv = generateKeyPairSync("ed25519").privateKey;
      if (keysDir) {
        mkdirSync(keysDir, { recursive: true });
        writeFileSync(privPath, this.priv.export({ type: "pkcs8", format: "pem" }).toString(), { mode: 0o600 });
      }
    }
    this.publicKeyPem = createPublicKey(this.priv).export({ type: "spki", format: "pem" }).toString();
    if (keysDir) writeFileSync(join(keysDir, "policy-public.pem"), this.publicKeyPem);
    this.fingerprint = createHash("sha256").update(this.publicKeyPem).digest("hex").slice(0, 16);
  }

  sign(a: Approval): SignedApproval {
    if (this.clockGuard && !this.clockGuard()) throw new Error("refusing to sign: clock is unhealthy (X2 fail-closed)");
    if (this.keyGuard && !this.keyGuard()) throw new Error("refusing to sign: signing key is revoked or expired (X3 fail-closed)");
    const signature = sign(null, Buffer.from(canonical(a)), this.priv).toString("base64");
    return { ...a, signature, key_fingerprint: this.fingerprint };
  }
}

// X3: verifiers may pass a keyring; a revoked or past-not_after key is rejected before the signature is
// even checked. The keyring is optional, so existing callers keep their behavior.
export function verifyApproval(
  s: SignedApproval,
  publicKeyPem: string,
  keyring?: { isKeyValid(fingerprint: string, signedAt?: string): { valid: boolean; reason?: string } },
): boolean {
  try {
    if (keyring && !keyring.isKeyValid(s.key_fingerprint, s.signed_at).valid) return false;
    const { signature, key_fingerprint: _f, ...a } = s;
    return verify(null, Buffer.from(canonical(a)), createPublicKey(publicKeyPem), Buffer.from(signature, "base64"));
  } catch {
    return false;
  }
}

// Separation of duties: the approver may not be the drafter (RoE 1, two-person rule).
export function sodOk(drafter: string, approver: string): boolean {
  return drafter.trim().toLowerCase() !== approver.trim().toLowerCase();
}
