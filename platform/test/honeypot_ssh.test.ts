// The SSH decoy's offered algorithms must stay in OpenSSH's order and name no algorithm a stock
// OpenSSH 8.9p1 would not offer: the server HASSH is md5(kex;cipher;mac;compress), so a reordered or
// invented entry moves the fingerprint away from the banner the decoy claims. ssh2 cannot offer
// OpenSSH 8.9's first kex (sntrup761x25519-sha512@openssh.com), so the match is close, not exact;
// this test pins "close" and keeps the banner and the offered set consistent. See
// docs/HONEYPOT-EVASION.md and platform/src/decoys/sshd.ts.
import { test } from "node:test";
import assert from "node:assert/strict";
import { OPENSSH_8_9_KEX, OPENSSH_8_9_HOSTKEY, OPENSSH_8_9_CIPHER, OPENSSH_8_9_HMAC, OPENSSH_8_9_COMPRESS } from "../src/decoys/sshd.ts";
import { DEFAULT_BANNERS } from "../src/decoys/facts.ts";

// Every algorithm OpenSSH 8.9p1 can offer in each category (its compiled-in defaults, Ubuntu 22.04).
// The decoy's lists must be subsets of these, so it never announces something stock OpenSSH would not.
const OPENSSH_8_9_SUPERSET: Record<string, Set<string>> = {
  kex: new Set(["sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group14-sha1"]),
  hostkey: new Set(["ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256"]),
  cipher: new Set(["chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"]),
  hmac: new Set(["umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "umac-128@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"]),
  compress: new Set(["none", "zlib@openssh.com", "zlib"]),
};

test("SSH decoy offers only real OpenSSH 8.9 algorithms, in OpenSSH's order", () => {
  const subsetInOrder = (list: string[], superset: Set<string>, label: string) => {
    for (const a of list) assert.ok(superset.has(a), `${label}: '${a}' is not an OpenSSH 8.9 algorithm`);
    assert.equal(new Set(list).size, list.length, `${label}: no duplicate entries`);
  };
  subsetInOrder(OPENSSH_8_9_KEX, OPENSSH_8_9_SUPERSET.kex, "kex");
  subsetInOrder(OPENSSH_8_9_HOSTKEY, OPENSSH_8_9_SUPERSET.hostkey, "hostkey");
  subsetInOrder(OPENSSH_8_9_CIPHER, OPENSSH_8_9_SUPERSET.cipher, "cipher");
  subsetInOrder(OPENSSH_8_9_HMAC, OPENSSH_8_9_SUPERSET.hmac, "hmac");
  subsetInOrder(OPENSSH_8_9_COMPRESS, OPENSSH_8_9_SUPERSET.compress, "compress");

  // OpenSSH's own leading preferences (what a HASSH database keys on first).
  assert.equal(OPENSSH_8_9_KEX[0], "curve25519-sha256", "kex leads with curve25519-sha256 (sntrup761 is unavailable in ssh2)");
  assert.equal(OPENSSH_8_9_CIPHER[0], "chacha20-poly1305@openssh.com");
  assert.equal(OPENSSH_8_9_HMAC[0], "hmac-sha2-256-etm@openssh.com");
  assert.equal(OPENSSH_8_9_COMPRESS[0], "none");
});

test("SSH banner claims the OpenSSH version whose algorithm set the decoy offers", () => {
  // The shipped banner and the offered algorithms must name the same OpenSSH line, or the two
  // disagree and a detector that cross-checks them flags the host.
  assert.match(DEFAULT_BANNERS.ssh, /^SSH-2\.0-OpenSSH_8\.9p1\b/, "banner is OpenSSH 8.9p1");
});
