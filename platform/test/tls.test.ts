// Optional native TLS: env parsing (fail closed on half config) and a live HTTPS control server with Secure cookies.
// The live test needs an openssl binary to mint a throwaway cert; it is skipped (with a message) when there is none.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { request } from "node:https";
import type { AddressInfo } from "node:net";
import { Hub } from "../src/control/hub.ts";
import { createControl } from "../src/control/server.ts";
import { tlsFromEnv } from "../src/shared/tls.ts";

const dir = mkdtempSync(join(tmpdir(), "antex-tls-"));

function mintCert(): { cert: string; key: string } | null {
  const cert = join(dir, "c.pem"), key = join(dir, "k.pem");
  const r = spawnSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost"], { encoding: "utf8" });
  return r.status === 0 ? { cert, key } : null;
}

test("tlsFromEnv: unset is plain HTTP, half-set throws, both set reads files", () => {
  assert.equal(tlsFromEnv({}), null);
  assert.throws(() => tlsFromEnv({ ANTEX_TLS_CERT: "/x" }), /both be set/);
  assert.throws(() => tlsFromEnv({ ANTEX_TLS_KEY: "/x" }), /both be set/);
  assert.throws(() => tlsFromEnv({ ANTEX_TLS_CERT: join(dir, "nope"), ANTEX_TLS_KEY: join(dir, "nope2") }), /cannot read/);
  const f = join(dir, "f.pem"); writeFileSync(f, "x");
  const t = tlsFromEnv({ ANTEX_TLS_CERT: f, ANTEX_TLS_KEY: f });
  assert.ok(t && t.cert.length === 1);
});

test("control serves HTTPS and the session cookie is Secure", async (t) => {
  const pair = mintCert();
  if (!pair) { t.skip("openssl not found on PATH: live TLS test skipped"); rmSync(dir, { recursive: true, force: true }); return; }
  const tls = tlsFromEnv({ ANTEX_TLS_CERT: pair.cert, ANTEX_TLS_KEY: pair.key });
  const c = createControl(new Hub(dir), { dataDir: dir, ingestToken: "tls-ingest-token-0123456789", features: [], tls });
  c.accounts.create("tlsadmin", "tls-admin-password-1", "admin");
  await new Promise<void>((r) => c.server.listen(0, "127.0.0.1", () => r()));
  const port = (c.server.address() as AddressInfo).port;
  const res = await new Promise<{ status: number; cookie: string }>((resolve, reject) => {
    const body = JSON.stringify({ username: "tlsadmin", password: "tls-admin-password-1" });
    const rq = request({ host: "127.0.0.1", port, path: "/api/auth/login", method: "POST", rejectUnauthorized: false, headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) } }, (rs) => {
      rs.resume(); rs.on("end", () => resolve({ status: rs.statusCode ?? 0, cookie: String(rs.headers["set-cookie"] ?? "") }));
    });
    rq.on("error", reject); rq.end(body);
  });
  c.server.closeAllConnections?.(); c.server.close(); rmSync(dir, { recursive: true, force: true });
  assert.equal(res.status, 200);
  assert.match(res.cookie, /; Secure/);
});
