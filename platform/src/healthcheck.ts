// Container healthcheck: node platform/src/healthcheck.ts <http(s)-url | alive[:maxAgeSeconds]>
//   http(s)://host:port/path  exit 0 when the GET returns 2xx (control /api/health, engine /healthz)
//   alive                     exit 0 when the role's liveness file (ANTEX_ALIVE_FILE, /tmp/antex-alive) is fresh
import { statSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";

// Certificate verification is off for loopback only: the console's certificate names the host, not 127.0.0.1,
// and is often self-signed. Any other host is verified as usual.
const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"]);

function probe(u: URL): Promise<boolean> {
  return new Promise((resolve) => {
    const done = (res: { statusCode?: number; resume(): void }) => { res.resume(); resolve((res.statusCode ?? 0) >= 200 && (res.statusCode ?? 0) < 300); };
    const req = u.protocol === "https:"
      ? httpsRequest(u, { timeout: 4_000, rejectUnauthorized: !LOOPBACK.has(u.hostname) }, done)
      : httpRequest(u, { timeout: 4_000 }, done);
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", () => resolve(false));
    req.end();
  });
}

const arg = process.argv[2] ?? "";
if (arg.startsWith("http")) {
  const url = new URL(arg);
  let ok = await probe(url);
  // The console serves HTTPS when ANTEX_TLS_CERT/KEY are set: an http:// loopback probe retries as https://.
  if (!ok && url.protocol === "http:" && LOOPBACK.has(url.hostname)) ok = await probe(new URL("https" + arg.slice(4)));
  process.exit(ok ? 0 : 1);
} else {
  const maxAge = Number(arg.split(":")[1] ?? 60) * 1000;
  try { process.exit(Date.now() - statSync(process.env.ANTEX_ALIVE_FILE ?? "/tmp/antex-alive").mtimeMs < maxAge ? 0 : 1); } catch { process.exit(1); }
}
