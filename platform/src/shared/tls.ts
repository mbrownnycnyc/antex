// Optional native TLS for the console: ANTEX_TLS_CERT + ANTEX_TLS_KEY (PEM file paths).
// Both unset -> null (plain HTTP, the DSM reverse proxy is the alternative). Exactly one set -> throws (fail closed).
import { readFileSync } from "node:fs";

export type TlsFiles = { cert: Buffer; key: Buffer };

export function tlsFromEnv(env: Record<string, string | undefined>, prefix = "ANTEX"): TlsFiles | null {
  const certPath = (env[`${prefix}_TLS_CERT`] ?? "").trim(), keyPath = (env[`${prefix}_TLS_KEY`] ?? "").trim();
  if (!certPath && !keyPath) return null;
  if (!certPath || !keyPath) throw new Error(`${prefix}_TLS_CERT and ${prefix}_TLS_KEY must both be set (got only one)`);
  try {
    return { cert: readFileSync(certPath), key: readFileSync(keyPath) };
  } catch (e) {
    throw new Error(`cannot read TLS files (${certPath}, ${keyPath}): ${(e as Error).message}`);
  }
}
