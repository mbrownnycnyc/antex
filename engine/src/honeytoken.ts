// Deterministic per-session honeytokens (L3, D4). Values are inert outside the shadow; the
// control plane registers every issued value (event `honeytoken_issued`) so first use alerts.
// Where the canary registry provides real canary credentials (e.g. a zero-permission IAM user),
// those override these generated values.
import { hmac } from "./rng.ts";

export type HoneyKind = "aws_key" | "db_url" | "jwt_secret" | "api_key";
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function b32(s: string, n: number): string {
  let out = "";
  for (let i = 0; out.length < n; i++) out += B32[s.charCodeAt(i % s.length) % 32];
  return out;
}

export function honeytoken(secret: string, sid: string, kind: HoneyKind, domain: string): string {
  const h = hmac(secret, `honey:${kind}:${sid}`);
  switch (kind) {
    case "aws_key": return `AKIA${b32(h, 16)}`;
    case "db_url": return `postgres://svc_backup:${h.slice(0, 20)}@db-backup-01.int.${domain}:5432/prod`;
    case "jwt_secret": return h.slice(0, 43);
    case "api_key": return `sk_live_${h.slice(0, 32)}`;
  }
}
