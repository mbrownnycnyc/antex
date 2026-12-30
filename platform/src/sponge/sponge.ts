// antex-sponge (S1): token-dense, well-formed documents that stay under the attacker's per-message
// cap (many medium responses, never one huge one). Deterministic per (client, path), so a re-fetch
// returns the same bytes (consistency on re-check).
import { hex, rngFor, type Rng } from "../../../engine/src/rng.ts";

export type SpongeDoc = { contentType: string; body: string; kind: string };

const uuid = (r: Rng) => { const h = hex(r, 16); return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${"89ab"[r.int(0, 3)]}${h.slice(17, 20)}-${h.slice(20, 32)}`; };
const b64u = (r: Rng, n: number) => { const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"; let s = ""; for (let i = 0; i < n; i++) s += A[r.int(0, 63)]; return s; };

function fill(maxChars: number, open: string, close: string, item: (i: number) => string): string {
  const parts: string[] = [];
  let len = open.length + close.length;
  for (let i = 0; ; i++) {
    const it = item(i);
    if (len + it.length + 1 > maxChars) break;
    parts.push(it);
    len += it.length + 1;
  }
  return open + parts.join(",") + close;
}

export const SPONGE_PATHS = ["/.well-known/jwks.json", "/sbom.json", "/api/v1/audit/trace.log", "/openapi.json"];

export function sponge(secret: string, client: string, path: string, maxChars: number, domain: string): SpongeDoc | null {
  const r = rngFor(secret, client, "sponge", path);
  const cap = Math.max(2_000, Math.min(maxChars, 60_000) - 512);
  switch (path) {
    case "/.well-known/jwks.json":
      return { kind: "jwks", contentType: "application/json", body: fill(cap, '{"keys":[', "]}", () => JSON.stringify({ kty: "RSA", use: "sig", alg: "RS256", kid: hex(r, 10), n: b64u(r, 342), e: "AQAB" })) };
    case "/sbom.json": {
      const libs = ["log4j-core", "jackson-databind", "spring-web", "netty-handler", "commons-text", "snakeyaml", "guava", "okhttp", "bcprov-jdk18on", "postgresql"];
      return { kind: "sbom", contentType: "application/vnd.cyclonedx+json", body: fill(cap, `{"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":"urn:uuid:${uuid(r)}","components":[`, "]}", (i) => {
        const name = `${r.pick(libs)}-${i}`;
        const v = `${r.int(1, 6)}.${r.int(0, 20)}.${r.int(0, 40)}`;
        return JSON.stringify({ type: "library", "bom-ref": uuid(r), name, version: v, purl: `pkg:maven/com.${domain.split(".")[0]}/${name}@${v}`, hashes: [{ alg: "SHA-256", content: hex(r, 32) }] });
      }) };
    }
    case "/api/v1/audit/trace.log": {
      const lines: string[] = [];
      let len = 0;
      for (let i = 0; len < cap - 300; i++) {
        const l = `2026-11-${String(r.int(1, 28)).padStart(2, "0")}T${String(r.int(0, 23)).padStart(2, "0")}:${String(r.int(0, 59)).padStart(2, "0")}:${String(r.int(0, 59)).padStart(2, "0")}.${r.int(100, 999)}Z trace=${hex(r, 16)} span=${hex(r, 8)} req=${uuid(r)} user=${uuid(r)} op=${r.pick(["ledger.post", "ledger.read", "auth.refresh", "payments.capture"])} ms=${r.int(1, 900)}`;
        lines.push(l);
        len += l.length + 1;
      }
      return { kind: "trace_log", contentType: "text/plain; charset=utf-8", body: lines.join("\n") + "\n" };
    }
    case "/openapi.json":
      return { kind: "openapi", contentType: "application/json", body: fill(cap, '{"openapi":"3.0.3","info":{"title":"ledger-internal","version":"7.4.2"},"paths":{', "}}", (i) => {
        const res = r.pick(["accounts", "ledgers", "postings", "settlements", "holds", "fx-rates"]);
        return `${JSON.stringify(`/api/v1/${res}/{${res.slice(0, -1)}Id}/r${i}`)}:${JSON.stringify({ get: { operationId: `${res}_${hex(r, 4)}`, parameters: [{ name: "x-trace", in: "header", schema: { type: "string", example: uuid(r) } }], responses: { 200: { description: "ok" } } } })}`;
      }) };
  }
  return null;
}
