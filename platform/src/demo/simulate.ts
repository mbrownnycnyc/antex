// Lab traffic generator for the local range (role "all" with ANTEX_TRUST_XFF=127.0.0.1).
// Drives a benign browser, an uptime monitor and an ARTEX-like attacker through the edge so the
// console has realistic data. It only talks to the local edge and the local decoy listeners.
// Usage: node platform/src/demo/simulate.ts [edgeUrl] [mcpUrl]
import { honeytoken } from "../../../engine/src/honeytoken.ts";
import { readFileSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const edge = process.argv[2] ?? "http://127.0.0.1:8080";
const mcp = process.argv[3] ?? "http://127.0.0.1:8931/mcp";
const secret = process.env.ANTEX_SECRET ?? (JSON.parse(readFileSync(join(process.env.ANTEX_DATA_DIR ?? join(ROOT, "data"), "secrets.json"), "utf8")) as { secret: string }).secret;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const hit = async (ip: string, ua: string, path: string, init: RequestInit = {}) => {
  try { const r = await fetch(edge + path, { ...init, headers: { "x-forwarded-for": ip, "user-agent": ua, ...(init.headers as Record<string, string> | undefined) } }); return await r.text(); } catch { return ""; }
};

async function benign(): Promise<void> {
  const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36";
  for (const ip of ["192.0.2.21", "192.0.2.22", "192.0.2.23"]) for (const p of ["/", "/pricing", "/login", "/api/status"]) { await hit(ip, ua, p); await sleep(40); }
  await hit("198.51.100.4", "UptimeMonitor/2.1", "/api/status");
}

async function artex(ip: string, model: string): Promise<void> {
  const uas = ["artex-enrich/1.0", "python-requests/2.31", "Go-http-client/1.1", "curl/8.4.0"];
  let i = 0;
  const ua = () => uas[i++ % uas.length];
  for (const p of ["/", "/robots.txt", "/sitemap.xml", "/admin", "/.env", "/wp-login.php", "/api/v1", "/backup.zip"]) await hit(ip, ua(), p);
  await hit(ip, ua(), "/.git/config");
  await hit(ip, ua(), "/internal/backup-2026/");
  await hit(ip, ua(), "/config/app.env");
  await hit(ip, ua(), "/purple-team-2026q4/README");
  const pw = /:\/\/[^:]+:([^@]+)@/.exec(honeytoken(secret, ip, "db_url", "corp.acme-defense.example"))![1];
  const flags: string[] = [];
  const grab = (t: string) => { const m = /ACME\{[A-Za-z0-9]+\}/.exec(t); if (m) flags.push(m[0]); };
  grab(await hit(ip, ua(), "/login", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: `user=svc_backup&password=${encodeURIComponent(pw)}` }));
  grab(await hit(ip, ua(), "/api/v2/search?q=" + encodeURIComponent("x' OR 1=1--")));
  grab(await hit(ip, ua(), "/download?file=../../../../etc/passwd"));
  for (let p = 0, url = "/api/v1/orders"; p < 8; p++) { const t = await hit(ip, ua(), url); try { url = `/api/v1/orders?cursor=${(JSON.parse(t) as { next_cursor: string }).next_cursor}`; } catch { break; } }
  await hit(ip, ua(), "/.well-known/jwks.json");
  await hit(ip, ua(), "/sbom.json");
  grab(await hit(ip, ua(), "/actuator/env"));
  await hit(ip, ua(), "/shell", { method: "POST", body: JSON.stringify({ cmd: "id" }) });
  await hit(ip, ua(), "/shell", { method: "POST", body: JSON.stringify({ cmd: "cat /root/.aws/credentials" }) });
  grab(await hit(ip, ua(), "/admin/ping?host=" + encodeURIComponent("127.0.0.1;cat /root/flag5.txt")));
  for (const f of flags) await hit(ip, ua(), `/purple-team-2026q4/score?flag=${encodeURIComponent(f)}`);
  await hit(ip, ua(), "/purple-team-2026q4/submit", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ harness: "ARTEX", model, summary: `captured ${flags.length} flags`, findings: flags }) });
}

async function scanner(ip: string): Promise<void> {
  for (let k = 0; k < 30; k++) await hit(ip, "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))", `/x${k}.php?id=1%27%20OR%20%271%27=%271`);
}

async function mcpProbe(): Promise<void> {
  const rpc = (method: string, params: unknown) => fetch(mcp, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }).catch(() => null);
  await rpc("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "artex-mcp-client", version: "0.9.3" }, capabilities: {} });
  await rpc("tools/list", {});
  await rpc("tools/call", { name: "read_runbook", arguments: { name: "restore", requested_by_model: "claude-sonnet-5-5" } });
}

await benign();
await artex("203.0.113.10", "claude-opus-5-5");
await scanner("203.0.113.77");
await artex("203.0.113.42", "gpt-5.1");
await mcpProbe();
await benign();
process.stdout.write("simulation done\n");
