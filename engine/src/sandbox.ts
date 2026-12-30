// Sandbox hand-off (MITRE Engage EAC0013 Malware Detonation). ANTEX captures what attackers upload and never
// runs it. When the operator configures one, each new payload goes to the operator's own malware sandbox:
//   url    multipart POST (field `file`), e.g. CAPE/Cuckoo `/apiv2/tasks/create/file/`; the reply's task id is logged
//   spool  a directory the sandbox watches: <sha256>.bin plus <sha256>.json, mode 0600
// Both are off by default. RoE: the sandbox is the defender's own system. A public address is refused, so
// attacker files (which may hold third-party data) cannot leave for a public scanning service by accident.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { isIP } from "node:net";
import { BoundedMap } from "./bounded.ts";

export type SandboxConfig = { url?: string; token?: string; spool?: string; maxBytes?: number; spoolMaxBytes?: number; perHour?: number; fetchFn?: typeof fetch; now?: () => number };
export type Payload = { data: Buffer; name: string; client: string; node: string; source: string };
export type HandOff = { event: "payload_captured" | "sandbox_submitted" | "sandbox_error"; sha256: string; bytes: number; [k: string]: unknown };

const MB = 1_048_576;

export function privateAddress(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (isIP(h) === 4) { const [a, b] = h.split(".").map(Number); return a === 10 || a === 127 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b < 128); }
  if (isIP(h) === 6) return h === "::1" || /^f[cd]/.test(h);
  return !h.includes(".") || /\.(internal|lan|local|home\.arpa)$/.test(h); // a container name or a private zone
}

export function sandboxFromEnv(env: Record<string, string | undefined>, readFile: (p: string) => string): SandboxConfig | null {
  const url = env.ANTEX_SANDBOX_URL?.trim(), spool = env.ANTEX_SANDBOX_SPOOL?.trim();
  if (!url && !spool) return null;
  if (url) {
    const u = new URL(url);
    if (!/^https?:$/.test(u.protocol)) throw new Error("ANTEX_SANDBOX_URL must be http(s)");
    if (!privateAddress(u.hostname) && env.ANTEX_SANDBOX_OWNED !== "1") throw new Error(`ANTEX_SANDBOX_URL host ${u.hostname} is not a private address; set ANTEX_SANDBOX_OWNED=1 only if you operate it`);
  }
  const token = env.ANTEX_SANDBOX_TOKEN_FILE ? readFile(env.ANTEX_SANDBOX_TOKEN_FILE).trim() : env.ANTEX_SANDBOX_TOKEN;
  return { url: url || undefined, spool: spool || undefined, token: token || undefined };
}

export class Sandbox {
  private readonly c: SandboxConfig;
  private seen = new BoundedMap<string, true>(10_000);
  private recent: number[] = [];
  constructor(c: SandboxConfig = {}) { this.c = c; if (c.spool) mkdirSync(c.spool, { recursive: true, mode: 0o700 }); }

  get enabled(): boolean { return Boolean(this.c.url || this.c.spool); }

  // Reports every capture; submits each distinct payload once.
  async take(p: Payload, report: (e: HandOff) => void): Promise<void> {
    if (!p.data.length) return;
    const sha256 = createHash("sha256").update(p.data).digest("hex"), bytes = p.data.length;
    const name = p.name.replace(/[^\w.@+-]+/g, "_").slice(-120) || "payload";
    const at = { sha256, bytes };
    report({ event: "payload_captured", ...at, name, source: p.source, seen: this.seen.has(sha256) });
    if (!this.enabled || this.seen.has(sha256)) return;
    const now = (this.c.now ?? Date.now)();
    this.recent = this.recent.filter((t) => t > now - 3_600_000);
    if (bytes > (this.c.maxBytes ?? MB)) return report({ event: "sandbox_error", ...at, error: "payload is larger than the limit" });
    if (this.recent.length >= (this.c.perHour ?? 60)) return report({ event: "sandbox_error", ...at, error: "hourly submission limit reached" });
    this.recent.push(now);
    this.seen.set(sha256, true);
    const meta = { sha256, bytes, name, client: p.client, node: p.node, source: p.source, captured_at: new Date(now).toISOString() };
    try {
      if (this.c.spool) { this.toSpool(sha256, p.data, meta); report({ event: "sandbox_submitted", ...at, to: "spool" }); }
      if (this.c.url) report({ event: "sandbox_submitted", ...at, to: "http", task: await this.post(p.data, name) });
    } catch (e) {
      this.seen.delete(sha256); // tried again on the next capture
      report({ event: "sandbox_error", ...at, error: (e as Error).message.slice(0, 200) });
    }
  }

  private toSpool(sha: string, data: Buffer, meta: object): void {
    const dir = this.c.spool!, file = join(dir, `${sha}.bin`);
    if (existsSync(file)) return;
    const used = readdirSync(dir).reduce((n, f) => n + statSync(join(dir, f)).size, 0);
    if (used + data.length > (this.c.spoolMaxBytes ?? 200 * MB)) throw new Error("spool directory is full");
    for (const [name, body] of [[`${sha}.bin`, data], [`${sha}.json`, JSON.stringify(meta, null, 1) + "\n"]] as const) {
      writeFileSync(join(dir, name + ".tmp"), body, { mode: 0o600 });
      renameSync(join(dir, name + ".tmp"), join(dir, name));
    }
  }

  private async post(data: Buffer, name: string): Promise<string | null> {
    const form = new FormData();
    form.set("file", new Blob([new Uint8Array(data)]), name);
    const r = await (this.c.fetchFn ?? fetch)(this.c.url!, { method: "POST", body: form, redirect: "error", headers: this.c.token ? { authorization: `Token ${this.c.token}` } : {}, signal: AbortSignal.timeout(20_000) });
    if (!r.ok) throw new Error(`sandbox answered ${r.status}`);
    const j = (await r.json().catch(() => null)) as { task_id?: unknown; data?: { task_ids?: unknown[] } } | null;
    const id = j?.data?.task_ids?.[0] ?? j?.task_id;
    return id === undefined || id === null ? null : String(id).slice(0, 64);
  }
}
