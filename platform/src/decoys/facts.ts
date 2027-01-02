// What the machine behind a decoy node says about itself: system, kernel, memory, start time, versions. Every
// service states some of these, and an attacker compares them, so they come from one place (the engine's host).
// Without an engine (observe mode, tests) the decoys keep to one plain Ubuntu host.
import type { DeepCtx } from "./deep.ts";

export type Facts = {
  hostname: string; short: string; os: string; os_id: string; os_version: string; codename: string; kernel: string; ip: string; cpus: number; mem_kb: number; mem_available_kb: number; boot: number; load: number[]; disk: { total: number; used: number; avail: number }; // kB
  postgres_version: string; mysql_version: string; http_server: string; ssh: string;
};
const cache = new WeakMap<object, { at: number; f: Facts; real: boolean }>();
const START = Date.now();

// The banners a decoy node shows when the engine states no others. Every one is a current,
// supported release, deliberately NOT any honeypot product's shipped default: the static signature
// engines of ARTEX-ymh and SECPTX (Josh Gomez, "How Agentic Offensive Frameworks Spot Your
// Honeypots", detect.fyi, 2026-12; Appendix A) match Cowrie's OpenSSH_6.0p1, OpenCanary's
// OpenSSH_5.1p1 / Apache 2.2.22 / MySQL 5.5.43, and the like. platform/test/honeypot_signatures
// keeps these clear of that list; change one only after re-checking it there.
export const DEFAULT_BANNERS = {
  os: "Ubuntu 22.04.4 LTS", os_id: "ubuntu", os_version: "22.04", codename: "jammy", kernel: "5.15.0-119-generic",
  postgres_version: "16.4 (Ubuntu 16.4-1.pgdg22.04+1)", mysql_version: "8.0.39-0ubuntu0.22.04.1",
  http_server: "Apache/2.4.52 (Ubuntu)", ssh: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
} as const;

export async function facts(ctx: DeepCtx): Promise<Facts> {
  const n = ctx.node(), key = ctx.call as unknown as object, hit = cache.get(key);
  if (hit && Date.now() - hit.at < (hit.real ? 20_000 : 2_000)) return hit.f;
  const r = await ctx.call<Partial<Facts>>("banner", "0.0.0.0"), host = r?.hostname ?? n.hostname ?? "app-01";
  const f: Facts = {
    ...DEFAULT_BANNERS, ip: n.ip, cpus: 4, mem_kb: 8_151_232, mem_available_kb: 5_480_112, boot: START - 41 * 86_400_000 - 21_733_000, load: [0.08, 0.05, 0.01], disk: { total: 40_470_732, used: 11_804_516, avail: 28_463_860 },
    ...Object.fromEntries(Object.entries(r ?? {}).filter(([, v]) => v !== undefined && v !== null)), hostname: host, short: host.split(".")[0],
  } as Facts;
  cache.set(key, { at: Date.now(), f, real: r?.boot !== undefined });
  return f;
}
