// Container audit (MITRE Engage EAC0003). An ANTEX container runs one program. Any other process in its PID
// namespace means that somebody got out of the emulation (or that an operator ran `docker exec`). The scan
// reads /proc only and reports each new process once; it stops nothing.
import { readFileSync, readdirSync, readlinkSync, existsSync } from "node:fs";
import { join } from "node:path";

export type Proc = { pid: number; ppid: number; exe: string; cmdline: string };

export function listProcs(proc = "/proc"): Proc[] {
  const out: Proc[] = [];
  for (const d of readdirSync(proc)) {
    if (!/^\d+$/.test(d)) continue;
    try {
      const status = readFileSync(join(proc, d, "status"), "utf8");
      const cmdline = readFileSync(join(proc, d, "cmdline"), "utf8").split("\0").join(" ").trim();
      let exe = "";
      try { exe = readlinkSync(join(proc, d, "exe")); } catch { /* another user's process, or gone */ }
      out.push({ pid: Number(d), ppid: Number(/^PPid:\s+(\d+)/m.exec(status)?.[1] ?? 0), exe, cmdline });
    } catch { /* ended while reading */ }
  }
  return out;
}

const EXPECTED = [
  /^\S*node platform\/src\/healthcheck\.ts \S+$/, // HEALTHCHECK
  /^(\S*\/)?ip (-\S+ )*(addr|address|route|rule|link)\b/, // AddressManager (adjacent decoys)
  /^\S*(docker-init|tini|catatonit)\b/, // `init: true`
];

export function unexpected(procs: Proc[], self: number): Proc[] {
  return procs.filter((p) => p.pid !== self && p.cmdline !== "" && !EXPECTED.some((re) => re.test(p.cmdline)));
}

export const inContainer = (): boolean => existsSync("/.dockerenv") || existsSync("/run/.containerenv");

export class ContainerAudit {
  private known = new Set<string>();
  private readonly proc: string;
  private readonly self: number;
  constructor(o: { proc?: string; self?: number } = {}) { this.proc = o.proc ?? "/proc"; this.self = o.self ?? process.pid; }

  scan(): Proc[] {
    const now = unexpected(listProcs(this.proc), this.self);
    const key = (p: Proc) => `${p.pid} ${p.cmdline}`;
    const fresh = now.filter((p) => !this.known.has(key(p)));
    this.known = new Set(now.map(key));
    return fresh;
  }
}
