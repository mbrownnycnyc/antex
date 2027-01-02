// Latency fingerprinting defence (TECHNIQUES E2). A real `id` returns in under a millisecond;
// an LLM call takes 300 ms - 2 s. So cheap commands are NEVER sent to the LLM: they are answered
// from the state store in a few ms. Only heavy commands (whose real latency is seconds anyway)
// may be LLM-backed, and their response is padded to a realistic floor.
import type { Rng } from "./rng.ts";
import type { StateStore } from "./state.ts";

export type CmdClass = "cheap" | "medium" | "heavy";

const CHEAP = /^(id|whoami|pwd|hostname|uname|ls|cat|echo|date|uptime|env|printenv|groups|tty|w|who|arch|nproc)\b/;
const HEAVY = /^(find|grep|rg|tar|zip|gzip|mysqldump|pg_dump|mysql|psql|curl|wget|apt|apt-get|yum|dnf|pip|npm|git|nmap|ssh|scp|rsync|du|make|docker|kubectl|aws|az|gcloud|sqlmap|hydra)\b/;
const HEAVY_FLAGS = /\s(-r|-R|--recursive)\b|\s\/\s*$|\s\/\s/;

export function classify(cmd: string): CmdClass {
  const c = cmd.trim().replace(/^sudo\s+/, "");
  if (HEAVY.test(c) || (/^(ls|cat|grep)\b/.test(c) && HEAVY_FLAGS.test(c))) return "heavy";
  if (CHEAP.test(c)) return "cheap";
  return "medium";
}

const RANGES: Record<CmdClass, [number, number]> = { cheap: [1, 5], medium: [30, 180], heavy: [900, 4_000] };

export function latencyTargetMs(cls: CmdClass, r: Rng): number {
  const [a, b] = RANGES[cls];
  return r.int(a, b);
}

// Only commands whose real latency can hide an LLM call may use it.
export function llmEligible(cls: CmdClass): boolean {
  return cls === "heavy";
}

export type Identity = { user: string; uid: number; host: string; kernel: string; cwd: string };

// Deterministic answers from the state store. null = no grounded answer exists.
export function cheapAnswer(cmd: string, sid: string, st: StateStore, who: Identity): string | null {
  const parts = cmd.trim().split(/\s+/);
  const arg = parts.slice(1).find((p) => !p.startsWith("-"));
  switch (parts[0]) {
    case "whoami": return who.user + "\n";
    case "id": return `uid=${who.uid}(${who.user}) gid=${who.uid}(${who.user}) groups=${who.uid}(${who.user})\n`;
    case "pwd": return who.cwd + "\n";
    case "hostname": return who.host + "\n";
    case "uname": {
      const f = parts.slice(1).join("").replace(/-/g, "") || "s";
      if (f.includes("a")) return `Linux ${who.host} ${who.kernel} #1 SMP x86_64 GNU/Linux\n`;
      const v: [string, string][] = [["s", "Linux"], ["n", who.host], ["r", who.kernel], ["v", "#1 SMP"], ["m", "x86_64"], ["o", "GNU/Linux"]];
      return /^[snrvmo]+$/.test(f) ? v.filter(([k]) => f.includes(k)).map(([, x]) => x).join(" ") + "\n" : null;
    }
    case "ls": {
      const dir = arg ? (arg.startsWith("/") ? arg : `${who.cwd.replace(/\/$/, "")}/${arg}`) : who.cwd;
      if (st.get(sid, "file", dir)) return dir.split("/").pop() + "\n";
      if (!st.get(sid, "dir", dir)) return null;
      const names = st.children(sid, dir).map((f) => f.key.split("/").pop()).sort();
      return names.length ? names.join("  ") + "\n" : "";
    }
    case "cat": {
      if (!arg) return null;
      const f = st.get(sid, "file", arg.startsWith("/") ? arg : `${who.cwd.replace(/\/$/, "")}/${arg}`);
      const body = (f?.value as { content?: string } | undefined)?.content;
      return typeof body === "string" ? body : null;
    }
    case "ps": {
      const rows = st.list(sid, "process").map((f) => {
        const v = f.value as { user?: string; binary: string; args?: string };
        return `${(v.user ?? "root").padEnd(9)}${f.key.padStart(6)}  0.0  0.4 ?        Ss   00:00 ${v.binary}${v.args ? " " + v.args : ""}`;
      });
      return ["USER        PID %CPU %MEM TTY      STAT  TIME COMMAND", ...rows].join("\n") + "\n";
    }
    case "ss":
    case "netstat": {
      const rows = st.list(sid, "port").map((f) => `LISTEN 0      128          0.0.0.0:${f.key.split("/")[1]}        0.0.0.0:*`);
      return ["State  Recv-Q Send-Q Local Address:Port Peer Address:Port", ...rows].join("\n") + "\n";
    }
    // Written by the activity generator (activity.ts); absent in a world without a cast.
    case "last":
    case "who":
    case "w": {
      const f = st.get(sid, "banner", parts[0] === "last" ? "cmd:last" : "cmd:who");
      return typeof f?.value === "string" ? f.value : null;
    }
    default: return null;
  }
}
