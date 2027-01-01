// Per-attacker "truth" of the decoy world (HONEYPOT_STRAT A2/R3). First write wins: once a
// file, process, port or credential exists for a session, every later answer must agree with
// it. LLM proposals that contradict a locked fact are rejected, never merged.
import { BoundedMap, capFrom } from "./bounded.ts";
const SESSION_CAP = capFrom(process.env.ANTEX_MAX_SESSIONS, 20_000); // per-session maps, bounded (bounded.ts)

export type FactKind = "file" | "dir" | "process" | "port" | "cred" | "banner" | "persona" | "motive" | "kv";
export type FactSource = "seed" | "engine" | "llm";
export type Fact = { kind: FactKind; key: string; value: unknown; source: FactSource; at: number };
export type ProposedFact = { kind: FactKind; key: string; value: unknown };
export type LockResult = { ok: true; fact: Fact } | { ok: false; reason: string; existing?: Fact };

const KINDS: readonly FactKind[] = ["file", "dir", "process", "port", "cred", "banner", "persona", "motive", "kv"];
const LLM_KINDS: readonly FactKind[] = ["file", "dir", "process", "port"]; // LLM may never mint creds or personas

export function isFactKind(k: unknown): k is FactKind {
  return typeof k === "string" && (KINDS as readonly string[]).includes(k);
}

function parentDirs(path: string): string[] {
  const parts = path.split("/").filter(Boolean);
  const out: string[] = ["/"];
  for (let i = 1; i < parts.length; i++) out.push("/" + parts.slice(0, i).join("/"));
  return out;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
// Per-session world budget: an intruder writing files in a loop fills the disk, not the engine's heap.
export const FULL = "No space left on device";
const MAX_FACTS = capFrom(process.env.ANTEX_MAX_FACTS_PER_SESSION, 5_000);
const MAX_BYTES = capFrom(process.env.ANTEX_MAX_BYTES_PER_SESSION, 8 * 1_048_576);
const factBytes = (f: { key: string; value: unknown }) => {
  const v = f.value as { content?: unknown; b64?: unknown } | null;
  return f.key.length + (typeof v?.content === "string" ? v.content.length : 64) + (typeof v?.b64 === "string" ? v.b64.length : 0);
};

export class StateStore {
  private sessions = new BoundedMap<string, Map<string, Fact>>(SESSION_CAP);
  private journal?: (sid: string, f: Fact) => void;
  private now: () => number;

  constructor(opts: { journal?: (sid: string, f: Fact) => void; now?: () => number } = {}) {
    this.journal = opts.journal;
    this.now = opts.now ?? Date.now;
  }

  private bytes = new WeakMap<Map<string, Fact>, number>(); // content bytes per session world (lazy)
  private used(m: Map<string, Fact>): number {
    let b = this.bytes.get(m);
    if (b === undefined) { b = 0; for (const f of m.values()) b += factBytes(f); this.bytes.set(m, b); }
    return b;
  }

  private s(sid: string): Map<string, Fact> {
    let m = this.sessions.get(sid);
    if (!m) { m = new Map(); this.sessions.set(sid, m); }
    return m;
  }

  get(sid: string, kind: FactKind, key: string): Fact | undefined {
    return this.sessions.get(sid)?.get(`${kind}:${key}`);
  }

  list(sid: string, kind: FactKind, prefix = ""): Fact[] {
    return [...(this.sessions.get(sid)?.values() ?? [])].filter((f) => f.kind === kind && f.key.startsWith(prefix));
  }

  // Direct children of a directory (files and dirs), for deterministic `ls`.
  children(sid: string, dir: string): Fact[] {
    const d = dir === "/" ? "/" : dir.replace(/\/$/, "") + "/";
    return [...(this.sessions.get(sid)?.values() ?? [])].filter(
      (f) => (f.kind === "file" || f.kind === "dir") && f.key.startsWith(d) && f.key !== d && !f.key.slice(d.length).includes("/"),
    );
  }

  private conflict(sid: string, p: ProposedFact): string | undefined {
    const m = this.s(sid);
    if (p.kind === "file" || p.kind === "dir") {
      if (!p.key.startsWith("/")) return "path must be absolute";
      const other = p.kind === "file" ? "dir" : "file";
      if (m.has(`${other}:${p.key}`)) return `${p.key} already exists as a ${other}`;
      for (const d of parentDirs(p.key)) if (m.has(`file:${d}`)) return `parent ${d} is a file`;
    }
    if (p.kind === "process") {
      const bin = (p.value as { binary?: string } | null)?.binary;
      if (typeof bin !== "string") return "process needs value.binary";
      if (m.has(`dir:${bin}`)) return `binary ${bin} is a directory`;
    }
    if (p.kind === "port") {
      const pid = (p.value as { pid?: number } | null)?.pid;
      if (pid !== undefined && !m.has(`process:${pid}`)) return `port owner pid ${pid} does not exist`;
    }
    return undefined;
  }

  lock(sid: string, p: ProposedFact, source: FactSource = "engine"): LockResult {
    if (!isFactKind(p.kind)) return { ok: false, reason: "unknown kind" };
    const m = this.s(sid);
    const id = `${p.kind}:${p.key}`;
    const existing = m.get(id);
    if (existing) return same(existing.value, p.value) ? { ok: true, fact: existing } : { ok: false, reason: "locked", existing };
    if (m.size >= MAX_FACTS || this.used(m) + factBytes(p) > MAX_BYTES) return { ok: false, reason: FULL };
    const why = this.conflict(sid, p);
    if (why) return { ok: false, reason: why };
    // A process implies its binary; a file implies its parent directories.
    if (p.kind === "process") {
      const bin = (p.value as { binary: string }).binary;
      if (!m.has(`file:${bin}`)) { const r = this.lock(sid, { kind: "file", key: bin, value: { mode: "0755", type: "elf" } }, source); if (!r.ok) return r; }
    }
    if (p.kind === "file" || p.kind === "dir")
      for (const d of parentDirs(p.key)) if (!m.has(`dir:${d}`)) this.put(sid, { kind: "dir", key: d, value: {}, source, at: this.now() });
    const fact: Fact = { ...p, source, at: this.now() };
    this.put(sid, fact);
    return { ok: true, fact };
  }

  private put(sid: string, f: Fact): void {
    const m = this.s(sid), id = `${f.kind}:${f.key}`, prev = m.get(id);
    this.bytes.set(m, this.used(m) - (prev ? factBytes(prev) : 0) + factBytes(f));
    m.set(id, f);
    this.journal?.(sid, f);
  }

  // All-or-nothing: an LLM answer whose facts contradict the world is dropped entirely.
  propose(sid: string, facts: ProposedFact[], source: FactSource = "llm"): { ok: boolean; rejected: { fact: ProposedFact; reason: string }[] } {
    const rejected: { fact: ProposedFact; reason: string }[] = [];
    for (const f of facts)
      if (!isFactKind(f.kind) || (source === "llm" && !LLM_KINDS.includes(f.kind)))
        rejected.push({ fact: f, reason: `${source} may not create ${String(f.kind)}` });
    if (rejected.length) return { ok: false, rejected };
    // Transaction: apply in dependency order, roll back on the first contradiction.
    const snap = new Map(this.s(sid));
    const sink = this.journal;
    const buf: Fact[] = [];
    this.journal = (_s, f) => buf.push(f);
    try {
      const order: FactKind[] = ["dir", "file", "process", "port"];
      for (const f of [...facts].sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind))) {
        const r = this.lock(sid, f, source);
        if (!r.ok) rejected.push({ fact: f, reason: r.reason });
      }
    } finally {
      this.journal = sink;
    }
    if (rejected.length) { this.sessions.set(sid, snap); return { ok: false, rejected }; }
    for (const f of buf) sink?.(sid, f);
    return { ok: true, rejected };
  }

  summary(sid: string, max = 60): ProposedFact[] {
    return [...(this.sessions.get(sid)?.values() ?? [])].slice(-max).map(({ kind, key, value }) => ({ kind, key, value }));
  }

  restore(sid: string, f: Fact): void {
    const m = this.s(sid), id = `${f.kind}:${f.key}`, prev = m.get(id);
    this.bytes.set(m, this.used(m) - (prev ? factBytes(prev) : 0) + factBytes(f));
    m.set(id, f);
  }
}
