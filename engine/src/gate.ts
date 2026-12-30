// Token-cost and DoS gate (TECHNIQUES E4). Deterministic by default; the LLM is reached only when
// (1) the client is `confirmed`, (2) the generator needs new material (pivot or ungrounded heavy
// command), (3) the session looks interactive rather than a scanner, (4) the per-attacker hourly
// cap and (5) the global hourly token budget both have room. A botnet of many sources trips (5).
import { BoundedMap, capFrom } from "./bounded.ts";
const SESSION_CAP = capFrom(process.env.ANTEX_MAX_SESSIONS, 20_000); // per-session maps, bounded (bounded.ts)

export type Route = "static" | "hydrate" | "llm";
export type GateDecision = { route: Route; reason: string };
export type GateOpts = { maxCallsPerAttackerHour: number; globalTokensPerHour: number; enabled: boolean; usdPerDay?: number; usdPer1kTokens?: number; now?: () => number };

const HOUR = 3_600_000;

export function interactiveScore(times: number[], inputs: string[]): { interactive: boolean; cv: number; medianGapMs: number; distinct: number } {
  if (times.length < 4) return { interactive: false, cv: 0, medianGapMs: 0, distinct: 0 };
  const gaps = times.slice(1).map((t, i) => t - times[i]);
  const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
  const sd = Math.sqrt(gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / gaps.length);
  const cv = mean > 0 ? sd / mean : 0;
  const sorted = [...gaps].sort((a, b) => a - b);
  const medianGapMs = sorted[Math.floor(sorted.length / 2)];
  const distinct = new Set(inputs).size / inputs.length;
  // Scanners: regular, fast, repetitive. Humans and LLM agents: irregular think time, varied input.
  return { interactive: cv >= 0.35 && medianGapMs >= 1_500 && distinct >= 0.5, cv, medianGapMs, distinct };
}

export class LlmGate {
  private o: GateOpts;
  private now: () => number;
  private seen = new BoundedMap<string, { times: number[]; inputs: string[] }>(SESSION_CAP);
  private calls = new BoundedMap<string, number[]>(SESSION_CAP);
  private tokens: { at: number; n: number }[] = [];

  constructor(o: GateOpts) {
    this.o = o;
    this.now = o.now ?? Date.now;
  }

  configure(o: Partial<GateOpts>): void { this.o = { ...this.o, ...o }; } // limits change, counters stay

  observe(sid: string, input: string): void {
    const s = this.seen.get(sid) ?? { times: [], inputs: [] };
    s.times.push(this.now());
    s.inputs.push(input);
    if (s.times.length > 50) { s.times.shift(); s.inputs.shift(); }
    this.seen.set(sid, s);
  }

  globalTokensLastHour(): number {
    const cut = this.now() - HOUR;
    this.tokens = this.tokens.filter((t) => t.at > cut);
    return this.tokens.reduce((a, t) => a + t.n, 0);
  }

  // `deliberate`: the attacker asked for this content by name (a runbook, a world expansion after a motive),
  // so the scanner heuristic is skipped; every budget cap still applies.
  decide(sid: string, q: { state: string; needsGeneration: boolean; deliberate?: boolean }): GateDecision {
    if (q.state !== "confirmed") return { route: "static", reason: "not_confirmed" };
    if (!q.needsGeneration) return { route: "hydrate", reason: "grounded" };
    if (!this.o.enabled) return { route: "hydrate", reason: "llm_off" };
    const s = this.seen.get(sid);
    if (!q.deliberate && (!s || !interactiveScore(s.times, s.inputs).interactive)) return { route: "hydrate", reason: "scanner" };
    const cut = this.now() - HOUR;
    const mine = (this.calls.get(sid) ?? []).filter((t) => t > cut);
    this.calls.set(sid, mine);
    if (mine.length >= this.o.maxCallsPerAttackerHour) return { route: "hydrate", reason: "attacker_cap" };
    if (this.globalTokensLastHour() >= this.o.globalTokensPerHour) return { route: "hydrate", reason: "global_budget" };
    if (this.o.usdPerDay !== undefined && this.spendToday().usd >= this.o.usdPerDay) return { route: "hydrate", reason: "daily_budget" };
    return { route: "llm", reason: "pivot" };
  }

  // Returns the dollars this call cost (0 when no price is configured).
  record(sid: string, tokens: number): number {
    const list = this.calls.get(sid) ?? [];
    list.push(this.now());
    this.calls.set(sid, list);
    this.tokens.push({ at: this.now(), n: tokens });
    const usd = (tokens / 1000) * (this.o.usdPer1kTokens ?? 0);
    const day = new Date(this.now()).toISOString().slice(0, 10);
    if (this.day.date !== day) this.day = { date: day, tokens: 0, usd: 0 };
    this.day.tokens += tokens;
    this.day.usd += usd;
    return usd;
  }

  private day = { date: "", tokens: 0, usd: 0 };
  spendToday(): { date: string; tokens: number; usd: number } {
    const today = new Date(this.now()).toISOString().slice(0, 10);
    return this.day.date === today ? { ...this.day } : { date: today, tokens: 0, usd: 0 };
  }
}
