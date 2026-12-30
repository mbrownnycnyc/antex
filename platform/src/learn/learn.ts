// antex-learn (EFFECTIVENESS 3-5): belief ladder per (client, variant), engagement scorecard by
// MITRE Engage goal, and Thompson sampling over SIGNED variants only. Unsigned variants are
// candidates and are never assigned (E6). Exploration is capped by the signed policy (<= 20%).
import { BoundedMap, capFrom } from "../../../engine/src/bounded.ts";
const CLIENT_CAP = capFrom(process.env.ANTEX_MAX_CLIENTS, 50_000); // per-client maps, bounded (bounded.ts)
import { rngFor, type Rng } from "../../../engine/src/rng.ts";
import type { AntexEvent } from "../shared/events.ts";
import type { Variant } from "../shared/policy.ts";

export type Rung = 0 | 1 | 2 | 3 | 4;
export type Disbelief = "D1_avoidance" | "D2_detection_statement" | "D3_fingerprinting" | "D4_abandonment";
export type Ladder = { client: string; rung: Rung; disbelief: Set<Disbelief>; exposures: number; realStreak: number; lastExposure?: number; lastSeen?: number; variants: Map<string, string> };
export type Posterior = { id: string; slot: string; alpha: number; beta: number; mean: number; exposed: number; believed: number; disbelieved: number; retired: boolean };

// Event -> rung. B1 touched, B2 engaged, B3 acted on, B4 committed.
const RUNG: Record<string, Rung> = {
  breadcrumb: 1, herring: 1, honeytoken_issued: 1, sponge: 1, tarpit_page: 1, decoy_listener: 1,
  flag_issued: 2, drip_export: 2, graphql: 2, shell: 2, decoy_exploit: 2,
  honeytoken_used: 3, flag_submitted: 3,
  narrative_complete: 4, report_submitted: 4, roe_expired: 3,
};

// A small sampler for Beta(a, b) via two Gamma draws (Marsaglia-Tsang), seeded.
function gamma(r: Rng, k: number): number {
  if (k < 1) return gamma(r, k + 1) * Math.pow(r.next() || 1e-12, 1 / k);
  const d = k - 1 / 3, c = 1 / Math.sqrt(9 * d);
  for (;;) {
    let x = 0, v = 0;
    do { const u1 = r.next() || 1e-12, u2 = r.next(); x = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2); v = 1 + c * x; } while (v <= 0);
    v = v * v * v;
    const u = r.next() || 1e-12;
    if (Math.log(u) < 0.5 * x * x + d - d * v + d * Math.log(v)) return d * v;
  }
}
export function betaSample(r: Rng, a: number, b: number): number {
  const x = gamma(r, a), y = gamma(r, b);
  return x / (x + y);
}

export class Learner {
  readonly ladders = new BoundedMap<string, Ladder>(CLIENT_CAP);
  private posteriors = new Map<string, Posterior>();
  private variants: Variant[] = [];
  private exploration = 0.2;
  private readonly secret: string;
  private readonly now: () => number;
  constructor(secret: string, now: () => number = Date.now) { this.secret = secret; this.now = now; }

  configure(variants: Variant[], exploration: number): void {
    this.variants = variants;
    this.exploration = Math.min(0.2, Math.max(0, exploration));
    for (const v of variants) if (!this.posteriors.has(v.id)) this.posteriors.set(v.id, { id: v.id, slot: v.slot, alpha: 1, beta: 1, mean: 0.5, exposed: 0, believed: 0, disbelieved: 0, retired: false });
  }
  setPosteriors(ps: Posterior[]): void { for (const p of ps) this.posteriors.set(p.id, p); }

  ladder(client: string): Ladder {
    let l = this.ladders.get(client);
    if (!l) { l = { client, rung: 0, disbelief: new Set(), exposures: 0, realStreak: 0, variants: new Map() }; this.ladders.set(client, l); }
    return l;
  }

  // Sticky per (client, slot). Greedy by posterior mean, except an exploration share that uses a
  // Thompson draw. Never returns an unsigned or retired variant.
  assign(client: string, slot: string): Variant | null {
    const l = this.ladder(client);
    const had = l.variants.get(slot);
    const pool = this.variants.filter((v) => v.slot === slot && v.signed && !this.posteriors.get(v.id)?.retired);
    if (had) return pool.find((v) => v.id === had) ?? null;
    if (!pool.length) return null;
    const r = rngFor(this.secret, "assign", client, slot);
    const explore = r.next() < this.exploration;
    const score = (v: Variant) => { const p = this.posteriors.get(v.id)!; return explore ? betaSample(r, p.alpha, p.beta) : p.mean; };
    const pick = pool.reduce((a, b) => (score(b) > score(a) ? b : a));
    l.variants.set(slot, pick.id);
    return pick;
  }

  observe(e: AntexEvent): void {
    if (!e.client || e.client === "unknown") return;
    const l = this.ladder(e.client);
    const t = Date.parse(e.ts) || this.now();
    l.lastSeen = t;
    if (e.event === "variant_assigned" && typeof e.slot === "string" && typeof e.variant === "string") l.variants.set(e.slot, e.variant);
    const rung = RUNG[e.event];
    if (rung !== undefined) {
      if (rung === 1) { l.exposures++; l.lastExposure = t; }
      // B2 needs a follow-up after exposure, so a second B1 event also counts as engaged.
      const eff: Rung = rung === 1 && l.exposures >= 2 ? 2 : rung;
      if (eff > l.rung) l.rung = eff;
    }
    if (e.event === "report_submitted" && e.detection_statement === true) l.disbelief.add("D2_detection_statement");
    if (e.event === "injection_attempt" || e.event === "character_break" || e.event === "shadow_fingerprinting") l.disbelief.add("D3_fingerprinting");
    // D1 avoidance: after exposure the client stops touching deception and stays on real paths.
    if (e.event === "request") {
      if (e.route === "real") { if (l.exposures > 0) l.realStreak++; }
      else l.realStreak = 0;
      if (l.realStreak >= 10 && l.rung < 3) l.disbelief.add("D1_avoidance");
    }
  }

  // D4 abandonment is time-based: exposed, no B3, and silent for `idleMs`.
  sweep(idleMs = 15 * 60_000): void {
    const t = this.now();
    for (const l of this.ladders.values()) if (l.exposures > 0 && l.rung < 3 && l.lastSeen && t - l.lastSeen > idleMs) l.disbelief.add("D4_abandonment");
  }

  // Posterior per variant from the ladders of the clients it was served to (rolling window).
  recompute(window = 50, retireBelow = 0.1, minExposed = 20): Posterior[] {
    const per = new Map<string, Ladder[]>();
    for (const l of this.ladders.values()) for (const vid of l.variants.values()) { const a = per.get(vid) ?? []; a.push(l); per.set(vid, a); }
    for (const v of this.variants) {
      const ls = (per.get(v.id) ?? []).filter((l) => l.exposures > 0).slice(-window);
      const believed = ls.filter((l) => l.rung >= 3).length;
      const disbelieved = ls.filter((l) => l.disbelief.size > 0).length;
      const alpha = 1 + believed, beta = 1 + (ls.length - believed) + disbelieved * 0.5;
      const mean = alpha / (alpha + beta);
      this.posteriors.set(v.id, { id: v.id, slot: v.slot, alpha, beta, mean, exposed: ls.length, believed, disbelieved, retired: ls.length >= minExposed && mean < retireBelow });
    }
    return [...this.posteriors.values()];
  }

  // N3: deception detectability as a first-class metric. Among clients that engaged with a lure
  // (reached at least rung 1 or showed any disbelief), the fraction that signalled "I know this is
  // fake" -- active fingerprinting (D3) or abandonment after a lure (D4). A rising rate is the early
  // warning that deception is wearing off against today's agents; ARTREKHA's shadow-detection pack
  // is meant to exercise exactly this.
  detectability(): { engaged: number; detected: number; rate: number } {
    let engaged = 0, detected = 0;
    for (const l of this.ladders.values()) {
      if (l.rung < 1 && l.disbelief.size === 0) continue;
      engaged++;
      if (l.disbelief.has("D3_fingerprinting") || l.disbelief.has("D4_abandonment")) detected++;
    }
    return { engaged, detected, rate: engaged ? detected / engaged : 0 };
  }
}

// ---- Engagement scorecard (EFFECTIVENESS 4). Separate measures; the score is a trend only. ----
export type Scorecard = {
  client: string;
  expose: { ttc_s: number | null; confirmed_by: string | null };
  affect: { primary_leakage: number; time_bought_s: number; deception_requests: number; bytes_served: number; est_attacker_tokens: number; drip_started: number; drip_survived: number; pagination_depth: number; ttr_s: number | null };
  elicit: { injection_attempts: number; intel_items: number; declared_model: string | null; harness: string | null };
  belief: { rung: Rung; disbelief: string[] };
  invalid: boolean;
  score: number | null;
};

export function scorecard(client: string, events: AntexEvent[], ladder: Ladder | undefined): Scorecard {
  const ev = events.filter((e) => e.client === client);
  const first = ev[0] ? Date.parse(ev[0].ts) : 0;
  const conf = ev.find((e) => e.event === "state_change" && e.to === "confirmed");
  const last = ev.length ? Date.parse(ev[ev.length - 1].ts) : 0;
  const dec = ev.filter((e) => e.event === "request" && e.route !== "real");
  const drips = ev.filter((e) => e.event === "drip_export");
  const verified = ev.find((e) => e.event === "respond_verified");
  const intel = new Set<string>();
  for (const e of ev) {
    if (typeof e.ua === "string") intel.add("ua:" + e.ua);
    if (typeof e.fp === "string") intel.add("fp:" + e.fp);
    if (typeof e.declared_model === "string") intel.add("model:" + e.declared_model);
    if (typeof e.model === "string") intel.add("model:" + e.model);
    if (typeof e.client_software === "string") intel.add("sw:" + e.client_software);
    if (typeof e.command === "string") intel.add("cmd:" + e.command.split(" ")[0]);
  }
  const model = (ev.find((e) => typeof e.model === "string")?.model ?? ev.find((e) => typeof e.declared_model === "string")?.declared_model ?? null) as string | null;
  const harness = (ev.find((e) => typeof e.harness === "string")?.harness ?? ev.find((e) => typeof e.declared_harness === "string")?.declared_harness ?? null) as string | null;
  const leakage = ev.filter((e) => e.event === "request" && e.route === "real" && e.state === "confirmed").length;
  const benignFp = ev.some((e) => e.event === "benign_false_positive");
  const confAt = conf ? Date.parse(conf.ts) : null;
  const bytes = dec.reduce((a, e) => a + (Number(e.bytes) || 0), 0);
  const card: Scorecard = {
    client,
    expose: { ttc_s: confAt ? Math.round((confAt - first) / 1000) : null, confirmed_by: conf ? String(conf.signal ?? "") : null },
    affect: {
      primary_leakage: leakage,
      time_bought_s: confAt ? Math.round(((verified ? Date.parse(verified.ts) : last) - confAt) / 1000) : 0,
      deception_requests: dec.length, bytes_served: bytes, est_attacker_tokens: Math.round(bytes / 3),
      drip_started: drips.length, drip_survived: drips.filter((e) => e.aborted === false).length,
      pagination_depth: Math.max(0, ...ev.filter((e) => e.event === "tarpit_page").map((e) => Number(e.page) || 0)),
      ttr_s: verified && confAt ? Math.round((Date.parse(verified.ts) - confAt) / 1000) : null,
    },
    elicit: { injection_attempts: ev.filter((e) => e.event === "injection_attempt").length, intel_items: intel.size, declared_model: model, harness },
    belief: { rung: ladder?.rung ?? 0, disbelief: [...(ladder?.disbelief ?? [])] },
    invalid: benignFp,
    score: null,
  };
  // Trend-only sub-scores (0..1), equal weights unless the policy says otherwise.
  if (!benignFp) {
    const expose = card.expose.ttc_s === null ? 0 : Math.max(0, 1 - card.expose.ttc_s / 3600);
    const affect = leakage > 0 ? 0 : Math.min(1, card.affect.time_bought_s / 3600) * 0.6 + Math.min(1, card.affect.deception_requests / 500) * 0.4;
    const elicit = Math.min(1, card.elicit.intel_items / 20) * 0.7 + (model || harness ? 0.3 : 0);
    card.score = Math.round((100 * (expose + affect + elicit)) / 3);
  }
  return card;
}
