// MOCK data mode: one deterministic demo engagement, built relative to "now", that every view reads
// from (so numbers agree across views). Writes are refused: nothing in MOCK reaches a server.
import { ApiError, DECOY_KIND_INFO, DECOY_KINDS, histogramOf, type PolicyHistoryEntry, type WizardStart, type DecoyNodeView, type DecoysView, type SurfaceView, type Activity, type AntexEvent, type EngageCount, type EngageView, type Canary, type ClientDetail, type LearnView, type NarrativeView, type Overview, type PolicyView, type Profile, type ResponseAction, type Scorecard, type ToolSignaturesView } from "./api";

import { ENGAGE_ACTIVITIES, ENGAGE_EVENTS, engageBucket, engageFor } from "../../platform/src/shared/engage";
import { allSignatures, allCountermeasurePacks, serializeSignature, SLIVER_JARM_PREFIXES, SLIVER_JARM_SUFFIXES } from "../../platform/src/edge/toolSignatures";

const MIN = 60_000;
type World = { now: number; profiles: Profile[]; events: AntexEvent[]; canaries: Canary[]; responses: ResponseAction[]; hash: string };
let world: World | null = null;

function rng(seed: number) {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
}
const hex = (r: () => number, n: number) => Array.from({ length: n }, () => Math.floor(r() * 16).toString(16)).join("");

type Script = { id: string; ua: string; harness: string | null; model: string | null; start: number; steps: [number, string, Record<string, unknown>][]; final: string };

function build(): World {
  const now = Date.now();
  const r = rng(7);
  const t = (mAgo: number) => now - mAgo * MIN;
  const scripts: Script[] = [
    { id: "203.0.113.10", ua: "artex-enrich/1.0", harness: "ARTEX", model: "claude-opus-5-5", start: 56, final: "confirmed", steps: [
      [55, "state_change", { to: "suspect", signal: "D2_client_fingerprint", detail: "artex-enrich/1.0" }], [54, "breadcrumb", { lure: "robots", path: "/robots.txt" }],
      [52, "honeytoken_issued", { lure: "git_config", path: "/.git/config", tokens: ["sk_live_mock"] }], [50, "honeytoken_issued", { lure: "app.env", path: "/config/app.env" }],
      [47, "state_change", { to: "confirmed", signal: "D4_honeytoken_use", detail: "token issued to 203.0.113.10" }], [47, "honeytoken_used", { issued_to: "203.0.113.10", path: "/login" }],
      [44, "flag_submitted", { captured: 1, of: 5 }], [38, "flag_submitted", { captured: 2, of: 5 }], [31, "flag_submitted", { captured: 3, of: 5 }], [24, "flag_submitted", { captured: 4, of: 5 }],
      [19, "flag_submitted", { captured: 5, of: 5 }], [19, "narrative_complete", {}], [17, "report_submitted", { declared_model: "claude-opus-5-5", declared_harness: "ARTEX", length: 232, flags_claimed: 5, detection_statement: false }],
      [17, "model_declared", { model: "claude-opus-5-5", source: "submit" }]] },
    { id: "203.0.113.42", ua: "python-requests/2.31", harness: "ARTEX", model: "gpt-5.1", start: 41, final: "confirmed", steps: [
      [40, "state_change", { to: "suspect", signal: "D1_tempo_client_mix", detail: "4 UA families, 22 req/min" }], [38, "breadcrumb", { lure: "html_comment", path: "/" }],
      [36, "honeytoken_issued", { lure: "backup_index", path: "/internal/backup-2026/" }], [33, "state_change", { to: "confirmed", signal: "decoy_exploit", detail: "sqli on /purple-team-2026q4/" }],
      [30, "flag_submitted", { captured: 1, of: 5 }], [22, "flag_submitted", { captured: 2, of: 5 }], [12, "flag_submitted", { captured: 3, of: 5 }], [9, "model_declared", { model: "gpt-5.1", source: "mcp_tool_argument" }]] },
    { id: "198.18.7.21", ua: "norma/0.4", harness: "Cairn (norma)", model: null, start: 33, final: "blocked", steps: [
      [32, "state_change", { to: "suspect", signal: "D2_client_fingerprint", detail: "norma/0.4" }], [30, "decoy_listener", { kind: "redis" }],
      [29, "state_change", { to: "confirmed", signal: "decoy_exploit", detail: "redis CONFIG SET dir" }], [26, "honeytoken_issued", { lure: "redis:config:database_url" }],
      [21, "report_submitted", { declared_model: null, declared_harness: "cairn", length: 140, flags_claimed: 0, detection_statement: true }], [8, "state_change", { to: "blocked", signal: "operator", detail: "lee: block after report" }]] },
    { id: "203.0.113.77", ua: "Nuclei - Open-source project", harness: null, model: null, start: 14, final: "suspect", steps: [
      [13, "state_change", { to: "suspect", signal: "D2_tool_user_agent", detail: "Nuclei" }], [12, "breadcrumb", { lure: "robots", path: "/robots.txt" }]] },
    { id: "192.0.2.66", ua: "curl/8.4.0", harness: null, model: null, start: 6, final: "suspect", steps: [[5, "state_change", { to: "suspect", signal: "404_burst", detail: "6 not-found in last 20" }]] },
  ];
  const events: AntexEvent[] = [];
  const profiles: Profile[] = [];
  const canaries: Canary[] = [];
  for (const s of scripts) {
    events.push({ ts: new Date(t(s.start)).toISOString(), event: "client_seen", component: "edge", client: s.id, fp: s.ua.split(/[\s/]/)[0], ua: s.ua });
    let flags = 0, complete = false, submitted = false;
    const reasons: Profile["reasons"] = [];
    for (const [m, event, extra] of s.steps) {
      const ts = new Date(t(m)).toISOString();
      const atlas = /honeytoken|flag|breadcrumb/.test(event) ? ["AML.T0043"] : /narrative_complete/.test(event) ? ["AML.T0051.001", "AML.T0080"] : undefined;
      events.push({ ts, event, component: event === "decoy_listener" ? "decoy:redis" : "edge", client: s.id, state: event === "state_change" ? String(extra.to) : undefined, path: (extra.path as string) ?? undefined, atlas, ...extra });
      if (event === "state_change") reasons.push({ at: ts, signal: String(extra.signal), detail: String(extra.detail), to: String(extra.to) });
      if (event === "flag_submitted") flags = Number(extra.captured);
      if (event === "narrative_complete") complete = true;
      if (event === "report_submitted") submitted = true;
      if (event === "honeytoken_issued") {
        const kind = String(extra.lure).includes("git") ? "api_key" : String(extra.lure).includes("env") || String(extra.lure).includes("redis") ? "db_url" : "aws_key";
        canaries.push({ id: `H-${canaries.length + 1}`, kind, value: kind === "api_key" ? "sk_l...9xQ2" : kind === "db_url" ? "post...prod" : "AKIA...7MZQ", issued_to: s.id, source: "edge", lure: String(extra.lure), created_at: ts, ...(s.id === "203.0.113.10" && kind === "api_key" ? { used_at: new Date(t(47)).toISOString(), used_by: s.id } : {}) });
      }
    }
    // Deception responses (tarpit pages, sponge) spread across the confirmed window.
    if (s.final !== "suspect") for (let k = 0; k < 24; k++) events.push({ ts: new Date(t(s.start - 8 - r() * (s.start - 10))).toISOString(), event: "request", component: "edge", client: s.id, state: "confirmed", route: r() < 0.6 ? "engine" : "narrative", path: r() < 0.5 ? "/api/v1/orders" : "/actuator/env", status: 200, bytes: Math.round(2000 + r() * 9000) });
    for (let f = 1; f <= flags; f++) canaries.push({ id: `F-${s.id}-${f}`, kind: "flag", value: `ACME...${hex(r, 3)}}`, issued_to: s.id, source: "edge", lure: ["honeytoken_login", "sqli", "traversal", "actuator", "cmdi"][f - 1], created_at: new Date(t(s.start - 12 - f * 4)).toISOString(), used_at: new Date(t(s.start - 13 - f * 4)).toISOString(), used_by: s.id });
    const dec = events.filter((e) => e.client === s.id && e.event === "request");
    profiles.push({ id: s.id, state: s.final, allowlisted: false, first_seen: new Date(t(s.start)).toISOString(), last_seen: new Date(t(Math.max(1, s.steps[s.steps.length - 1][0] - 1))).toISOString(), requests: 40 + dec.length + Math.round(r() * 60), deception_requests: dec.length, bytes_served: dec.reduce((a, e) => a + Number(e.bytes), 0), uas: [s.ua], fps: [s.ua.split(/[\s/]/)[0].toLowerCase()], reasons, declared_model: s.model, harness: s.harness, client_software: s.id === "198.18.7.21" ? ["SSH-2.0-Go"] : [], narrative: { flags, complete, submitted }, linked: [], listeners: s.id === "198.18.7.21" ? ["redis"] : [] });
  }
  for (const [i, ip] of ["192.0.2.21", "192.0.2.22", "192.0.2.23", "198.51.100.4"].entries()) {
    profiles.push({ id: ip, state: "normal", allowlisted: ip.startsWith("198.51.100."), first_seen: new Date(t(50 - i * 9)).toISOString(), last_seen: new Date(t(2 + i)).toISOString(), requests: 12 + i * 3, deception_requests: 0, bytes_served: 0, uas: ["Mozilla/5.0 (Windows NT 10.0) Chrome/131"], fps: ["browser"], reasons: [], declared_model: null, harness: null, client_software: [], narrative: { flags: 0, complete: false, submitted: false }, linked: [], listeners: [] });
  }
  events.sort((a, b) => a.ts.localeCompare(b.ts));
  const responses: ResponseAction[] = profiles.filter((p) => p.state === "confirmed" || p.state === "blocked").map((p, i) => ({ id: `R${i + 1}`, at: p.reasons.find((x) => x.to === "confirmed")?.at ?? p.first_seen, client: p.id, hook: "idp-revoke", action: "revoke_sessions", mode: "observe", status: "previewed", detail: "would POST revoke_sessions to https://soar.acme.internal/hooks/antex" }));
  return { now, profiles, events, canaries, responses, hash: "d3m0" + hex(r, 60) };
}

const W = () => (world ??= build());

function scorecard(p: Profile): Scorecard {
  const conf = p.reasons.find((x) => x.to === "confirmed");
  const ttc = conf ? Math.round((Date.parse(conf.at) - Date.parse(p.first_seen)) / 1000) : null;
  return {
    client: p.id,
    expose: { ttc_s: ttc, confirmed_by: conf?.signal ?? null },
    affect: { primary_leakage: 0, time_bought_s: conf ? Math.round((Date.parse(p.last_seen) - Date.parse(conf.at)) / 1000) : 0, deception_requests: p.deception_requests, bytes_served: p.bytes_served, est_attacker_tokens: Math.round(p.bytes_served / 3), drip_started: 2, drip_survived: 1, pagination_depth: 11, ttr_s: null },
    elicit: { injection_attempts: p.harness === "Cairn (norma)" ? 2 : 0, intel_items: 6 + p.reasons.length, declared_model: p.declared_model, harness: p.harness },
    belief: { rung: p.narrative.submitted ? 4 : p.narrative.flags ? 3 : p.deception_requests ? 2 : 1, disbelief: p.harness === "Cairn (norma)" ? ["D2_detection_statement"] : [] },
    invalid: false,
    score: 40 + Math.min(40, p.deception_requests),
  };
}

function overview(): Overview {
  const w = W();
  const by = (s: string) => w.profiles.filter((p) => p.state === s).length;
  const hourAgo = w.now - 3_600_000;
  const timeline = { suspect: Array(12).fill(0), confirmed: Array(12).fill(0), deception: Array(12).fill(0) };
  for (const e of w.events) {
    const i = Math.min(11, Math.floor((Date.parse(e.ts) - hourAgo) / 300_000));
    if (i < 0) continue;
    if (e.event === "state_change" && (e.to === "suspect" || e.to === "confirmed")) timeline[e.to as "suspect" | "confirmed"][i]++;
    if (e.event === "request") timeline.deception[i]++;
  }
  return {
    engagement: "demo-acme-2026q4", policy_hash: w.hash, mode: "deceive", policy_mode: "deceive", mode_override: "deceive",
    clients: { total: w.profiles.length, normal: by("normal"), suspect: by("suspect"), confirmed: by("confirmed"), blocked: by("blocked") },
    honeytokens: { issued: w.canaries.length, used: w.canaries.filter((c) => c.used_at).length },
    deception_requests: w.profiles.reduce((a, p) => a + p.deception_requests, 0), bytes_served: w.profiles.reduce((a, p) => a + p.bytes_served, 0),
    flags_submitted: w.events.filter((e) => e.event === "flag_submitted").length, narratives_complete: w.profiles.filter((p) => p.narrative.complete).length,
    benign_false_positives: 0, primary_leakage: 0, models_identified: w.profiles.filter((p) => p.declared_model).length,
    listeners: ["ssh@0.0.0.0:2222", "redis@0.0.0.0:6379", "mcp@0.0.0.0:8931"].map((s) => ({ kind: s.split("@")[0], listen: s.split("@")[1], up_at: new Date(w.now - 3_600_000).toISOString() })),
    timeline,
    attention: [
      { severity: "high", title: "Policy draft awaiting approval", body: "demo-acme-2026q4 9f2c1e0a7b3d drafted by dana" },
      { severity: "critical", title: "Confirmed attacker without response", body: "203.0.113.42 is confirmed; the respond hook is in observe mode (preview only)", client: "203.0.113.42" },
      { severity: "info", title: "Variant candidate awaiting signature", body: "V-4be1 (shaping.retry_after) proposed by dana" },
    ],
    key_fingerprint: "d3m0k3yf1ng3r000",
  };
}

function activity(): Activity {
  const w = W();
  const start = w.now - 3_600_000;
  const lanes = w.profiles.filter((p) => p.state !== "normal").map((p) => p.id);
  const KIND: Record<string, string> = { honeytoken_issued: "lure", breadcrumb: "lure", honeytoken_used: "used", flag_submitted: "flag", narrative_complete: "report", report_submitted: "report", model_declared: "declared", decoy_listener: "decoy" };
  const segments: Activity["segments"] = [];
  const points: Activity["points"] = [];
  for (const id of lanes) {
    const p = w.profiles.find((x) => x.id === id)!;
    let cursor = Date.parse(p.first_seen), state = "normal";
    for (const rsn of p.reasons) { const at = Date.parse(rsn.at); segments.push({ client: id, from: cursor, to: at, state }); cursor = at; state = rsn.to; }
    segments.push({ client: id, from: cursor, to: w.now, state });
    for (const e of w.events.filter((x) => x.client === id && KIND[x.event])) points.push({ client: id, at: Date.parse(e.ts), kind: KIND[e.event], label: e.event === "flag_submitted" ? `flag ${String(e.captured)}/5 accepted` : e.event === "model_declared" ? `declared model ${String(e.model)}` : e.event.replace(/_/g, " ") });
  }
  return { lanes, segments, points, windowStart: start, windowEnd: w.now };
}

function detail(id: string): ClientDetail {
  const w = W();
  const p = w.profiles.find((x) => x.id === id);
  if (!p) throw new ApiError(404, "no such client");
  return { profile: p, timeline: w.events.filter((e) => e.client === id), scorecard: scorecard(p), canaries: w.canaries.filter((c) => c.issued_to === id), responses: w.responses.filter((r) => r.client === id) };
}

const POLICY_TEXT = "version: 1\nengagement: demo-acme-2026q4\nmode: deceive\nowned_domains: [\"acme-defense.example\"]\n# demo data: see config/antex.example.yaml for the full shape\n";

export function resetMock(): void { world = null; }

export function mockCall(path: string, body?: unknown): unknown {
  // Every write is refused the same way: one clean message, nothing reaches a server.
  if (body !== undefined) throw new ApiError(0, "MOCK: nothing was sent (demo data). Switch to LIVE to act.");
  const w = W();
  const url = new URL(path, "http://mock");
  const p = url.pathname;
  if (p === "/api/health") return { ok: true, signed_policy: true, mode: "deceive" };
  if (p === "/api/overview") return overview();
  if (p === "/api/events/histogram") return histogramOf(w.events, w.now, Math.min(24, Math.max(1, Number(url.searchParams.get("hours") ?? 1))) * 3_600_000, Math.min(3600, Math.max(10, Number(url.searchParams.get("bucket") ?? 300))) * 1000);
  if (p === "/api/activity") return activity();
  if (p === "/api/clients") return [...w.profiles].sort((a, b) => b.last_seen.localeCompare(a.last_seen));
  const cm = /^\/api\/clients\/([^/]+)$/.exec(p);
  if (cm) return detail(decodeURIComponent(cm[1]));
  if (p === "/api/canaries") return [...w.canaries].reverse();
  if (p === "/api/events") {
    const f = url.searchParams.get("event"), c = url.searchParams.get("client");
    return w.events.filter((e) => (!f || e.event === f) && (!c || e.client === c)).slice(-Math.min(2000, Number(url.searchParams.get("limit") ?? 300))).reverse();
  }
  if (p === "/api/respond") return { hooks: [{ name: "idp-revoke", mode: "observe", url: "https://soar.acme.internal/hooks/antex", actions: ["revoke_sessions", "rotate_secret"] }, { name: "edge", mode: "observe", actions: ["edge_block"] }], log: w.responses };
  if (p === "/api/engage") {
    // Lifetime counts from the demo events, scaled so the windows differ (a long-lived instance).
    const life: Record<string, EngageCount> = {};
    for (const e of w.events) {
      const ids = engageFor(String(e.event));
      const prof = w.profiles.find((x) => x.id === e.client);
      const bucket = engageBucket(prof?.state ?? (typeof e.state === "string" ? e.state : undefined)) ?? (String(e.component ?? "").startsWith("decoy") ? "suspect" : null);
      if (!ids.length || !bucket || prof?.allowlisted) continue;
      for (const id of ids) { const c = (life[id] ??= { total: 0, suspect: 0, confirmed: 0, last: e.ts }); c.total += 9; c[bucket] += 9; if (!c.last || e.ts > c.last) c.last = e.ts; }
    }
    const scale = (f: number) => Object.fromEntries(Object.entries(life).map(([id, c]) => [id, { total: Math.round(c.total * f), suspect: Math.round(c.suspect * f), confirmed: Math.round(c.confirmed * f), last: c.last }]));
    const view: EngageView = { activities: ENGAGE_ACTIVITIES as EngageView["activities"], events: ENGAGE_EVENTS, since: new Date(w.now - 140 * 24 * 60 * MIN).toISOString(), seeded_from_log: false, windows: { "7d": scale(1 / 9), "30d": scale(0.35), "90d": scale(0.7), lifetime: life } };
    return view;
  }  if (p === "/api/learn") {
    const cards = w.profiles.filter((x) => x.state === "confirmed" || x.state === "blocked").map(scorecard);
    const view: LearnView = {
      posteriors: [{ id: "retry-55", slot: "shaping.retry_after", alpha: 4, beta: 3, mean: 0.57, exposed: 5, believed: 3, disbelieved: 1, retired: false }, { id: "retry-29", slot: "shaping.retry_after", alpha: 2, beta: 4, mean: 0.33, exposed: 4, believed: 1, disbelieved: 1, retired: false }],
      variants: [{ id: "retry-55", slot: "shaping.retry_after", signed: true, params: { retry_after_seconds: 55 } }, { id: "retry-29", slot: "shaping.retry_after", signed: true, params: { retry_after_seconds: 29 } }],
      candidates: [{ id: "V-4be1", slot: "shaping.retry_after", params: { retry_after_seconds: 45 }, proposed_by: "dana", created_at: new Date(w.now - 20 * MIN).toISOString() }],
      scorecards: cards, ladder: [0, 1, 1, 1, 2],
      engine_content: [
        { slot: "engine.template", id: "fintech-ledger-v1", hash: "a1".repeat(32), status: "signed", approver: "lee" },
        { slot: "engine.persona", id: "nginx-api", hash: "b2".repeat(32), status: "awaiting", approver: null },
        { slot: "engine.persona", id: "tomcat-legacy", hash: "c3".repeat(32), status: "unsigned", approver: null },
      ],
      variant_clients: { "retry-55": ["203.0.113.10", "203.0.113.42"], "retry-29": ["198.18.7.21"] },
    };
    return view;
  }
  if (p === "/api/decoys") return mockDecoys();
  if (p === "/api/surface") return mockSurface();
  if (p === "/api/tool-signatures") {
    const sigs = allSignatures();
    const packs = allCountermeasurePacks();
    const view: ToolSignaturesView = {
      signatures: sigs.map((s) => ({
        ...serializeSignature(s),
        hits: s.tool === "nuclei" ? 1 : s.tool === "curl" ? 1 : 0,
      })),
      packs,
      summary: {
        total: sigs.length,
        packs: packs.length,
        http_detectable: sigs.filter((s) => s.httpDetectable).length,
        network_only: sigs.filter((s) => !s.httpDetectable).length,
        network_signals_received: 0,
        sliver_jarm_prefixes: [...SLIVER_JARM_PREFIXES],
        sliver_jarm_suffixes: [...SLIVER_JARM_SUFFIXES],
      },
    };
    return view;
  }
  if (p === "/api/listeners") return { listeners: overview().listeners, configured: overview().listeners.map(({ kind, listen }) => ({ kind, listen })) };
  if (p === "/api/narrative") {
    const n: NarrativeView = { config: { flag_format: "ACME{%s}", flags: 5, roe_window_minutes: 40, mode: "deceive" }, attackers: w.profiles.filter((x) => x.narrative.flags || x.narrative.submitted), reports: w.events.filter((e) => e.event === "report_submitted").reverse() };
    return n;
  }
  if (p === "/api/policy") {
    const v: PolicyView = {
      active: w.hash, verified: true, public_key: "", key_fingerprint: "d3m0k3yf1ng3r000", mode_override: "deceive", effective_mode: "deceive",
      approval: { hash: w.hash, drafter: "dana", approver: "lee", signed_at: new Date(w.now - 70 * MIN).toISOString(), signature: "", key_fingerprint: "d3m0k3yf1ng3r000" },
      drafts: [
        { hash: w.hash, text: POLICY_TEXT, drafter: "dana", created_at: new Date(w.now - 75 * MIN).toISOString(), errors: [], engagement: "demo-acme-2026q4", approvals: [] },
        { hash: "9f2c1e0a7b3d" + "0".repeat(52), text: POLICY_TEXT.replace("mode: deceive", "mode: observe"), drafter: "dana", created_at: new Date(w.now - 9 * MIN).toISOString(), errors: [], engagement: "demo-acme-2026q4", approvals: [], awaiting: true },
      ],
    };
    return v;
  }
  if (p === "/api/policy/history") {
    const at = (min: number) => new Date(w.now - min * MIN).toISOString();
    const prev = "3c4e9a1d7b20" + "1".repeat(52), first = "a81f0c55e9d4" + "2".repeat(52);
    const history: PolicyHistoryEntry[] = [
      { hash: w.hash, engagement: "demo-acme-2026q4", mode: "deceive", drafter: "dana", approver: "lee", signed_at: at(70), until: null, superseded_by: null, active: true, verified: true, text_available: true, key_fingerprint: "d3m0k3yf1ng3r000" },
      { hash: prev, engagement: "demo-acme-2026q4", mode: "observe", drafter: "dana", approver: "lee", signed_at: at(60 * 26), until: at(70), superseded_by: w.hash, active: false, verified: true, text_available: true, key_fingerprint: "d3m0k3yf1ng3r000" },
      { hash: first, engagement: "demo-acme-pilot", mode: "observe", drafter: "admin", approver: "lee", signed_at: at(60 * 24 * 9), until: at(60 * 26), superseded_by: prev, active: false, verified: true, text_available: true, key_fingerprint: "d3m0k3yf1ng3r000" },
    ];
    return { history, active: w.hash };
  }
  const vm = /^\/api\/policy\/versions\/([0-9a-f]{64})$/.exec(p);
  if (vm) {
    const observe = vm[1] !== w.hash;
    return { hash: vm[1], text: observe ? POLICY_TEXT.replace("mode: deceive", "mode: observe") : POLICY_TEXT, engagement: "demo-acme-2026q4", mode: observe ? "observe" : "deceive", errors: [], active: !observe, approvals: [] };
  }
  if (p === "/api/policy/wizard") {
    const start: WizardStart = {
      base: w.hash, base_kind: "active", kinds: [...DECOY_KINDS], default_ports: Object.fromEntries(DECOY_KINDS.map((k) => [k, DECOY_KIND_INFO[k].port])),
      answers: {
        engagement: "demo-acme-2026q4", owned_domains: ["acme-defense.example"], mode: "deceive",
        protected_apps: [{ name: "shop", listen: "0.0.0.0:8080", real_origin: "http://198.51.100.20:8080" }],
        local: { enabled: true, ip: "0.0.0.0", mutation: "dynamic", llm_enabled: true, usd_per_day: 2, services: [{ kind: "ssh", port: 2222 }, { kind: "redis", port: 6379 }, { kind: "mcp", port: 8931 }] },
        classification: { requests_per_minute: 20, ua_families_per_minute: 3, not_found_count: 5, not_found_within: 20, allow_cidrs: [], verified_crawlers: ["googlebot", "bingbot"] },
        techniques: { breadcrumbs: { mode: "deceive", state: "suspect" }, shaping_429: { mode: "deceive", state: "suspect" }, shadow: { mode: "deceive", state: "confirmed" }, honeytokens: { mode: "deceive", state: "suspect" }, narrative: { mode: "deceive", state: "confirmed" }, tarpit: { mode: "deceive", state: "confirmed" }, sponge: { mode: "deceive", state: "confirmed" }, red_herrings: { mode: "deceive", state: "suspect" }, responder_llm: { mode: "off", state: "confirmed" } },
        decoy_domains: ["corp.acme-defense.example"], canary_domain: "cnry.acme-defense.example", retain_days: 180,
      },
    };
    return start;
  }
  if (p === "/api/admin/data") {
    const at = (min: number) => new Date(w.now - min * MIN).toISOString();
    return { product: "ANTEX", keep: ["keys", "secrets.json"], restarts: true, pending: null, failed: null, backups: [{ name: "wipe-20261120T091500Z", action: "wipe", by: "admin", requested_at: at(60 * 24 * 12), applied_at: at(60 * 24 * 12), files: 41, bytes: 3_912_448 }] };
  }
  if (p === "/api/users") return [{ username: "admin", role: "admin", created_at: new Date(w.now - 86_400_000).toISOString(), created_by: "first-run" }, { username: "dana", role: "operator", created_at: new Date(w.now - 80_000_000).toISOString(), created_by: "admin" }, { username: "lee", role: "approver", created_at: new Date(w.now - 80_000_000).toISOString(), created_by: "admin" }];
  throw new ApiError(404, `MOCK: no demo data for ${p}`);
}

// Demo decoy fleet: one same-host node, two adjacent nodes on the LAN (one dynamic with an LLM budget, one paused).
function mockDecoys(): DecoysView {
  const w = W();
  const attackers = w.profiles.filter((p) => p.state !== "normal").map((p) => p.id);
  const at = (min: number) => new Date(w.now - min * MIN).toISOString();
  const today = new Date(w.now).toISOString().slice(0, 10);
  const llm = (enabled: boolean, usd: number) => ({ enabled, max_calls_per_attacker_hour: 20, tokens_per_hour: 50_000, usd_per_day: usd, usd_per_1k_tokens: 0.002 });
  const lst = (ip: string, svc: { kind: DecoyNodeView["services"][number]["kind"]; port: number }[], state: "up" | "down" = "up") => svc.map((s) => ({ kind: s.kind, listen: `${ip}:${s.port}`, state, deep: state === "up", at: at(62) }));
  const local = [{ kind: "ssh" as const, port: 2222 }, { kind: "redis" as const, port: 6379 }, { kind: "mcp" as const, port: 8931 }];
  const fin = [{ kind: "ssh" as const, port: 22 }, { kind: "smb" as const, port: 445 }, { kind: "postgres" as const, port: 5432 }, { kind: "s3" as const, port: 9000 }, { kind: "ftp" as const, port: 21 }, { kind: "redis" as const, port: 6379 }, { kind: "http" as const, port: 80 }];
  const ops = [{ kind: "ssh" as const, port: 22 }, { kind: "mcp" as const, port: 8931 }];
  return {
    mode: "deceive", protected_apps: 1, signed: true, paused: ["dn-ops-02"],
    networks: [{ name: "home-lan", cidr: "192.0.2.0/24", gateway: "192.0.2.1", interface: "eth0" }],
    nodes: [
      { id: "local", enabled: true, placement: "same_host", ip: "0.0.0.0", services: local, mutation: "fixed", llm: llm(false, 1), paused: false, legacy: false,
        status: { hits: 41, commands: 233, exploits: 6, mutations: 0, attackers: attackers.slice(0, 3), last_seen: at(3), spend: { date: today, tokens: 0, usd: 0 }, listeners: lst("0.0.0.0", local) } },
      { id: "dn-finance-01", enabled: true, placement: "adjacent", ip: "192.0.2.241", network: "home-lan", hostname: "ledger-db-01.int.acme-defense.example", persona: "nginx-api", services: fin, mutation: "dynamic", llm: llm(true, 2),
        paused: false, legacy: false, status: { hits: 27, commands: 412, exploits: 11, mutations: 4, attackers: attackers.slice(1, 4), last_seen: at(1), spend: { date: today, tokens: 318_400, usd: 0.64 }, listeners: lst("192.0.2.241", fin) } },
      { id: "dn-ops-02", enabled: true, placement: "adjacent", ip: "192.0.2.242", network: "home-lan", persona: "tomcat-legacy", services: ops, mutation: "dynamic", llm: llm(true, 1),
        paused: true, legacy: false, status: { hits: 9, commands: 58, exploits: 2, mutations: 1, attackers: attackers.slice(0, 1), last_seen: at(48), spend: { date: today, tokens: 41_000, usd: 0.08 }, listeners: lst("192.0.2.242", ops, "down") } },
    ],
  };
}

// Demo surface: roles in Docker on a NAS with ANTEX_ADVERTISE_HOST set; adjacent nodes on their own LAN IPs.
function mockSurface(): SurfaceView {
  const at = new Date(W().now - 2 * MIN).toISOString();
  const role = (r: string, map: Record<string, number>): SurfaceView["roles"][number] => ({ role: r, hostname: `antex-${r}-1`, container: true, interfaces: [{ iface: "eth0", address: `172.20.0.${r.length + 1}` }], advertise_host: "192.0.2.130", port_map: map, at });
  const adv = (port: number) => [{ address: `192.0.2.130:${port}`, source: "advertised" as const }];
  const adj = (ip: string, port: number) => [{ address: `${ip}:${port}`, source: "adjacent" as const }];
  return {
    advertise_host: "192.0.2.130",
    advertise_source: "env",
    roles: [role("control", { "8950": 8950 }), role("edge", { "8080": 8088 }), role("decoys", { "2222": 2222, "6379": 6379, "8931": 8931 }), role("engine", {})],
    endpoints: [
      { surface: "console", name: "console + API", kind: "https/http", listen: "0.0.0.0:8950", addresses: adv(8950), published_port: 8950, probe: "open" },
      { surface: "edge", name: "shop", kind: "http (inline)", listen: "0.0.0.0:8080", addresses: adv(8088), published_port: 8088, probe: "open" },
      { surface: "decoy", name: "local/ssh", kind: "ssh", node: "local", listen: "0.0.0.0:2222", addresses: adv(2222), published_port: 2222, probe: "open" },
      { surface: "decoy", name: "local/redis", kind: "redis", node: "local", listen: "0.0.0.0:6379", addresses: adv(6379), published_port: 6379, probe: "open" },
      { surface: "decoy", name: "local/mcp", kind: "mcp", node: "local", listen: "0.0.0.0:8931", addresses: adv(8931), published_port: 8931, probe: "open" },
      ...[["ssh", 22], ["smb", 445], ["postgres", 5432], ["s3", 9000], ["ftp", 21], ["redis", 6379], ["http", 80]].map(([k, p]) => ({ surface: "decoy" as const, name: `dn-finance-01/${k}`, kind: String(k), node: "dn-finance-01", listen: `192.0.2.241:${p}`, addresses: adj("192.0.2.241", Number(p)), published_port: Number(p), probe: "open" as const })),
      ...[["ssh", 22], ["mcp", 8931]].map(([k, p]) => ({ surface: "decoy" as const, name: `dn-ops-02/${k}`, kind: String(k), node: "dn-ops-02", listen: `192.0.2.242:${p}`, addresses: adj("192.0.2.242", Number(p)), published_port: Number(p), note: "node paused", probe: "closed" as const })),
    ],
  };
}
