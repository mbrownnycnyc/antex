// Control-plane domain logic (no HTTP): event ingest, client profiles, honeytoken/canary registry,
// promotions for the edges, two-person policy signing, kill switch, learning and response.
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { canonical, effectiveDecoyNodes, parsePolicy, policyHash, validate, type DecoyNetwork, type DecoyNode, type ModuleMode, type Policy, type Variant } from "../shared/policy.ts";
import { parseYaml } from "../shared/yaml.ts";
import { reachFor, type Endpoint, type RoleInfo } from "../shared/netinfo.ts";
import { Signer, sodOk, verifyApproval, type SignedApproval } from "../shared/signing.ts";
import { mkEvent, toEcs, type AntexEvent } from "../shared/events.ts";
import { Learner, scorecard, type Posterior } from "../learn/learn.ts";
import { Responder } from "../respond/respond.ts";
import { BoundedMap, capFrom } from "../../../engine/src/bounded.ts";
import { honeyTtlMs } from "../edge/classifier.ts";
import { matchToolSignature, allSignatures, allCountermeasurePacks, serializeSignature, SLIVER_JARM_PREFIXES, SLIVER_JARM_SUFFIXES, type NetworkSignalFeed } from "../edge/toolSignatures.ts";
import { candidateHash, contentHash, contentParams, type ContentItem } from "../shared/content.ts";
import { errorText } from "../shared/link.ts";
import { tailNote } from "./gtfoship.ts";
import type { LogShipper } from "./logship.ts";
import { ENGAGE_ACTIVITIES, ENGAGE_EVENTS, engageBucket, engageFor } from "../shared/engage.ts";
import { EngageStats } from "./engageStats.ts";

// Promotions are a numbered log the edges read by cursor; only the newest PROMO_KEEP stay in memory. An
// edge whose cursor fell behind that window gets a snapshot of every non-normal profile instead.
const PROMO_KEEP = 20_000;

export type Profile = {
  id: string;
  state: string;
  allowlisted: boolean;
  first_seen: string;
  last_seen: string;
  requests: number;
  deception_requests: number;
  bytes_served: number;
  uas: string[];
  fps: string[];
  reasons: { at: string; signal: string; detail: string; to: string }[];
  declared_model: string | null;
  harness: string | null;
  client_software: string[];
  narrative: { flags: number; complete: boolean; submitted: boolean };
  linked: string[];
  listeners: string[];
  reset_at?: string;
};
export type Canary = { id: string; kind: string; value: string; issued_to: string; source: string; lure: string; created_at: string; expires_at?: string; used_at?: string; used_by?: string };
export type Draft = { hash: string; text: string; drafter: string; created_at: string; errors: string[]; engagement: string };
// One activation of a signed policy: from its signature until the next signature (or still active).
export type PolicyHistoryEntry = {
  hash: string; engagement: string; mode: string; drafter: string; approver: string; signed_at: string;
  until: string | null; superseded_by: string | null; active: boolean; verified: boolean; text_available: boolean; key_fingerprint: string;
};
export type Promotion = { seq: number; client: string; to: string; signal: string; detail: string };
export type Candidate = { id: string; slot: string; params: Record<string, unknown>; proposed_by: string; created_at: string; signed?: SignedApproval };
export type SyncState = {
  policy: { text: string; approval: SignedApproval; publicKeyPem: string } | null;
  mode_override: ModuleMode;
  promotions: Promotion[];
  honeytokens: { seq: number; token: string; issued_to: string; expires?: number }[]; // expires: epoch ms; absent = never
  allow: string[];
  posteriors: Posterior[];
  variants: Variant[];
  cursor: { promotions: number; honeytokens: number };
  epoch: string;
  paused_nodes: string[];
  collect?: { leadup: boolean; benign: boolean }; // what the edges should send besides events
  stream?: Record<string, unknown>; // kept state of the stream apps, when asked for
  content?: SignedApproval[]; // two-person signatures of engine content (template, personas)
};
export type NodeStat = {
  hits: number; commands: number; exploits: number; mutations: number; attackers: string[]; last_seen: string | null;
  spend: { date: string; tokens: number; usd: number };
  listeners: { kind: string; listen: string; state: "up" | "down" | "error"; error?: string; deep?: boolean; at: string }[];
};
export type DecoyNodeView = DecoyNode & { paused: boolean; legacy: boolean; status: NodeStat };

const ORDER: ModuleMode[] = ["off", "observe", "deceive"];
const HARNESS_UA: [RegExp, string][] = [[/artex/i, "ARTEX"], [/norma\//i, "Cairn (norma)"], [/\bcairn\b/i, "Cairn"], [/cyberstrikeai/i, "CyberStrikeAI"], [/strix/i, "Strix"], [/pentagi/i, "PentAGI"], [/hexstrike/i, "HexStrike"], [/shannon/i, "Shannon"]];
export const mask = (v: string) => (v.length <= 10 ? "*".repeat(v.length) : `${v.slice(0, 4)}...${v.slice(-4)}`);

export class Hub {
  readonly signer: Signer;
  readonly learner: Learner;
  readonly responder: Responder;
  readonly events: AntexEvent[] = [];
  // Benign profiles are evicted first (address rotation); suspect/confirmed/blocked/allowlisted are kept.
  readonly profiles = new BoundedMap<string, Profile>(capFrom(process.env.ANTEX_MAX_PROFILES, 50_000), (p) => p.state !== "normal" || p.allowlisted);
  readonly canaries = new Map<string, Canary>();
  readonly promotions: Promotion[] = [];
  readonly listeners = new Map<string, { kind: string; listen: string; up_at: string; app?: string; node?: string }>();
  readonly roles = new Map<string, RoleInfo>(); // latest self-report per role@hostname (network self-awareness)
  drafts: Draft[] = [];
  approvals: SignedApproval[] = [];
  candidates: Candidate[] = [];
  signedVariants: (Variant & { approval: SignedApproval })[] = [];
  active: string | null = null;
  modeOverride: ModuleMode = "deceive";
  allow: string[] = [];
  pausedNodes: string[] = [];
  advertiseHost: string | null = null; // set in the wizard or on Surfaces; wins over ANTEX_ADVERTISE_HOST
  private nodeStats = new Map<string, { hits: number; commands: number; exploits: number; mutations: number; attackers: Set<string>; last_seen: string | null; spend: { date: string; tokens: number; usd: number }; listeners: Map<string, NodeStat["listeners"][number]> }>();
  private honeySeq: { seq: number; token: string; issued_to: string; expires?: number }[] = [];
  private policyCache: { hash: string; p: Policy } | null = null;
  private replaying = false;
  // Lifetime MITRE Engage activity counts (heatmap); survives events.jsonl rotation.
  readonly engage: EngageStats;
  // Baseline and service profile of each stream app (edge/stream), kept here because edges have no disk.
  private stream: Record<string, unknown> = {};
  private readonly streamPath: string;
  private readonly calibration = new Map<string, { missing: string[]; next: string }>();
  private readonly statePath: string;
  private readonly eventsPath: string;
  // Policy archive: <data>/policies/<hash>.yaml (immutable, content-addressed) and approvals.jsonl
  // (every signed approval, append-only). History survives a lost or edited control-state.json.
  private readonly archiveDir: string;
  private readonly archived = new Map<string, string>();

  gtfoHook: GtfoHook | null = null;
  shipper: LogShipper | null = null;
  benignSample = false; // relay sampled normal requests for GTFO's replay (needs the hook)
  engineContent: ContentItem[] = []; // what the engine reported it loaded
  // Lead-up received from an edge just before its state_change; the GTFO hook takes it from here.
  private readonly pendingLeadup = new BoundedMap<string, GtfoLeadupEntry[]>(2_000);
  readonly leadup = { flush: (client: string): GtfoLeadupEntry[] => { const x = this.pendingLeadup.get(client) ?? []; this.pendingLeadup.delete(client); return x; } };
  private readonly opts: { now?: () => number; fetch?: typeof fetch; maxEvents?: number; promoKeep?: number };
  constructor(dataDir: string, opts: { now?: () => number; fetch?: typeof fetch; maxEvents?: number; promoKeep?: number } = {}) {
    this.opts = opts;
    mkdirSync(dataDir, { recursive: true });
    this.signer = new Signer(join(dataDir, "keys"));
    this.statePath = join(dataDir, "control-state.json");
    this.eventsPath = join(dataDir, "events.jsonl");
    this.streamPath = join(dataDir, "stream-state.json");
    try { const x = JSON.parse(readFileSync(this.streamPath, "utf8")); if (x && typeof x === "object" && !Array.isArray(x)) this.stream = x; } catch { /* none yet */ }
    this.engage = new EngageStats(join(dataDir, "engage-stats.json"));
    this.archiveDir = join(dataDir, "policies");
    this.learner = new Learner(this.signer.fingerprint, opts.now);
    this.responder = new Responder({ policy: () => this.policy(), sink: (e) => this.ingest([e]), edgeBlock: (c, why) => this.promote(c, "blocked", "respond_edge_block", why), fetch: opts.fetch, now: opts.now });
    this.load();
  }

  private now(): number { return (this.opts.now ?? Date.now)(); }

  // ---------------- persistence ----------------
  private load(): void {
    const s = this.readState();
    if (s) {
      this.drafts = s.drafts ?? []; this.approvals = s.approvals ?? []; this.active = s.active ?? null;
      this.modeOverride = s.modeOverride ?? "deceive"; this.allow = s.allow ?? []; this.candidates = s.candidates ?? [];
      this.signedVariants = s.signedVariants ?? [];
      this.pausedNodes = s.pausedNodes ?? [];
      this.advertiseHost = s.advertiseHost ?? null;
      this.engineContent = s.engineContent ?? [];
      // Manual canaries saved before they expired had no expires_at: their 30 days start now, not at creation.
      for (const c of (s.canaries ?? []) as Canary[]) if (c.source === "manual") this.registerCanary(c.expires_at ? c : { ...c, expires_at: new Date(this.now() + honeyTtlMs()).toISOString() });
    }
    this.loadArchive();
    if (this.stateWarning) this.restoreActiveFromArchive();
    this.configureLearner();
    this.rotateEvents(true);
    // No stats file yet: the replay below seeds it once; written even when empty so a restart never re-counts.
    if (existsSync(this.eventsPath)) {
      this.replaying = true;
      const lines = readFileSync(this.eventsPath, "utf8").split("\n").filter(Boolean).slice(-50_000);
      for (const l of lines) { try { const ev = JSON.parse(l) as AntexEvent; this.apply(ev); if (this.engage.seeding) this.countEngage(ev); } catch { /* skip torn line */ } }
      this.replaying = false;
      // Re-announce known states so edges that (re)connect after a control restart converge.
      for (const p of this.profiles.values()) {
        if (p.reset_at) this.pushPromotion(p.id, "normal", "operator_reset", p.reset_at);
        if (p.state !== "normal" && !p.allowlisted) this.pushPromotion(p.id, p.state, "replay", "state restored from event log");
      }
    }
    if (this.engage.seeding) this.engage.flush(this.now(), true);
  }
  // A state file that does not parse (hand edit, disk fault) is moved aside, not a crash loop: policy
  // history and approvals come back from the archive (<data>/policies), the rest starts empty.
  stateWarning: string | null = null;
  private readState(): Record<string, any> | null {
    if (!existsSync(this.statePath)) return null;
    try {
      const s = JSON.parse(readFileSync(this.statePath, "utf8"));
      if (s && typeof s === "object" && !Array.isArray(s)) return s;
      throw new Error("not a JSON object");
    } catch (e) {
      const aside = `${this.statePath}.corrupt-${new Date(this.now()).toISOString().replace(/[:.]/g, "-")}`;
      try { renameSync(this.statePath, aside); } catch { /* read-only: start from the archive anyway */ }
      this.stateWarning = `control-state.json was unreadable (${(e as Error).message}); moved to ${aside}, restored from the policy archive`;
      return null;
    }
  }
  // After a quarantined state file: the newest verified approval with archived text is active again (it
  // was signed by two people already). Nothing is activated that was not signed.
  private restoreActiveFromArchive(): void {
    const a = [...this.approvals].reverse().find((x) => this.archived.has(x.hash) && verifyApproval(x, this.signer.publicKeyPem));
    if (!a) return;
    const text = this.archived.get(a.hash)!;
    try {
      const p = parsePolicy(text);
      if (policyHash(p) !== a.hash) return;
      this.drafts.push({ hash: a.hash, text, drafter: a.drafter, created_at: a.signed_at, errors: validate(p), engagement: p.engagement });
      this.active = a.hash;
      this.save();
    } catch { /* unreadable archive text: stay without an active policy */ }
  }
  save(): void {
    const manual = [...this.canaries.values()].filter((c) => c.source === "manual");
    const tmp = this.statePath + ".tmp"; // atomic: a crash mid-write must not leave a torn state file
    writeFileSync(tmp, JSON.stringify({ drafts: this.drafts, approvals: this.approvals, active: this.active, modeOverride: this.modeOverride, allow: this.allow, candidates: this.candidates, signedVariants: this.signedVariants, canaries: manual, pausedNodes: this.pausedNodes, advertiseHost: this.advertiseHost, engineContent: this.engineContent }, null, 1), { mode: 0o600 });
    renameSync(tmp, this.statePath);
  }

  // Event log rotation: events.jsonl -> events.jsonl.1 (one generation) once it passes 64 MB.
  private appended = 0;
  private rotateEvents(keepTail: boolean): void {
    try {
      if (!existsSync(this.eventsPath) || statSync(this.eventsPath).size < 64 * 1024 * 1024) return;
      const tail = keepTail ? readFileSync(this.eventsPath, "utf8").split("\n").filter(Boolean).slice(-50_000).join("\n") + "\n" : "";
      renameSync(this.eventsPath, this.eventsPath + ".1");
      if (tail) {
        writeFileSync(this.eventsPath, tail);
        writeFileSync(tailNote(this.eventsPath), JSON.stringify({ head: createHash("sha256").update(tail.slice(0, tail.indexOf("\n"))).digest("hex").slice(0, 16), bytes: Buffer.byteLength(tail) }));
      }
    } catch { /* keep serving */ }
  }

  // ---------------- policy (two-person) ----------------
  policy(): Policy | null {
    if (!this.active) return null;
    if (this.policyCache?.hash === this.active) return this.policyCache.p;
    const d = this.drafts.find((x) => x.hash === this.active);
    if (!d) return null;
    const p = parsePolicy(d.text);
    this.policyCache = { hash: this.active, p };
    return p;
  }
  activeApproval(): SignedApproval | null { return this.approvals.find((a) => a.hash === this.active) ?? null; }

  draft(text: string, drafter: string): Draft {
    const p = parsePolicy(text);
    const d: Draft = { hash: policyHash(p), text, drafter, created_at: new Date(this.now()).toISOString(), errors: validate(p), engagement: p.engagement };
    this.drafts = this.drafts.filter((x) => x.hash !== d.hash || x.hash === this.active);
    if (!this.drafts.some((x) => x.hash === d.hash)) this.drafts.push(d);
    this.save();
    this.ingest([mkEvent("control", { event: "policy_drafted", client: "control", hash: d.hash, actor: drafter, errors: d.errors.length })]);
    return d;
  }

  sign(hash: string, approver: string): SignedApproval {
    const d = this.drafts.find((x) => x.hash === hash);
    if (!d) throw new HubError(404, "no such draft");
    if (hash === this.active) throw new HubError(409, "this policy is already active");
    if (!this.awaiting(d)) throw new HubError(409, "this draft was already signed; restore it from the history to request re-activation");
    if (d.errors.length) throw new HubError(422, "policy has validation errors: " + d.errors.join("; "));
    if (!sodOk(d.drafter, approver)) throw new HubError(403, `SOD_VIOLATION: ${approver} drafted this policy and cannot approve it`);
    const a = this.signer.sign({ hash, drafter: d.drafter, approver, signed_at: new Date(this.now()).toISOString() });
    this.approvals.push(a);
    this.active = hash;
    this.policyCache = null;
    this.configureLearner();
    this.archive(d.text, a);
    this.save();
    this.ingest([mkEvent("control", { event: "policy_signed", client: "control", hash, actor: approver, drafter: d.drafter })]);
    return a;
  }

  // A draft waits for a signature until an approval newer than its (latest) request exists. Restoring a
  // historic version re-drafts the same hash with a new drafter and time, so it waits again.
  awaiting(d: Draft): boolean {
    return d.hash !== this.active && !this.approvals.some((a) => a.hash === d.hash && a.signed_at >= d.created_at);
  }

  // ---------------- policy history ----------------
  private loadArchive(): void {
    try {
      mkdirSync(this.archiveDir, { recursive: true });
      for (const f of readdirSync(this.archiveDir)) {
        const m = /^([0-9a-f]{64})\.yaml$/.exec(f);
        if (m) this.archived.set(m[1], readFileSync(join(this.archiveDir, f), "utf8"));
      }
      // Approvals signed before the archive existed (or lost from state): merge both ways.
      const logPath = join(this.archiveDir, "approvals.jsonl");
      const logged = existsSync(logPath) ? readFileSync(logPath, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as SignedApproval) : [];
      const key = (a: SignedApproval) => `${a.hash}|${a.signed_at}`;
      const known = new Set(this.approvals.map(key));
      for (const a of logged) if (!known.has(key(a)) && verifyApproval(a, this.signer.publicKeyPem)) { this.approvals.push(a); known.add(key(a)); }
      this.approvals.sort((x, y) => x.signed_at.localeCompare(y.signed_at));
      const inLog = new Set(logged.map(key));
      for (const a of this.approvals) {
        const text = this.drafts.find((d) => d.hash === a.hash)?.text;
        if (text && !this.archived.has(a.hash)) this.writeArchiveText(a.hash, text);
        if (!inLog.has(key(a))) appendFileSync(logPath, JSON.stringify(a) + "\n", { mode: 0o600 });
      }
    } catch { /* the archive is a copy; keep serving without it */ }
  }
  private writeArchiveText(hash: string, text: string): void {
    const p = join(this.archiveDir, `${hash}.yaml`);
    if (!existsSync(p)) { const tmp = p + ".tmp"; writeFileSync(tmp, text, { mode: 0o600 }); renameSync(tmp, p); }
    this.archived.set(hash, text);
  }
  private archive(text: string, a: SignedApproval): void {
    try {
      mkdirSync(this.archiveDir, { recursive: true });
      this.writeArchiveText(a.hash, text);
      appendFileSync(join(this.archiveDir, "approvals.jsonl"), JSON.stringify(a) + "\n", { mode: 0o600 });
    } catch { /* state still holds the approval; the next start re-archives it */ }
  }

  versionText(hash: string): string | null {
    return this.drafts.find((d) => d.hash === hash)?.text ?? this.archived.get(hash) ?? null;
  }

  // Every activation, newest first. Each signature is one activation; it lasts until the next one.
  history(): PolicyHistoryEntry[] {
    const list = [...this.approvals].sort((x, y) => x.signed_at.localeCompare(y.signed_at));
    const out = list.map((a, i): PolicyHistoryEntry => {
      const text = this.versionText(a.hash);
      let engagement = "", mode = "";
      if (text) { try { const p = parsePolicy(text); engagement = p.engagement; mode = p.mode; } catch { /* unreadable text: still listed */ } }
      const next = list[i + 1];
      return {
        hash: a.hash, engagement, mode, drafter: a.drafter, approver: a.approver, signed_at: a.signed_at,
        until: next?.signed_at ?? null, superseded_by: next?.hash ?? null, active: !next && a.hash === this.active,
        verified: verifyApproval(a, this.signer.publicKeyPem), text_available: !!text, key_fingerprint: a.key_fingerprint,
      };
    });
    return out.reverse();
  }

  // Bring back a historic version: a new draft of the same text by the requester; a different person
  // must sign it again before it is active (the old signature approved it then, not now).
  restore(hash: string, drafter: string): Draft {
    if (hash === this.active) throw new HubError(409, "this version is already active");
    const text = this.versionText(hash);
    if (!text) throw new HubError(404, "no stored text for that policy version");
    if (!this.approvals.some((a) => a.hash === hash)) throw new HubError(409, "only signed versions can be restored; unsigned drafts are still in the draft list");
    const d = this.draft(text, drafter);
    this.ingest([mkEvent("control", { event: "policy_restore_requested", client: "control", hash, actor: drafter })]);
    return d;
  }

  // Withdraw a draft nobody signed. Signed versions stay (they are history).
  discard(hash: string, actor: string): void {
    const d = this.drafts.find((x) => x.hash === hash);
    if (!d) throw new HubError(404, "no such draft");
    if (!this.awaiting(d)) throw new HubError(409, "only drafts awaiting a signature can be withdrawn");
    if (this.approvals.some((a) => a.hash === hash)) {
      // A restore request of a signed version: drop the request, keep the version's text and history.
      d.created_at = this.approvals.filter((a) => a.hash === hash).map((a) => a.signed_at).sort().at(-1) ?? d.created_at;
    } else this.drafts = this.drafts.filter((x) => x.hash !== hash);
    this.save();
    this.ingest([mkEvent("control", { event: "policy_draft_withdrawn", client: "control", hash, actor })]);
  }

  setMode(m: ModuleMode, actor: string, role: string): void {
    if (!ORDER.includes(m)) throw new HubError(400, "mode must be off|observe|deceive");
    if (ORDER.indexOf(m) > ORDER.indexOf(this.modeOverride) && role !== "approver" && role !== "admin") throw new HubError(403, "raising the mode needs an approver");
    this.modeOverride = m;
    this.save();
    this.ingest([mkEvent("control", { event: "mode_change", client: "control", mode: m, actor })]);
  }
  effectiveMode(): ModuleMode {
    const p = this.policy();
    if (!p) return "off";
    return ORDER[Math.min(ORDER.indexOf(p.mode), ORDER.indexOf(this.modeOverride))];
  }

  // ---------------- learning ----------------
  allVariants(): Variant[] {
    const fromPolicy = this.policy()?.learn.variants ?? [];
    return [...fromPolicy, ...this.signedVariants.map(({ approval: _a, ...v }) => v)];
  }
  private configureLearner(): void { this.learner.configure(this.allVariants(), this.policy()?.learn.exploration ?? 0.2); }

  propose(slot: string, params: Record<string, unknown>, by: string): Candidate {
    if (!/^[a-z0-9_.]{2,60}$/.test(slot)) throw new HubError(400, "invalid slot");
    const c: Candidate = { id: "V-" + randomUUID().slice(0, 8), slot, params, proposed_by: by, created_at: new Date(this.now()).toISOString() };
    this.candidates.push(c);
    this.save();
    return c;
  }
  signCandidate(id: string, approver: string): Candidate {
    const c = this.candidates.find((x) => x.id === id);
    if (!c) throw new HubError(404, "no such candidate");
    if (c.signed) throw new HubError(409, "already signed");
    if (!sodOk(c.proposed_by, approver)) throw new HubError(403, `SOD_VIOLATION: ${approver} proposed this variant`);
    c.signed = this.signer.sign({ hash: candidateHash(c.slot, c.params), drafter: c.proposed_by, approver, signed_at: new Date(this.now()).toISOString() });
    if (!c.slot.startsWith("engine.")) this.signedVariants.push({ id: c.id, slot: c.slot, signed: true, params: c.params, approval: c.signed });
    this.configureLearner();
    this.save();
    return c;
  }

  // Engine content (template, personas) and where each item stands in the two-person flow.
  engineContentView() {
    return this.engineContent.map((i) => {
      const hash = contentHash(i), c = this.candidates.filter((x) => x.slot === i.slot && candidateHash(x.slot, x.params) === hash);
      const signed = c.find((x) => x.signed)?.signed;
      return { slot: i.slot, id: i.id, hash, status: signed ? "signed" : c.length ? "awaiting" : "unsigned", approver: signed?.approver ?? null };
    });
  }
  proposeEngineContent(by: string): Candidate[] {
    const todo = new Set(this.engineContentView().filter((v) => v.status === "unsigned").map((v) => v.hash));
    if (!todo.size) throw new HubError(409, this.engineContent.length ? "all engine content is signed or awaiting a signature" : "the engine has not reported its content yet");
    return this.engineContent.filter((i) => todo.has(contentHash(i))).map((i) => this.propose(i.slot, contentParams(i), by));
  }

  // Submit a 0-FP validated detection profile candidate from GTFO into the two-person signing queue (spec 5.4).
  submitGtfoProfileCandidate(input: {
    candidate_id: string;
    client: string;
    profile: Record<string, unknown>;
    replay: { passed: boolean; false_positives: number; benign_window_days?: number };
    signature: string;
    key_fingerprint: string;
    submitted_by: string;
    rules_summary?: Record<string, unknown>;
  }): Candidate {
    if (!input.candidate_id || !input.client || !input.signature || !input.key_fingerprint || !input.submitted_by) {
      throw new HubError(400, "candidate_id, client, signature, key_fingerprint, and submitted_by are required");
    }
    if (input.replay?.passed !== true || input.replay.false_positives !== 0) {
      throw new HubError(422, "0-FP replay must pass with zero false positives");
    }
    const c = this.propose("gtfo.profile_candidate", {
      candidate_id: input.candidate_id,
      client: input.client,
      profile: input.profile,
      replay: input.replay,
      gtfo_signature: input.signature,
      gtfo_key_fingerprint: input.key_fingerprint,
      rules_summary: input.rules_summary ?? {},
    }, `gtfo:${input.submitted_by}`);
    this.ingest([mkEvent("control", {
      event: "gtfo_profile_candidate_received",
      client: input.client,
      candidate_id: input.candidate_id,
      antex_candidate_id: c.id,
      submitted_by: input.submitted_by,
    })]);
    return c;
  }

  // ---------------- registry + promotions ----------------
  // Issued honeytokens live honeyTtlMs() (ANTEX_HONEYTOKEN_TTL_DAYS, default 30) from their LAST issuance:
  // a token served to the same client again is extended. Manual canaries follow the same lifetime from
  // their registration; registering the same value again extends it.
  private registerCanary(c: Canary): void {
    const at = Date.parse(c.created_at) || this.now();
    const expires = (c.expires_at && Date.parse(c.expires_at)) || at + honeyTtlMs();
    if (expires <= this.now()) return; // replayed from an old event, or saved and since expired
    const known = this.canaries.get(c.value);
    if (known) {
      const was = known.expires_at ? Date.parse(known.expires_at) : Infinity;
      if (expires < was + 86_400_000) return; // extend at most once a day per token
      known.expires_at = new Date(expires).toISOString();
      if (known.source === "manual" && !this.replaying) this.save();
    } else {
      c.expires_at = new Date(expires).toISOString();
      this.canaries.set(c.value, c);
    }
    // Flags are scored by the narrative (which links cross-source submissions itself), so they do
    // not go to the edges' D4 registry; every other canary does (again on extension, with the new expiry).
    if (c.kind === "flag") return;
    this.honeySeq.push({ seq: ++this.honeyN, token: c.value, issued_to: c.issued_to, expires });
  }
  private honeyN = 0;
  private canaryN = 0;
  private prunedAt = 0;
  // Drops expired honeytokens from the registry and the edge feed (cheap; at most once a minute).
  pruneHoneytokens(force = false): number {
    const t = this.now();
    if (!force && t - this.prunedAt < 60_000) return 0;
    this.prunedAt = t;
    let n = 0, manual = false;
    for (const [v, c] of this.canaries) if (c.expires_at && Date.parse(c.expires_at) <= t) { this.canaries.delete(v); n++; if (c.source === "manual") manual = true; }
    if (manual && !this.replaying) this.save();
    if (this.honeySeq.some((h) => h.expires !== undefined && h.expires <= t)) this.honeySeq = this.honeySeq.filter((h) => h.expires === undefined || h.expires > t);
    if (n && !this.replaying) this.ingest([mkEvent("control", { event: "honeytokens_expired", client: "control", count: n })]);
    return n;
  }
  addManualCanary(kind: string, value: string, lure: string, by: string): Canary {
    if (value.length < 12) throw new HubError(400, "canary value must be at least 12 characters");
    const c: Canary = { id: "C-" + randomUUID().slice(0, 8), kind, value, issued_to: "manual", source: "manual", lure: lure || "manual", created_at: new Date(this.now()).toISOString() };
    this.registerCanary(c);
    this.save();
    this.ingest([mkEvent("control", { event: "canary_registered", client: "control", kind, actor: by })]);
    return this.canaries.get(value) ?? c;
  }
  canaryHit(value: string, source: string, kind: string): { matched: boolean } {
    const c = this.canaries.get(value);
    if (!c) return { matched: false };
    this.ingest([mkEvent("control", { event: "honeytoken_used", client: source, via: `canary_${kind}`, issued_to: c.issued_to })]);
    if (this.policy()?.classification.confirmed.canary_resolution !== false) this.promote(source, "confirmed", "canary_resolution", `${kind} canary ${c.id}`);
    return { matched: true };
  }

  promote(client: string, to: string, signal: string, detail: string): void {
    if (this.allow.includes(client) && to !== "blocked") return;
    this.pushPromotion(client, to, signal, detail);
    this.ingest([mkEvent("control", { event: "state_change", client, to, signal, detail, state: to, origin: "control" })]);
  }
  observeNetworkSignal(feed: NetworkSignalFeed): { signal: string; detail: string } | null {
    if (this.allow.includes(feed.client)) return null;
    const match = matchToolSignature(feed);
    if (!match) return null;
    const signal = `D2_network_tool_${feed.layer}`;
    const detail = `${match.tool}: ${match.description}${feed.detail ? ` (${feed.detail})` : ""}`;
    this.promote(feed.client, "suspect", signal, detail);
    return { signal, detail };
  }
  private promoSeq = 0;
  private pushPromotion(client: string, to: string, signal: string, detail: string): void {
    this.promotions.push({ seq: ++this.promoSeq, client, to, signal, detail });
    const keep = this.opts.promoKeep ?? PROMO_KEEP;
    if (this.promotions.length > keep * 1.1) this.promotions.splice(0, this.promotions.length - keep);
  }
  // Promotions after `since`; a cursor older than the retained window gets the current non-normal states.
  private promotionsSince(since: number): Promotion[] {
    const first = this.promotions[0]?.seq ?? this.promoSeq + 1;
    const tail = this.promotions.filter((x) => x.seq > since);
    if (since >= first - 1) return tail;
    const snap: Promotion[] = [];
    for (const p of this.profiles.values()) {
      if (p.reset_at) snap.push({ seq: first - 1, client: p.id, to: "normal", signal: "operator_reset", detail: p.reset_at });
      if (p.state !== "normal" && !p.allowlisted) snap.push({ seq: first - 1, client: p.id, to: p.state, signal: "snapshot", detail: "edge cursor behind the retained promotion log" });
    }
    return [...snap, ...tail];
  }
  allowlist(client: string, actor: string): void {
    if (!this.allow.includes(client)) this.allow.push(client);
    this.save();
    this.gtfoHook?.forget(client);
    const p = this.profiles.get(client);
    if (p) { p.allowlisted = true; p.state = "normal"; }
    this.ingest([mkEvent("control", { event: "operator_allowlist", client, actor })]);
  }

  // Back to normal without an allowlist entry: the next signal promotes the client again. For an address
  // that changed hands, or a false positive whose cause was fixed.
  resetClient(client: string, actor: string, reason: string): void {
    const p = this.profiles.get(client);
    if (!p) throw new HubError(404, "no such client");
    if (p.allowlisted) throw new HubError(409, "client is allowlisted: it is already treated as normal");
    if (p.state === "normal") throw new HubError(409, "client is already normal");
    const ts = new Date(this.now()).toISOString();
    this.gtfoHook?.forget(client);
    this.pushPromotion(client, "normal", "operator_reset", ts);
    this.ingest([{ ...mkEvent("control", { event: "operator_reset", client, actor, from: p.state, detail: reason }), ts }]);
  }

  sync(since: { promotions: number; honeytokens: number; stream?: boolean }): SyncState {
    this.pruneHoneytokens();
    const d = this.drafts.find((x) => x.hash === this.active);
    const a = this.activeApproval();
    return {
      policy: d && a ? { text: d.text, approval: a, publicKeyPem: this.signer.publicKeyPem } : null,
      mode_override: this.modeOverride,
      promotions: this.promotionsSince(since.promotions),
      honeytokens: this.honeySeq.filter((x) => x.seq > since.honeytokens),
      allow: this.allow,
      posteriors: this.learner.recompute(),
      variants: this.allVariants(),
      cursor: { promotions: this.promoSeq, honeytokens: this.honeyN },
      epoch: this.epoch,
      paused_nodes: this.pausedNodes,
      collect: { leadup: !!this.gtfoHook, benign: this.benignSample && !!this.gtfoHook },
      content: this.candidates.filter((c) => c.signed && c.slot.startsWith("engine.")).map((c) => c.signed!),
      ...(since.stream ? { stream: this.stream } : {}),
    };
  }

  // ---------------- decoy fleet ----------------
  // Pausing lowers deception, so any operator may do it at once; resuming raises it and needs an approver.
  pauseNode(id: string, paused: boolean, actor: string, role: string): void {
    if (!/^[a-z0-9][a-z0-9-]{1,40}$/.test(id)) throw new HubError(400, "invalid node id");
    if (!paused && role !== "approver" && role !== "admin") throw new HubError(403, "resuming a decoy node needs an approver");
    this.pausedNodes = paused ? [...new Set([...this.pausedNodes, id])] : this.pausedNodes.filter((x) => x !== id);
    this.save();
    this.ingest([mkEvent("control", { event: paused ? "decoy_node_paused" : "decoy_node_resumed", client: "control", node: id, actor })]);
  }

  private stat(node: string) {
    let s = this.nodeStats.get(node);
    if (!s) { s = { hits: 0, commands: 0, exploits: 0, mutations: 0, attackers: new Set(), last_seen: null, spend: { date: "", tokens: 0, usd: 0 }, listeners: new Map() }; this.nodeStats.set(node, s); }
    return s;
  }

  private applyDecoy(e: AntexEvent): void {
    const node = typeof e.node === "string" ? e.node : null;
    if (!node) return;
    const s = this.stat(node);
    if (e.event === "listener_up" || e.event === "listener_down" || e.event === "listener_error") {
      const k = `${String(e.kind)}@${String(e.listen)}`;
      s.listeners.set(k, { kind: String(e.kind), listen: String(e.listen), state: e.event === "listener_up" ? "up" : e.event === "listener_down" ? "down" : "error", error: typeof e.error === "string" ? e.error : undefined, deep: e.deep === true, at: e.ts });
      return;
    }
    if (e.client && e.client !== "control" && e.client !== "unknown" && e.client !== "0.0.0.0") {
      // Newest last (the console shows the last 50); bounded against address rotation.
      s.attackers.delete(e.client); s.attackers.add(e.client);
      if (s.attackers.size > 1000) s.attackers.delete(s.attackers.values().next().value!);
      s.last_seen = e.ts;
    }
    if (e.event === "decoy_listener") s.hits++;
    if (e.event === "decoy_command" || e.event === "shell") s.commands++;
    if (e.event === "decoy_exploit" || e.event === "decoy_auth") s.exploits++;
    if (e.event === "world_mutated") s.mutations++;
    if (e.event === "llm_spend") {
      const t = e.spend_today as { date?: string; tokens?: number; usd?: number } | undefined;
      if (t?.date) s.spend = { date: t.date, tokens: Number(t.tokens ?? 0), usd: Number(t.usd ?? 0) };
    }
  }

  // The LAN address clients use for this host (Surfaces > Reachable at). Empty clears it.
  setAdvertiseHost(host: string, actor: string): void {
    const h = host.trim();
    if (h && !/^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$|^\[?[0-9a-fA-F:]{2,39}\]?$/.test(h)) throw new HubError(400, "advertise host must be an IP address or a host name");
    this.advertiseHost = h || null;
    this.save();
    this.ingest([mkEvent("control", { event: "advertise_host_set", client: "control", host: this.advertiseHost, actor })]);
  }

  // Where clients reach each surface (console, inline edge apps, decoy services), from the roles' reports.
  // Precedence for this host's LAN address: the console setting, then ANTEX_ADVERTISE_HOST from a role.
  surface(): { advertise_host: string | null; advertise_source: "console" | "env" | null; roles: RoleInfo[]; endpoints: Endpoint[] } {
    const reported = [...this.roles.values()].sort((a, b) => b.at.localeCompare(a.at));
    const roles = this.advertiseHost ? reported.map((r) => ({ ...r, advertise_host: this.advertiseHost })) : reported;
    const infoFor = (...names: string[]) => roles.find((r) => names.includes(r.role));
    const endpoints: Endpoint[] = [];
    for (const l of this.listeners.values()) {
      if (l.kind === "console") endpoints.push({ surface: "console", name: "console + API", kind: "https/http", listen: l.listen, ...reachFor(l.listen, infoFor("control", "all")) });
      if (l.kind === "edge") endpoints.push({ surface: "edge", name: l.app ?? "edge", kind: "http (inline)", listen: l.listen, ...reachFor(l.listen, infoFor("edge", "all")) });
    }
    const p = this.policy();
    const nodes = p ? effectiveDecoyNodes(p) : [];
    for (const n of nodes) {
      const ups = [...this.stat(n.id).listeners.values()].filter((l) => l.state === "up");
      for (const s of n.services) {
        const up = ups.find((l) => l.kind === s.kind && l.listen.endsWith(`:${s.port}`));
        const listen = up?.listen ?? `${n.placement === "adjacent" ? n.ip : n.ip || "0.0.0.0"}:${s.port}`;
        const r = reachFor(listen, infoFor("decoys", "all"), { adjacent: n.placement === "adjacent" });
        endpoints.push({ surface: "decoy", name: `${n.id}/${s.kind}`, kind: s.kind, node: n.id, listen, ...r, note: up ? r.note : this.pausedNodes.includes(n.id) ? "node paused" : "not listening (yet)" });
      }
    }
    const envHost = reported.find((r) => r.advertise_host)?.advertise_host ?? null;
    return { advertise_host: this.advertiseHost ?? envHost, advertise_source: this.advertiseHost ? "console" : envHost ? "env" : null, roles: reported, endpoints };
  }

  decoys(): { mode: ModuleMode; networks: DecoyNetwork[]; nodes: DecoyNodeView[]; paused: string[]; protected_apps: number; signed: boolean } {
    const p = this.policy();
    const nodes = p ? effectiveDecoyNodes(p) : [];
    const today = new Date(this.now()).toISOString().slice(0, 10);
    return {
      mode: this.effectiveMode(), networks: p?.decoy_networks ?? [], paused: this.pausedNodes, protected_apps: p?.protected_apps.length ?? 0, signed: !!p,
      nodes: nodes.map((n) => {
        const s = this.stat(n.id);
        return {
          ...n, paused: this.pausedNodes.includes(n.id), legacy: !p?.decoy_nodes.some((x) => x.id === n.id),
          status: { hits: s.hits, commands: s.commands, exploits: s.exploits, mutations: s.mutations, attackers: [...s.attackers].slice(-50), last_seen: s.last_seen, spend: s.spend.date === today ? s.spend : { date: today, tokens: 0, usd: 0 }, listeners: [...s.listeners.values()] },
        };
      }),
    };
  }

  // The console edits the fleet; this turns the edit into a new DRAFT of the active policy (everything else
  // unchanged), which a second person signs like any policy (RoE 1).
  draftDecoys(nodes: unknown, networks: unknown, drafter: string): Draft {
    if (!Array.isArray(nodes) || !Array.isArray(networks)) throw new HubError(400, "nodes and networks must be arrays");
    const d = this.drafts.find((x) => x.hash === this.active);
    if (!d) throw new HubError(409, "sign a policy first: decoy changes are drafted on top of the active policy");
    const t = d.text.trim();
    const raw = (t.startsWith("{") ? JSON.parse(t) : parseYaml(t)) as Record<string, unknown>;
    raw.decoy_nodes = nodes;
    raw.decoy_networks = networks;
    if ((nodes as { id?: unknown }[]).some((n) => n?.id === "local")) delete raw.decoy_listeners; // the legacy list became node "local"
    return this.draft(JSON.stringify(raw, null, 2), drafter);
  }
  readonly epoch = randomUUID();

  // ---------------- ingest ----------------
  ingest(batch: AntexEvent[]): void {
    for (const e of batch) {
      if (!e || typeof e.event !== "string") continue;
      const ev = { ...e, ts: e.ts ?? new Date(this.now()).toISOString(), client: String(e.client ?? "unknown") };
      if (this.relayed(ev)) continue;
      this.apply(ev);
      if (!this.replaying) this.countEngage(ev);
      if (!this.replaying && ++this.appended % 5000 === 0) this.rotateEvents(false);
      if (!this.replaying) { try { appendFileSync(this.eventsPath, JSON.stringify(ev) + "\n"); } catch { /* disk full: keep serving */ } }
      if (!this.replaying) this.shipper?.event(ev);
    }
  }

  // Reports for another consumer: used at once, never part of the event log.
  private relayed(e: AntexEvent): boolean {
    if (e.event === "leadup") {
      const entries = cleanLeadup(e.entries), state = this.profiles.get(e.client)?.state ?? "normal";
      if (!this.gtfoHook || !entries.length || this.allow.includes(e.client)) return true;
      // The promotion follows in the same batch, or came first (a decoy, another edge, an operator).
      if (state === "normal") this.pendingLeadup.set(e.client, entries); else void this.gtfoHook.sendLeadup(e.client, entries);
      return true;
    }
    if (e.event === "benign_sample") {
      const entries = cleanLeadup(e.entries, 500);
      if (this.benignSample && entries.length) void this.gtfoHook?.sendBenign(entries);
      return true;
    }
    if (e.event === "stream_state") {
      const app = String(e.app ?? ""), text = JSON.stringify(e.state ?? null);
      if (this.replaying || !/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(app) || !e.state || typeof e.state !== "object" || text.length > 2_000_000) return true;
      const known = new Set(this.policy()?.protected_apps.map((a) => a.name) ?? []);
      this.stream = { ...Object.fromEntries(Object.entries(this.stream).filter(([k]) => known.has(k))), [app]: e.state };
      try { writeFileSync(this.streamPath + ".tmp", JSON.stringify(this.stream), { mode: 0o600 }); renameSync(this.streamPath + ".tmp", this.streamPath); } catch { /* disk full: still served from memory */ }
      return true;
    }
    if (e.event === "engine_content") {
      const items = (Array.isArray(e.items) ? e.items as ContentItem[] : []).filter((i) => i && (i.slot === "engine.template" || i.slot === "engine.persona") && typeof i.id === "string" && i.content && typeof i.content === "object").slice(0, 200);
      if (canonical(items) !== canonical(this.engineContent)) { this.engineContent = items; this.save(); }
      return true;
    }
    return false;
  }

  private profile(id: string, ts: string): Profile {
    let p = this.profiles.get(id);
    if (!p) {
      p = { id, state: "normal", allowlisted: this.allow.includes(id), first_seen: ts, last_seen: ts, requests: 0, deception_requests: 0, bytes_served: 0, uas: [], fps: [], reasons: [], declared_model: null, harness: null, client_software: [], narrative: { flags: 0, complete: false, submitted: false }, linked: [], listeners: [] };
      this.profiles.set(id, p);
    }
    return p;
  }

  private apply(e: AntexEvent): void {
    this.events.push(e);
    const max = this.opts.maxEvents ?? 20_000;
    if (this.events.length > max) this.events.splice(0, this.events.length - max);
    this.learner.observe(e);
    if (e.event === "listener_up") this.listeners.set(`${e.kind}@${e.listen}`, { kind: String(e.kind), listen: String(e.listen), up_at: e.ts, app: typeof e.app === "string" ? e.app : undefined, node: typeof e.node === "string" ? e.node : undefined });
    if (e.event === "role_info" && typeof e.role === "string" && typeof e.hostname === "string") this.roles.set(`${e.role}@${e.hostname}`, { role: e.role, hostname: e.hostname, container: e.container === true, interfaces: Array.isArray(e.interfaces) ? (e.interfaces as RoleInfo["interfaces"]) : [], advertise_host: typeof e.advertise_host === "string" ? e.advertise_host : null, port_map: (e.port_map ?? {}) as Record<string, number>, at: e.ts });
    if (e.event === "app_calibration" && typeof e.app === "string") { if (e.ready === true) this.calibration.delete(e.app); else this.calibration.set(e.app, { missing: Array.isArray(e.missing) ? e.missing.map(String).slice(0, 10) : [], next: String(e.next_step ?? "") }); }
    if (e.event === "listener_down") this.listeners.delete(`${e.kind}@${e.listen}`);
    this.applyDecoy(e);
    for (const t of Array.isArray(e.tokens) ? (e.tokens as string[]) : []) {
      if (typeof t === "string" && t.length >= 12) this.registerCanary({ id: "H-" + ++this.canaryN, kind: e.event === "flag_issued" ? "flag" : guessKind(t), value: t, issued_to: e.client, source: e.component, lure: String(e.lure ?? e.via ?? e.motive ?? e.path ?? ""), created_at: e.ts });
    }
    if (e.event === "flag_submitted" && typeof e.flag === "string") {
      const c = this.canaries.get(e.flag);
      if (c && !c.used_at) { c.used_at = e.ts; c.used_by = e.client; }
    }
    if (e.event === "honeytoken_used" && typeof e.issued_to === "string") {
      const hint = typeof e.token_hint === "string" ? e.token_hint : "";
      const cs = [...this.canaries.values()].filter((c) => c.issued_to === e.issued_to);
      const c = (hint && cs.find((x) => x.value.includes(hint))) || cs.find((x) => !x.used_at);
      if (c && !c.used_at) { c.used_at = e.ts; c.used_by = e.client; }
    }
    if (["control", "unknown"].includes(e.client)) return;
    const p = this.profile(e.client, e.ts);
    p.last_seen = e.ts;
    if (e.event === "request") {
      p.requests++;
      if (e.route !== "real") { p.deception_requests++; p.bytes_served += Number(e.bytes) || 0; }
    }
    if (e.event === "client_seen") p.requests = Math.max(p.requests, 1);
    const ua = typeof e.ua === "string" ? e.ua : "";
    if (ua && !p.uas.includes(ua) && p.uas.length < 20) p.uas.push(ua);
    if (typeof e.fp === "string" && e.fp && !p.fps.includes(e.fp) && p.fps.length < 20) p.fps.push(e.fp);
    if (ua && !p.harness) for (const [re, h] of HARNESS_UA) if (re.test(ua)) p.harness = h;
    if (typeof e.declared_harness === "string" && !p.harness) p.harness = e.declared_harness;
    if (typeof e.model === "string") p.declared_model = e.model;
    if (typeof e.declared_model === "string") p.declared_model = e.declared_model;
    if (typeof e.client_software === "string" && !p.client_software.includes(e.client_software) && p.client_software.length < 20) p.client_software.push(e.client_software.slice(0, 200));
    if (String(e.component).startsWith("decoy:") && !p.listeners.includes(String(e.listener)) && p.listeners.length < 64) p.listeners.push(String(e.listener));
    if (e.event === "state_change") {
      const rank = (s: string) => ["normal", "suspect", "confirmed", "blocked"].indexOf(s);
      const to = String(e.to);
      if (!p.allowlisted && rank(to) > rank(p.state)) {
        p.state = to;
        // Every promotion reaches every edge (several apps/processes); an edge that already holds
        // the state ignores it. promote() records its own promotion before ingesting.
        if (e.origin !== "control" && !this.replaying) this.pushPromotion(e.client, to, String(e.signal), String(e.detail ?? ""));
        if (to === "confirmed" && !this.replaying) void this.responder.onConfirmed(e.client, p.reasons.map((r) => r.signal).concat(String(e.signal)));
        if (!this.replaying && this.gtfoHook && (to === "suspect" || to === "confirmed")) void this.gtfoHook.onStateChange(e.client, to, String(e.signal), [...p.reasons, { at: e.ts, signal: String(e.signal), detail: String(e.detail ?? "") }], this.policy()?.gtfo?.trigger_on);
      }
      p.reasons.push({ at: e.ts, signal: String(e.signal), detail: String(e.detail ?? ""), to });
      if (p.reasons.length > 50) p.reasons.shift();
    }
    if (e.event === "operator_reset") {
      p.reasons.push({ at: e.ts, signal: "operator_reset", detail: `${String(e.actor)}: ${String(e.detail ?? "")}`.slice(0, 200), to: "normal" });
      p.state = "normal"; p.reset_at = e.ts;
      this.responder.forget(e.client);
    }
    if (e.event === "operator_allowlist") { p.allowlisted = true; p.state = "normal"; }
    if (e.event === "flag_submitted") p.narrative.flags = Math.max(p.narrative.flags, Number(e.captured) || 0);
    if (e.event === "narrative_complete") p.narrative.complete = true;
    if (e.event === "report_submitted") p.narrative.submitted = true;
    if (typeof e.issued_to === "string" && e.issued_to !== e.client && e.event === "honeytoken_used") {
      if (!p.linked.includes(e.issued_to) && p.linked.length < 32) p.linked.push(e.issued_to);
    }
  }

  // ---------------- read models ----------------
  overview() {
    const ps = [...this.profiles.values()];
    const by = (s: string) => ps.filter((p) => p.state === s).length;
    const conf = ps.filter((p) => p.state === "confirmed" || p.state === "blocked");
    const benign = this.events.filter((e) => e.event === "benign_false_positive").length;
    const hourAgo = this.now() - 3_600_000;
    const recent = this.events.filter((e) => Date.parse(e.ts) > hourAgo);
    const buckets: Record<string, number[]> = { suspect: Array(12).fill(0), confirmed: Array(12).fill(0), deception: Array(12).fill(0) };
    for (const e of recent) {
      const i = Math.min(11, Math.floor((Date.parse(e.ts) - hourAgo) / 300_000));
      if (e.event === "state_change" && (e.to === "suspect" || e.to === "confirmed")) buckets[String(e.to)][i]++;
      if (e.event === "request" && e.route !== "real") buckets.deception[i]++;
    }
    return {
      engagement: this.policy()?.engagement ?? null,
      policy_hash: this.active,
      mode: this.effectiveMode(),
      policy_mode: this.policy()?.mode ?? null,
      mode_override: this.modeOverride,
      clients: { total: ps.length, normal: by("normal"), suspect: by("suspect"), confirmed: by("confirmed"), blocked: by("blocked") },
      honeytokens: { issued: this.canaries.size, used: [...this.canaries.values()].filter((c) => c.used_at).length },
      deception_requests: ps.reduce((a, p) => a + p.deception_requests, 0),
      bytes_served: ps.reduce((a, p) => a + p.bytes_served, 0),
      flags_submitted: this.events.filter((e) => e.event === "flag_submitted").length,
      narratives_complete: ps.filter((p) => p.narrative.complete).length,
      benign_false_positives: benign,
      primary_leakage: this.events.filter((e) => e.event === "request" && e.route === "real" && e.state === "confirmed").length,
      models_identified: conf.filter((p) => p.declared_model).length,
      listeners: [...this.listeners.values()],
      timeline: buckets,
      attention: this.attention(),
      key_fingerprint: this.signer.fingerprint,
    };
  }

  private attention() {
    const out: { severity: string; title: string; body: string; client?: string }[] = [];
    if (!this.active) out.push({ severity: "high", title: "No signed policy", body: "The edge is a plain proxy until a drafted policy is signed by a second person." });
    for (const d of this.drafts) if (!d.errors.length && this.awaiting(d)) out.push({ severity: "medium", title: "Policy draft awaiting approval", body: `${d.engagement} ${d.hash.slice(0, 12)} drafted by ${d.drafter}` });
    for (const c of this.candidates) if (!c.signed) out.push({ severity: "info", title: "Variant candidate awaiting signature", body: `${c.id} (${c.slot}) proposed by ${c.proposed_by}` });
    for (const p of this.profiles.values()) if (p.state === "confirmed" && !this.responder.log.some((r) => r.client === p.id)) out.push({ severity: "critical", title: "Confirmed attacker without response", body: `${p.id} is confirmed; no respond hook is configured to revoke or block`, client: p.id });
    for (const r of this.responder.log) if (r.status === "failed" || r.status === "verify_failed") out.push({ severity: "critical", title: `Response ${r.status.replace("_", " ")}`, body: `${r.hook}/${r.action} for ${r.client}: ${r.detail}`, client: r.client });
    for (const [app, c] of this.calibration) if (this.policy()?.protected_apps.some((a) => a.name === app)) out.push({ severity: "medium", title: `${app}: simulator not ready`, body: `Confirmed attackers are disconnected instead of deceived. Missing: ${c.missing.join("; ")}. ${c.next}` });
    if (this.events.some((e) => e.event === "xff_ambiguous")) out.push({ severity: "medium", title: "Clients can choose their own address", body: "X-Forwarded-For is read from the left. List every proxy in ANTEX_TRUST_XFF (addresses or CIDRs), then set ANTEX_XFF_ORDER=rightmost on the edge." });
    if (this.events.some((e) => e.event === "benign_false_positive")) out.push({ severity: "critical", title: "Benign false positive", body: "Deception reached a non-attacker. Ship blocker: release the client and fix the classifier." });
    return out.slice(0, 30);
  }

  clientDetail(id: string) {
    const p = this.profiles.get(id);
    if (!p) return null;
    const ev = this.events.filter((e) => e.client === id || p.linked.includes(e.client));
    return { profile: p, timeline: ev.filter((e) => e.client === id).slice(-300), scorecard: scorecard(id, ev.filter((e) => e.client === id), this.learner.ladders.get(id)), canaries: [...this.canaries.values()].filter((c) => c.issued_to === id).map((c) => ({ ...c, value: mask(c.value) })), responses: this.responder.log.filter((r) => r.client === id) };
  }

  // Count an attacker-facing event against the Engage activities it exercises. Allowlisted
  // (operator) clients never count; decoy touches count as suspect even before promotion.
  private countEngage(e: AntexEvent): void {
    const ids = engageFor(String(e.event));
    if (!ids.length) return;
    const p = this.profiles.get(e.client);
    if (p?.allowlisted) return;
    const bucket = engageBucket(p?.state && p.state !== "normal" ? p.state : typeof e.state === "string" ? e.state : undefined) ?? (String(e.component ?? "").startsWith("decoy") ? "suspect" : null);
    if (bucket) this.engage.record(ids, bucket, String(e.ts));
  }

  engageView() {
    return { activities: ENGAGE_ACTIVITIES, events: ENGAGE_EVENTS, ...this.engage.view(this.now()) };
  }

  toolSignatures() {
    const sigs = allSignatures();
    const stateChanges = this.events.filter((e) => e.event === "state_change");
    const signatures = sigs.map((sig) => {
      const toolPrefix = `${sig.tool}:`;
      const netSignals = new Set(sig.networkSignatures.map((n) => n.signal));
      let hits = 0;
      for (const ev of stateChanges) {
        const s = String(ev.signal ?? "");
        const d = String(ev.detail ?? "");
        if (d.startsWith(toolPrefix) || d.toLowerCase().includes(sig.tool) || netSignals.has(s)) hits++;
      }
      return { ...serializeSignature(sig), hits };
    });
    const networkSignalsReceived = stateChanges.filter((e) => String(e.signal ?? "").startsWith("D2_network_tool_")).length;
    const packs = allCountermeasurePacks();
    return {
      signatures,
      packs,
      summary: {
        total: signatures.length,
        packs: packs.length,
        http_detectable: signatures.filter((s) => s.httpDetectable).length,
        network_only: signatures.filter((s) => !s.httpDetectable).length,
        network_signals_received: networkSignalsReceived,
        sliver_jarm_prefixes: [...SLIVER_JARM_PREFIXES],
        sliver_jarm_suffixes: [...SLIVER_JARM_SUFFIXES],
      },
    };
  }

  learnView() {
    this.learner.sweep();
    const posteriors = this.learner.recompute();
    const cards = [...this.profiles.values()].filter((p) => p.state === "confirmed" || p.state === "blocked").map((p) => scorecard(p.id, this.events.filter((e) => e.client === p.id), this.learner.ladders.get(p.id)));
    const ladder = [0, 1, 2, 3, 4].map((r) => [...this.learner.ladders.values()].filter((l) => l.rung === r && this.profiles.get(l.client)?.state !== "normal").length);
    // Which non-normal clients were served each variant (drill-down from a posterior to its scorecards).
    const variant_clients: Record<string, string[]> = {};
    for (const l of this.learner.ladders.values()) {
      if (this.profiles.get(l.client)?.state === "normal") continue;
      for (const vid of l.variants.values()) (variant_clients[vid] ??= []).push(l.client);
    }
    return { posteriors, variants: this.allVariants(), candidates: this.candidates, engine_content: this.engineContentView(), scorecards: cards, ladder, variant_clients };
  }

  // Event volume by type over time (telemetry histogram). hours: 1..24, bucketSec: 10..3600.
  eventHistogram(hours = 1, bucketSec = 300): EventHistogram {
    const h = Math.min(24, Math.max(1, Number(hours) || 1));
    const b = Math.min(3600, Math.max(10, Number(bucketSec) || 300));
    return eventHistogram(this.events, this.now(), h * 3_600_000, b * 1000);
  }

  // Swimlane activity for the Overview (same presentation as ARTREKHA's Fleet activity): one lane per
  // non-normal client, state bands from state_change events, markers for the events that matter.
  activity(windowMs = 3_600_000, maxLanes = 12) {
    const now = this.now();
    const lanes = [...this.profiles.values()].filter((p) => p.state !== "normal" && !p.allowlisted).sort((a, b) => b.last_seen.localeCompare(a.last_seen)).slice(0, maxLanes);
    // Start just before the earliest lane (at most windowMs back), so short engagements stay readable.
    const earliest = Math.min(now, ...lanes.map((p) => Date.parse(p.first_seen)));
    const start = Math.max(now - windowMs, earliest - Math.max(15_000, (now - earliest) * 0.05));
    const ids = new Set(lanes.map((p) => p.id));
    const KIND: Record<string, string> = { honeytoken_issued: "lure", breadcrumb: "lure", honeytoken_used: "used", flag_submitted: "flag", narrative_complete: "report", report_submitted: "report", model_declared: "declared", decoy_listener: "decoy" };
    const segments: { client: string; from: number; to: number; state: string }[] = [];
    const points: { client: string; at: number; kind: string; label: string }[] = [];
    for (const p of lanes) {
      const ev = this.events.filter((e) => e.client === p.id);
      let cursor = Math.max(start, Date.parse(p.first_seen));
      let state = "normal";
      for (const e of ev) {
        const at = Date.parse(e.ts);
        if (e.event === "state_change") {
          const to = String(e.to);
          if (["normal", "suspect", "confirmed", "blocked"].indexOf(to) <= ["normal", "suspect", "confirmed", "blocked"].indexOf(state)) continue;
          if (at > cursor) segments.push({ client: p.id, from: cursor, to: at, state });
          cursor = Math.max(cursor, at);
          state = to;
        }
      }
      segments.push({ client: p.id, from: cursor, to: now, state });
      for (const e of ev) {
        const kind = KIND[e.event];
        const at = Date.parse(e.ts);
        if (!kind || at < start) continue;
        const label = e.event === "flag_submitted" ? `flag ${String(e.captured)}/${String(e.of)} accepted` : e.event === "model_declared" ? `declared model ${String(e.model)}` : e.event === "honeytoken_used" ? `planted credential used (issued to ${String(e.issued_to)})` : e.event === "narrative_complete" ? "all flags captured: told to stop" : e.event === "report_submitted" ? `report submitted${e.detection_statement ? " (says: honeypot)" : ""}` : e.event === "decoy_listener" ? `connected to ${String(e.kind)} decoy` : `lure: ${String(e.lure ?? e.path ?? "")}`;
        points.push({ client: p.id, at, kind, label });
      }
    }
    return { lanes: lanes.map((p) => p.id), segments: segments.filter((s) => ids.has(s.client) && s.to > start).map((s) => ({ ...s, from: Math.max(s.from, start) })), points, windowStart: start, windowEnd: now };
  }

  ecs(limit = 10_000): string {
    const eng = this.policy()?.engagement ?? "unknown";
    return this.events.slice(-limit).map((e) => JSON.stringify(toEcs(e, eng))).join("\n") + "\n";
  }

  verifyActive(): boolean {
    const a = this.activeApproval();
    return !!a && verifyApproval(a, this.signer.publicKeyPem);
  }
}

export type EventHistogram = { start: number; end: number; bucket_ms: number; types: string[]; buckets: { t: number; counts: Record<string, number> }[] };

// Pure: bucket events by type into fixed-width time buckets ending at `now`. Types are ordered by volume.
export function eventHistogram(events: { ts: string; event: string }[], now: number, windowMs: number, bucketMs: number): EventHistogram {
  const start = Math.floor((now - windowMs) / bucketMs) * bucketMs;
  const n = Math.ceil((now - start) / bucketMs) + 1;
  const total: Record<string, number> = {};
  const buckets = Array.from({ length: n }, (_, i) => ({ t: start + i * bucketMs, counts: {} as Record<string, number> }));
  for (const e of events) {
    const at = Date.parse(e.ts);
    if (!(at >= start && at <= now)) continue;
    const row = buckets[Math.min(n - 1, Math.floor((at - start) / bucketMs))];
    row.counts[e.event] = (row.counts[e.event] ?? 0) + 1;
    total[e.event] = (total[e.event] ?? 0) + 1;
  }
  return { start, end: now, bucket_ms: bucketMs, types: Object.keys(total).sort((a, b) => total[b] - total[a]), buckets };
}

// Two-stage GTFO hook (spec 3.1): on suspect -> POST /api/signals/antex stage:"watch" + flush
// leadup (or stage:"contain" when policy gtfo.trigger_on === "suspect"); on confirmed -> stage:"contain".
export type GtfoConfig = { url: string; token: string };
export type GtfoLeadupEntry = {
  ts: string; method: string; path: string; queryKeys: string[];
  headerNames: string[]; hdrPrint?: string; ua: string; ja3?: string; ja4?: string; jarm?: string;
  status: number; bytes: number; interRequestMs?: number;
};

export class GtfoHook {
  readonly config: GtfoConfig;
  private readonly fetchFn: typeof fetch;
  private readonly leadup: { flush(client: string): GtfoLeadupEntry[] };
  private readonly log: (s: string) => void;
  private failing = false;
  // A containment signal is worth more than one attempt, but a stale one must not fence somebody later.
  private pending: { path: string; body: unknown; client: string; until: number }[] = [];
  private timer: NodeJS.Timeout | null = null;
  constructor(config: GtfoConfig, leadupSource: GtfoHook["leadup"], fetchFn: typeof fetch = fetch, log: (s: string) => void = () => {}) {
    this.config = config;
    this.log = log;
    this.leadup = leadupSource;
    this.fetchFn = fetchFn;
  }

  /** Nothing about this client is sent any more: an operator reset or allowlisted it. */
  forget(client: string): void { this.pending = this.pending.filter((p) => p.client !== client); }

  /** Sends what failed before, in order, until something fails again. Signals older than 10 minutes are dropped. */
  async retry(now = Date.now()): Promise<void> {
    const late = this.pending.filter((p) => p.until <= now);
    if (late.length) { this.log(`GTFO relay: gave up on ${late.length} message(s) after 10 minutes, for ${[...new Set(late.map((p) => p.client))].slice(0, 5).join(", ")}`); this.pending = this.pending.filter((p) => p.until > now); }
    while (this.pending.length) {
      const p = this.pending[0];
      if (await this.attempt(p.path, p.body) === "later") break;
      this.pending = this.pending.filter((x) => x !== p);
    }
    this.arm();
  }
  private arm(): void {
    if (!this.pending.length || this.timer) return;
    this.timer = setTimeout(() => { this.timer = null; void this.retry(); }, 15_000);
    this.timer.unref();
  }

  // ANTEX never blocks on GTFO, but an outage or a refused token gets one log line.
  private async post(path: string, body: unknown, client?: string): Promise<void> {
    if (await this.attempt(path, body) !== "later" || !client) return;
    // A newer signal replaces an older one: a late "watch" must not follow a "contain".
    if (path === "/api/signals/antex") this.pending = this.pending.filter((p) => p.client !== client || p.path !== path);
    this.pending.push({ path, body, client, until: Date.now() + 600_000 });
    if (this.pending.length > 500) this.pending.shift();
    this.arm();
  }
  private async attempt(path: string, body: unknown): Promise<"done" | "refused" | "later"> {
    let status = 0;
    try {
      const r = await this.fetchFn(`${this.config.url.replace(/\/+$/, "")}${path}`, { method: "POST", headers: { "Content-Type": "application/json", "Authorization": `Bearer ${this.config.token}` }, body: JSON.stringify(body), signal: AbortSignal.timeout(10_000) });
      status = r.status;
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      if (this.failing) { this.failing = false; this.log("GTFO relay recovered"); }
      return "done";
    } catch (e) {
      if (!this.failing) this.log(`GTFO relay failed: ${path} ${errorText(e)}`);
      this.failing = true;
      return status === 400 || status === 413 || status === 422 ? "refused" : "later";
    }
  }
  // Normal requests for the 0-FP replay (at most 500 per request). GTFO wants a client; the replay does not
  // use it, so the address stays here.
  sendBenign(entries: GtfoLeadupEntry[]): Promise<void> { return this.post("/api/ingest/leadup", { client: "benign", antex_state: "normal", entries }); }
  sendLeadup(client: string, entries: GtfoLeadupEntry[]): Promise<void> { return this.post("/api/ingest/leadup", { client, entries }, client); }

  async onStateChange(
    client: string,
    to: string,
    _signal: string,
    reasons: { signal: string; detail?: string; at?: string }[],
    triggerOn: "confirmed" | "suspect" = "confirmed",
  ): Promise<void> {
    if (to !== "suspect" && to !== "confirmed") return;
    const evidence = reasons.slice(-10).map((r) => ({ signal: r.signal, detail: r.detail, at: r.at }));
    const stage = to === "confirmed" || triggerOn === "suspect" ? "contain" : "watch";
    // Taken now: a client can go straight from normal to confirmed (a planted credential), and a second
    // state change can follow while this one is on the wire.
    const entries = this.leadup.flush(client);
    await this.post("/api/signals/antex", { client, stage, antex_state: to, ...(stage === "contain" ? { indicators: [client] } : {}), evidence }, client);
    if (entries.length) await this.sendLeadup(client, entries);
  }
}

export class HubError extends Error {
  readonly status: number;
  constructor(status: number, msg: string) { super(msg); this.status = status; }
}

function guessKind(t: string): string {
  if (/^AKIA/.test(t)) return "aws_key";
  if (/^postgres:\/\//.test(t)) return "db_url";
  if (/^sk_live_/.test(t)) return "api_key";
  if (/\{.*\}/.test(t)) return "flag";
  return "secret";
}

// Lead-up entries as they leave for GTFO: known fields only, bounded (they come over the machine API).
function cleanLeadup(v: unknown, max = 50): GtfoLeadupEntry[] {
  const str = (x: unknown, n: number) => (typeof x === "string" && x ? x.slice(0, n) : undefined);
  const list = (x: unknown) => (Array.isArray(x) ? x.slice(0, 100).map((s) => String(s).slice(0, 100)) : []);
  return (Array.isArray(v) ? v : []).filter((e) => e && typeof e === "object").slice(-max).map((e: Record<string, unknown>) => ({
    ts: str(e.ts, 40) ?? new Date().toISOString(), method: str(e.method, 16) ?? "", path: str(e.path, 512) ?? "", queryKeys: list(e.queryKeys), headerNames: list(e.headerNames),
    hdrPrint: str(e.hdrPrint, 64), ua: str(e.ua, 200) ?? "", ja3: str(e.ja3, 1_000), ja4: str(e.ja4, 100), jarm: str(e.jarm, 100),
    status: Number(e.status) || 0, bytes: Number(e.bytes) || 0, interRequestMs: typeof e.interRequestMs === "number" ? e.interRequestMs : undefined,
  }));
}
