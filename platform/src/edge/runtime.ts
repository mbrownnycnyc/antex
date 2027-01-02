// Edge-side runtime: pulls the signed policy and registry from the control plane and applies it.
// A policy is used only if its Ed25519 approval verifies AND its canonical hash matches the
// approval (RoE 1). The public key can be pinned (ANTEX_POLICY_PUBKEY); otherwise trust on first use.
import { parsePolicy, policyHash, type ModuleMode, type Policy } from "../shared/policy.ts";
import { verifyApproval, type SignedApproval } from "../shared/signing.ts";
import { requireSigned } from "../shared/content.ts";
import { mkEvent } from "../shared/events.ts";
import { BenignSampler } from "./benign.ts";
import { verifyCrawler } from "./crawler.ts";
import { Classifier, type EdgeState } from "./classifier.ts";
import { Learner } from "../learn/learn.ts";
import { errorText, type Cursor, type Link } from "../shared/link.ts";

const ORDER: ModuleMode[] = ["off", "observe", "deceive"];

// What a stream app's edge (stream/edge.ts) needs from the runtime.
export type StreamApp = { app: () => { name: string }; restore(x: unknown): void; snapshot(all?: boolean): Record<string, unknown> | null; tick(): void };

export class EdgeRuntime {
  private readonly streams = new Map<string, StreamApp>();
  private restored = true;
  private saved = Date.now();
  // Takes the kept baseline and profile from the control plane first, then runs.
  async addStreams(list: StreamApp[]): Promise<void> {
    for (const s of list) this.streams.set(s.app().name, s);
    this.restored = !list.length;
    await this.tick();
  }
  saveStreams(): void {
    this.saved = Date.now();
    for (const [app, s] of this.streams) { const state = s.snapshot(); if (state) this.link.send(mkEvent("edge", { event: "stream_state", client: "control", app, state })); }
  }
  readonly classifier: Classifier;
  readonly learner: Learner;
  private base: Policy | null = null;
  private effective: Policy | null = null;
  private hash = "";
  private override: ModuleMode = "deceive";
  private cursor: Cursor = { promotions: 0, honeytokens: 0 };
  private epoch = "";
  private pinned: string | undefined;
  private failing = false;
  private approvals: SignedApproval[] = [];
  lastSyncOk = 0;
  pausedNodes = new Set<string>(); // decoy nodes an operator paused in the console (no re-signing needed to lower)
  lastError = "";

  private readonly link: Link;
  private readonly log: (s: string) => void;
  constructor(link: Link, secret: string, pinnedKeyPem?: string, log: (s: string) => void = () => {}) {
    this.link = link;
    this.log = log;
    this.pinned = pinnedKeyPem?.trim() || undefined;
    this.classifier = new Classifier(emptyPolicy(), { verifyCrawler });
    this.learner = new Learner(secret);
  }

  policy = (): Policy | null => this.effective;

  async tick(): Promise<void> {
    let s;
    try { s = await this.link.sync(this.restored ? this.cursor : { ...this.cursor, stream: true }); }
    catch (e) {
      // Keep the last good policy. One log line per outage: a wrong URL or an untrusted certificate must
      // not look like "no policy signed yet".
      this.lastError = errorText(e);
      if (!this.failing) this.log(`control plane not reachable: ${this.lastError} (retrying)`);
      this.failing = true;
      return;
    }
    if (this.failing) { this.failing = false; this.log("control plane reachable again"); }
    if (s.epoch !== this.epoch) { this.epoch = s.epoch; if (this.cursor.promotions || this.cursor.honeytokens) { this.cursor = { promotions: 0, honeytokens: 0 }; return this.tick(); } }
    this.lastSyncOk = Date.now();
    if (s.policy) {
      const key = this.pinned ?? s.policy.publicKeyPem;
      this.pinned ??= s.policy.publicKeyPem;
      const p = parsePolicy(s.policy.text);
      const h = policyHash(p);
      if (h !== s.policy.approval.hash || !verifyApproval(s.policy.approval, key)) {
        this.lastError = "policy signature or hash mismatch: serving plain proxy";
        this.log(this.lastError);
        this.base = null; this.effective = null; this.hash = "";
      } else if (h !== this.hash || s.mode_override !== this.override) {
        this.hash = h; this.base = p; this.override = s.mode_override;
        const mode = ORDER[Math.min(ORDER.indexOf(p.mode), ORDER.indexOf(s.mode_override))];
        this.effective = { ...p, mode };
        this.classifier.setPolicy(this.effective);
        this.learner.configure(s.variants, p.learn.exploration);
        this.log(`policy ${h.slice(0, 12)} active, mode ${mode}`);
      }
    } else if (this.base) { this.base = null; this.effective = null; this.hash = ""; }
    this.collect(s.collect ?? {});
    this.approvals = s.content ?? [];
    for (const pr of s.promotions) if (pr.to === "normal") { if (pr.signal === "operator_reset") this.classifier.reset(pr.client, pr.detail); } else this.classifier.promote(pr.client, pr.to as EdgeState, pr.signal, pr.detail);
    for (const t of s.honeytokens) this.classifier.honey.add(t.token, t.issued_to, t.expires ?? Infinity); // absent = older control without TTLs
    for (const a of s.allow) if (!this.classifier.extraAllow.has(a)) this.classifier.allow(a);
    this.learner.configure(s.variants, this.base?.learn.exploration ?? 0.2);
    this.learner.setPosteriors(s.posteriors);
    this.pausedNodes = new Set(s.paused_nodes ?? []);
    this.cursor = s.cursor;
    if (!this.restored) { this.restored = true; for (const [app, x] of this.streams) { const kept = s.stream?.[app]; if (kept) x.restore(kept); } }
    for (const x of this.streams.values()) x.tick();
    if (this.streams.size && Date.now() - this.saved > 60_000) this.saveStreams();
  }

  // What the control plane asked for: lead-up for GTFO, benign fingerprints for its replay.
  private collect(want: { leadup?: boolean; benign?: boolean }): void {
    const c = this.classifier;
    c.onLeadup = want.leadup ? (client, entries) => this.link.send(mkEvent("edge", { event: "leadup", client, entries })) : null;
    if (!want.benign) { c.benign = null; return; }
    c.benign ??= new BenignSampler();
    const entries = c.benign.due((id) => c.clients.get(id)?.state === "normal");
    if (entries.length) this.link.send(mkEvent("edge", { event: "benign_sample", client: "unknown", entries }));
  }

  // Engine content against the two-person signatures (ANTEX_REQUIRE_SIGNED_CONTENT).
  checkContent(cfg: Parameters<typeof requireSigned>[0]) { return requireSigned(cfg, this.approvals, this.pinned); }

  start(intervalMs = 2_000): NodeJS.Timeout {
    void this.tick();
    return setInterval(() => void this.tick(), intervalMs);
  }
}

export function emptyPolicy(): Policy {
  return parsePolicy('{"engagement":"none","mode":"off"}');
}
