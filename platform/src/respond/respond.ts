// antex-respond: response coupling (PLAN section 3). On `confirmed`, call the operator's own
// SOAR/IdP/WAF hooks (revoke sessions/tokens, rotate a touched secret, block at the edge) and verify
// the next request fails. Per hook: off | observe (preview + log only) | act.
// Hooks only ever target operator-configured URLs; nothing is sent to attacker infrastructure.
import type { Hook, HookAction, Policy } from "../shared/policy.ts";
import { mkEvent, type EventSink } from "../shared/events.ts";
import { redactEvidence } from "../shared/capture.ts";

export type ResponseAction = {
  id: string;
  at: string;
  client: string;
  hook: string;
  action: HookAction;
  mode: "observe" | "act";
  status: "previewed" | "sent" | "failed" | "verified" | "verify_failed";
  detail: string;
  evidence: string[];
};

export type RespondDeps = {
  policy: () => Policy | null;
  sink: EventSink;
  edgeBlock: (client: string, reason: string) => void;
  fetch?: typeof fetch;
  now?: () => number;
};

export class Responder {
  readonly log: ResponseAction[] = [];
  private readonly handled = new Set<string>();
  private seq = 0;
  private readonly d: RespondDeps;
  constructor(d: RespondDeps) { this.d = d; }

  private rec(a: Omit<ResponseAction, "id" | "at">): ResponseAction {
    const r = { id: `R${++this.seq}`, at: new Date((this.d.now ?? Date.now)()).toISOString(), ...a };
    this.log.push(r);
    if (this.log.length > 2_000) this.log.shift();
    this.d.sink(mkEvent("respond", { event: `respond_${r.status}`, client: r.client, hook: r.hook, action: r.action, mode: r.mode, detail: r.detail }));
    return r;
  }

  // Idempotent per client: a client is responded to once per confirmation.
  async onConfirmed(client: string, evidence: string[]): Promise<ResponseAction[]> {
    const p = this.d.policy();
    if (!p || this.handled.has(client)) return [];
    this.handled.add(client);
    const out: ResponseAction[] = [];
    for (const h of p.respond.hooks) {
      if (h.mode === "off") continue;
      for (const action of h.actions) out.push(await this.run(p, h, action, client, evidence));
    }
    return out;
  }

  // After an operator reset a new confirmation is answered again.
  forget(client: string): void { this.handled.delete(client); }

  private async run(p: Policy, h: Hook, action: HookAction, client: string, evidence: string[]): Promise<ResponseAction> {
    const mode = h.mode === "act" ? "act" : "observe";
    // X6: redact third-party secrets/PII from evidence before it is recorded or sent to an external
    // hook (default on; set telemetry.capture.redact: false to opt out).
    const ev = p.telemetry.capture?.redact !== false ? redactEvidence(evidence) : evidence.slice(0, 10);
    const base = { client, hook: h.name, action, mode, evidence: ev } as const;
    if (mode === "observe") return this.rec({ ...base, status: "previewed", detail: action === "edge_block" ? "would block client at the edge" : `would POST ${action} to ${h.url}` });
    if (action === "edge_block") {
      this.d.edgeBlock(client, `respond hook ${h.name}`);
      return this.rec({ ...base, status: "sent", detail: "client blocked at the edge" });
    }
    const f = this.d.fetch ?? fetch;
    try {
      const r = await f(h.url!, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ source: "antex", engagement: p.engagement, action, client, evidence: base.evidence }), signal: AbortSignal.timeout(10_000) });
      if (!r.ok) return this.rec({ ...base, status: "failed", detail: `hook returned ${r.status}` });
    } catch (e) {
      return this.rec({ ...base, status: "failed", detail: `hook error: ${(e as Error).message}` });
    }
    this.rec({ ...base, status: "sent", detail: `POST ${action} accepted` });
    if (!h.verify_url) return this.log[this.log.length - 1];
    // Verify: the revoked credential / session must now fail at the operator's own check URL.
    try {
      const v = await f(h.verify_url.replace("{client}", encodeURIComponent(client)), { signal: AbortSignal.timeout(10_000) });
      const want = h.expect_status ?? [401, 403];
      return this.rec({ ...base, status: want.includes(v.status) ? "verified" : "verify_failed", detail: `verify returned ${v.status} (want ${want.join("/")})` });
    } catch (e) {
      return this.rec({ ...base, status: "verify_failed", detail: `verify error: ${(e as Error).message}` });
    }
  }
}
