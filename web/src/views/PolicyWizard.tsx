// New-policy wizard (System > Policy > New policy). Same shape as the first-run setup wizard, but for
// a signed-in operator: start from the active policy, a historic version or a fresh template, answer
// the questions, review the generated YAML and its diff, and submit it as a DRAFT. A different person
// signs it (two-person rule); nothing changes until then. Fields the wizard does not ask about are
// carried over from the base unchanged (the server merges; see policyWizard.ts).
import { useEffect, useState, type ReactNode } from "react";
import { AlertTriangle, Check, ChevronRight, FilePlus2, Plus, Trash2 } from "lucide-react";
import { DECOY_KIND_INFO, api, isMockMsg, type DecoyServiceKind, type Draft, type Mode, type PolicyHistoryEntry, type WizardAnswers, type WizardPreview, type WizardStart } from "../api";
import { navigate } from "../route";
import { diffHunks, lineDiff } from "../lineDiff";

const STEPS = ["Start from", "Engagement", "Mode and apps", "Decoys", "Detection", "Techniques", "Review", "Hand off"];
const MODES: Mode[] = ["off", "observe", "deceive"];
const TECH_INFO: Record<string, string> = {
  breadcrumbs: "Plant believable leads in responses", shaping_429: "Rate-limit with a believable Retry-After", shadow: "Serve the shadow application (confirmed only)",
  honeytokens: "Issue trackable fake credentials", narrative: "Staged flags and a report-back path", tarpit: "Slow responses down",
  sponge: "Long, costly answers for LLM agents", red_herrings: "Dead-end leads", responder_llm: "LLM-written responses",
  connection_shaping: "SSH, RDP, mail, SIP: delay suspects and limit their connections",
};
const list = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

function Field(p: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="sw-field">
      <span className="sw-label">{p.label}</span>
      {p.children}
      {p.hint && <span className="sw-hint">{p.hint}</span>}
    </label>
  );
}

// Text input that keeps what the user types and reports a parsed list.
function ListInput({ value, onChange, placeholder }: { value: string[]; onChange: (v: string[]) => void; placeholder?: string }) {
  const [txt, setTxt] = useState(value.join(", "));
  return <input className="input mono" value={txt} placeholder={placeholder} onChange={(e) => { setTxt(e.target.value); onChange(list(e.target.value)); }} />;
}

export function DiffView({ before, after }: { before: string; after: string }) {
  const hunks = diffHunks(lineDiff(before, after));
  if (!hunks.length) return <div className="notice">No differences.</div>;
  return (
    <div className="diff" aria-label="policy diff">
      {hunks.map((l, i) => (l === null ? <div key={i} className="gap">...</div> : <div key={i} className={l.op === "+" ? "add" : l.op === "-" ? "del" : ""}>{l.op} {l.text}</div>))}
    </div>
  );
}

export function PolicyWizard({ base: initialBase }: { base: string | null }) {
  const [step, setStep] = useState(0);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [start, setStart] = useState<WizardStart | null>(null);
  const [base, setBase] = useState<string | null>(initialBase);
  const [history, setHistory] = useState<PolicyHistoryEntry[]>([]);
  const [a, setA] = useState<WizardAnswers | null>(null);
  const [pv, setPv] = useState<WizardPreview | null>(null);
  const [done, setDone] = useState<Draft | null>(null);

  const run = async (fn: () => Promise<void>) => {
    setErr(null); setBusy(true);
    try { await fn(); } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };
  const load = (b: string | null) => run(async () => { const s = await api.policyWizard(b); setStart(s); setA(s.answers); setBase(s.base_kind === "template" ? "template" : s.base); setPv(null); });
  useEffect(() => {
    void load(initialBase);
    api.policyHistory().then((h) => setHistory(h.history), () => undefined);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const exit = () => navigate("policy");
  const go = (n: number) => { setErr(null); setStep(n); };
  const nav = (next: ReactNode) => (
    <div className="sw-actions">
      <button className="btn" disabled={busy || step === 0} onClick={() => go(step - 1)}>Back</button>
      {next}
      <span className="spacer" />
      <button className="btn" onClick={exit}>Cancel</button>
    </div>
  );
  const next = (enabled = true) => <button className="btn btn-primary" disabled={busy || !enabled} onClick={() => go(step + 1)}>Next <ChevronRight size={14} /></button>;
  const preview = () => run(async () => { setPv(await api.wizardPreview(base, a!)); setStep(6); });

  const set = (patch: Partial<WizardAnswers>) => setA({ ...a!, ...patch });
  const setLocal = (patch: Partial<WizardAnswers["local"]>) => setA({ ...a!, local: { ...a!.local, ...patch } });
  const setCls = (patch: Partial<WizardAnswers["classification"]>) => setA({ ...a!, classification: { ...a!.classification, ...patch } });

  let body: ReactNode = <div className="muted">Loading...</div>;
  if (start && a) {
    if (step === 0) {
      const signed = history.filter((h) => h.text_available);
      body = (
        <>
          <h2><FilePlus2 size={18} /> New policy</h2>
          <p>Pick what to start from. Every answer is pre-filled from it, and anything the wizard does not ask about (respond hooks, learning variants, other decoy nodes and networks, technique parameters) is kept as it is.</p>
          <div className="sw-panel">
            <label className="sw-check"><input type="radio" name="base" checked={base === start.base && start.base_kind === "active"} disabled={!history.some((h) => h.active)} onClick={() => void load(null)} readOnly /> The active policy{history.find((h) => h.active) ? ` (${history.find((h) => h.active)!.engagement}, ${history.find((h) => h.active)!.hash.slice(0, 12)})` : " (none signed yet)"}</label>
            <label className="sw-check"><input type="radio" name="base" checked={base === "template"} onClick={() => void load("template")} readOnly /> A fresh template (observe mode, one SSH decoy)</label>
            {signed.filter((h) => !h.active).length > 0 && (
              <Field label="Or a version from the history">
                <select className="input" value={start.base_kind === "version" ? base ?? "" : ""} onChange={(e) => e.target.value && void load(e.target.value)}>
                  <option value="">Choose a signed version...</option>
                  {signed.filter((h) => !h.active).map((h) => <option key={`${h.hash}${h.signed_at}`} value={h.hash}>{new Date(h.signed_at).toLocaleString()} - {h.engagement} ({h.mode}) {h.hash.slice(0, 12)}</option>)}
                </select>
              </Field>
            )}
          </div>
          <div className="small muted">Starting from: <strong>{start.base_kind === "template" ? "fresh template" : `${start.base_kind} policy ${start.base?.slice(0, 12)}`}</strong></div>
          {nav(next())}
        </>
      );
    } else if (step === 1) {
      body = (
        <>
          <h2>Engagement</h2>
          <p>Name the engagement and list the domains you own. Decoy names and the canary domain must sit under one of them (RoE 1); the review step checks that.</p>
          <div className="sw-grid">
            <Field label="Engagement name" hint="Lowercase, e.g. home-nas-2027q1."><input className="input mono" value={a.engagement} onChange={(e) => set({ engagement: e.target.value.toLowerCase() })} /></Field>
            <Field label="Defender-owned domains" hint="Comma or space separated."><ListInput value={a.owned_domains} onChange={(v) => set({ owned_domains: v.map((d) => d.toLowerCase()) })} /></Field>
            <Field label="Decoy domains (engine)" hint={`Names the fake world uses, e.g. corp.${a.owned_domains[0] ?? "example.com"}.`}><ListInput value={a.decoy_domains} onChange={(v) => set({ decoy_domains: v })} /></Field>
            <Field label="Canary domain" hint={`e.g. cnry.${a.owned_domains[0] ?? "example.com"}`}><input className="input mono" value={a.canary_domain} onChange={(e) => set({ canary_domain: e.target.value.toLowerCase() })} /></Field>
          </div>
          {nav(next(!!a.engagement && a.owned_domains.length > 0))}
        </>
      );
    } else if (step === 2) {
      const setApp = (i: number, patch: Partial<WizardAnswers["protected_apps"][number]>) => set({ protected_apps: a.protected_apps.map((x, j) => (j === i ? { ...x, ...patch } : x)) });
      body = (
        <>
          <h2>Mode and protected applications</h2>
          <p>The global mode is the policy's ceiling. <strong>observe</strong> classifies and logs and serves the real application to everyone; <strong>deceive</strong> turns techniques on for suspect and confirmed clients only (RoE 4). The kill switch can always lower it.</p>
          <div className="mode-toggle" role="group" aria-label="Policy mode" style={{ marginBottom: 16 }}>
            {MODES.map((m) => <button key={m} className={`mode-btn ${a.mode === m ? `active-${m}` : ""}`} aria-pressed={a.mode === m} onClick={() => set({ mode: m })}>{m.toUpperCase()}</button>)}
          </div>
          <div className="sw-block-title">Inline protection (optional)</div>
          <div className="small muted" style={{ marginBottom: 8 }}>The real origin is a URL. Its scheme is the protocol: <span className="mono">http https ssh sftp rdp smtp submission submissions imap imaps sip</span>, for example <span className="mono">ssh://192.0.2.10:22</span>. Close databases, SMB, Telnet and the like, and use a decoy there. Every app that is not HTTP needs one ARTREKHA run before its simulator is used; the console shows what is missing.</div>
          {!a.protected_apps.length && <div className="small muted" style={{ marginBottom: 8 }}>None: decoy-only deployment.</div>}
          {a.protected_apps.length > 0 && (
            <table className="pw-table">
              <thead><tr><th>Name</th><th>Edge listens on</th><th>Real origin</th><th /></tr></thead>
              <tbody>
                {a.protected_apps.map((x, i) => (
                  <tr key={i}>
                    <td><input className="input mono" value={x.name} onChange={(e) => setApp(i, { name: e.target.value.toLowerCase() })} /></td>
                    <td><input className="input mono" value={x.listen} onChange={(e) => setApp(i, { listen: e.target.value })} /></td>
                    <td><input className="input mono" value={x.real_origin} onChange={(e) => setApp(i, { real_origin: e.target.value })} /></td>
                    <td><button className="btn btn-sm" aria-label={`remove ${x.name}`} onClick={() => set({ protected_apps: a.protected_apps.filter((_, j) => j !== i) })}><Trash2 size={13} /></button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <button className="btn btn-sm" style={{ marginTop: 8 }} onClick={() => set({ protected_apps: [...a.protected_apps, { name: `app${a.protected_apps.length ? a.protected_apps.length + 1 : ""}`, listen: "0.0.0.0:8080", real_origin: "http://" }] })}><Plus size={13} /> Add application</button>
          {nav(next())}
        </>
      );
    } else if (step === 3) {
      const on = new Map(a.local.services.map((s) => [s.kind, s.port]));
      const toggle = (k: DecoyServiceKind, v: boolean) => setLocal({ services: v ? [...a.local.services, { kind: k, port: start.default_ports[k] ?? DECOY_KIND_INFO[k].port }] : a.local.services.filter((s) => s.kind !== k) });
      const port = (k: DecoyServiceKind, p: number) => setLocal({ services: a.local.services.map((s) => (s.kind === k ? { ...s, port: p } : s)) });
      body = (
        <>
          <h2>Decoys on this host</h2>
          <p>The same-host decoy node "local". Adjacent-IP nodes and decoy networks are kept from the starting policy; edit them on Surfaces &gt; Decoys.</p>
          <div className="pw-inline" style={{ marginBottom: 12 }}>
            <label className="sw-check" style={{ margin: 0 }}><input type="checkbox" checked={a.local.enabled} onChange={(e) => setLocal({ enabled: e.target.checked })} /> Node enabled</label>
            <Field label="Bind address"><input className="input mono" value={a.local.ip} onChange={(e) => setLocal({ ip: e.target.value })} /></Field>
            <Field label="Mutation">
              <select className="input" value={a.local.mutation} onChange={(e) => setLocal({ mutation: e.target.value as "fixed" | "dynamic" })}><option value="fixed">fixed</option><option value="dynamic">dynamic (changes under pressure)</option></select>
            </Field>
            <label className="sw-check" style={{ margin: 0 }}><input type="checkbox" checked={a.local.llm_enabled} onChange={(e) => setLocal({ llm_enabled: e.target.checked })} /> LLM-generated depth</label>
            <Field label="LLM budget (USD/day)"><input className="input mono" type="number" min={0} max={1000} step={0.5} value={a.local.usd_per_day} onChange={(e) => setLocal({ usd_per_day: Number(e.target.value) })} /></Field>
          </div>
          {start.kinds.map((k) => (
            <div className="sw-row" key={k}>
              <input type="checkbox" aria-label={`enable ${k}`} checked={on.has(k)} onChange={(e) => toggle(k, e.target.checked)} />
              <span className="mono">{k}</span>
              <span className="small muted sw-host">{DECOY_KIND_INFO[k]?.label}</span>
              <input className="input mono" aria-label={`${k} port`} type="number" disabled={!on.has(k)} value={on.get(k) ?? start.default_ports[k] ?? ""} onChange={(e) => port(k, Number(e.target.value))} />
            </div>
          ))}
          {nav(next())}
        </>
      );
    } else if (step === 4) {
      const c = a.classification;
      body = (
        <>
          <h2>Detection</h2>
          <p>When a client becomes <strong>suspect</strong>. Confirmation (honeytoken use, decoy exploit, canary resolution) is kept from the starting policy. Allowlisted clients always get the real application.</p>
          <div className="sw-grid">
            <Field label="Requests per minute"><input className="input mono" type="number" min={1} value={c.requests_per_minute} onChange={(e) => setCls({ requests_per_minute: Number(e.target.value) })} /></Field>
            <Field label="User-agent families per minute"><input className="input mono" type="number" min={1} value={c.ua_families_per_minute} onChange={(e) => setCls({ ua_families_per_minute: Number(e.target.value) })} /></Field>
            <Field label="404 burst: count"><input className="input mono" type="number" min={1} value={c.not_found_count} onChange={(e) => setCls({ not_found_count: Number(e.target.value) })} /></Field>
            <Field label="404 burst: within requests"><input className="input mono" type="number" min={1} value={c.not_found_within} onChange={(e) => setCls({ not_found_within: Number(e.target.value) })} /></Field>
            <Field label="Allowlisted CIDRs" hint="Testers, monitors. IPv4 CIDRs."><ListInput value={c.allow_cidrs} onChange={(v) => setCls({ allow_cidrs: v })} placeholder="192.0.2.0/24" /></Field>
            <Field label="Verified crawlers"><ListInput value={c.verified_crawlers} onChange={(v) => setCls({ verified_crawlers: v })} /></Field>
            <Field label="Telemetry retention (days)"><input className="input mono" type="number" min={1} max={3650} value={a.retain_days} onChange={(e) => set({ retain_days: Number(e.target.value) })} /></Field>
          </div>
          {nav(next())}
        </>
      );
    } else if (step === 5) {
      const setT = (k: string, patch: Partial<WizardAnswers["techniques"][string]>) => set({ techniques: { ...a.techniques, [k]: { ...a.techniques[k], ...patch } } });
      body = (
        <>
          <h2>Techniques</h2>
          <p>Each technique runs only when the global mode and its own mode are both <strong>deceive</strong>, and only for clients at or above its state. Shadow is confirmed-only (RoE 3).</p>
          <table className="pw-table">
            <thead><tr><th>Technique</th><th>Mode</th><th>From state</th></tr></thead>
            <tbody>
              {Object.entries(a.techniques).map(([k, t]) => (
                <tr key={k}>
                  <td><span className="mono">{k}</span><div className="small muted">{TECH_INFO[k] ?? ""}</div></td>
                  <td><select className="input" value={t.mode} onChange={(e) => setT(k, { mode: e.target.value as Mode })}>{MODES.map((m) => <option key={m} value={m}>{m}</option>)}</select></td>
                  <td><select className="input" value={t.state} disabled={k === "shadow"} onChange={(e) => setT(k, { state: e.target.value as "suspect" | "confirmed" })}><option value="suspect">suspect</option><option value="confirmed">confirmed</option></select></td>
                </tr>
              ))}
            </tbody>
          </table>
          {nav(<button className="btn btn-primary" disabled={busy} onClick={() => void preview()}>Review policy <ChevronRight size={14} /></button>)}
        </>
      );
    } else if (step === 6 && pv) {
      body = (
        <>
          <h2>Review policy</h2>
          <p>The generated policy, mode <strong>{pv.mode}</strong>. It is saved as a DRAFT under your name; a different approver signs it in System &gt; Policy before anything changes.</p>
          {pv.errors.length ? <div className="notice notice-error">Validation: {pv.errors.join("; ")}</div> : <div className="notice notice-ok">Validated: no errors.</div>}
          <div className="sw-block">
            <div className="sw-block-title">Changes from the starting policy</div>
            <DiffView before={pv.base_canonical ?? pv.base_text} after={pv.canonical ?? pv.text} />
          </div>
          <details className="sw-block"><summary className="small muted" style={{ cursor: "pointer" }}>Full policy YAML</summary><pre className="sw-yaml">{pv.text}</pre></details>
          <div className="sw-hash">sha256 {pv.hash}</div>
          <div className="sw-actions">
            <button className="btn" disabled={busy} onClick={() => go(1)}>Edit answers</button>
            <button className="btn btn-primary" disabled={busy || pv.errors.length > 0} onClick={() => void run(async () => { setDone(await api.wizardSubmit(base, a, pv.hash)); setStep(7); })}>Save draft <ChevronRight size={14} /></button>
            <span className="spacer" />
            <button className="btn" onClick={exit}>Cancel</button>
          </div>
        </>
      );
    } else if (step === 7 && done) {
      body = (
        <>
          <h2><Check size={18} /> Draft saved</h2>
          <div className="notice notice-ok">Draft {done.hash.slice(0, 12)} saved by {done.drafter}.</div>
          <p style={{ marginTop: 12 }}>Next: a different person with the approver role signs it in System &gt; Policy &gt; Drafts awaiting signature. Until then the active policy stays in force. If decoy ports changed, publish them in compose (or on the host) before signing.</p>
          <div className="sw-actions"><button className="btn btn-primary" onClick={() => navigate("policy", null, { hash: done.hash })}>Back to Policy <ChevronRight size={14} /></button></div>
        </>
      );
    }
  }

  return (
    <div className="pw-layout">
      <aside className="pw-rail">
        <ol className="sw-stages">
          {STEPS.map((label, i) => (
            <li key={label} className={i === step ? "current" : i < step ? "done" : ""}>
              <span className="sw-stage-num">{i < step ? <Check size={12} /> : i + 1}</span>
              {label}
            </li>
          ))}
        </ol>
        <p className="sw-rail-note">Nothing changes until a second person signs the draft.</p>
      </aside>
      <div>
        {err && <div className={isMockMsg(err) ? "notice notice-mock" : "sw-errors"} role="alert">{!isMockMsg(err) && <AlertTriangle size={14} />}<div>{err}</div></div>}
        <section className="sw-card">{body}</section>
      </div>
    </div>
  );
}
