import { useState } from "react";
import { FilePlus2, FileSignature, History, KeyRound, Power, RotateCcw } from "lucide-react";
import { ago, api, can, isMockMsg, usePoll, type Me, type Mode, type PolicyVersion } from "../api";
import { patchQuery, useRoute } from "../route";
import { Chip, Desc, ErrorNote, ModePill, Panel } from "../ui";
import { DiffView, PolicyWizard } from "./PolicyWizard";

export function PolicyView({ me }: { me: Me }) {
  const route = useRoute();
  if (route.q.get("wizard") && can(me, "operator")) {
    return (
      <div className="stack">
        <Desc title="New policy">Answer a few questions on top of the active policy, a historic version or a fresh template. The result is a draft; a second person signs it.</Desc>
        <PolicyWizard base={route.q.get("base")} />
      </div>
    );
  }
  return <PolicyMain me={me} />;
}

function PolicyMain({ me }: { me: Me }) {
  const route = useRoute();
  const hashq = route.q.get("hash");
  const { data: p, error, reload } = usePoll(api.policy, 5000);
  const [text, setText] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const run = (fn: () => Promise<unknown>, ok: string) => fn().then(() => { setMsg({ ok: true, text: ok }); void reload(); }, (e: Error) => setMsg({ ok: false, text: e.message }));
  const active = p?.drafts.find((d) => d.hash === p.active);
  const awaiting = (d: NonNullable<typeof p>["drafts"][number]) => d.awaiting ?? (d.hash !== p?.active && !d.approvals.length);
  const pending = (p?.drafts ?? []).filter(awaiting).slice().reverse();
  return (
    <div className="stack">
      <Desc title="Deception policy">An operator drafts; a different approver signs (Ed25519, hash-pinned). The edge serves nothing from a policy until its signature verifies. Every signed version is kept in the history.</Desc>
      <ErrorNote error={error} />
      {msg && <div className={`notice ${msg.ok ? "notice-ok" : isMockMsg(msg.text) ? "notice-mock" : "notice-error"}`}>{msg.text}</div>}
      {hashq && <div className="chip-row"><Chip label={`policy: ${hashq.slice(0, 12)}`} onRemove={() => patchQuery(route, { hash: undefined })} /></div>}
      <div className="grid-split">
        <div className="stack">
          <Panel title="Active policy" icon={<FileSignature size={15} />} actions={can(me, "operator") && <button className="btn btn-sm btn-primary" onClick={() => patchQuery(route, { wizard: 1, base: undefined, hash: undefined })}><FilePlus2 size={13} /> New policy</button>}>
            {!active ? <div className="notice">No signed policy. The edge is a plain reverse proxy. Use New policy to write one.</div> : (
              <>
                <div className="kv">
                  <span>Engagement</span><span>{active.engagement}</span>
                  <span>Hash</span><span className={`hash ${hashq && active.hash.startsWith(hashq) ? "row-flash" : ""}`}>{active.hash}</span>
                  <span>Drafted by</span><span>{active.drafter} - {ago(active.created_at)} ago</span>
                  <span>Signed by</span><span>{p!.approval?.approver} - {p!.approval ? ago(p!.approval.signed_at) : ""} ago</span>
                  <span>Signature</span><span>{p!.verified ? <span className="pill pill-emerald">VERIFIED</span> : <span className="pill pill-red">INVALID</span>} key {p!.key_fingerprint}</span>
                </div>
                <details style={{ marginTop: 10 }}><summary className="muted small" style={{ cursor: "pointer" }}>Show policy text</summary><pre className="code-block">{active.text}</pre></details>
              </>
            )}
          </Panel>
          <PolicyHistory me={me} activeText={active?.canonical ?? active?.text ?? ""} onChanged={(t) => { setMsg({ ok: true, text: t }); void reload(); }} onError={(t) => setMsg({ ok: false, text: t })} />
          <Panel title="Hand-written draft (advanced)" icon={<KeyRound size={15} />} actions={can(me, "operator") && <button className="btn btn-sm" onClick={() => active && setText(active.text)} disabled={!active}>Start from active</button>}>
            <textarea className="textarea" rows={10} placeholder="Paste the YAML policy (see config/antex.example.yaml), or use New policy for the guided wizard" value={text} onChange={(e) => setText(e.target.value)} disabled={!can(me, "operator")} />
            <div className="row" style={{ marginTop: 8 }}>
              <span className="small faint">Validated on submit: defender-owned names, RFC 1918 decoy IPs, no deception for normal clients, shadow confirmed-only.</span>
              <span className="spacer" />
              <button className="btn btn-primary" disabled={!can(me, "operator") || !text.trim()} onClick={() => run(() => api.draft(text), "Draft stored. A second person must sign it.")}>Submit draft</button>
            </div>
          </Panel>
        </div>
        <div className="stack">
          <KillSwitch me={me} mode={p?.mode_override ?? "deceive"} effective={p?.effective_mode ?? "off"} onChanged={reload} />
          <Panel title="Drafts awaiting signature">
            {!pending.length && <div className="empty">No drafts.</div>}
            <div className="stack">
              {pending.map((d) => {
                const own = d.drafter === me.username;
                const restore = d.approvals.length > 0;
                return (
                  <div key={d.hash} className={`signoff-box ${hashq && d.hash.startsWith(hashq) ? "row-flash" : ""}`}>
                    <div style={{ minWidth: 0 }}>
                      <div className="signoff-title">{d.engagement || "(no engagement)"} {restore && <span className="pill pill-slate">RESTORE</span>}</div>
                      <div className="small muted"><span className="hash">{d.hash.slice(0, 16)}</span> by {d.drafter}, {ago(d.created_at)} ago</div>
                      {d.errors.length > 0 && <ul className="small" style={{ margin: "6px 0 0", paddingLeft: 16, color: "var(--accent-red-bright)" }}>{d.errors.map((e) => <li key={e}>{e}</li>)}</ul>}
                      {active && <details style={{ marginTop: 6 }}><summary className="small muted" style={{ cursor: "pointer" }}>Changes from the active policy</summary><DiffView before={active.canonical ?? active.text} after={d.canonical ?? d.text} /></details>}
                    </div>
                    <div className="stack" style={{ gap: 6, alignItems: "flex-end" }}>
                      <button className="btn btn-primary" disabled={!can(me, "approver") || own || d.errors.length > 0} title={own ? "Two-person rule: you drafted this" : !can(me, "approver") ? "Needs the approver role" : ""} onClick={() => run(() => api.sign(d.hash), "Signed and activated. Edges pick it up within 2 s.")}>
                        <FileSignature size={13} /> Sign + activate
                      </button>
                      {can(me, "operator") && <button className="btn btn-sm" onClick={() => run(() => api.withdrawDraft(d.hash), "Draft withdrawn.")}>Withdraw</button>}
                    </div>
                  </div>
                );
              })}
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}

// Every signed activation, newest first: who drafted and signed it, when it was in force, and whether its
// signature still verifies. A version can be viewed, compared with the active policy, used as the start of
// a new policy, or restored (a new draft of the same text that a second person must sign again).
function PolicyHistory({ me, activeText, onChanged, onError }: { me: Me; activeText: string; onChanged: (t: string) => void; onError: (t: string) => void }) {
  const route = useRoute();
  const { data, error } = usePoll(api.policyHistory, 15000);
  const [open, setOpen] = useState<PolicyVersion | null>(null);
  const view = (hash: string) => api.policyVersion(hash).then(setOpen, (e: Error) => onError(e.message));
  const rows = data?.history ?? [];
  return (
    <Panel title="Policy history" icon={<History size={15} />}>
      <ErrorNote error={error} />
      {!rows.length && <div className="empty">No signed policies yet.</div>}
      {rows.length > 0 && (
        <table className="pw-table">
          <thead><tr><th>Signed</th><th>Engagement</th><th>Mode</th><th>Drafted / signed by</th><th>In force</th><th /></tr></thead>
          <tbody>
            {rows.map((h) => (
              <tr key={`${h.hash}${h.signed_at}`} className={route.q.get("hash") && h.hash.startsWith(route.q.get("hash")!) ? "row-flash" : ""}>
                <td title={h.hash}>{new Date(h.signed_at).toLocaleString()}<div className="small muted hash">{h.hash.slice(0, 12)}</div></td>
                <td>{h.engagement || "-"}</td>
                <td>{h.mode ? <ModePill mode={h.mode} /> : "-"}</td>
                <td>{h.drafter} / {h.approver} {h.verified ? <span className="pill pill-emerald" title={`key ${h.key_fingerprint}`}>SIG OK</span> : <span className="pill pill-red">SIG BAD</span>}</td>
                <td>{h.active ? <span className="pill pill-emerald">ACTIVE</span> : h.until ? `until ${new Date(h.until).toLocaleString()}` : "-"}</td>
                <td className="row" style={{ gap: 4, justifyContent: "flex-end" }}>
                  <button className="btn btn-sm" disabled={!h.text_available} onClick={() => void view(h.hash)}>View</button>
                  {can(me, "operator") && <button className="btn btn-sm" disabled={!h.text_available} title="Open the wizard with this version's answers" onClick={() => patchQuery(route, { wizard: 1, base: h.hash, hash: undefined })}>Edit as new</button>}
                  {can(me, "operator") && !h.active && <button className="btn btn-sm" disabled={!h.text_available} title="Draft this exact version again; a second person must sign it" onClick={() => api.restorePolicy(h.hash).then(() => onChanged(`Restore of ${h.hash.slice(0, 12)} drafted. A second person must sign it.`), (e: Error) => onError(e.message))}><RotateCcw size={12} /> Restore</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {open && (
        <div className="sw-block" style={{ marginTop: 12 }}>
          <div className="row">
            <div className="sw-block-title" style={{ margin: 0 }}>Version {open.hash.slice(0, 12)} - {open.engagement} ({open.mode})</div>
            <span className="spacer" />
            <button className="btn btn-sm" onClick={() => setOpen(null)}>Close</button>
          </div>
          {!open.active && activeText && <details open style={{ margin: "8px 0" }}><summary className="small muted" style={{ cursor: "pointer" }}>Changes to reach the active policy</summary><DiffView before={open.canonical ?? open.text} after={activeText} /></details>}
          <pre className="code-block">{open.text}</pre>
        </div>
      )}
    </Panel>
  );
}

export function KillSwitch({ me, mode, effective, onChanged }: { me: Me; mode: Mode; effective: Mode; onChanged: () => void }) {
  const [err, setErr] = useState<string | null>(null);
  const set = (m: Mode) => api.setMode(m).then(() => { setErr(null); onChanged(); }, (e: Error) => setErr(e.message));
  return (
    <Panel title="Kill switch" icon={<Power size={15} />}>
      <div className="row">
        <div className="mode-toggle" role="group" aria-label="Global mode">
          {(["off", "observe", "deceive"] as Mode[]).map((m) => <button key={m} className={`mode-btn ${effective === m ? `active-${m}` : ""}`} aria-pressed={effective === m} disabled={!can(me, "operator")} onClick={() => set(m)}>{m.toUpperCase()}</button>)}
        </div>
        <span className="small muted">effective <ModePill mode={effective} /></span>
        <span className="small faint" title="Override ceiling: the highest mode an operator has allowed. DECEIVE means no ceiling; the signed policy still decides the effective mode.">ceiling: {mode === "deceive" ? "none" : mode.toUpperCase()}</span>
      </div>
      <p className="small faint" style={{ margin: "8px 0 0" }}>Any operator can lower the mode; raising it needs an approver. Observe keeps classification and telemetry and serves the real app to everyone (RoE 5).</p>
      <ErrorNote error={err} />
    </Panel>
  );
}
