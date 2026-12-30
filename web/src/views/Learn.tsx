import { useMemo, useState } from "react";
import { Brain, Gauge } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { axes, tok } from "../charts";
import { api, can, isMockMsg, usePoll, type Me } from "../api";
import { hrefFor, patchQuery, useRoute } from "../route";
import { Bar, Chip, ClientLink, Desc, Empty, ErrorNote, Panel } from "../ui";

// Regularised incomplete beta (continued fraction) and its quantile, for the 95% interval of Beta(alpha, beta).
function lgamma(z: number): number {
  const c = [76.18009172947146, -86.50532032941677, 24.01409824083091, -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5];
  let y = z, x = z, tmp = x + 5.5;
  tmp -= (x + 0.5) * Math.log(tmp);
  let ser = 1.000000000190015;
  for (const cj of c) ser += cj / ++y;
  return -tmp + Math.log((2.5066282746310005 * ser) / x);
}
function betacf(x: number, a: number, b: number): number {
  const tiny = 1e-30;
  let c = 1, d = 1 - ((a + b) * x) / (a + 1);
  if (Math.abs(d) < tiny) d = tiny;
  d = 1 / d;
  let h = d;
  for (let m = 1; m <= 200; m++) {
    const m2 = 2 * m;
    let aa = (m * (b - m) * x) / ((a + m2 - 1) * (a + m2));
    d = 1 + aa * d; if (Math.abs(d) < tiny) d = tiny;
    c = 1 + aa / c; if (Math.abs(c) < tiny) c = tiny;
    d = 1 / d; h *= d * c;
    aa = (-(a + m) * (a + b + m) * x) / ((a + m2) * (a + m2 + 1));
    d = 1 + aa * d; if (Math.abs(d) < tiny) d = tiny;
    c = 1 + aa / c; if (Math.abs(c) < tiny) c = tiny;
    d = 1 / d;
    const del = d * c; h *= del;
    if (Math.abs(del - 1) < 3e-12) break;
  }
  return h;
}
export function betaCdf(x: number, a: number, b: number): number {
  if (x <= 0) return 0;
  if (x >= 1) return 1;
  const bt = Math.exp(lgamma(a + b) - lgamma(a) - lgamma(b) + a * Math.log(x) + b * Math.log(1 - x));
  return x < (a + 1) / (a + b + 2) ? (bt * betacf(x, a, b)) / a : 1 - (bt * betacf(1 - x, b, a)) / b;
}
export function betaQuantile(p: number, a: number, b: number): number {
  let lo = 0, hi = 1;
  for (let i = 0; i < 60; i++) { const mid = (lo + hi) / 2; if (betaCdf(mid, a, b) < p) lo = mid; else hi = mid; }
  return (lo + hi) / 2;
}

export function LearnView({ me }: { me: Me }) {
  const route = useRoute();
  const variant = route.q.get("variant");
  const { data, error, reload } = usePoll(api.learn, 5000);
  const [slot, setSlot] = useState("shaping.retry_after");
  const [params, setParams] = useState('{ "retry_after_seconds": 45 }');
  const [msg, setMsg] = useState<string | null>(null);
  const ladderMax = Math.max(1, ...(data?.ladder ?? [0]));
  const RUNGS = ["B0 not exposed", "B1 touched", "B2 engaged", "B3 acted on", "B4 committed"];
  const scoped = variant ? new Set(data?.variant_clients?.[variant] ?? []) : null;
  const cards = (data?.scorecards ?? []).filter((s) => !scoped || scoped.has(s.client));

  const chart = useMemo(() => {
    const ps = data?.posteriors ?? [];
    const ci = ps.map((p) => [betaQuantile(0.025, p.alpha, p.beta), betaQuantile(0.975, p.alpha, p.beta)] as const);
    return {
      traces: [{
        type: "bar", x: ps.map((p) => p.id), y: ps.map((p) => p.mean), customdata: ps.map((p) => p.id),
        marker: { color: ps.map((p) => (p.retired ? tok("--text-muted") : tok("--accent-primary"))), opacity: ps.map((p) => (!variant || variant === p.id ? 0.9 : 0.3)), line: { width: 0 } },
        error_y: { type: "data", symmetric: false, array: ps.map((p, i) => Math.max(0, ci[i][1] - p.mean)), arrayminus: ps.map((p, i) => Math.max(0, p.mean - ci[i][0])), color: tok("--accent-primary-soft"), thickness: 1.5, width: 6 },
        text: ps.map((p) => p.mean.toFixed(2)), textposition: "inside", insidetextanchor: "start", textfont: { family: "JetBrains Mono, monospace", color: tok("--text-primary") },
        hovertemplate: ps.map((p, i) => `<b>${p.id}</b> (${p.slot})<br>mean ${p.mean.toFixed(2)}<br>95% interval ${ci[i][0].toFixed(2)} - ${ci[i][1].toFixed(2)}<br>alpha ${p.alpha}, beta ${p.beta}<br>click for its scorecards<extra></extra>`),
      }],
      layout: { showlegend: false, bargap: 0.5, margin: { l: 40, r: 12, t: 12, b: 40 }, ...axes({ x: { type: "category" }, y: { range: [0, 1], title: { text: "posterior mean (95% interval)", font: { size: 10, color: tok("--text-muted") } } } }) },
    };
  }, [data, variant]);

  return (
    <div className="stack">
      <Desc title="Learning loop">Belief, not interaction: per attacker the highest rung reached and any disbelief signal. Variants are chosen by Thompson sampling over signed variants only; a candidate is never served until a second person signs it.</Desc>
      <ErrorNote error={error} />
      <Panel title="Variant posterior means" icon={<Brain size={15} />} actions={<span className="muted small">Bars show the mean; whiskers the 95% interval. Click a variant for its scorecards.</span>}>
        {!data?.posteriors.length ? <Empty>No variants yet. Signed variants in the policy appear here once they are served.</Empty> : (
          <PlotlyChart data={chart.traces as never} layout={chart.layout as never} height={230} onClickPoint={(p) => { const id = String(p.customdata ?? p.x ?? ""); if (id) patchQuery(route, { variant: id === variant ? undefined : id }); }} />
        )}
      </Panel>
      <div className="grid-2">
        <Panel title="Belief ladder (non-normal clients)" icon={<Gauge size={15} />}>
          <div className="funnel">{(data?.ladder ?? []).map((n, i) => <Bar key={i} label={RUNGS[i]} value={n} max={ladderMax} color={i >= 3 ? tok("--accent-primary") : i === 2 ? tok("--accent-primary-soft") : tok("--border-strong")} />)}</div>
          {data && data.ladder.every((n) => n === 0) && <Empty>No suspect clients yet.</Empty>}
        </Panel>
        <Panel title="Variant posteriors">
          <div className="table-wrap"><table className="data-table"><thead><tr><th>Variant</th><th>Slot</th><th className="num">Exposed</th><th className="num">B3+</th><th className="num">Disbelief</th><th>Posterior mean</th></tr></thead><tbody>
            {(data?.posteriors ?? []).map((p) => {
              const v = data!.variants.find((x) => x.id === p.id);
              return <tr key={p.id} className={variant === p.id ? "row-flash" : ""}><td><a className="ent-link mono" href={hrefFor("learn", null, { variant: p.id })}>{p.id}</a> {!v?.signed && <span className="pill pill-amber">UNSIGNED</span>}{p.retired && <span className="pill pill-red">RETIRED</span>}</td><td className="mono small">{p.slot}</td><td className="num">{p.exposed}</td><td className="num">{p.believed}</td><td className="num">{p.disbelieved}</td><td><div className="row"><div className="funnel-bar" style={{ width: 90 }}><div style={{ width: `${p.mean * 100}%`, background: "var(--accent-primary)" }} /></div><span className="mono small">{p.mean.toFixed(2)}</span></div></td></tr>;
            })}
            {data && !data.posteriors.length && <tr><td colSpan={6} className="empty">No variants yet.</td></tr>}
          </tbody></table></div>
        </Panel>
      </div>
      <div className="grid-split">
        <Panel title="Engagement scorecards (confirmed)">
          {variant && <div className="chip-row" style={{ marginBottom: 8 }}><Chip label={`variant: ${variant}`} onRemove={() => patchQuery(route, { variant: undefined })} /></div>}
          <div className="table-wrap"><table className="data-table"><thead><tr><th>Source</th><th className="num">TTC</th><th className="num">Time bought</th><th className="num">Leakage</th><th className="num">Deception req</th><th className="num">Intel</th><th>Belief</th><th className="num">Trend</th></tr></thead><tbody>
            {cards.map((s) => <tr key={s.client}><td><ClientLink id={s.client} /></td><td className="num">{s.expose.ttc_s ?? "-"}s</td><td className="num">{s.affect.time_bought_s}s</td><td className="num">{s.affect.primary_leakage}</td><td className="num">{s.affect.deception_requests}</td><td className="num">{s.elicit.intel_items}</td><td>B{s.belief.rung}{s.belief.disbelief.length ? " *" : ""}</td><td className="num">{s.invalid ? "INVALID" : s.score ?? "-"}</td></tr>)}
            {data && !cards.length && <tr><td colSpan={8} className="empty">{variant ? "No confirmed engagements were served this variant." : "No confirmed engagements yet."}</td></tr>}
          </tbody></table></div>
        </Panel>
        <div className="stack">
        <Panel title="Engine content" actions={<button className="btn btn-sm" disabled={!can(me, "operator") || !data?.engine_content?.some((c) => c.status === "unsigned")} onClick={() => api.proposeEngineContent().then((c) => { setMsg(`Proposed ${c.length}. A different approver must sign.`); void reload(); }, (e: Error) => setMsg(e.message))}>Propose unsigned</button>}>
          <ul className="timeline">
            {(data?.engine_content ?? []).map((c) => (
              <li key={c.hash} className={c.status === "signed" ? "hot" : ""}>
                <span className="mono small">{c.slot.replace("engine.", "")}</span><span className="mono small ellipsis">{c.id}</span>
                <span className={`pill ${c.status === "signed" ? "pill-emerald" : "pill-amber"}`}>{c.status === "signed" ? `SIGNED by ${c.approver}` : c.status === "awaiting" ? "AWAITING SIGNATURE" : "UNSIGNED"}</span>
              </li>
            ))}
            {data && !data.engine_content?.length && <li><span /><span className="faint">the engine has not reported its content yet</span><span /></li>}
          </ul>
        </Panel>
        <Panel title="Variant candidates">
          <div className="stack">
            <label className="field">Slot<input className="input mono" value={slot} onChange={(e) => setSlot(e.target.value)} /></label>
            <label className="field">Params (JSON)<textarea className="textarea" rows={3} value={params} onChange={(e) => setParams(e.target.value)} /></label>
            <button className="btn" disabled={!can(me, "operator")} onClick={() => { let pj: Record<string, unknown>; try { pj = JSON.parse(params); } catch { setMsg("params must be JSON"); return; } api.propose(slot, pj).then(() => { setMsg("Proposed. A different approver must sign it."); void reload(); }, (e: Error) => setMsg(e.message)); }}>Propose candidate</button>
            {msg && <div className={`notice ${isMockMsg(msg) ? "notice-mock" : ""}`}>{msg}</div>}
            <ul className="timeline">
              {(data?.candidates ?? []).slice().reverse().map((c) => (
                <li key={c.id} className={c.signed ? "hot" : ""}>
                  <span className="mono">{c.id}</span>
                  <span className="mono small ellipsis">{c.slot}{typeof c.params.id === "string" ? ` ${c.params.id}` : ""}<details><summary className="faint">params</summary><pre className="small" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", maxHeight: 260, overflow: "auto" }}>{JSON.stringify(c.params, null, 1)}</pre></details></span>
                  <span className="row">{c.signed ? <span className="pill pill-emerald">SIGNED by {c.signed.approver}</span> : <button className="btn btn-sm btn-primary" disabled={!can(me, "approver") || c.proposed_by === me.username} title={c.proposed_by === me.username ? "Two-person rule" : ""} onClick={() => api.signCandidate(c.id).then(() => void reload(), (e: Error) => setMsg(e.message))}>Sign</button>}<span className="faint small">by {c.proposed_by}</span></span>
                </li>
              ))}
              {data && !data.candidates.length && <li><span /><span className="faint">no candidates</span><span /></li>}
            </ul>
          </div>
        </Panel>
        </div>
      </div>
    </div>
  );
}

