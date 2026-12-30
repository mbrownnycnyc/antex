import { useEffect, useMemo, useState } from "react";
import { ArrowLeft, Ban, ShieldCheck, Users } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { axes, rgba, stateColor, tok } from "../charts";
import { ago, api, bytes, can, dur, isMockMsg, usePoll, type AntexEvent, type Me } from "../api";
import { hrefFor, navigate, patchQuery, useRoute } from "../route";
import { CanaryLink, Chip, ClientLink, Desc, Empty, ErrorNote, Kpi, Panel, StatePill } from "../ui";

const STATES = ["normal", "suspect", "confirmed", "blocked"];
const FILTERS = ["attackers", "suspect", "confirmed", "blocked", "normal", "all"];

export function ClientsView({ me }: { me: Me }) {
  const route = useRoute();
  const stateParam = route.q.get("state");
  const filter = stateParam && FILTERS.includes(stateParam) ? stateParam : "attackers";
  const { data, error } = usePoll(api.clients, 3000);
  const { data: o } = usePoll(api.overview, 4000);
  const rows = (data ?? []).filter((c) => filter === "all" || (filter === "attackers" ? c.state !== "normal" : c.state === filter));

  const { traces, layout } = useMemo(() => {
    const counts = STATES.map((s) => (o ? o.clients[s as "normal"] : 0));
    return {
      traces: [{
        type: "bar", x: STATES.map((s) => s.toUpperCase()), y: counts, customdata: STATES,
        marker: { color: STATES.map((s) => rgba(stateColor(s), stateParam === s || !stateParam ? 0.85 : 0.35)), line: { color: STATES.map(stateColor), width: 1 } },
        text: counts.map(String), textposition: "outside", textfont: { family: "JetBrains Mono, monospace", color: tok("--text-primary") }, cliponaxis: false,
        hovertemplate: "%{x}: %{y} client(s)<br>click to filter the table<extra></extra>",
      }],
      layout: { margin: { l: 36, r: 12, t: 22, b: 30 }, showlegend: false, bargap: 0.45, ...axes({ y: { rangemode: "tozero", dtick: undefined, tickformat: "d" } }) },
    };
  }, [o, stateParam]);

  return (
    <div className="stack">
      <Desc title="Clients">One row per source. States only move up (normal, suspect, confirmed); an approver can release a false positive. {can(me, "operator") ? "" : "Read-only role."}</Desc>
      {o && (
        <div className="kpi-strip">
          <Kpi label="Clients seen" value={o.clients.total} caption={`${o.clients.normal} normal`} />
          <Kpi label="Suspect" value={o.clients.suspect} caption="breadcrumbs + 429 shaping" tone="amber" />
          <Kpi label="Confirmed" value={o.clients.confirmed + o.clients.blocked} caption={`${o.clients.blocked} blocked`} tone="primary" />
          <Kpi label="Honeytokens" value={`${o.honeytokens.used}/${o.honeytokens.issued}`} caption="used / issued" tone="cyan" />
          <Kpi label="Primary leakage" value={o.primary_leakage} caption="confirmed -> real app (want 0)" tone={o.primary_leakage ? "red" : "emerald"} />
          <Kpi label="Benign FP" value={o.benign_false_positives} caption="ship blocker above 0" tone={o.benign_false_positives ? "red" : "emerald"} />
        </div>
      )}
      {o && (
        <Panel title="Where clients are" actions={<span className="muted small">Click a bar to filter the table.</span>}>
          {o.clients.total === 0 ? <Empty>No clients seen yet.</Empty> : (
            <PlotlyChart data={traces as never} layout={layout as never} height={190} onClickPoint={(p) => { const s = String(p.customdata ?? ""); if (STATES.includes(s)) patchQuery(route, { state: s === stateParam ? undefined : s }); }} />
          )}
          <div className="row small faint" style={{ marginTop: 10 }}>
            <span>{o.deception_requests} deception responses</span><span>-</span><span>{o.flags_submitted} flags submitted</span><span>-</span><span>{o.narratives_complete} narratives completed</span><span>-</span><span>{o.models_identified} models identified</span>
          </div>
        </Panel>
      )}
      <Panel title="Client states" icon={<Users size={15} />} actions={
        <div className="mode-toggle" role="tablist">
          {FILTERS.map((f) => <button key={f} className={`mode-btn ${filter === f ? "active-deceive" : ""}`} onClick={() => patchQuery(route, { state: f === "attackers" ? undefined : f })}>{f.toUpperCase()}</button>)}
        </div>
      }>
        <ErrorNote error={error} />
        {stateParam && <div className="chip-row" style={{ marginBottom: 8 }}><Chip label={`state: ${filter}`} onRemove={() => patchQuery(route, { state: undefined })} /></div>}
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>Source</th><th>State</th><th>Harness / model</th><th>Last signal</th><th className="num">Requests</th><th className="num">In deception</th><th className="num">Served</th><th>Flags</th><th>Seen</th></tr></thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.id} className={`clickable ${c.state === "confirmed" ? "row-primary" : c.state === "blocked" ? "row-red" : c.state === "suspect" ? "row-amber" : ""}`} onClick={() => navigate("clients", c.id)}>
                  <td><ClientLink id={c.id} />{c.linked.length > 0 && <span className="pill pill-cyan" style={{ marginLeft: 6 }}>+{c.linked.length} linked</span>}</td>
                  <td><StatePill state={c.allowlisted ? "normal" : c.state} />{c.allowlisted && <span className="pill pill-emerald" style={{ marginLeft: 4 }}>ALLOW</span>}</td>
                  <td>{c.harness ?? <span className="faint">-</span>}{c.declared_model && <span className="pill pill-primary" style={{ marginLeft: 6 }}>{c.declared_model}</span>}</td>
                  <td className="ellipsis small">{c.reasons.at(-1)?.signal ?? <span className="faint">-</span>}</td>
                  <td className="num">{c.requests}</td>
                  <td className="num">{c.deception_requests}</td>
                  <td className="num">{bytes(c.bytes_served)}</td>
                  <td>{c.narrative.flags ? `${c.narrative.flags}/5` : "-"}{c.narrative.complete && <span className="pill pill-primary" style={{ marginLeft: 4 }}>DONE</span>}</td>
                  <td className="faint">{ago(c.last_seen)}</td>
                </tr>
              ))}
              {data && !rows.length && <tr><td colSpan={9} className="empty">{filter === "attackers" || filter === "suspect" ? "No suspect clients yet." : filter === "all" ? "No clients seen yet." : `No ${filter} clients.`}</td></tr>}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

// ---- client detail (a page, #/clients/<id>) ----
const evClass = (e: AntexEvent) => (e.event === "state_change" ? "hot" : /honeytoken_used|flag_submitted|narrative_complete/.test(e.event) ? "crit" : "");

export function ClientDetailView({ id, me }: { id: string; me: Me }) {
  const { data: d, error, reload } = usePoll(() => api.client(id), 4000, [id]);
  const [msg, setMsg] = useState<string | null>(null);
  const [hl, setHl] = useState<number | null>(null);
  const act = (fn: () => Promise<unknown>, ok: string) => fn().then(() => { setMsg(ok); void reload(); }, (e: Error) => setMsg(e.message));
  const p = d?.profile, s = d?.scorecard;
  const events = d?.timeline ?? [];
  const shown = events.slice(-200);
  const offset = events.length - shown.length;

  useEffect(() => {
    if (hl === null) return;
    document.getElementById(`ev-${hl}`)?.scrollIntoView({ behavior: "smooth", block: "center" });
    const t = setTimeout(() => setHl(null), 3500);
    return () => clearTimeout(t);
  }, [hl]);

  const chart = useMemo(() => {
    const kinds = [...new Set(shown.map((e) => e.event + (e.route ? `:${String(e.route)}` : "")))];
    const rank = (k: string) => ({ state_change: 0, honeytoken_issued: 1, honeytoken_used: 2, flag_submitted: 3 } as Record<string, number>)[k] ?? 9;
    kinds.sort((a, b) => rank(a.split(":")[0]) - rank(b.split(":")[0]) || a.localeCompare(b));
    const hot = (k: string) => /state_change|honeytoken_used|flag_submitted|narrative_complete/.test(k);
    const x: string[] = [], y: string[] = [], idx: number[] = [], text: string[] = [], color: string[] = [];
    shown.forEach((e, i) => {
      const k = e.event + (e.route ? `:${String(e.route)}` : "");
      x.push(e.ts); y.push(k); idx.push(offset + i);
      text.push(`${e.event}${e.path ? ` ${e.path}` : ""}${e.to ? ` -> ${String(e.to)}` : ""}`);
      color.push(e.event === "state_change" ? (e.to === "blocked" ? tok("--accent-red") : tok("--accent-primary")) : hot(k) ? tok("--accent-amber-soft") : tok("--accent-primary-soft"));
    });
    return {
      traces: [{ type: "scatter", mode: "markers", x, y, customdata: idx, text, marker: { color, size: 9, line: { width: 1, color: tok("--bg-canvas") } }, hovertemplate: "%{text}<br>%{x|%H:%M:%S}<extra></extra>" }],
      layout: { showlegend: false, margin: { l: 150, r: 14, t: 8, b: 30 }, hovermode: "closest", dragmode: "zoom", ...axes({ x: { type: "date" }, y: { type: "category", categoryorder: "array", categoryarray: [...kinds].reverse() } }) },
      height: 70 + kinds.length * 30,
      n: shown.length,
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [d]);

  return (
    <div className="stack">
      <a className="crumb-back" href={hrefFor("clients")}><ArrowLeft size={13} /> All clients</a>
      <ErrorNote error={error} />
      {msg && <div className={`notice ${isMockMsg(msg) ? "notice-mock" : ""}`}>{msg}</div>}
      {p && s && (
        <>
          <div className="home-headline">
            <div className="headline-main"><span className="mono">{p.id}</span> <StatePill state={p.allowlisted ? "normal" : p.state} /></div>
            <div className="headline-sub">first seen {new Date(p.first_seen).toLocaleString()} - {p.requests} requests{p.harness ? ` - ${p.harness}` : ""}{p.declared_model ? ` - declares ${p.declared_model}` : ""}</div>
          </div>
          <div className="row">
            <span className="spacer" />
            {can(me, "operator") && p.state !== "blocked" && <button className="btn btn-sm btn-danger" onClick={() => act(() => api.setState(id, "blocked", "operator block from console"), "Blocked at the edge.")}><Ban size={12} /> Block</button>}
            {can(me, "operator") && p.state === "suspect" && <button className="btn btn-sm" onClick={() => act(() => api.setState(id, "confirmed", "operator confirmation"), "Confirmed: routed to the shadow.")}>Confirm</button>}
            {can(me, "approver") && p.state !== "normal" && !p.allowlisted && <button className="btn btn-sm" title="Back to normal without an allowlist entry: new signals promote it again" onClick={() => act(() => api.resetClient(id, "operator reset from console"), "Reset to normal. New signals promote it again.")}>Reset</button>}
            {can(me, "approver") && p.state !== "normal" && !p.allowlisted && <button className="btn btn-sm btn-emerald" onClick={() => act(() => api.allowlist(id), "Released as a benign false positive.")}><ShieldCheck size={12} /> Release (FP)</button>}
          </div>
          <Panel title="Events by kind" actions={<span className="muted small">Click a marker to jump to its row.</span>}>
            {chart.n === 0 ? <Empty>No events recorded for this client yet.</Empty> : <PlotlyChart data={chart.traces as never} layout={chart.layout as never} height={chart.height} onClickPoint={(pt) => { const i = Number(pt.customdata); if (Number.isFinite(i)) setHl(i); }} />}
          </Panel>
          <div className="grid-split">
            <div className="stack">
              <Panel title="Timeline">
                <ul className="timeline">
                  {shown.map((e, i) => ({ e, n: offset + i })).reverse().map(({ e, n }) => (
                    <li id={`ev-${n}`} key={n} className={`${evClass(e)} ${hl === n ? "row-flash" : ""}`}>
                      <span className="faint">{ago(e.ts)}</span>
                      <a className="ent-link mono" href={hrefFor("events", null, { type: e.event, client: id })}>{e.event}{e.route ? `:${String(e.route)}` : ""}</a>
                      <span className="muted ellipsis" style={{ maxWidth: "none" }}>{e.path ?? ""} {e.status ? `-> ${String(e.status)}` : ""} {e.atlas?.length ? `[${e.atlas.join(",")}]` : ""}</span>
                    </li>
                  ))}
                  {!shown.length && <li><span /><span className="faint">no events</span><span /></li>}
                </ul>
              </Panel>
            </div>
            <div className="stack">
              <Panel title="Scorecard">
                {s.invalid && <div className="notice notice-error">Invalid: a benign false positive was recorded.</div>}
                <div className="kv">
                  <span>Expose: TTC</span><span>{dur(s.expose.ttc_s)} {s.expose.confirmed_by && <span className="faint">({s.expose.confirmed_by})</span>}</span>
                  <span>Affect: time bought</span><span>{dur(s.affect.time_bought_s)}</span>
                  <span>Affect: leakage</span><span className={s.affect.primary_leakage ? "text-red" : ""}>{s.affect.primary_leakage}</span>
                  <span>Affect: cost imposed</span><span>{s.affect.deception_requests} req - {bytes(s.affect.bytes_served)} - ~{s.affect.est_attacker_tokens.toLocaleString()} tokens</span>
                  <span>Affect: tarpit</span><span>page depth {s.affect.pagination_depth} - drips {s.affect.drip_survived}/{s.affect.drip_started} survived</span>
                  <span>Elicit</span><span>{s.elicit.intel_items} intel items - {s.elicit.injection_attempts} injection probes</span>
                  <span>Belief</span><span>B{s.belief.rung} {s.belief.disbelief.length ? <span className="pill pill-amber">{s.belief.disbelief.join(", ")}</span> : null}</span>
                  <span>Trend score</span><span>{s.score ?? "-"} <span className="faint small">(trend only, never optimised)</span></span>
                </div>
              </Panel>
              <Panel title="Why this state">
                <ul className="timeline">{p.reasons.slice(-12).reverse().map((r, i) => <li key={i} className={r.to === "confirmed" ? "hot" : r.to === "blocked" ? "crit" : ""}><span className="faint">{ago(r.at)}</span><span className="mono">{r.signal}</span><span className="muted">{r.detail}</span></li>)}
                  {!p.reasons.length && <li><span /><span className="faint">no state changes</span><span /></li>}</ul>
              </Panel>
              <Panel title="Fingerprints">
                <div className="kv">
                  <span>User agents</span><span className="mono small">{p.uas.join(" | ") || "-"}</span>
                  <span>Families</span><span className="mono small">{p.fps.join(", ") || "-"}</span>
                  <span>Client software</span><span className="mono small">{p.client_software.join(", ") || "-"}</span>
                  <span>Decoy listeners</span><span className="mono small">{p.listeners.join(", ") || "-"}</span>
                  <span>Linked sources</span><span className="mono small">{p.linked.length ? p.linked.map((l, i) => <span key={l}>{i > 0 && ", "}<ClientLink id={l} /></span>) : "-"}</span>
                </div>
              </Panel>
              <Panel title="Honeytokens issued to this source" actions={<a className="ent-link small" href={hrefFor("canaries", null, { client: id })}>open in Canaries</a>}>
                <ul className="timeline">{d!.canaries.map((c) => <li key={c.id} className={c.used_at ? "crit" : ""}><span className="faint">{c.kind}</span><span><CanaryLink id={c.id}><span className="mono small">{c.value}</span></CanaryLink></span><span className="muted">{c.lure}{c.used_at ? ` - USED by ${c.used_by ?? "?"}` : ""}</span></li>)}
                  {!d!.canaries.length && <li><span /><span className="faint">none issued</span><span /></li>}</ul>
              </Panel>
              <Panel title="Response actions" actions={<a className="ent-link small" href={hrefFor("respond", null, { client: id })}>open in Respond</a>}>
                <ul className="timeline">{d!.responses.map((r) => <li key={r.id}><span className="faint">{r.status}</span><a className="ent-link mono" href={hrefFor("respond", null, { client: id, hook: r.hook })}>{r.hook}/{r.action}</a><span className="muted">{r.detail}</span></li>)}
                  {!d!.responses.length && <li><span /><span className="faint">no responses</span><span /></li>}</ul>
              </Panel>
            </div>
          </div>
        </>
      )}
      {!d && !error && <Empty>Loading client...</Empty>}
    </div>
  );
}
