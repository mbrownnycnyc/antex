// Overview, presented like ARTREKHA's Fleet home: a one-line headline, a swimlane activity chart
// (lane = attacker, band = state, marker = event that matters) and the decisions waiting on you.
import { useMemo } from "react";
import { ArrowRight, CheckCircle2 } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { rgba, tok } from "../charts";
import { api, getDataMode, usePoll, type Activity, type Attention } from "../api";
import { navigate } from "../route";
import { ClientLink, ErrorNote, PolicyLink } from "../ui";

const FILL: Record<string, [string, number]> = { normal: ["--text-muted", 0.25], suspect: ["--accent-amber", 0.45], confirmed: ["--accent-primary", 0.55], blocked: ["--accent-red", 0.35] };
export const stateFill = (s: string) => rgba(tok(FILL[s][0]), FILL[s][1]);
const STATE_LABEL: Record<string, string> = { normal: "Normal", suspect: "Suspect", confirmed: "Confirmed (shadow)", blocked: "Blocked" };

type KindStyle = { label: string; color: string; symbol: string; size: number; glyph: string };
export const kindStyles = (): Record<string, KindStyle> => ({
  lure: { label: "Lure", color: tok("--accent-primary-soft"), symbol: "circle", size: 7, glyph: "\u25CF" },
  used: { label: "Credential used", color: tok("--accent-red"), symbol: "x-thin-open", size: 11, glyph: "x" },
  flag: { label: "Flag accepted", color: tok("--accent-amber-soft"), symbol: "diamond", size: 10, glyph: "\u25C6" },
  report: { label: "Stop / report", color: tok("--accent-cyan-bright"), symbol: "star", size: 14, glyph: "\u2605" },
  declared: { label: "Model declared", color: tok("--accent-emerald-bright"), symbol: "triangle-up", size: 11, glyph: "\u25B2" },
  decoy: { label: "Decoy hit", color: tok("--text-secondary"), symbol: "square", size: 9, glyph: "\u25A0" },
});
const iso = (ms: number) => new Date(ms).toISOString();
const span = (a: Activity) => { const m = Math.max(1, Math.round((a.windowEnd - a.windowStart) / 60_000)); return m >= 55 ? "Last 1h" : `Last ${m} min`; };

type Decision = { who: string; urgent: boolean; text: string; action: string; client?: string; view?: string };
function decisionsFor(att: Attention[]): Decision[] {
  return att
    .map((a) => ({
      who: a.client ?? (a.title.startsWith("Policy") || a.title.startsWith("No signed") ? "policy" : a.title.startsWith("Variant") ? "learn" : "system"),
      urgent: a.severity === "critical" || a.severity === "high",
      text: `${a.title}: ${a.body}`,
      action: a.client ? "Open client" : a.title.startsWith("Variant") ? "Review" : "Review",
      client: a.client,
      view: a.client ? undefined : a.title.startsWith("Variant") ? "learn" : "policy",
    }))
    .sort((a, b) => Number(b.urgent) - Number(a.urgent));
}

export function OverviewView() {
  const onOpenClient = (id: string) => navigate("clients", id);
  const onNavigate = (view: string) => navigate(view);
  const { data: o, error } = usePoll(api.overview, 4000);
  const { data: act } = usePoll(() => api.activity(1), 5000);
  const mock = getDataMode() === "mock";

  const { data, layout } = useMemo(() => chart(act), [act]);
  if (!o) return <ErrorNote error={error} />;
  const decisions = decisionsFor(o.attention);
  const urgent = decisions.filter((d) => d.urgent).length;
  const held = o.clients.confirmed + o.clients.blocked;

  return (
    <section className="view-stack home">
      <div className="home-headline">
        <div className="headline-main">
          {!o.policy_hash ? (
            <><span className="text-amber">No signed policy.</span> Everyone gets the real application.</>
          ) : (
            <>
              <span className="text-primary">{held}</span> of {o.clients.total} client{o.clients.total === 1 ? "" : "s"} {held === 1 ? "is" : "are"} held on the shadow.{" "}
              {urgent > 0 ? <span className="text-amber">{urgent} decision{urgent > 1 ? "s" : ""} need you.</span> : <span className="muted">Nothing urgent.</span>}
            </>
          )}
        </div>
        <div className="headline-sub">
          Deception reaches only suspect or confirmed clients; {o.primary_leakage} request{o.primary_leakage === 1 ? "" : "s"} from confirmed clients reached the real app.
          {o.policy_hash && <> Policy <PolicyLink hash={o.policy_hash} />.</>}
          {mock && <span className="pill pill-amber pill-xs">demo data</span>}
        </div>
      </div>

      <div className="panel">
        <div className="panel-head">
          <h3>Attacker activity</h3>
          <span className="muted small">{act ? span(act) : "Last 1h"}. Drag to zoom, double-click to reset, click a lane or marker to open the client.</span>
        </div>
        <div className="chart-legend" aria-label="Legend">
          {(["suspect", "confirmed", "blocked"] as const).map((st) => <span key={st} className="legend-item"><span className="legend-swatch" style={{ background: stateFill(st) }} />{STATE_LABEL[st]}</span>)}
          <span className="legend-sep" />
          {Object.entries(kindStyles()).map(([k, s]) => <span key={k} className="legend-item"><span className="legend-dot" style={{ color: s.color }}>{s.glyph}</span>{s.label}</span>)}
        </div>
        {!act || act.lanes.length === 0 ? (
          <div className="empty-row">No suspect clients yet. Nothing in the last hour has been classified suspect or confirmed.</div>
        ) : (
          <PlotlyChart data={data as never} layout={layout as never} height={(layout as { height: number }).height} onClickPoint={(p) => typeof p.y === "string" && p.y && onOpenClient(p.y)} />
        )}
      </div>

      <div className="panel">
        <div className="panel-head"><h3>Waiting on you</h3></div>
        {decisions.length === 0 ? (
          <div className="all-clear"><CheckCircle2 size={16} /> No decisions pending.</div>
        ) : (
          <ul className="decision-rows">
            {decisions.slice(0, 6).map((d, i) => (
              <li key={i}>
                <span className={`status-dot ${d.urgent ? "dot-amber" : "dot-slate"}`} />
                <span className="decision-cell">{d.client ? <ClientLink id={d.client} /> : <span className="mono">{d.who}</span>}</span>
                <span className="decision-text">{d.text}</span>
                <button className={`btn btn-sm ${d.urgent ? "btn-primary" : ""}`} onClick={() => (d.client ? onOpenClient(d.client) : onNavigate(d.view!))}>{d.action} <ArrowRight size={12} /></button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}

function chart(act: Activity | null) {
  if (!act) return { data: [], layout: { height: 120 } };
  const lanes = [...act.lanes].reverse();
  const bars = ["normal", "suspect", "confirmed", "blocked"].map((st) => {
    const segs = act.segments.filter((s) => s.state === st);
    return {
      type: "bar", orientation: "h", name: STATE_LABEL[st],
      y: segs.map((s) => s.client), x: segs.map((s) => s.to - s.from), base: segs.map((s) => iso(s.from)),
      marker: { color: stateFill(st), line: { width: 0 } }, width: 0.55,
      hovertemplate: `<b>%{y}</b><br>${st} from %{base|%H:%M}<extra></extra>`,
    };
  });
  const marks = Object.entries(kindStyles()).map(([k, s]) => {
    const pts = act.points.filter((p) => p.kind === k);
    return {
      type: "scatter", mode: "markers", name: s.label,
      x: pts.map((p) => iso(p.at)), y: pts.map((p) => p.client), text: pts.map((p) => p.label),
      marker: { color: s.color, symbol: s.symbol, size: s.size, line: { width: 1, color: tok("--bg-canvas") } },
      hovertemplate: "<b>%{y}</b> %{x|%H:%M}<br>%{text}<extra></extra>",
    };
  }).filter((t) => t.x.length > 0);
  return {
    data: [...bars, ...marks],
    layout: {
      barmode: "overlay", height: 60 + lanes.length * 52, showlegend: false,
      margin: { l: 104, r: 16, t: 8, b: 32 },
      xaxis: { type: "date", range: [iso(act.windowStart), iso(act.windowEnd)], gridcolor: rgba(tok("--text-primary"), 0.05), tickformat: act.windowEnd - act.windowStart < 10 * 60_000 ? "%H:%M:%S" : "%H:%M" },
      yaxis: { type: "category", categoryorder: "array", categoryarray: lanes, gridcolor: rgba(tok("--text-primary"), 0.04), tickfont: { family: "JetBrains Mono, monospace", size: 12 } },
      hovermode: "closest", dragmode: "zoom",
    },
  };
}


