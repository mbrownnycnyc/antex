import { useMemo, useState } from "react";
import { Grid3x3, ListOrdered } from "lucide-react";
import { tok } from "../charts";
import { api, usePoll, type EngageActivity, type EngageCount, type EngageWindow } from "../api";
const fmtLocal = (iso: string) => new Date(iso).toLocaleString();
import { Bar, Desc, Empty, ErrorNote, Kpi, Panel } from "../ui";

// MITRE Engage heatmap. Coverage = what ANTEX implements and how deeply (docs/engage-coverage.csv).
// Seen = which activities this instance actually exercised against suspect/confirmed clients.
const GOAL_ORDER = ["Prepare", "Expose", "Affect", "Elicit", "Understand"];
const WINDOWS: { id: EngageWindow; label: string }[] = [{ id: "7d", label: "7 days" }, { id: "30d", label: "30 days" }, { id: "90d", label: "90 days" }, { id: "lifetime", label: "Lifetime" }];
type Layer = "coverage" | "seen";
type Who = "all" | "suspect" | "confirmed";
const COVERAGE_RANK = { full: 3, partial: 2, none: 1, "n/a": 0 } as const;

const countOf = (c: EngageCount | undefined, who: Who) => (!c ? 0 : who === "all" ? c.total : c[who]);

export function EngageView() {
  const { data, error } = usePoll(() => api.engage(), 15000);
  const [layer, setLayer] = useState<Layer>("coverage");
  const [win, setWin] = useState<EngageWindow>("lifetime");
  const [who, setWho] = useState<Who>("all");

  const model = useMemo(() => {
    if (!data) return null;
    const columns: { goal: string; approach: string; rows: EngageActivity[] }[] = [];
    for (const goal of GOAL_ORDER) for (const a of data.activities.filter((x) => x.goal === goal)) {
      let col = columns.find((c) => c.approach === a.approach && c.goal === goal);
      if (!col) columns.push((col = { goal, approach: a.approach, rows: [] }));
      col.rows.push(a);
    }
    const goals = GOAL_ORDER.map((g) => ({ goal: g, span: columns.filter((c) => c.goal === g).length })).filter((g) => g.span > 0);
    // Unique activities with their best coverage (an activity can sit under several approaches).
    const unique = new Map<string, EngageActivity>();
    for (const a of data.activities) { const u = unique.get(a.id); if (!u || COVERAGE_RANK[a.coverage] > COVERAGE_RANK[u.coverage]) unique.set(a.id, a); }
    const feeds: Record<string, string[]> = {};
    for (const [ev, ids] of Object.entries(data.events)) for (const id of ids) (feeds[id] ??= []).push(ev);
    (feeds.EAC0018 ??= []).push("respond_sent", "respond_verified");
    return { columns, goals, unique: [...unique.values()], feeds };
  }, [data]);

  const counts = data?.windows[win] ?? {};
  const max = Math.max(1, ...Object.values(counts).map((c) => countOf(c, who)));
  const byCoverage = (cov: EngageActivity["coverage"]) => model?.unique.filter((a) => a.coverage === cov).length ?? 0;
  const seenIds = model?.unique.filter((a) => countOf(counts[a.id], who) > 0) ?? [];
  const top = [...seenIds].sort((a, b) => countOf(counts[b.id], who) - countOf(counts[a.id], who)).slice(0, 8);
  const accent = tok("--accent-primary-rgb") || "59, 130, 246";

  const tileStyle = (a: EngageActivity) => {
    if (layer === "coverage") {
      if (a.coverage === "full") return { background: `rgba(${accent}, 0.55)` };
      if (a.coverage === "partial") return { background: `rgba(${accent}, 0.22)` };
      return {};
    }
    const n = countOf(counts[a.id], who);
    if (!n) return {};
    const k = Math.log1p(n) / Math.log1p(max);
    return { background: `rgba(${accent}, ${(0.12 + 0.7 * k).toFixed(3)})` };
  };
  const tip = (a: EngageActivity) => {
    const c = counts[a.id];
    return [
      `${a.id} ${a.name} (${a.goal} / ${a.approach})`,
      `Coverage: ${a.coverage} - ${a.mechanism}`,
      `Seen (${WINDOWS.find((w) => w.id === win)?.label}): ${c?.total ?? 0} (suspect ${c?.suspect ?? 0}, confirmed ${c?.confirmed ?? 0})`,
      c?.last ? `Last: ${fmtLocal(c.last)}` : "",
      `Counted from: ${(model?.feeds[a.id] ?? ["(no runtime signal)"]).join(", ")}`,
    ].filter(Boolean).join("\n");
  };

  return (
    <div className="stack">
      <Desc title="MITRE Engage">
        Coverage shows which Engage activities ANTEX implements and how deeply. Seen shows which activities this instance actually exercised against suspect and confirmed clients, from its telemetry; operator (allowlisted) and normal traffic never count. Hover a tile for the mechanism and the events it is counted from.
      </Desc>
      <ErrorNote error={error} />
      <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
        <Kpi label="Full" value={byCoverage("full")} caption="activities implemented" tone="primary" />
        <Kpi label="Partial" value={byCoverage("partial")} caption="partly implemented" />
        <Kpi label="Gaps" value={byCoverage("none")} caption={`plus ${byCoverage("n/a")} not applicable`} />
        <Kpi label="Seen" value={`${seenIds.length} / ${model?.unique.length ?? 0}`} caption={`activities exercised (${WINDOWS.find((w) => w.id === win)?.label.toLowerCase()})`} />
      </div>
      <Panel
        title="Engage matrix"
        icon={<Grid3x3 size={15} />}
        actions={
          <div className="engage-controls">
            <div className="segmented">{(["coverage", "seen"] as Layer[]).map((l) => <button key={l} className={`seg-btn ${layer === l ? "active" : ""}`} onClick={() => setLayer(l)}>{l === "coverage" ? "Coverage" : "Seen"}</button>)}</div>
            {layer === "seen" && <div className="segmented">{WINDOWS.map((w) => <button key={w.id} className={`seg-btn ${win === w.id ? "active" : ""}`} onClick={() => setWin(w.id)}>{w.label}</button>)}</div>}
            {layer === "seen" && <div className="segmented">{(["all", "suspect", "confirmed"] as Who[]).map((x) => <button key={x} className={`seg-btn ${who === x ? "active" : ""}`} onClick={() => setWho(x)}>{x}</button>)}</div>}
          </div>
        }
      >
        {!model ? <Empty>Loading...</Empty> : (
          <div className="engage-wrap">
            <div className="engage-grid" style={{ gridTemplateColumns: `repeat(${model.columns.length}, minmax(118px, 1fr))` }}>
              {model.goals.map((g) => <div key={g.goal} className="engage-goal" style={{ gridColumn: `span ${g.span}` }}>{g.goal}</div>)}
              {model.columns.map((c) => <div key={`${c.goal}-${c.approach}`} className="engage-approach">{c.approach}</div>)}
              {model.columns.map((c) => (
                <div key={`col-${c.goal}-${c.approach}`} className="engage-col">
                  {c.rows.map((a) => {
                    const n = countOf(counts[a.id], who);
                    return (
                      <div key={a.id} className={`engage-tile cov-${a.coverage.replace("/", "")}`} style={tileStyle(a)} title={tip(a)}>
                        <span className="engage-name">{a.name}</span>
                        <span className="engage-meta"><span className="mono">{a.id}</span>{layer === "seen" ? <b className="mono">{n}</b> : <span className="mono">{a.coverage}</span>}</span>
                      </div>
                    );
                  })}
                </div>
              ))}
            </div>
            <div className="engage-legend small muted">
              {layer === "coverage"
                ? <>Solid: full. Light: partial. Dashed: not implemented. Hatched: not applicable to web/API attack surfaces.</>
                : <>Shade is log-scaled to the busiest activity ({max}). Dashed and hatched tiles have no implementation, so they stay at 0.{data?.since && <> Counting since {fmtLocal(data.since)}{data.seeded_from_log ? " (seeded from the retained event log at first start: older history is not included)" : ""}.</>}</>}
            </div>
          </div>
        )}
      </Panel>
      <Panel title={`Most exercised (${WINDOWS.find((w) => w.id === win)?.label.toLowerCase()}, ${who})`} icon={<ListOrdered size={15} />}>
        {!top.length ? <Empty>No Engage activity seen in this window yet.</Empty> : (
          <div className="funnel">{top.map((a) => <Bar key={a.id} label={<span title={tip(a)}>{a.name} <span className="muted mono">{a.id}</span></span>} value={countOf(counts[a.id], who)} max={max} color={tok("--accent-primary")} />)}</div>
        )}
      </Panel>
    </div>
  );
}
