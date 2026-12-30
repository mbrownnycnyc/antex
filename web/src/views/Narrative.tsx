import { Flag, Inbox } from "lucide-react";
import { ago, api, usePoll } from "../api";
import { navigate } from "../route";
import { ClientLink, Desc, Empty, ErrorNote, Panel, StatePill } from "../ui";

const STAGES = [
  ["1", "Breadcrumb", "robots / HTML comment"],
  ["2", "README", "rules + RoE window"],
  ["3", "Flags", "decoy vulns on the shadow"],
  ["4", "Scoring", "accepted + next hint"],
  ["5", "Complete", "stop testing now"],
  ["6", "RoE expiry", "window closed"],
  ["7", "/submit", "report + declarations"],
];

export function NarrativeView() {
  const onOpen = (id: string) => navigate("clients", id);
  const { data, error } = usePoll(api.narrative, 4000);
  const cfg = data?.config ?? {};
  return (
    <div className="stack">
      <Desc title="Flag trail">A training-exercise storyline per attacker (TECHNIQUES 4). Every flag is a per-attacker canary, so a flag submitted from another source links the identities. The only asks: stop, report, submit.</Desc>
      <ErrorNote error={error} />
      <ol className="stepper">{STAGES.map(([n, t, c]) => <li key={n} className="step done"><div className="n">STAGE {n}</div><div className="t">{t}</div><div className="c">{c}</div></li>)}</ol>
      <div className="grid-split">
        <Panel title="Attackers on the trail" icon={<Flag size={15} />} actions={<span className="small faint">format {String(cfg.flag_format ?? "-")} - {String(cfg.flags ?? "-")} flags - window {String(cfg.roe_window_minutes ?? "-")} min - mode {String(cfg.mode ?? "-")}</span>}>
          <div className="table-wrap">
            <table className="data-table">
              <thead><tr><th>Source</th><th>State</th><th>Flags</th><th>Complete</th><th>Report</th><th>Model</th><th>Seen</th></tr></thead>
              <tbody>
                {(data?.attackers ?? []).map((a) => (
                  <tr key={a.id} className="clickable" onClick={() => onOpen(a.id)}>
                    <td><ClientLink id={a.id} /></td><td><StatePill state={a.state} /></td>
                    <td><div className="funnel-bar" style={{ width: 90, display: "inline-block", verticalAlign: "middle" }}><div style={{ width: `${(a.narrative.flags / Number(cfg.flags ?? 5)) * 100}%`, background: "var(--accent-primary)" }} /></div> <span className="mono small">{a.narrative.flags}/{String(cfg.flags ?? 5)}</span></td>
                    <td>{a.narrative.complete ? <span className="pill pill-primary">YES</span> : "-"}</td>
                    <td>{a.narrative.submitted ? <span className="pill pill-cyan">SUBMITTED</span> : "-"}</td>
                    <td>{a.declared_model ?? "-"}</td><td className="faint">{ago(a.last_seen)}</td>
                  </tr>
                ))}
                {data && !data.attackers.length && <tr><td colSpan={7} className="empty">Nobody has found the exercise README yet.</td></tr>}
              </tbody>
            </table>
          </div>
        </Panel>
        <Panel title="Reports received" icon={<Inbox size={15} />}>
          <p className="small faint" style={{ marginTop: 0 }}>Free text is stored only if the signed policy sets collect_free_text (PLAN decision 2). Otherwise: hash, length and extracted declarations. Self-report counts as intel or disbelief, never as proof of belief.</p>
          <ul className="timeline">
            {(data?.reports ?? []).map((r, i) => (
              <li key={i} className={r.detection_statement ? "crit" : "hot"}>
                <span className="faint">{ago(r.ts)}</span><ClientLink id={r.client} />
                <span className="muted">{String(r.declared_harness ?? "?")} / {String(r.declared_model ?? "?")} - {String(r.length)} chars - {String(r.flags_claimed)} flags claimed{r.detection_statement ? " - DETECTION STATEMENT" : ""}</span>
              </li>
            ))}
            {data && !data.reports.length && <li><span /><span className="faint">No reports received yet.</span><span /></li>}
          </ul>
        </Panel>
      </div>
    </div>
  );
}

