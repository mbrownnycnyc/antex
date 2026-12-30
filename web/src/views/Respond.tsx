import { useMemo } from "react";
import { ShieldAlert } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { axes, colorFor, tok } from "../charts";
import { ago, api, usePoll } from "../api";
import { patchQuery, useRoute } from "../route";
import { Chip, ClientLink, Desc, Empty, ErrorNote, ModePill, Panel } from "../ui";

export function RespondView() {
  const route = useRoute();
  const hookq = route.q.get("hook"), clientq = route.q.get("client");
  const { data, error } = usePoll(api.respond, 4000);
  const log = (data?.log ?? []).filter((r) => (!hookq || r.hook === hookq) && (!clientq || r.client === clientq));

  const chart = useMemo(() => {
    const all = data?.log ?? [];
    if (!all.length) return null;
    const now = Date.now();
    const times = all.map((r) => Date.parse(r.at));
    const start = Math.min(now - 15 * 60_000, ...times);
    const step = Math.max(60_000, Math.ceil((now - start) / 14 / 60_000) * 60_000);
    const t0 = Math.floor(start / step) * step;
    const n = Math.ceil((now - t0) / step) + 1;
    const xs = Array.from({ length: n }, (_, i) => new Date(t0 + i * step).toISOString());
    const hooks = [...new Set(all.map((r) => r.hook))].sort();
    const ys = Object.fromEntries(hooks.map((h) => [h, Array(n).fill(0) as number[]]));
    for (const r of all) ys[r.hook][Math.min(n - 1, Math.max(0, Math.floor((Date.parse(r.at) - t0) / step)))]++;
    return {
      traces: hooks.map((h) => ({ type: "bar", name: h, x: xs, y: ys[h], marker: { color: colorFor(h, hooks), opacity: !hookq || hookq === h ? 0.9 : 0.3, line: { width: 0 } }, hovertemplate: `${h}: %{y} action(s)<br>%{x|%H:%M}<br>click to filter the log<extra></extra>` })),
      layout: { barmode: "stack", bargap: 0.1, showlegend: true, legend: { orientation: "h", y: 1.2, font: { color: tok("--text-secondary"), size: 11 } }, margin: { l: 34, r: 12, t: 26, b: 30 }, ...axes({ x: { type: "date" }, y: { rangemode: "tozero", tickformat: "d" } }) },
    };
  }, [data, hookq]);

  return (
    <div className="stack">
      <Desc title="Response coupling">Deception buys time; response ends it. On confirmation ANTEX calls the operator's own hooks (revoke, rotate, block) and verifies the next request fails. It never contacts attacker infrastructure.</Desc>
      <ErrorNote error={error} />
      <Panel title="Actions over time, by hook" actions={<span className="muted small">Click a bar to filter the log by hook.</span>}>
        {!chart ? <Empty>No responses yet.</Empty> : <PlotlyChart data={chart.traces as never} layout={chart.layout as never} height={210} onClickPoint={(p) => { const h = String((p.data as { name?: string } | undefined)?.name ?? ""); if (h) patchQuery(route, { hook: h === hookq ? undefined : h }); }} />}
      </Panel>
      <Panel title="Hooks (from the signed policy)" icon={<ShieldAlert size={15} />}>
        <div className="table-wrap"><table className="data-table"><thead><tr><th>Hook</th><th>Mode</th><th>Actions</th><th>Endpoint</th><th>Verify</th></tr></thead><tbody>
          {(data?.hooks ?? []).map((h) => <tr key={h.name}><td><a className="ent-link mono" href={`#/respond?hook=${encodeURIComponent(h.name)}`}>{h.name}</a></td><td><ModePill mode={h.mode === "act" ? "deceive" : h.mode} /> <span className="small faint">{h.mode}</span></td><td>{h.actions.map((a) => <span key={a} className="pill pill-slate" style={{ marginRight: 4 }}>{a}</span>)}</td><td className="mono small ellipsis">{h.url ?? "(edge)"}</td><td className="mono small ellipsis">{h.verify_url ?? "-"}</td></tr>)}
          {data && !data.hooks.length && <tr><td colSpan={5} className="empty">No hooks configured: confirmed attackers are deceived but never revoked.</td></tr>}
        </tbody></table></div>
      </Panel>
      <Panel title="Action log">
        {(hookq || clientq) && (
          <div className="chip-row" style={{ marginBottom: 8 }}>
            {hookq && <Chip label={`hook: ${hookq}`} onRemove={() => patchQuery(route, { hook: undefined })} />}
            {clientq && <Chip label={`client: ${clientq}`} onRemove={() => patchQuery(route, { client: undefined })} />}
          </div>
        )}
        <div className="table-wrap"><table className="data-table"><thead><tr><th>When</th><th>Client</th><th>Hook / action</th><th>Mode</th><th>Status</th><th>Detail</th></tr></thead><tbody>
          {log.map((r) => <tr key={r.id} className={r.status.includes("fail") ? "row-red" : r.status === "verified" ? "row-primary" : ""}><td className="faint">{ago(r.at)}</td><td><ClientLink id={r.client} /></td><td className="mono">{r.hook}/{r.action}</td><td>{r.mode}</td><td><span className={`pill ${r.status === "verified" ? "pill-emerald" : r.status.includes("fail") ? "pill-red" : r.status === "previewed" ? "pill-amber" : "pill-primary"}`}>{r.status.toUpperCase()}</span></td><td className="small muted">{r.detail}</td></tr>)}
          {data && !log.length && <tr><td colSpan={6} className="empty">{hookq || clientq ? "No actions match this filter." : "No responses yet."}</td></tr>}
        </tbody></table></div>
      </Panel>
    </div>
  );
}
