import { useMemo, useState } from "react";
import { Download, ListTree } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { axes, colorFor, tok } from "../charts";
import { api, can, usePoll, type Me } from "../api";
import { patchQuery, useRoute } from "../route";
import { Chip, ClientLink, Desc, Empty, ErrorNote, EventLink, Panel } from "../ui";

const KINDS = ["", "state_change", "request", "honeytoken_issued", "honeytoken_used", "flag_submitted", "narrative_complete", "report_submitted", "model_declared", "tarpit_page", "drip_export", "shell", "decoy_command", "respond_previewed", "respond_verified"];
const WINDOWS: [string, number, number][] = [["1h", 1, 300], ["6h", 6, 1800], ["24h", 24, 3600]];
const hhmm = (ms: number) => new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

export function EventsView({ me }: { me: Me }) {
  const route = useRoute();
  const type = route.q.get("type") ?? "", client = route.q.get("client") ?? "";
  const from = Number(route.q.get("from")) || 0, to = Number(route.q.get("to")) || 0;
  const [win, setWin] = useState(0);
  const [, hours, bucketSec] = WINDOWS[win];
  const { data, error } = usePoll(() => api.events(`?limit=2000${type ? `&event=${encodeURIComponent(type)}` : ""}${client ? `&client=${encodeURIComponent(client)}` : ""}`), 3000, [type, client]);
  const { data: hist } = usePoll(() => api.eventHistogram(hours, bucketSec), 5000, [hours, bucketSec]);
  const rows = (data ?? []).filter((e) => (!from || Date.parse(e.ts) >= from) && (!to || Date.parse(e.ts) < to)).slice(0, 400);

  const chart = useMemo(() => {
    if (!hist) return null;
    const x = hist.buckets.map((b) => new Date(b.t).toISOString());
    const t = hist.buckets.map((b) => b.t);
    const top = hist.types.slice(0, 8);
    const other = hist.types.slice(8);
    const traces = [
      ...top.map((k) => ({ type: "bar", name: k, x, y: hist.buckets.map((b) => b.counts[k] ?? 0), customdata: t, marker: { color: colorFor(k, top), opacity: !type || type === k ? 0.9 : 0.3, line: { width: 0 } }, hovertemplate: `${k}: %{y}<br>%{x|%H:%M}<br>click to filter<extra></extra>` })),
      ...(other.length ? [{ type: "bar", name: "other", x, y: hist.buckets.map((b) => other.reduce((a, k) => a + (b.counts[k] ?? 0), 0)), customdata: t, marker: { color: tok("--text-muted"), line: { width: 0 } }, hovertemplate: "other: %{y}<extra></extra>" }] : []),
    ];
    return { traces, layout: { barmode: "stack", bargap: 0.08, showlegend: true, legend: { orientation: "h", y: 1.25, font: { color: tok("--text-secondary"), size: 11 } }, margin: { l: 36, r: 12, t: 30, b: 30 }, ...axes({ x: { type: "date" }, y: { rangemode: "tozero", tickformat: "d" } }) }, empty: hist.types.length === 0 };
  }, [hist, type]);

  return (
    <div className="stack">
      <Desc title="Telemetry">JSON events with MITRE ATLAS tags from edge, engine, decoys and respond. Export as ECS NDJSON for the SIEM.</Desc>
      <ErrorNote error={error} />
      <Panel title="Event volume by type" actions={
        <div className="mode-toggle" role="group" aria-label="Window">
          {WINDOWS.map(([label], i) => <button key={label} className={`mode-btn ${win === i ? "active-deceive" : ""}`} onClick={() => setWin(i)}>{label.toUpperCase()}</button>)}
        </div>
      }>
        {!chart || chart.empty ? <Empty>No events in this window yet.</Empty> : (
          <PlotlyChart data={chart.traces as never} layout={chart.layout as never} height={220} onClickPoint={(p) => {
            const name = String((p.data as { name?: string } | undefined)?.name ?? ""); const t0 = Number(p.customdata);
            if (!Number.isFinite(t0)) return;
            patchQuery(route, { type: name && name !== "other" ? name : undefined, from: t0, to: t0 + (hist?.bucket_ms ?? bucketSec * 1000) });
          }} />
        )}
        <div className="small faint" style={{ marginTop: 6 }}>Click a bar to filter the list below by type and time bucket.</div>
      </Panel>
      <Panel title="Event stream" icon={<ListTree size={15} />} actions={<>
        <select className="select" style={{ width: 200 }} value={type} onChange={(e) => patchQuery(route, { type: e.target.value || undefined })}>{KINDS.map((k) => <option key={k} value={k}>{k || "all events"}</option>)}</select>
        {can(me, "operator") && <a className="btn" href="/api/export/ecs" download><Download size={13} /> ECS export</a>}
      </>}>
        {(type || client || from || to) && (
          <div className="chip-row" style={{ marginBottom: 8 }}>
            {type && <Chip label={`type: ${type}`} onRemove={() => patchQuery(route, { type: undefined })} />}
            {client && <Chip label={`client: ${client}`} onRemove={() => patchQuery(route, { client: undefined })} />}
            {(from || to) && <Chip label={`time: ${from ? hhmm(from) : "..."} - ${to ? hhmm(to) : "now"}`} onRemove={() => patchQuery(route, { from: undefined, to: undefined })} />}
          </div>
        )}
        <div className="table-wrap" style={{ maxHeight: 640 }}><table className="data-table"><thead><tr><th>When</th><th>Component</th><th>Event</th><th>Client</th><th>State</th><th>Path</th><th>ATLAS</th></tr></thead><tbody>
          {rows.map((e, i) => <tr key={i}><td className="faint nowrap">{new Date(e.ts).toLocaleTimeString()}</td><td className="small">{e.component}</td><td className="small"><EventLink type={e.event} client={client || undefined} />{e.route ? <span className="mono">:{String(e.route)}</span> : null}</td><td className="small">{e.client && e.client !== "control" && e.client !== "unknown" ? <ClientLink id={e.client} /> : <span className="mono">{e.client}</span>}</td><td className="small">{e.state ?? ""}</td><td className="mono small ellipsis">{e.path ?? String(e.command ?? e.signal ?? "")}</td><td className="small">{e.atlas?.map((a) => <span key={a} className="pill pill-primary" style={{ marginRight: 3 }}>{a}</span>)}</td></tr>)}
          {data && !rows.length && <tr><td colSpan={7} className="empty">{type || client || from ? "No events match this filter." : "No events yet."}</td></tr>}
        </tbody></table></div>
      </Panel>
    </div>
  );
}
