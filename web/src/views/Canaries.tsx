import { useEffect, useMemo, useState } from "react";
import { KeyRound } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { axes, colorFor, tok } from "../charts";
import { ago, api, left, can, isMockMsg, usePoll, type Canary, type Me } from "../api";
import { patchQuery, useRoute } from "../route";
import { CanaryLink, Chip, ClientLink, Desc, Empty, ErrorNote, Panel } from "../ui";

// Issued (stacked by kind) vs used (line) over time.
function series(list: Canary[]) {
  const now = Date.now();
  const times = list.flatMap((c) => [Date.parse(c.created_at), ...(c.used_at ? [Date.parse(c.used_at)] : [])]);
  const start = Math.min(now - 15 * 60_000, ...times);
  const step = Math.max(60_000, Math.ceil((now - start) / 16 / 60_000) * 60_000);
  const t0 = Math.floor(start / step) * step;
  const n = Math.ceil((now - t0) / step) + 1;
  const xs = Array.from({ length: n }, (_, i) => new Date(t0 + i * step).toISOString());
  const kinds = [...new Set(list.map((c) => c.kind))].sort();
  const issued = Object.fromEntries(kinds.map((k) => [k, Array(n).fill(0) as number[]]));
  const used = Array(n).fill(0) as number[];
  const at = (ms: number) => Math.min(n - 1, Math.max(0, Math.floor((ms - t0) / step)));
  for (const c of list) { issued[c.kind][at(Date.parse(c.created_at))]++; if (c.used_at) used[at(Date.parse(c.used_at))]++; }
  return { xs, kinds, issued, used };
}

export function CanariesView({ me }: { me: Me }) {
  const route = useRoute();
  const kind = route.q.get("kind"), usedOnly = route.q.get("used") === "1", idq = route.q.get("id"), clientq = route.q.get("client");
  const { data, error, reload } = usePoll(api.canaries, 5000);
  const [f, setF] = useState({ kind: "aws_key", value: "", lure: "" });
  const [msg, setMsg] = useState<string | null>(null);
  const all = data ?? [];
  const rows = all.filter((c) => (!kind || c.kind === kind) && (!usedOnly || !!c.used_at) && (!idq || c.id === idq) && (!clientq || c.issued_to === clientq || c.used_by === clientq));
  const used = all.filter((c) => c.used_at).length;

  const chart = useMemo(() => {
    const s = series(all);
    const traces = [
      ...s.kinds.map((k) => ({ type: "bar", name: k, x: s.xs, y: s.issued[k], marker: { color: colorFor(k, s.kinds), opacity: !kind || kind === k ? 0.9 : 0.3, line: { width: 0 } }, hovertemplate: `${k}: %{y} issued<br>click to list ${k}<extra></extra>` })),
      { type: "scatter", mode: "lines+markers", name: "used", x: s.xs, y: s.used, line: { color: tok("--accent-red"), width: 2 }, marker: { color: tok("--accent-red"), size: 7 }, hovertemplate: "%{y} used<br>click to list used canaries<extra></extra>" },
    ];
    return { traces, layout: { barmode: "stack", showlegend: true, legend: { orientation: "h", y: 1.18, font: { color: tok("--text-secondary"), size: 11 } }, margin: { l: 34, r: 12, t: 28, b: 30 }, ...axes({ x: { type: "date" }, y: { rangemode: "tozero", tickformat: "d" } }) } };
  }, [data, kind]);

  useEffect(() => {
    if (!idq) return;
    document.getElementById(`cn-${idq}`)?.scrollIntoView({ block: "center" });
  }, [idq, data]);

  return (
    <div className="stack">
      <Desc title="Canary registry">Every honeytoken and flag ANTEX issues, keyed to the source it was issued to. First use anywhere confirms the user and links identities (D4). Values are masked here.</Desc>
      <ErrorNote error={error} />
      <Panel title="Issued vs used over time" actions={<span className="muted small">Click a bar to list that kind; click the line for used canaries.</span>}>
        {all.length === 0 ? <Empty>No canaries issued yet.</Empty> : <PlotlyChart data={chart.traces as never} layout={chart.layout as never} height={230} onClickPoint={(p) => { const name = String((p.data as { name?: string } | undefined)?.name ?? ""); if (name === "used") patchQuery(route, { used: "1", kind: undefined, id: undefined }); else if (name) patchQuery(route, { kind: name, used: undefined, id: undefined }); }} />}
      </Panel>
      <div className="grid-split">
        <Panel title={`Issued (${all.length}, ${used} used)`} icon={<KeyRound size={15} />}>
          {(kind || usedOnly || idq || clientq) && (
            <div className="chip-row" style={{ marginBottom: 8 }}>
              {kind && <Chip label={`kind: ${kind}`} onRemove={() => patchQuery(route, { kind: undefined })} />}
              {usedOnly && <Chip label="used only" onRemove={() => patchQuery(route, { used: undefined })} />}
              {idq && <Chip label={`id: ${idq}`} onRemove={() => patchQuery(route, { id: undefined })} />}
              {clientq && <Chip label={`client: ${clientq}`} onRemove={() => patchQuery(route, { client: undefined })} />}
            </div>
          )}
          <div className="table-wrap" style={{ maxHeight: 560 }}>
            <table className="data-table">
              <thead><tr><th>ID</th><th>Kind</th><th>Value</th><th>Issued to</th><th>Lure</th><th>Source</th><th>Issued</th><th title="Time left before the canary is dropped. Served or registered again extends it.">Expires in</th><th>Used</th></tr></thead>
              <tbody>
                {rows.map((c) => (
                  <tr key={c.id + c.value} id={`cn-${c.id}`} className={`${c.used_at ? "row-red" : ""} ${idq === c.id ? "row-flash" : ""}`}>
                    <td><CanaryLink id={c.id} /></td>
                    <td><a className="pill pill-slate" href={`#/canaries?kind=${encodeURIComponent(c.kind)}`}>{c.kind}</a></td><td className="mono small">{c.value}</td>
                    <td>{c.issued_to === "manual" ? <span className="faint">manual</span> : <ClientLink id={c.issued_to} />}</td>
                    <td className="ellipsis small">{c.lure}</td><td className="small faint">{c.source}</td><td className="faint">{ago(c.created_at)}</td>
                    <td className="faint" title={c.expires_at ?? "no expiry"}>{left(c.expires_at)}</td>
                    <td>{c.used_at ? <span className="pill pill-red">USED by {c.used_by ? <ClientLink id={c.used_by} /> : "?"}</span> : "-"}</td>
                  </tr>
                ))}
                {data && !rows.length && <tr><td colSpan={9} className="empty">{all.length ? "No canaries match this filter." : "No canaries issued yet."}</td></tr>}
              </tbody>
            </table>
          </div>
        </Panel>
        <Panel title="Register an external canary">
          <p className="small faint" style={{ marginTop: 0 }}>For credentials minted outside ANTEX, e.g. a zero-permission AWS canary user. The edges detect the value in any request. Beacon callbacks (DNS/HTTP) POST to /api/canary/hit with the machine token. Like issued honeytokens, a registered canary expires after 30 days (ANTEX_HONEYTOKEN_TTL_DAYS); register the same value again to extend it.</p>
          <div className="stack">
            <label className="field">Kind<select className="select" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>{["aws_key", "api_key", "db_url", "jwt_secret", "secret"].map((k) => <option key={k}>{k}</option>)}</select></label>
            <label className="field">Value (min 12 chars)<input className="input mono" value={f.value} onChange={(e) => setF({ ...f, value: e.target.value })} /></label>
            <label className="field">Where it is planted<input className="input" value={f.lure} onChange={(e) => setF({ ...f, lure: e.target.value })} placeholder="staging config, decoy secrets manager, ..." /></label>
            <button className="btn btn-primary" disabled={!can(me, "operator") || f.value.length < 12} onClick={() => api.addCanary(f.kind, f.value, f.lure).then(() => { setMsg("Registered."); setF({ ...f, value: "" }); void reload(); }, (e: Error) => setMsg(e.message))}>Register</button>
            {msg && <div className={`notice ${isMockMsg(msg) ? "notice-mock" : ""}`}>{msg}</div>}
          </div>
        </Panel>
      </div>
    </div>
  );
}
