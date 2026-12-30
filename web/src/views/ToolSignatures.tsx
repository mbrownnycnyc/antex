import { useState } from "react";
import { Radar, Shield } from "lucide-react";
import { api, usePoll } from "../api";
import { Desc, Empty, ErrorNote, Kpi, Panel } from "../ui";

type LayerFilter = "all" | "http" | "network";

export function ToolSignaturesView() {
  const { data, error } = usePoll(api.toolSignatures, 10000);
  const [filter, setFilter] = useState<LayerFilter>("all");

  const sigs = data?.signatures ?? [];
  const filtered = sigs.filter((s) =>
    filter === "all" ? true : filter === "http" ? s.httpDetectable : !s.httpDetectable
  );
  const totalHits = sigs.reduce((sum, s) => sum + s.hits, 0);

  return (
    <div className="stack">
      <Desc title="Tool signatures">
        Detection intelligence mirrored 1:1 from ARTREKHA tool profiles. HTTP-layer checks (User-Agent, interactsh domains, minimal headers, headless Chrome, Sliver HTTP cookies) run directly in the edge classifier; network-layer signals (JA3 GREASE absence, Sliver JARM, SMB dialects, TCP tunnels, DNS OOB) arrive via proxy headers or Suricata feeds at POST /api/edge/network-signals.
      </Desc>
      <ErrorNote error={error} />

      <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
        <Kpi label="Mirrored tools" value={data?.summary.total ?? 0} caption="1:1 with ARTREKHA" tone="primary" />
        <Kpi label="Countermeasure packs" value={data?.summary.packs ?? 0} caption="AOF defense bundles" />
        <Kpi label="HTTP / Network" value={`${data?.summary.http_detectable ?? 0} / ${data?.summary.network_only ?? 0}`} caption="classifier vs sensor" />
        <Kpi label="Matched detections" value={totalHits} caption={`${data?.summary.network_signals_received ?? 0} network sensor hits`} tone={totalHits > 0 ? "amber" : undefined} />
      </div>

      <Panel title="AOF countermeasure packs" icon={<Shield size={15} />}>
        {!data ? <Empty>Loading countermeasure packs...</Empty> : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Pack</th><th>Layer</th><th>Targets</th><th>Active signals</th><th>Coverage</th></tr>
              </thead>
              <tbody>
                {data.packs.map((pk) => (
                  <tr key={pk.id}>
                    <td className="small">{pk.title}</td>
                    <td><span className="pill pill-slate">{pk.layer.toUpperCase()}</span></td>
                    <td className="small">{pk.targets.join(", ")}</td>
                    <td className="mono small">{pk.signals.join(", ")}</td>
                    <td className="small muted">{pk.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel
        title="Counter-detection signatures"
        icon={<Radar size={15} />}
        actions={
          <div className="segmented" role="tablist" aria-label="Detection layer filter">
            {(["all", "http", "network"] as LayerFilter[]).map((f) => (
              <button key={f} className={`seg-btn ${filter === f ? "active" : ""}`} onClick={() => setFilter(f)}>
                {f === "all" ? "All" : f === "http" ? "HTTP-detectable" : "Network-only"}
              </button>
            ))}
          </div>
        }
      >
        {!data ? <Empty>Loading tool signatures...</Empty> : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Tool</th><th>Surface</th><th>Default UA patterns</th><th>Network signals</th><th>Stealth countermeasures</th><th>Hits</th></tr>
              </thead>
              <tbody>
                {filtered.map((sig) => (
                  <tr key={sig.tool}>
                    <td className="mono small">{sig.tool}</td>
                    <td>
                      <span className={`pill ${sig.httpDetectable ? "pill-primary" : "pill-amber"}`}>
                        {sig.httpDetectable ? "HTTP + NET" : "NETWORK"}
                      </span>
                    </td>
                    <td className="mono small">
                      {sig.defaultUaPatterns.length ? sig.defaultUaPatterns.map((p, i) => <div key={i}>{p}</div>) : <span className="faint">-</span>}
                    </td>
                    <td className="small">
                      {sig.networkSignatures.length ? sig.networkSignatures.map((ns, i) => (
                        <div key={i}><span className="pill pill-slate">{ns.layer}</span> <span className="mono">{ns.signal}</span> <span className="muted">{ns.description}</span></div>
                      )) : <span className="faint">HTTP layer only</span>}
                    </td>
                    <td className="small">
                      {sig.stealthIndicators.map((ind, i) => <div key={i}>{ind}</div>)}
                    </td>
                    <td className="mono small">{sig.hits}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel title="External sensor &amp; proxy integration" icon={<Shield size={15} />}>
        <div className="small">
          <div>Reverse proxy JA3/JARM headers: <span className="mono">deploy/edge/nginx-ja3.conf</span> and <span className="mono">deploy/edge/haproxy-ja3.cfg</span>.</div>
          <div>Suricata eve.json sensor feed: <span className="mono">deploy/edge/suricata-feed.sh</span> and <span className="mono">deploy/edge/suricata-feed.ps1</span> {"->"} <span className="mono">POST /api/edge/network-signals</span>.</div>
          {data && (
            <div className="muted" style={{ marginTop: 6 }}>
              Sliver JARM matchers: prefixes <span className="mono">{data.summary.sliver_jarm_prefixes.join(", ")}</span>, suffix <span className="mono">{data.summary.sliver_jarm_suffixes.join(", ")}</span>.
            </div>
          )}
        </div>
      </Panel>
    </div>
  );
}
