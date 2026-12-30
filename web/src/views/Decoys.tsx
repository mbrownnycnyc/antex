import { useMemo, useState } from "react";
import { Copy, Cpu, Globe, Network, Pause, Pencil, Play, Plus, Radio, Trash2 } from "lucide-react";
import { PlotlyChart } from "../PlotlyChart";
import { axes, tok } from "../charts";
import { ago, api, can, isMockMsg, usePoll, type DecoyNetwork, type DecoyNode, type DecoyNodeView, type DecoyServiceKind, type Me, type Reach, type SurfaceEndpoint, type SurfaceView, DECOY_KINDS, DECOY_KIND_INFO } from "../api";
import { navigate } from "../route";
import { browserTimeZone } from "../shared/localTime";
import { ClientLink, Desc, Empty, ErrorNote, Kpi, Panel, PolicyLink } from "../ui";

const KINDS: readonly DecoyServiceKind[] = DECOY_KINDS;
const DEFAULT_PORT = Object.fromEntries(DECOY_KINDS.map((k) => [k, DECOY_KIND_INFO[k].port])) as Record<DecoyServiceKind, number>;
const PERSONAS = ["nginx-api", "apache-ubuntu-erp", "tomcat-legacy"];
const blankNode = (): DecoyNode => ({ id: "", enabled: true, placement: "adjacent", ip: "", services: [{ kind: "ssh", port: 22 }, { kind: "redis", port: 6379 }], mutation: "dynamic", llm: { enabled: true, max_calls_per_attacker_hour: 20, tokens_per_hour: 50_000, usd_per_day: 1, usd_per_1k_tokens: 0.002 } });
const strip = ({ paused: _p, legacy: _l, status: _s, ...n }: DecoyNodeView): DecoyNode => n;
const usd = (n: number) => `$${n.toFixed(n < 1 ? 2 : 0)}`;

function nodeState(n: DecoyNodeView): { label: string; tone: string } {
  if (n.paused) return { label: "PAUSED", tone: "pill-amber" };
  if (!n.enabled) return { label: "DISABLED", tone: "pill-slate" };
  const ls = n.status.listeners;
  if (ls.some((l) => l.state === "error")) return { label: "ERROR", tone: "pill-red" };
  if (ls.length && ls.every((l) => l.state === "up")) return { label: ls.some((l) => l.deep) ? "DEEP" : "OBSERVE", tone: ls.some((l) => l.deep) ? "pill-emerald" : "pill-slate" };
  return { label: "NOT REPORTED", tone: "pill-amber" };
}

function SpendBar({ n }: { n: DecoyNodeView }) {
  if (!n.llm.enabled) return <span className="faint small">LLM off</span>;
  const pct = n.llm.usd_per_day > 0 ? Math.min(100, (n.status.spend.usd / n.llm.usd_per_day) * 100) : 0;
  return (
    <div title={`${n.status.spend.tokens.toLocaleString()} tokens today`} style={{ minWidth: 110 }}>
      <div className="small mono">{usd(n.status.spend.usd)} / {usd(n.llm.usd_per_day)}</div>
      <div style={{ height: 4, background: "var(--bg-elevated)", borderRadius: 2 }}><div style={{ width: `${pct}%`, height: 4, borderRadius: 2, background: pct >= 100 ? tok("--accent-red") : tok("--accent-primary") }} /></div>
    </div>
  );
}

export function DecoysView({ me, id }: { me: Me; id: string | null }) {
  const { data, error, reload } = usePoll(api.decoys, 5000);
  const surface = usePoll(api.surface, 15000);
  const [edit, setEdit] = useState<{ node: DecoyNode; isNew: boolean } | null>(null);
  const [netEdit, setNetEdit] = useState<DecoyNetwork[] | null>(null);
  const [msg, setMsg] = useState<{ text: string; hash?: string } | null>(null);
  const nodes = data?.nodes ?? [];
  const sel = id ? nodes.find((n) => n.id === id) ?? null : null;
  const operator = can(me, "operator"), approver = can(me, "approver");

  const chart = useMemo(() => {
    const ids = nodes.map((n) => n.id);
    const bar = (name: string, color: string, pick: (n: DecoyNodeView) => number) => ({ type: "bar", orientation: "h", name, y: ids, x: nodes.map(pick), customdata: ids, marker: { color, line: { width: 0 } }, hovertemplate: `%{y}: %{x} ${name}<br>click to open the node<extra></extra>` });
    return {
      traces: [bar("connections", tok("--accent-primary"), (n) => n.status.hits), bar("commands", tok("--accent-cyan"), (n) => n.status.commands), bar("exploits", tok("--accent-red"), (n) => n.status.exploits), bar("world mutations", tok("--accent-amber"), (n) => n.status.mutations)],
      layout: { barmode: "group", showlegend: true, legend: { orientation: "h", y: 1.2, font: { color: tok("--text-secondary"), size: 11 } }, margin: { l: 110, r: 12, t: 28, b: 28 }, ...axes({ x: { rangemode: "tozero", tickformat: "d" }, y: { automargin: true } }) },
    };
  }, [data]);

  const draft = (nextNodes: DecoyNode[], nextNets: DecoyNetwork[], what: string) =>
    api.draftDecoys(nextNodes, nextNets).then(
      (d) => { setMsg(d.errors.length ? { text: `Not drafted: ${d.errors.join("; ")}` } : { text: `${what}: drafted as policy ${d.hash.slice(0, 12)}. A second person signs it in System > Policy, then the decoys follow within seconds.`, hash: d.hash }); if (!d.errors.length) { setEdit(null); setNetEdit(null); } void reload(); },
      (e: Error) => setMsg({ text: e.message }),
    );
  const fleetNodes = () => nodes.map(strip);
  const saveNode = (n: DecoyNode, isNew: boolean) => draft(isNew ? [...fleetNodes(), n] : fleetNodes().map((x) => (x.id === n.id ? n : x)), data?.networks ?? [], isNew ? `Node ${n.id} added` : `Node ${n.id} changed`);
  const removeNode = (nid: string) => draft(fleetNodes().filter((x) => x.id !== nid), data?.networks ?? [], `Node ${nid} removed`);
  const pause = (n: DecoyNodeView, p: boolean) => api.pauseNode(n.id, p).then(() => { setMsg({ text: p ? `${n.id} paused: its listeners stop within seconds.` : `${n.id} resumed.` }); void reload(); }, (e: Error) => setMsg({ text: e.message }));

  const up = nodes.reduce((a, n) => a + n.status.listeners.filter((l) => l.state === "up").length, 0);
  const svc = nodes.reduce((a, n) => a + n.services.length, 0);
  const attackers = new Set(nodes.flatMap((n) => n.status.attackers));
  const spend = nodes.reduce((a, n) => a + n.status.spend.usd, 0), budget = nodes.reduce((a, n) => a + (n.llm.enabled ? n.llm.usd_per_day : 0), 0);

  return (
    <div className="stack">
      <Desc title="Decoy fleet">Decoy hosts with no real application behind them, on this host or on their own IP on your LAN. Every protocol on a node shares one world per attacker (a file seen over FTP is the file <span className="mono">cat</span> prints over SSH), with planted honeytokens, the narrative, tarpits and, when the node has an LLM budget, generated answers. In dynamic mode the world grows as the attacker shows what it is after. Changes are policy drafts that a second person signs; pausing takes effect at once.</Desc>
      <ErrorNote error={error} />
      {msg && <div className={`notice ${isMockMsg(msg.text) ? "notice-mock" : msg.text.startsWith("Not drafted") ? "notice-error" : "notice-ok"}`}>{msg.text} {msg.hash && <PolicyLink hash={msg.hash}>open the draft</PolicyLink>}</div>}
      {data && !data.signed && <div className="notice notice-error">No signed policy yet: decoys start once a policy is signed (System &gt; Policy).</div>}
      <ReachPanel s={surface.data} error={surface.error} operator={operator} onChanged={() => void surface.reload()} />
      <div className="kpi-strip">
        <Kpi label="Decoy nodes" value={nodes.length} caption={`${nodes.filter((n) => n.placement === "adjacent").length} on adjacent IPs`} />
        <Kpi label="Listening" value={`${up}/${svc}`} caption="services up" tone={up < svc ? "amber" : undefined} />
        <Kpi label="Attackers on decoys" value={attackers.size} caption="distinct sources" />
        <Kpi label="Exploits" value={nodes.reduce((a, n) => a + n.status.exploits, 0)} caption="logins, data reads, payloads" />
        <Kpi label="LLM spend today" value={usd(spend)} caption={budget ? `of ${usd(budget)} budgeted` : "no node uses the LLM"} />
        <Kpi label="Mode" value={data?.mode ?? "-"} caption={data?.mode === "deceive" ? "deep answers" : "decoys log only"} />
      </div>
      {sel ? <NodeDetail n={sel} reach={(surface.data?.endpoints ?? []).filter((e) => e.node === sel.id)} operator={operator} approver={approver} onEdit={() => setEdit({ node: strip(sel), isNew: false })} onPause={(p) => void pause(sel, p)} onRemove={() => void removeNode(sel.id)} /> : (
        <Panel title="Activity per node" actions={<span className="muted small">Click a bar to open the node.</span>}>
          {nodes.length === 0 ? <Empty>No decoy nodes in the signed policy. Add one below.</Empty> : <PlotlyChart data={chart.traces as never} layout={chart.layout as never} height={Math.max(180, 70 + nodes.length * 46)} onClickPoint={(p) => { const nid = String((p as { customdata?: unknown }).customdata ?? p.y ?? ""); if (nid) navigate("decoys", nid); }} />}
        </Panel>
      )}
      <Panel title={`Nodes (${nodes.length})`} icon={<Radio size={15} />} actions={operator && <button className="btn btn-sm btn-primary" onClick={() => setEdit({ node: blankNode(), isNew: true })}><Plus size={12} /> Add node</button>}>
        <div className="table-wrap"><table className="data-table">
          <thead><tr><th>Node</th><th>Placement</th><th>Services</th><th>Persona</th><th>Mutation</th><th>LLM today</th><th>Attackers</th><th>Status</th><th /></tr></thead>
          <tbody>
            {nodes.map((n) => {
              const st = nodeState(n);
              return (
                <tr key={n.id} className={`clickable ${sel?.id === n.id ? "row-primary" : ""}`} onClick={() => navigate("decoys", n.id)}>
                  <td><a href={`#/decoys/${encodeURIComponent(n.id)}`} className="mono" onClick={(e) => e.stopPropagation()}>{n.id}</a>{n.legacy && <span className="faint small"> (from decoy_listeners)</span>}</td>
                  <td>{n.placement === "adjacent" ? <span className="mono small">{n.ip}{n.network ? ` / ${n.network}` : ""}</span> : <span className="pill pill-slate">same host</span>}</td>
                  <td><div className="chip-row">{n.services.map((s) => { const l = n.status.listeners.find((x) => x.kind === s.kind && x.listen.endsWith(`:${s.port}`)); return <span key={s.kind + s.port} className={`pill ${l?.state === "up" ? "pill-emerald" : l?.state === "error" ? "pill-red" : "pill-slate"}`} title={l?.error ?? ""}>{s.kind}:{s.port}</span>; })}</div></td>
                  <td className="small">{n.persona ?? <span className="faint">chosen per attacker</span>}</td>
                  <td>{n.mutation === "dynamic" ? <span className="pill pill-primary">dynamic</span> : <span className="pill pill-slate">fixed</span>}</td>
                  <td><SpendBar n={n} /></td>
                  <td>{n.status.attackers.length}</td>
                  <td><span className={`pill ${st.tone}`}>{st.label}</span></td>
                  <td onClick={(e) => e.stopPropagation()}>{n.paused ? approver && <button className="btn btn-sm" onClick={() => void pause(n, false)} title="Resume (approver)"><Play size={12} /></button> : operator && <button className="btn btn-sm" onClick={() => void pause(n, true)} title="Pause now"><Pause size={12} /></button>}</td>
                </tr>
              );
            })}
            {data && !nodes.length && <tr><td colSpan={9} className="empty">No decoy nodes yet.</td></tr>}
          </tbody>
        </table></div>
      </Panel>
      {edit && <NodeEditor init={edit.node} isNew={edit.isNew} networks={data?.networks ?? []} taken={nodes.map((n) => n.id)} onCancel={() => setEdit(null)} onSave={(n) => void saveNode(n, edit.isNew)} />}
      <Panel title={`Decoy networks (${data?.networks.length ?? 0})`} icon={<Network size={15} />} actions={operator && !netEdit && <button className="btn btn-sm" onClick={() => setNetEdit([...(data?.networks ?? [])])}><Pencil size={12} /> Edit networks</button>}>
        <p className="small faint" style={{ marginTop: 0 }}>Adjacent nodes may only use addresses inside a network declared here (RoE 1: address space you own). The decoy-lan container adds each node's IP on this interface and routes its replies through the gateway; see deploy/synology/README.md.</p>
        {netEdit ? <NetworkEditor nets={netEdit} setNets={setNetEdit} onCancel={() => setNetEdit(null)} onSave={() => void draft(fleetNodes(), netEdit, "Networks changed")} /> : (
          <div className="table-wrap"><table className="data-table"><thead><tr><th>Name</th><th>CIDR</th><th>Gateway</th><th>Interface</th><th>Nodes</th></tr></thead><tbody>
            {(data?.networks ?? []).map((nw) => <tr key={nw.name}><td className="mono">{nw.name}</td><td className="mono">{nw.cidr}</td><td className="mono">{nw.gateway ?? "-"}</td><td className="mono">{nw.interface ?? "eth0"}</td><td>{nodes.filter((n) => n.network === nw.name).map((n) => <a key={n.id} className="mono small" href={`#/decoys/${encodeURIComponent(n.id)}`} style={{ marginRight: 6 }}>{n.id}</a>)}</td></tr>)}
            {data && !data.networks.length && <tr><td colSpan={5} className="empty">No networks declared: only same-host nodes are possible.</td></tr>}
          </tbody></table></div>
        )}
      </Panel>
    </div>
  );
}

function NodeDetail({ n, reach, operator, approver, onEdit, onPause, onRemove }: { n: DecoyNodeView; reach: SurfaceEndpoint[]; operator: boolean; approver: boolean; onEdit: () => void; onPause: (p: boolean) => void; onRemove: () => void }) {
  const st = nodeState(n);
  return (
    <Panel title={<span><a href="#/decoys" className="faint">Decoys</a> / <span className="mono">{n.id}</span> <span className={`pill ${st.tone}`}>{st.label}</span></span>} icon={<Cpu size={15} />} actions={
      <div className="chip-row">
        {operator && <button className="btn btn-sm" onClick={onEdit}><Pencil size={12} /> Edit</button>}
        {n.paused ? approver && <button className="btn btn-sm" onClick={() => onPause(false)}><Play size={12} /> Resume</button> : operator && <button className="btn btn-sm" onClick={() => onPause(true)}><Pause size={12} /> Pause now</button>}
        {operator && !n.legacy && <button className="btn btn-sm btn-danger" onClick={onRemove}><Trash2 size={12} /> Remove (draft)</button>}
      </div>}>
      <div className="grid-2">
        <div className="stack">
          <div className="small"><span className="faint">Placement:</span> {n.placement === "adjacent" ? <span className="mono">{n.ip} on {n.network ?? "a declared network"}</span> : "same host as ANTEX"}</div>
          <div className="small"><span className="faint">Hostname:</span> <span className="mono">{n.hostname ?? "derived from the persona"}</span> <span className="faint">Persona:</span> {n.persona ?? "chosen per attacker"}</div>
          <div className="small"><span className="faint">Mutation:</span> {n.mutation === "dynamic" ? "dynamic: the world grows with each new interest the attacker shows (LLM, capped)" : "fixed: planted breadcrumbs only"}</div>
          <div className="small"><span className="faint">LLM:</span> {n.llm.enabled ? `${usd(n.status.spend.usd)} of ${usd(n.llm.usd_per_day)} today, ${n.llm.max_calls_per_attacker_hour} calls per attacker per hour, ${n.llm.tokens_per_hour.toLocaleString()} tokens per hour` : "off (deterministic answers from the world)"}</div>
          <div className="table-wrap"><table className="data-table"><thead><tr><th>Service</th><th>Reachable at</th><th>Listen</th><th>State</th><th>Since</th></tr></thead><tbody>
            {n.services.map((s) => { const l = n.status.listeners.find((x) => x.kind === s.kind && x.listen.endsWith(`:${s.port}`)); const ep = reach.find((e) => e.kind === s.kind && e.listen.endsWith(`:${s.port}`)); return <tr key={s.kind + s.port}><td><span className="pill pill-slate">{s.kind}</span></td><td>{ep ? <Addresses e={ep} /> : <span className="faint small">-</span>}</td><td className="mono faint">{l?.listen ?? `${n.ip}:${s.port}`}</td><td>{l ? <span className={`pill ${l.state === "up" ? "pill-emerald" : l.state === "error" ? "pill-red" : "pill-slate"}`} title={l.error}>{l.state.toUpperCase()}{l.state === "up" ? (l.deep ? " / DEEP" : " / OBSERVE") : ""}</span> : <span className="pill pill-amber">NOT REPORTED</span>}{l?.error && <div className="small faint">{l.error}</div>}</td><td className="faint">{l ? ago(l.at) : "-"}</td></tr>; })}
          </tbody></table></div>
        </div>
        <div className="stack">
          <div className="kpi-strip" style={{ gridTemplateColumns: "repeat(2, minmax(0, 1fr))" }}>
            <Kpi label="Connections" value={n.status.hits} /><Kpi label="Commands" value={n.status.commands} />
            <Kpi label="Exploits" value={n.status.exploits} /><Kpi label="World mutations" value={n.status.mutations} />
          </div>
          <div className="small faint">Attackers on this node (last seen {n.status.last_seen ? ago(n.status.last_seen) : "never"}):</div>
          <div className="chip-row">{n.status.attackers.length ? n.status.attackers.map((c) => <ClientLink key={c} id={c} />) : <span className="faint small">none yet</span>}</div>
        </div>
      </div>
    </Panel>
  );
}

function NodeEditor({ init, isNew, networks, taken, onCancel, onSave }: { init: DecoyNode; isNew: boolean; networks: DecoyNetwork[]; taken: string[]; onCancel: () => void; onSave: (n: DecoyNode) => void }) {
  const [n, setN] = useState<DecoyNode>(init);
  const set = (patch: Partial<DecoyNode>) => setN({ ...n, ...patch });
  const has = (k: DecoyServiceKind) => n.services.find((s) => s.kind === k);
  const toggle = (k: DecoyServiceKind) => set({ services: has(k) ? n.services.filter((s) => s.kind !== k) : [...n.services, { kind: k, port: DEFAULT_PORT[k] }] });
  const idOk = /^[a-z0-9][a-z0-9-]{1,40}$/.test(n.id) && (!isNew || !taken.includes(n.id));
  const ipOk = n.placement === "same_host" || /^\d{1,3}(\.\d{1,3}){3}$/.test(n.ip);
  return (
    <Panel title={isNew ? "Add a decoy node" : <span>Edit <span className="mono">{n.id}</span></span>}>
      <div className="grid-2">
        <div className="stack">
          <label className="field">Node id<input className="input mono" value={n.id} disabled={!isNew} onChange={(e) => set({ id: e.target.value.toLowerCase() })} placeholder="dn-finance-01" /></label>
          <label className="field">Placement<select className="select" value={n.placement} onChange={(e) => set({ placement: e.target.value as DecoyNode["placement"], ip: e.target.value === "same_host" ? "0.0.0.0" : "" })}><option value="adjacent">Adjacent IP on my LAN</option><option value="same_host">Same host as ANTEX</option></select></label>
          {n.placement === "adjacent" && <>
            <label className="field">Network<select className="select" value={n.network ?? ""} onChange={(e) => set({ network: e.target.value || undefined })}><option value="">(pick a declared network)</option>{networks.map((nw) => <option key={nw.name} value={nw.name}>{nw.name} ({nw.cidr})</option>)}</select></label>
            <label className="field">IP address<input className="input mono" value={n.ip} onChange={(e) => set({ ip: e.target.value.trim() })} placeholder="192.0.2.241" /></label>
          </>}
          <label className="field">Hostname (optional, under an owned domain)<input className="input mono" value={n.hostname ?? ""} onChange={(e) => set({ hostname: e.target.value.trim() || undefined })} /></label>
          <label className="field">Persona<input className="input" list="personas" value={n.persona ?? ""} onChange={(e) => set({ persona: e.target.value.trim() || undefined })} placeholder="chosen per attacker" /><datalist id="personas">{PERSONAS.map((p) => <option key={p} value={p} />)}</datalist></label>
        </div>
        <div className="stack">
          <div className="field">Services
            {KINDS.map((k) => (
              <div key={k} className="chip-row" style={{ marginTop: 4 }}>
                <label className="small" style={{ width: 70 }}><input type="checkbox" checked={!!has(k)} onChange={() => toggle(k)} /> {k}</label>
                {has(k) && <input className="input mono" style={{ width: 90 }} type="number" value={has(k)!.port} onChange={(e) => set({ services: n.services.map((s) => (s.kind === k ? { ...s, port: Number(e.target.value) } : s)) })} />}
              </div>
            ))}
          </div>
          <label className="field">Mutation<select className="select" value={n.mutation} onChange={(e) => set({ mutation: e.target.value as DecoyNode["mutation"] })}><option value="dynamic">Dynamic: grow the world with each new attacker interest (LLM)</option><option value="fixed">Fixed: planted breadcrumbs only</option></select></label>
          <label className="small"><input type="checkbox" checked={n.llm.enabled} onChange={(e) => set({ llm: { ...n.llm, enabled: e.target.checked } })} /> Use the LLM for this node (needs ANTEX_LLM_URL and ANTEX_LLM_MODEL on the engine)</label>
          {n.llm.enabled && <div className="grid-2">
            <label className="field">Dollars per day<input className="input mono" type="number" step="0.5" value={n.llm.usd_per_day} onChange={(e) => set({ llm: { ...n.llm, usd_per_day: Number(e.target.value) } })} /></label>
            <label className="field">Calls per attacker per hour<input className="input mono" type="number" value={n.llm.max_calls_per_attacker_hour} onChange={(e) => set({ llm: { ...n.llm, max_calls_per_attacker_hour: Number(e.target.value) } })} /></label>
            <label className="field">Tokens per hour<input className="input mono" type="number" step="1000" value={n.llm.tokens_per_hour} onChange={(e) => set({ llm: { ...n.llm, tokens_per_hour: Number(e.target.value) } })} /></label>
            <label className="field">Price per 1k tokens ($)<input className="input mono" type="number" step="0.001" value={n.llm.usd_per_1k_tokens} onChange={(e) => set({ llm: { ...n.llm, usd_per_1k_tokens: Number(e.target.value) } })} /></label>
          </div>}
          <div className="chip-row">
            <button className="btn btn-primary" disabled={!idOk || !ipOk || !n.services.length} onClick={() => onSave(n)}>{isNew ? "Draft this node" : "Draft the change"}</button>
            <button className="btn" onClick={onCancel}>Cancel</button>
            {!idOk && <span className="small faint">id: lowercase letters, digits and dashes{isNew && taken.includes(n.id) ? " (already used)" : ""}</span>}
          </div>
        </div>
      </div>
    </Panel>
  );
}

function NetworkEditor({ nets, setNets, onCancel, onSave }: { nets: DecoyNetwork[]; setNets: (n: DecoyNetwork[]) => void; onCancel: () => void; onSave: () => void }) {
  const upd = (i: number, patch: Partial<DecoyNetwork>) => setNets(nets.map((x, j) => (j === i ? { ...x, ...patch } : x)));
  return (
    <div className="stack">
      {nets.map((nw, i) => (
        <div key={i} className="chip-row">
          <input className="input mono" style={{ width: 130 }} placeholder="home-lan" value={nw.name} onChange={(e) => upd(i, { name: e.target.value })} />
          <input className="input mono" style={{ width: 150 }} placeholder="192.0.2.0/24" value={nw.cidr} onChange={(e) => upd(i, { cidr: e.target.value.trim() })} />
          <input className="input mono" style={{ width: 130 }} placeholder="gateway" value={nw.gateway ?? ""} onChange={(e) => upd(i, { gateway: e.target.value.trim() || undefined })} />
          <input className="input mono" style={{ width: 90 }} placeholder="eth0" value={nw.interface ?? ""} onChange={(e) => upd(i, { interface: e.target.value.trim() || undefined })} />
          <button className="btn btn-sm" onClick={() => setNets(nets.filter((_, j) => j !== i))} title="Remove"><Trash2 size={12} /></button>
        </div>
      ))}
      <div className="chip-row">
        <button className="btn btn-sm" onClick={() => setNets([...nets, { name: "", cidr: "" }])}><Plus size={12} /> Network</button>
        <button className="btn btn-primary" onClick={onSave}>Draft the networks</button>
        <button className="btn" onClick={onCancel}>Cancel</button>
      </div>
    </div>
  );
}

// ---------------- network self-awareness ----------------
const SOURCE_LABEL: Record<Reach["source"], string> = {
  advertised: "ANTEX_ADVERTISE_HOST",
  adjacent: "node IP on the LAN",
  bound: "bound address",
  interface: "host interface",
  browser: "the host your browser used",
};
const browserHost = () => (typeof window !== "undefined" ? window.location.hostname : "");

// Addresses a client uses, falling back to the browser's host for published ports when ANTEX cannot see it.
function reachOf(e: SurfaceEndpoint): Reach[] {
  if (e.addresses.length) return e.addresses;
  const h = browserHost();
  return h && e.published_port ? [{ address: `${h.includes(":") ? `[${h}]` : h}:${e.published_port}`, source: "browser" }] : [];
}

function Addresses({ e }: { e: SurfaceEndpoint }) {
  const list = reachOf(e);
  const [copied, setCopied] = useState("");
  if (!list.length) return <span className="small faint">{e.note ?? "unknown"}</span>;
  return (
    <div className="chip-row">
      {list.map((r) => (
        <span key={r.address} className={`pill ${e.probe === "open" ? "pill-emerald" : e.probe === "closed" ? "pill-red" : "pill-slate"} mono`} title={`${SOURCE_LABEL[r.source]}${e.probe ? `; probe from the control plane: ${e.probe}` : ""}`}>
          {r.address}
          <button className="btn-link" style={{ marginLeft: 4, padding: 0 }} aria-label={`copy ${r.address}`} onClick={(ev) => { ev.stopPropagation(); void navigator.clipboard?.writeText(r.address).then(() => { setCopied(r.address); setTimeout(() => setCopied(""), 1200); }); }}><Copy size={11} /></button>
          {copied === r.address && <span className="small"> copied</span>}
        </span>
      ))}
    </div>
  );
}

function AdvertiseEditor({ s, operator, onChanged }: { s: SurfaceView; operator: boolean; onChanged: () => void }) {
  const [v, setV] = useState(s.advertise_host ?? "");
  const [msg, setMsg] = useState<string | null>(null);
  const save = (host: string) => api.setAdvertiseHost(host).then(() => { setMsg(host ? `Saved: this host is advertised as ${host}.` : "Cleared."); onChanged(); }, (e: Error) => setMsg(e.message));
  const bh = browserHost();
  const where = s.advertise_source === "console" ? "set in the console" : s.advertise_source === "env" ? "from ANTEX_ADVERTISE_HOST" : "not set";
  return (
    <div className="stack" style={{ gap: 6, marginBottom: 8 }}>
      <div className="chip-row">
        <span className="small faint">LAN address of this host ({where}):</span>
        {operator ? <>
          <input className="input mono" style={{ width: 200 }} value={v} placeholder="192.0.2.130" onChange={(e) => setV(e.target.value)} />
          <button className="btn btn-sm btn-primary" disabled={v.trim() === (s.advertise_host ?? "")} onClick={() => void save(v.trim())}>Save</button>
          {bh && !/^(localhost|127\.)/.test(bh) && bh !== s.advertise_host && <button className="btn btn-sm" onClick={() => { setV(bh); void save(bh); }}>Use {bh} (your browser's)</button>}
          {s.advertise_source === "console" && <button className="btn btn-sm" onClick={() => { setV(""); void save(""); }}>Clear</button>}
        </> : <span className="mono">{s.advertise_host ?? "-"}</span>}
      </div>
      {msg && <div className={`notice ${isMockMsg(msg) ? "notice-mock" : "notice-ok"}`}>{msg}</div>}
    </div>
  );
}

function ReachPanel({ s, error, operator, onChanged }: { s: SurfaceView | null; error: string | null; operator: boolean; onChanged: () => void }) {
  if (error) return <ErrorNote error={error} />;
  if (!s) return null;
  const inDocker = s.roles.some((r) => r.container);
  const guessing = !s.advertise_host && inDocker;
  const order = { console: 0, edge: 1, decoy: 2 } as const;
  const rows = [...s.endpoints].sort((a, b) => order[a.surface] - order[b.surface] || a.name.localeCompare(b.name));
  const open = rows.filter((r) => r.probe === "open").length;
  return (
    <Panel title="Reachable at" icon={<Globe size={15} />} actions={<span className="muted small">{open}/{rows.length} answering a probe from the control plane</span>}>
      <AdvertiseEditor key={s.advertise_host ?? ""} s={s} operator={operator} onChanged={onChanged} />
      {guessing && <div className="notice notice-mock" style={{ marginBottom: 8 }}>ANTEX runs in Docker and cannot see this host's LAN address. Until you set it above (or ANTEX_ADVERTISE_HOST in .env), the addresses below use <span className="mono">{browserHost() || "the host your browser used"}</span>, the host your browser reached the console on.</div>}
      {s.advertise_host && <p className="small faint" style={{ marginTop: 0 }}>Addresses on this host use <span className="mono">{s.advertise_host}</span> plus each service's published port. Adjacent decoy nodes answer on their own LAN IPs. Times on every chart are in your browser's time zone ({browserTimeZone()}).</p>}
      <div className="table-wrap"><table className="data-table">
        <thead><tr><th>Surface</th><th>Name</th><th>Reachable at</th><th>Probe</th><th>Listens on (inside)</th><th>Note</th></tr></thead>
        <tbody>
          {rows.map((e) => (
            <tr key={e.surface + e.name + e.listen}>
              <td><span className={`pill ${e.surface === "decoy" ? "pill-primary" : e.surface === "edge" ? "pill-amber" : "pill-slate"}`}>{e.surface}</span></td>
              <td>{e.node ? <a className="mono" href={`#/decoys/${encodeURIComponent(e.node)}`}>{e.name}</a> : <span className="mono">{e.name}</span>}</td>
              <td><Addresses e={e} /></td>
              <td>{e.probe === "open" ? <span className="pill pill-emerald">OPEN</span> : e.probe === "closed" ? <span className="pill pill-red">NO ANSWER</span> : <span className="pill pill-slate">UNCHECKED</span>}</td>
              <td className="mono small faint">{e.listen}</td>
              <td className="small faint">{e.note ?? ""}</td>
            </tr>
          ))}
          {!rows.length && <tr><td colSpan={6} className="empty">No listeners reported yet.</td></tr>}
        </tbody>
      </table></div>
      <details style={{ marginTop: 8 }}>
        <summary className="small faint">What each role sees ({s.roles.length})</summary>
        <div className="table-wrap" style={{ marginTop: 6 }}><table className="data-table">
          <thead><tr><th>Role</th><th>Host</th><th>In Docker</th><th>Interfaces</th><th>Published ports (inside:host)</th><th>Reported</th></tr></thead>
          <tbody>{s.roles.map((r) => <tr key={r.role + r.hostname}><td>{r.role}</td><td className="mono small">{r.hostname}</td><td>{r.container ? "yes" : "no"}</td><td className="mono small">{r.interfaces.map((i) => `${i.iface} ${i.address}`).join(", ") || "-"}</td><td className="mono small">{Object.entries(r.port_map).map(([a, b]) => `${a}:${b}`).join(", ") || "-"}</td><td className="faint">{ago(r.at)}</td></tr>)}</tbody>
        </table></div>
      </details>
    </Panel>
  );
}
