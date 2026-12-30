import type { ReactNode } from "react";
import { X } from "lucide-react";
import { isMockMsg } from "./api";
import { hrefFor } from "./route";

export function StatePill({ state }: { state: string }) {
  const cls = state === "confirmed" ? "pill-primary" : state === "suspect" ? "pill-amber" : state === "blocked" ? "pill-red" : "pill-slate";
  return <span className={`pill ${cls}`}>{state.toUpperCase()}</span>;
}

export function ModePill({ mode }: { mode: string }) {
  const cls = mode === "deceive" ? "pill-primary" : mode === "observe" ? "pill-amber" : "pill-red";
  return <span className={`pill ${cls}`}>{mode.toUpperCase()}</span>;
}

export function Kpi({ label, value, caption, tone }: { label: string; value: ReactNode; caption?: ReactNode; tone?: string }) {
  return (
    <div className={`kpi-tile ${tone ? `tone-${tone}` : ""}`}>
      <span className="kpi-label">{label}</span>
      <span className="kpi-value">{value}</span>
      {caption !== undefined && <span className="kpi-caption">{caption}</span>}
    </div>
  );
}

export function Panel({ title, icon, actions, children }: { title: ReactNode; icon?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="panel">
      <div className="panel-head">
        <h3>{icon}{title}</h3>
        {actions && <div className="row">{actions}</div>}
      </div>
      {children}
    </section>
  );
}

export function Desc({ title, children }: { title: string; children: ReactNode }) {
  return <div className="view-desc"><strong>{title}</strong>{children}</div>;
}

export function Drawer({ title, subtitle, onClose, children }: { title: ReactNode; subtitle?: ReactNode; onClose: () => void; children: ReactNode }) {
  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside className="drawer-panel" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
        <div className="overlay-header">
          <div><h2 className="overlay-title">{title}</h2>{subtitle && <div className="overlay-subtitle">{subtitle}</div>}</div>
          <button className="icon-btn" onClick={onClose} aria-label="Close"><X size={14} /></button>
        </div>
        <div className="drawer-body">{children}</div>
      </aside>
    </div>
  );
}

export function ErrorNote({ error }: { error: string | null }) {
  if (!error) return null;
  return <div className={`notice ${isMockMsg(error) ? "notice-mock" : "notice-error"}`}>{error}</div>;
}

// Entity links (hash routes): every client, canary, policy hash and event mention is a link.
export function ClientLink({ id, children }: { id: string; children?: ReactNode }) {
  return <a className="ent-link mono" href={hrefFor("clients", id)} onClick={(e) => e.stopPropagation()}>{children ?? id}</a>;
}
export function CanaryLink({ id, children }: { id: string; children?: ReactNode }) {
  return <a className="ent-link mono" href={hrefFor("canaries", null, { id })} onClick={(e) => e.stopPropagation()}>{children ?? id}</a>;
}
export function PolicyLink({ hash, children }: { hash: string; children?: ReactNode }) {
  return <a className="ent-link mono" href={hrefFor("policy", null, { hash })} onClick={(e) => e.stopPropagation()}>{children ?? hash.slice(0, 12)}</a>;
}
export function EventLink({ type, client, children }: { type: string; client?: string; children?: ReactNode }) {
  return <a className="ent-link mono" href={hrefFor("events", null, { type, client })} onClick={(e) => e.stopPropagation()}>{children ?? type}</a>;
}

// Removable filter chip (the filter lives in the URL hash; removing it patches the hash).
export function Chip({ label, onRemove }: { label: ReactNode; onRemove: () => void }) {
  return <span className="chip">{label}<button className="chip-x" onClick={onRemove} aria-label="Remove filter"><X size={11} /></button></span>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty-row">{children}</div>;
}

// Stacked area-ish bars for the last hour (12 x 5 min) - plain SVG, no chart library.
export function Timeline({ series }: { series: { name: string; color: string; values: number[] }[] }) {
  const W = 600, H = 150, pad = 22;
  const max = Math.max(1, ...series.flatMap((s) => s.values));
  const n = series[0]?.values.length ?? 12;
  const bw = (W - pad * 2) / n;
  return (
    <div className="plot-host">
      <div className="legend" style={{ marginBottom: 6 }}>
        {series.map((s) => <span key={s.name}><i className="swatch" style={{ background: s.color }} />{s.name}</span>)}
      </div>
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label="Activity over the last hour">
        {[0, 0.5, 1].map((f) => <g key={f}><line x1={pad} x2={W - pad} y1={H - pad - f * (H - pad * 2)} y2={H - pad - f * (H - pad * 2)} stroke="#232a36" /><text x={2} y={H - pad - f * (H - pad * 2) + 3} fill="#748299" fontSize="9" fontFamily="JetBrains Mono">{Math.round(max * f)}</text></g>)}
        {Array.from({ length: n }, (_, i) => {
          let y = H - pad;
          return (
            <g key={i}>
              {series.map((s) => {
                const h = (s.values[i] / max) * (H - pad * 2);
                y -= h;
                return <rect key={s.name} x={pad + i * bw + 2} y={y} width={bw - 4} height={h} fill={s.color} opacity={0.85} rx={1}><title>{`${s.name}: ${s.values[i]}`}</title></rect>;
              })}
            </g>
          );
        })}
        <text x={pad} y={H - 6} fill="#748299" fontSize="9" fontFamily="JetBrains Mono">-60m</text>
        <text x={W - pad - 18} y={H - 6} fill="#748299" fontSize="9" fontFamily="JetBrains Mono">now</text>
      </svg>
    </div>
  );
}

export function Bar({ label, value, max, color, right }: { label: ReactNode; value: number; max: number; color: string; right?: ReactNode }) {
  return (
    <div className="funnel-row">
      <span className="muted">{label}</span>
      <div className="funnel-bar"><div style={{ width: `${max && value ? Math.max(2, (value / max) * 100) : 0}%`, background: color }} /></div>
      <span className="num">{right ?? value}</span>
    </div>
  );
}
