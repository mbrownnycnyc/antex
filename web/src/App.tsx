import { useEffect, useState, type ComponentType } from "react";
import { Activity, Crosshair, Gauge, Layers, LogIn, Settings2, Shield } from "lucide-react";
import { ChevronRight } from "lucide-react";
import { allowMock, api, setDataMode, usePoll, type DataMode, type Me } from "./api";
import { navigate, useRoute } from "./route";
import { ModePill } from "./ui";
import { RailFooter, UserMenu } from "./shared/AuthUi";
import { OverviewView } from "./views/Overview";
import { ClientDetailView, ClientsView } from "./views/Clients";
import { PolicyView } from "./views/Policy";
import { NarrativeView } from "./views/Narrative";
import { CanariesView } from "./views/Canaries";
import { EventsView } from "./views/Events";
import { LearnView } from "./views/Learn";
import { EngageView } from "./views/Engage";
import { RespondView } from "./views/Respond";
import { AdminView } from "./views/Ops";
import { DecoysView } from "./views/Decoys";
import { ToolSignaturesView } from "./views/ToolSignatures";

type ViewId = "overview" | "clients" | "narrative" | "canaries" | "decoys" | "signatures" | "respond" | "learn" | "engage" | "events" | "policy" | "admin";
// Same navigation model as the ARTREKHA console: the rail lists modules, each module answers one
// question and holds a few tabs (segmented control in the module head).
type Mod = { id: string; label: string; question: string; icon: ComponentType<{ size?: number }>; tabs: { view: ViewId; label: string }[] };

const MODULES: Mod[] = [
  { id: "overview", label: "Overview", question: "Is deception working right now, and does anything need me?", icon: Activity, tabs: [{ view: "overview", label: "Activity" }] },
  { id: "attackers", label: "Attackers", question: "Who is suspect or confirmed, and how far did they get?", icon: Crosshair, tabs: [{ view: "clients", label: "Clients" }, { view: "narrative", label: "Flag trail" }, { view: "canaries", label: "Canaries" }] },
  { id: "surfaces", label: "Surfaces", question: "What is listening, and what happens on confirmation?", icon: Layers, tabs: [{ view: "decoys", label: "Decoys" }, { view: "signatures", label: "Signatures" }, { view: "respond", label: "Respond" }] },
  { id: "measure", label: "Measure", question: "Which deceptions do attackers believe, and what exactly happened?", icon: Gauge, tabs: [{ view: "learn", label: "Learn" }, { view: "engage", label: "Engage" }, { view: "events", label: "Telemetry" }] },
  { id: "system", label: "System", question: "What is signed, by whom, and who can change it?", icon: Settings2, tabs: [{ view: "policy", label: "Policy" }, { view: "admin", label: "Accounts" }] },
];
const moduleOf = (v: ViewId) => MODULES.find((m) => m.tabs.some((t) => t.view === v)) ?? MODULES[0];
const ALL_VIEWS = MODULES.flatMap((m) => m.tabs.map((t) => t.view));
const asView = (v: string): ViewId => (ALL_VIEWS.includes(v as ViewId) ? (v as ViewId) : "overview");

type Props = { session: Me | null; onSignIn: () => void; onLogout: () => void; mockEnabled?: boolean };

export function App({ session, onSignIn, onLogout, mockEnabled = false }: Props) {
  // The MOCK|LIVE toggle and demo data exist only when the server enables the feature flag.
  allowMock(mockEnabled);
  const [modeState, setModeState] = useState<DataMode>(() => { const m: DataMode = mockEnabled && !session ? "mock" : "live"; setDataMode(m); return m; });
  const mode: DataMode = mockEnabled ? modeState : "live";
  if (!mockEnabled && modeState !== "live") setModeState("live");
  const changeMode = (m: DataMode) => {
    if (!mockEnabled) return;
    if (m === "live" && !session) return onSignIn(); // LIVE needs a signed-in account
    setDataMode(m);
    setModeState(m);
  };
  // In MOCK without an account every control is shown; writes are refused by the mock layer.
  const me: Me = session ?? { username: "mock", role: "admin" };
  const route = useRoute();
  const view = asView(route.view);
  const clientId = view === "clients" ? route.id : null;
  const { data: o } = usePoll(api.overview, 4000, [mode]);
  useEffect(() => { window.scrollTo(0, 0); }, [view, clientId]);
  const go = (v: ViewId) => navigate(v);
  const mod = moduleOf(view);
  const tab = mod.tabs.find((t) => t.view === view)!;
  const critical = o?.attention.filter((a) => a.severity === "critical").length ?? 0;
  const badges: Record<string, { n: number; red?: boolean }> = {
    overview: { n: critical, red: true },
    attackers: { n: (o?.clients.confirmed ?? 0) + (o?.clients.suspect ?? 0) },
    system: { n: o?.attention.filter((a) => a.title.startsWith("Policy draft") || a.title.startsWith("No signed")).length ?? 0 },
  };
  return (
    <div className="app-shell">
      <header className="header-bar">
        <div className="brand-group">
          <button className="brand-home" onClick={() => go("overview")} aria-label="Overview">
            <span className="brand-icon"><Shield size={16} /></span>
            <span className="brand-title">ANTEX</span>
          </button>
          <div className="breadcrumbs" aria-label="Breadcrumb"><span>{mod.label}</span><ChevronRight size={13} /><span className={clientId ? "" : "crumb-active"}>{tab.label}</span>{clientId && <><ChevronRight size={13} /><span className="crumb-active mono">{clientId}</span></>}</div>
        </div>
        <div className="header-actions">
          {mockEnabled && (
            <div className="mode-toggle" role="group" aria-label="Data source">
              <button className={`mode-btn ${mode === "mock" ? "active-mock" : ""}`} onClick={() => changeMode("mock")} title="Client-side demo data">MOCK</button>
              <button className={`mode-btn ${mode === "live" ? "active-live" : ""}`} onClick={() => changeMode("live")} title="Live control-plane API">LIVE</button>
            </div>
          )}
          {o && <span className="small muted">mode <ModePill mode={o.mode} /></span>}
          {o && !o.policy_hash && <span className="pill pill-amber">UNSIGNED</span>}
          {session ? <UserMenu me={session} onSignOut={() => void api.logout().finally(onLogout)} /> : <button className="oc-btn oc-btn-sm" onClick={onSignIn} title="Sign in to use LIVE data"><LogIn size={12} /> Sign in</button>}
        </div>
      </header>
      <div className="app-body">
        <nav className="side-nav" aria-label="Modules">
          {MODULES.map((m) => {
            const Icon = m.icon;
            const b = badges[m.id];
            const active = m.id === mod.id;
            return (
              <button key={m.id} className={`side-nav-item ${active ? "active" : ""}`} aria-current={active ? "page" : undefined} title={m.question} onClick={() => go(m.tabs[0].view)}>
                <Icon size={17} /><span className="side-nav-label">{m.label}</span>
                {b && b.n > 0 && <span className={`side-nav-badge ${b.red ? "red" : ""}`}>{b.n}</span>}
              </button>
            );
          })}
          <RailFooter lines={[`policy ${o?.policy_hash?.slice(0, 12) ?? "unsigned"}`, `key ${o?.key_fingerprint ?? "-"}`]} />
        </nav>
        <main className="main-canvas" key={mode}>
          <div className="module-head">
            <div><h1 className="module-title">{mod.label}</h1><p className="module-question">{mod.question}</p></div>
            {mod.tabs.length > 1 && (
              <div className="segmented" role="tablist" aria-label={`${mod.label} sections`}>
                {mod.tabs.map((t) => <button key={t.view} role="tab" aria-selected={t.view === view} className={`seg-btn ${t.view === view ? "active" : ""}`} onClick={() => go(t.view)}>{t.label}</button>)}
              </div>
            )}
          </div>
          {view === "overview" && <OverviewView />}
          {view === "clients" && (clientId ? <ClientDetailView key={clientId} id={clientId} me={me} /> : <ClientsView me={me} />)}
          {view === "narrative" && <NarrativeView />}
          {view === "canaries" && <CanariesView me={me} />}
          {view === "decoys" && <DecoysView me={me} id={route.id} />}
          {view === "signatures" && <ToolSignaturesView />}
          {view === "respond" && <RespondView />}
          {view === "learn" && <LearnView me={me} />}
        {view === "engage" && <EngageView />}
          {view === "events" && <EventsView me={me} />}
          {view === "policy" && <PolicyView me={me} />}
          {view === "admin" && <AdminView me={me} />}
        </main>
      </div>
    </div>
  );
}
