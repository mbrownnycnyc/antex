import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./shared/fonts.css";
import "./styles.css";
import "./shared/shared.css";
import "./setup.css";
import { App } from "./App";
import { api, type Me } from "./api";
import { setupApi } from "./setupApi";
import { Setup } from "./views/Setup";
import { LoginCard } from "./shared/AuthUi";

type Gate = { loading: boolean; me: Me | null; setup: boolean; loopback: boolean; wizard: boolean; tokenFile?: string | null; mock: boolean; demo?: boolean };
const NONE: Gate = { loading: false, me: null, setup: false, loopback: true, wizard: false, mock: false };

function Root() {
  const [g, setG] = useState<Gate>({ ...NONE, loading: true });
  // Phases: setup wizard (first run) -> login -> console. Mock is reachable only when the server reports features.mock.
  // /api/auth/status also reports the current session (me), so no probe request ever answers 401.
  const check = () =>
    setupApi.status().then(
      (s) => setG({ ...NONE, me: s.me ?? null, setup: s.setupNeeded, loopback: s.loopback, wizard: s.wizard, tokenFile: s.tokenFile ?? null, mock: s.features?.mock === true }),
      () => setG(NONE),
    );
  useEffect(() => { void check(); }, []);
  if (g.loading) return null;
  if (!g.me && g.wizard) return <Setup loopback={g.loopback} tokenFile={g.tokenFile ?? null} onDone={() => { setG({ ...g, loading: true }); void check(); }} />;
  if (!g.me && !g.demo) {
    return (
      <LoginCard
        product="ANTEX"
        setup={g.setup}
        setupBlocked={g.setup && !g.loopback ? "Create the first admin from the control-plane host (or an SSH tunnel), or set ANTEX_BOOTSTRAP_USERS." : null}
        onSetup={async (u, p) => { await api.setup(u, p); }}
        onLogin={async (u, p) => { await api.login(u, p); await check(); }}
        secondary={g.mock ? { label: "Explore with demo data (MOCK)", onClick: () => setG({ ...g, demo: true }) } : undefined}
      />
    );
  }
  return (
    <App
      key={g.me ? g.me.username : "demo"}
      session={g.me}
      mockEnabled={g.mock}
      onSignIn={() => setG({ ...g, me: null, demo: false })}
      onLogout={() => { setG({ ...g, loading: true, me: null, demo: false }); void check(); }}
    />
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><Root /></StrictMode>);
