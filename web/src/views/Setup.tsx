// First-run setup wizard: unlock -> admin -> engagement -> protected origin -> decoys -> approver
// -> review (generated policy, saved as a DRAFT in observe) -> done. Runs before any session exists.
import { DECOY_KIND_INFO } from "../api";
import { useEffect, useId, useMemo, useState, type ReactNode } from "react";
import { AlertTriangle, Check, ChevronRight, KeyRound, Shield } from "lucide-react";
import { setupApi, setToken, type Answers, type Done, type Preview } from "../setupApi";

const STEPS = [
  "Unlock",
  "Admin",
  "Engagement",
  "Protected origin",
  "Decoys",
  "Approver",
  "Review policy",
  "Hand off",
];

const DEFAULT_ROE = [
  "ANTEX runs only on systems, domains and address space you own or are contracted to defend, and only after two different people have signed the policy.",
  "Decoy hostnames, IPs and canary domains are your own; nothing resolves to a third party.",
  "No hack-back, and attacker credentials are never solicited or used.",
  "Deception is served only to clients classified suspect or confirmed; everyone else always gets the real application.",
  "Mode off | observe | deceive is a kill switch; observe serves the real application to everyone.",
];

const initial = (): Answers => ({
  engagement: "",
  owned_domains: "",
  roe_ack: false,
  origin: { name: "app", upstream: "", listen: "0.0.0.0:8080", trusted_xff: "" },
  decoys: [
    { kind: "redis", host: "0.0.0.0", port: 6379, on: true },
    { kind: "ftp", host: "0.0.0.0", port: 2121, on: false },
    { kind: "ssh", host: "0.0.0.0", port: 2222, on: true },
    { kind: "mcp", host: "0.0.0.0", port: 8931, on: true },
    { kind: "postgres", host: "0.0.0.0", port: 5432, on: true },
    { kind: "mssql", host: "0.0.0.0", port: 1433, on: true },
    { kind: "smb", host: "0.0.0.0", port: 1445, on: true },
    { kind: "s3", host: "0.0.0.0", port: 9000, on: true },
    { kind: "docker", host: "0.0.0.0", port: 2375, on: false },
    { kind: "rdp", host: "0.0.0.0", port: 3389, on: false },
    { kind: "mysql", host: "0.0.0.0", port: 3306, on: false },
    { kind: "elasticsearch", host: "0.0.0.0", port: 9200, on: false },
    { kind: "jenkins", host: "0.0.0.0", port: 8083, on: false },
    { kind: "tomcat", host: "0.0.0.0", port: 8084, on: false },
    { kind: "langflow", host: "0.0.0.0", port: 7860, on: false },
  ],
  // The address the browser used is usually the NAS's LAN address; loopback is not useful to anyone else.
  advertise_host: typeof window !== "undefined" && !/^(localhost|127\.|\[?::1\]?$)/.test(window.location.hostname) ? window.location.hostname : "",
});

function Field(p: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="sw-field">
      <span className="sw-label">{p.label}</span>
      {p.children}
      {p.hint && <span className="sw-hint">{p.hint}</span>}
    </label>
  );
}

function ShieldHero() {
  const uid = useId().replace(/:/g, "");
  const g = `sg-${uid}`;
  const f = `sf-${uid}`;
  return (
    <svg width={150} height={120} viewBox="0 0 120 120" role="img" aria-label="ANTEX shield emblem">
      <defs>
        <linearGradient id={g} x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#93c5fd" />
          <stop offset="50%" stopColor="#60a5fa" />
          <stop offset="100%" stopColor="#3b82f6" />
        </linearGradient>
        <linearGradient id={f} x1="0%" y1="0%" x2="0%" y2="100%">
          <stop offset="0%" stopColor="#3b82f6" stopOpacity="0.16" />
          <stop offset="100%" stopColor="#0b1220" stopOpacity="0.92" />
        </linearGradient>
      </defs>
      <path
        d="M60 12 L102 28 V58 C102 82 84 99 60 108 C36 99 18 82 18 58 V28 Z"
        fill={`url(#${f})`}
        stroke={`url(#${g})`}
        strokeWidth={3.2}
        strokeLinejoin="round"
      />
      <path
        d="M60 22 L92 34 V58 C92 77 78 90 60 98 C42 90 28 77 28 58 V34 Z"
        fill="none"
        stroke={`url(#${g})`}
        strokeWidth={1.3}
        strokeOpacity={0.5}
      />
      <circle cx="60" cy="58" r="11" fill="#0b1220" stroke={`url(#${g})`} strokeWidth={2.2} />
      <circle cx="60" cy="58" r="3.8" fill={`url(#${g})`} />
    </svg>
  );
}

export function Setup({ loopback, tokenFile, onDone }: { loopback: boolean; tokenFile?: string | null; onDone: () => void }) {
  const [step, setStep] = useState(0);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [tok, setTok] = useState("");
  const [roe, setRoe] = useState<string[]>(DEFAULT_ROE);
  const [admin, setAdmin] = useState<string | null>(null);
  const [approver, setApprover] = useState<string | null>(null);
  const [au, setAu] = useState("admin"), [ap, setAp] = useState(""), [ap2, setAp2] = useState("");
  const [pu, setPu] = useState(""), [pp, setPp] = useState("");
  const [a, setA] = useState<Answers>(initial);
  const [pv, setPv] = useState<Preview | null>(null);
  const [done, setDone] = useState<Done | null>(null);

  const run = async (fn: () => Promise<void>) => {
    setErr(null);
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const enter = async () => {
    const s = await setupApi.state();
    setRoe(s.roe?.length ? s.roe : DEFAULT_ROE);
    setAdmin(s.admin);
    setApprover(s.approver);
    setStep(s.admin ? 2 : 1); // resume after a reload
  };

  // Loopback: no token needed, go straight in.
  useEffect(() => {
    if (loopback) void run(enter);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const setO = (k: keyof Answers["origin"], v: string) => setA({ ...a, origin: { ...a.origin, [k]: v } });
  const setD = (i: number, patch: Partial<Answers["decoys"][number]>) =>
    setA({ ...a, decoys: a.decoys.map((d, j) => (j === i ? { ...d, ...patch } : d)) });
  const back = () => {
    setErr(null);
    setStep(Math.max(admin ? 2 : 0, step - 1));
  };
  const next = (
    <button className="btn btn-primary" disabled={busy} onClick={() => void run(async () => setStep(step + 1))}>
      Next <ChevronRight size={14} />
    </button>
  );
  const nav = (n: ReactNode) => (
    <div className="sw-actions">
      <button className="btn" disabled={busy || step <= (admin ? 2 : 0)} onClick={back}>Back</button>
      {n}
    </div>
  );

  const doPreview = () =>
    run(async () => {
      const p = await setupApi.preview(a);
      setPv(p);
      setStep(6);
    });

  async function doPreviewInline() {
    const p = await setupApi.preview(a);
    setPv(p);
    setStep(6);
  }

  const stepper = useMemo(
    () => (
      <ol className="sw-stages">
        {STEPS.map((label, i) => (
          <li key={label} className={i === step ? "current" : i < step ? "done" : ""}>
            <span className="sw-stage-num">{i < step ? <Check size={12} /> : i + 1}</span>
            {label}
          </li>
        ))}
      </ol>
    ),
    [step],
  );

  let body: ReactNode = null;
  if (step === 0) {
    body = (
      <>
        <div className="sw-hero"><ShieldHero /></div>
        <h2><KeyRound size={18} /> Enter the setup token</h2>
        <p>
          {loopback
            ? "Connecting from this machine: no setup token is required."
            : `The control plane printed a one-time setup token when it started: open the container log and copy the line ANTEX setup token: ... . It is also in ${tokenFile ? `the file ${tokenFile} (path as seen inside the container)` : "the setup-token file in the control data directory"}. From the host itself no token is needed.`}
        </p>
        {!loopback && (
          <Field label="Setup token">
            <input
              className="input mono"
              value={tok}
              onChange={(e) => setTok(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && tok && !busy && void run(async () => { setToken(tok); await enter(); })}
              autoFocus
              autoComplete="off"
            />
          </Field>
        )}
        <div className="sw-actions">
          {!loopback && (
            <button
              className="btn btn-primary"
              disabled={!tok || busy}
              onClick={() => void run(async () => { setToken(tok); await enter(); })}
            >
              Unlock <ChevronRight size={14} />
            </button>
          )}
        </div>
      </>
    );
  } else if (step === 1) {
    body = (
      <>
        <h2>Create administrator</h2>
        <p>Create the first administrator. This person drafts the engagement deception policy.</p>
        <div className="sw-grid">
          <Field label="Username">
            <input className="input mono" value={au} onChange={(e) => setAu(e.target.value.toLowerCase())} autoComplete="username" />
          </Field>
          <Field label="Password (min 12 characters)">
            <input className="input mono" type="password" value={ap} onChange={(e) => setAp(e.target.value)} autoComplete="new-password" />
          </Field>
          <Field label="Confirm password">
            <input className="input mono" type="password" value={ap2} onChange={(e) => setAp2(e.target.value)} autoComplete="new-password" />
          </Field>
        </div>
        {ap && ap2 && ap !== ap2 && <div className="notice notice-error">Passwords differ.</div>}
        <div className="sw-actions">
          <button
            className="btn btn-primary"
            disabled={busy || !au || ap.length < 12 || ap !== ap2}
            onClick={() => void run(async () => { await setupApi.admin(au, ap); setAdmin(au); setStep(2); })}
          >
            Create admin <ChevronRight size={14} />
          </button>
        </div>
      </>
    );
  } else if (step === 2) {
    body = (
      <>
        <h2>Engagement</h2>
        <p>Name the engagement and list the domains you own. Every decoy and canary name must sit under one of them.</p>
        <div className="sw-grid">
          <Field label="Engagement name" hint="Lowercase, e.g. home-nas-2026q4.">
            <input className="input mono" value={a.engagement} onChange={(e) => setA({ ...a, engagement: e.target.value.toLowerCase() })} />
          </Field>
          <Field label="Defender-owned domains" hint="Comma or space separated, e.g. lab.example.com.">
            <input className="input mono" value={a.owned_domains} onChange={(e) => setA({ ...a, owned_domains: e.target.value })} />
          </Field>
        </div>
        <div className="sw-panel">
          <strong>Rules of engagement (binding)</strong>
          <ul className="sw-rules">{roe.map((r) => <li key={r}>{r}</li>)}</ul>
        </div>
        <label className="sw-check">
          <input type="checkbox" checked={a.roe_ack} onChange={(e) => setA({ ...a, roe_ack: e.target.checked })} />
          I acknowledge these rules and confirm I own or am contracted to defend every domain above.
        </label>
        {nav(
          <button
            className="btn btn-primary"
            disabled={busy || !a.engagement || !a.owned_domains.trim() || !a.roe_ack}
            onClick={() => void run(async () => setStep(3))}
          >
            Next <ChevronRight size={14} />
          </button>,
        )}
      </>
    );
  } else if (step === 3) {
    body = (
      <>
        <h2>Protected origin</h2>
        <p>The edge sits in front of your real application and forwards everyone to it (fail-open).</p>
        <div className="sw-grid">
          <Field label="Upstream URL (the app the edge proxies)" hint="e.g. http://192.0.2.20:8080">
            <input className="input mono" value={a.origin.upstream} onChange={(e) => setO("upstream", e.target.value)} />
          </Field>
          <Field label="Edge listen address" hint="Inside Docker keep 0.0.0.0:8080 and publish the port in compose. Avoid DSM ports 80/443/5000/5001.">
            <input className="input mono" value={a.origin.listen} onChange={(e) => setO("listen", e.target.value)} />
          </Field>
          <Field label="Trusted proxies (X-Forwarded-For)" hint="IPs of reverse proxies in front of the edge, comma separated. Leave empty if clients connect directly.">
            <input className="input mono" value={a.origin.trusted_xff} onChange={(e) => setO("trusted_xff", e.target.value)} />
          </Field>
        </div>
        {nav(
          <button
            className="btn btn-primary"
            disabled={busy || !a.origin.upstream || !a.origin.listen}
            onClick={() => void run(async () => setStep(4))}
          >
            Next <ChevronRight size={14} />
          </button>,
        )}
      </>
    );
  } else if (step === 4) {
    body = (
      <>
        <h2>Decoys</h2>
        <p>Decoy listeners have no real service behind them: every connection is suspect. Each one speaks its real protocol; in observe mode it refuses everyone, in deceive mode it opens up to weak or planted credentials. On a NAS, DSM already owns 22, 445 and 5000/5001, so SSH and SMB default to 2222 and 1445 (publish them on other host ports in .env if you like).</p>
        {a.decoys.map((d, i) => (
          <div className="sw-row" key={d.kind}>
            <input type="checkbox" aria-label={`enable ${d.kind}`} checked={d.on} onChange={(e) => setD(i, { on: e.target.checked })} />
            <span className="mono" title={DECOY_KIND_INFO[d.kind as keyof typeof DECOY_KIND_INFO]?.label}>{d.kind}</span>
            <input className="input mono sw-host" aria-label={`${d.kind} host`} value={d.host} onChange={(e) => setD(i, { host: e.target.value })} />
            <input className="input mono" aria-label={`${d.kind} port`} type="number" value={d.port} onChange={(e) => setD(i, { port: Number(e.target.value) })} />
          </div>
        ))}
        <Field label="LAN address of this host (optional)" hint="The IP or name your network uses to reach this NAS, e.g. 192.0.2.130. Inside Docker ANTEX cannot see it; with it, Surfaces shows exactly where the console, the edge and each decoy are reachable. Prefilled from the address your browser used; change it later on Surfaces > Decoys.">
          <input className="input mono" value={a.advertise_host} onChange={(e) => setA({ ...a, advertise_host: e.target.value })} placeholder="192.0.2.130" />
        </Field>
        {nav(next)}
      </>
    );
  } else if (step === 5) {
    body = approver ? (
      <>
        <h2>Approver</h2>
        <div className="notice notice-ok">Approver account {approver} exists.</div>
        {nav(
          <button className="btn btn-primary" disabled={busy} onClick={() => void doPreview()}>
            Review policy <ChevronRight size={14} />
          </button>,
        )}
      </>
    ) : (
      <>
        <h2>Approver</h2>
        <p>Two-person signing needs a drafter and a different approver. Create the second person now; they sign the draft later.</p>
        <div className="sw-grid">
          <Field label="Approver username">
            <input className="input mono" value={pu} onChange={(e) => setPu(e.target.value.toLowerCase())} autoComplete="off" />
          </Field>
          <Field label="Approver password (min 12 characters)">
            <input className="input mono" type="password" value={pp} onChange={(e) => setPp(e.target.value)} autoComplete="new-password" />
          </Field>
        </div>
        {nav(
          <button
            className="btn btn-primary"
            disabled={busy || !pu || pp.length < 12 || pu === admin}
            onClick={() => void run(async () => { await setupApi.approver(pu, pp); setApprover(pu); await doPreviewInline(); })}
          >
            Create approver and review <ChevronRight size={14} />
          </button>,
        )}
      </>
    );
  } else if (step === 6 && pv) {
    body = (
      <>
        <h2>Review policy</h2>
        <p>
          Generated policy. It is saved as a DRAFT drafted by {admin}, in mode <strong>{pv.mode}</strong> (classify and log only; the real app serves everyone).
        </p>
        {pv.errors.length ? (
          <div className="notice notice-error">Validation: {pv.errors.join("; ")}</div>
        ) : (
          <div className="notice notice-ok">Validated: no errors.</div>
        )}
        <div className="sw-block">
          <div className="sw-block-title">Policy YAML</div>
          <pre className="sw-yaml" aria-label="generated policy">{pv.yaml}</pre>
          <div className="sw-hash">sha256 {pv.hash}</div>
        </div>
        <div className="sw-actions">
          <button className="btn" disabled={busy} onClick={() => setStep(2)}>Edit answers</button>
          <button
            className="btn btn-primary"
            disabled={busy || pv.errors.length > 0}
            onClick={() => void run(async () => { setDone(await setupApi.complete(a, pv.hash)); setStep(7); })}
          >
            Save draft and finish <ChevronRight size={14} />
          </button>
        </div>
      </>
    );
  } else if (step === 7 && done) {
    body = (
      <>
        <h2>Hand off</h2>
        <div className="notice notice-ok">
          Setup complete. Draft {done.hash.slice(0, 12)} saved by {done.drafter}, mode {done.mode}.
        </div>
        <p style={{ marginTop: 12 }}>
          Next: sign in as <strong>{done.approver}</strong> (the approver) and sign the draft in System &gt; Policy. Deception cannot go live until the approver has signed it; until then the edge is a plain proxy and the decoys stay down. Restart the edge, engine and decoys containers after signing only if you changed ports.
        </p>
        <div className="sw-actions">
          <button className="btn btn-primary" onClick={onDone}>Go to sign in <ChevronRight size={14} /></button>
        </div>
      </>
    );
  }

  return (
    <div className="sw-shell">
      <header className="sw-header">
        <div className="sw-brand">
          <span className="brand-icon"><Shield size={16} /></span> ANTEX configuration
        </div>
      </header>
      <div className="sw-body">
        <aside className="sw-rail">
          {stepper}
          <p className="sw-rail-note">
            Nothing goes live until two people have signed the policy. Until then the edge forwards everyone and decoys stay down.
          </p>
        </aside>
        <main className="sw-main">
          {err && (
            <div className="sw-errors" role="alert">
              <AlertTriangle size={14} />
              <div>{err}</div>
            </div>
          )}
          <section className="sw-card">{body}</section>
        </main>
      </div>
    </div>
  );
}
