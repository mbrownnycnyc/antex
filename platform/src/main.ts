// ANTEX launcher: node platform/src/main.ts <role>
//   control  control plane API + console           ANTEX_CONTROL_LISTEN (127.0.0.1:8950), ANTEX_DATA_DIR
//   edge     reverse proxy per protected app        ANTEX_CONTROL_URL, ANTEX_ENGINE_URL
//   engine   shadow data plane (engine/)            ANTEX_ENGINE_CONFIG
//   decoys   decoy fleet from the policy             ANTEX_DECOY_SCOPE (same_host|adjacent|all), ANTEX_DECOY_MANAGE_ADDRESSES=1,
//                                                    ANTEX_DECOY_INTERFACE (eth0), ANTEX_DECOY_ROUTE_TABLE (4210)
// LLM (engine role): ANTEX_LLM_URL + ANTEX_LLM_MODEL (+ ANTEX_LLM_KEY | ANTEX_LLM_KEY_FILE, and per-node _KEY / _KEY_FILE)
//   all      everything in one process + demo origin (local lab)
// Shared: ANTEX_SECRET (>= 16 chars, same on edge/engine/decoys), ANTEX_EDGE_TOKEN, ANTEX_INGEST_TOKEN,
//         ANTEX_TLS_CERT + ANTEX_TLS_KEY (PEM paths; control console serves HTTPS, cookies Secure), ANTEX_POLICY_PUBKEY (optional pin), ANTEX_BOOTSTRAP_USERS="name:role:password,..." (optional).
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { loadSetupRecord } from "./control/setup.ts";
import { tlsFromEnv } from "./shared/tls.ts";
import { randomBytes } from "node:crypto";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Server } from "node:net";
import { createEngine, type EngineConfig } from "../../engine/src/server.ts";
import { watchConfig } from "../../engine/src/configFile.ts";
import { ContainerAudit, inContainer } from "../../engine/src/containerAudit.ts";
import { Sandbox, sandboxFromEnv } from "../../engine/src/sandbox.ts";
import { GtfoHook, Hub } from "./control/hub.ts";
import { antexWipeKeep, createControl, type Role } from "./control/server.ts";
import { applyPendingWipe } from "./control/wipe.ts";
import { createEdge } from "./edge/edge.ts";
import { createStreamEdge, type StreamEdge } from "./edge/stream/edge.ts";
import { createSipRelay } from "./edge/stream/sip.ts";
import { EdgeRuntime } from "./edge/runtime.ts";
import { DecoyFleet, type FleetScope } from "./decoys/fleet.ts";
import { AddressManager } from "./decoys/addresses.ts";
import { llmFromEnv } from "../../engine/src/llm.ts";
import { createOrigin } from "./demo/origin.ts";
import { contentItems } from "./shared/content.ts";
import { GtfoShipper } from "./control/gtfoship.ts";
import { Tradecraft } from "./control/tradecraft.ts";
import { LogShipper } from "./control/logship.ts";
import { HttpLink, LocalLink, type Link } from "./shared/link.ts";
import { mkEvent, type AntexEvent } from "./shared/events.ts";
import { localRoleInfo } from "./shared/netinfo.ts";
import { appOrigin, type Policy } from "./shared/policy.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const role = process.argv[2] ?? "all";
const env = (k: string, d?: string) => (process.env[k] ? process.env[k] : d); // empty counts as unset
const log = (s: string) => process.stdout.write(`${new Date().toISOString()} antex[${role}] ${s}\n`);
const dataDir = resolve(env("ANTEX_DATA_DIR", join(ROOT, "data"))!);
mkdirSync(dataDir, { recursive: true });
// "Delete all data" / restore (console or tools/Reset-AntexData): applied here, before anything reads the
// data dir. Only the control role owns the data dir (the other roles mount it read-only).
if (role === "control" || role === "all") {
  const wiped = applyPendingWipe(dataDir, { keep: antexWipeKeep(dataDir, process.env), maxBackups: Number(env("ANTEX_WIPE_BACKUPS", "3")), log });
  if (wiped.applied) rmSync(join(dataDir, "sessions.json"), { force: true }); // a restore must not bring old sign-ins back
}

// Local secrets: generated once per data dir unless supplied (production supplies them).
// Only control/all create the file; edge/engine/decoys sharing the data dir wait for it to appear.
async function secrets(): Promise<{ secret: string; edgeToken: string; ingestToken: string }> {
  const f = join(dataDir, "secrets.json");
  const supplied = ["ANTEX_SECRET", "ANTEX_EDGE_TOKEN", "ANTEX_INGEST_TOKEN"].every((k) => env(k));
  const creator = role === "control" || role === "all";
  if (!supplied && !creator && !existsSync(f)) { log(`waiting for ${f} (written by the control role)`); while (!existsSync(f)) await new Promise((r) => setTimeout(r, 2_000)); }
  const s = existsSync(f) ? JSON.parse(readFileSync(f, "utf8")) : { secret: randomBytes(24).toString("base64url"), edgeToken: randomBytes(24).toString("base64url"), ingestToken: randomBytes(24).toString("base64url") };
  if (!existsSync(f) && !supplied) { writeFileSync(f + ".tmp", JSON.stringify(s, null, 1), { mode: 0o600 }); renameSync(f + ".tmp", f); }
  const out = { secret: env("ANTEX_SECRET", s.secret)!, edgeToken: env("ANTEX_EDGE_TOKEN", s.edgeToken)!, ingestToken: env("ANTEX_INGEST_TOKEN", s.ingestToken)! };
  for (const [k, v] of Object.entries(out)) if (v.length < 16) { log(`fatal: ${k} must be at least 16 characters`); process.exit(2); }
  return out;
}
const S = await secrets();
const features = (env("ANTEX_FEATURES", "") ?? "").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
// Liveness file for container healthchecks (edge/engine/decoys have no fixed probe port).
const alivePath = env("ANTEX_ALIVE_FILE", "/tmp/antex-alive")!;
setInterval(() => { try { writeFileSync(alivePath, String(Date.now())); } catch { /* read-only fs: healthcheck disabled */ } }, 10_000).unref();
const hostPort = (l: string): [string, number] => { const i = l.lastIndexOf(":"); return [l.slice(0, i), Number(l.slice(i + 1))]; };
// A bind failure (port taken, privileged port, address not on this host) names the listener, then exits
// non-zero so the restart policy retries; it is never an anonymous uncaught exception.
const listen = (srv: Server, l: string, what: string) => new Promise<void>((r, reject) => {
  const [h, p] = hostPort(l);
  if (!Number.isInteger(p) || p < 0 || p > 65_535) return reject(new Error(`${what}: invalid listen address "${l}" (want host:port)`));
  srv.once("error", (e: NodeJS.ErrnoException) => reject(new Error(`${what} cannot listen on ${l}: ${e.code ?? e.message}`)));
  srv.listen(p, h, () => { log(`${what} listening on ${l}`); r(); });
});

async function startControl(): Promise<Hub> {
  const tls = tlsFromEnv(process.env);
  const hub = new Hub(dataDir);
  const gtfoUrl = env("ANTEX_GTFO_URL");
  const gtfoToken = env("ANTEX_GTFO_TOKEN", S.ingestToken);
  if (gtfoUrl && gtfoToken) {
    hub.gtfoHook = new GtfoHook({ url: gtfoUrl, token: gtfoToken }, hub.leadup, fetch, log);
    log(`GTFO hook: ${gtfoUrl}`);
    if (env("ANTEX_GTFO_TELEMETRY", "1") !== "0") new GtfoShipper({ url: gtfoUrl, token: gtfoToken, eventsPath: join(dataDir, "events.jsonl"), log }).start();
  }
  const lokiUrl = env("ANTEX_LOKI_URL");
  if (lokiUrl) { hub.shipper = new LogShipper({ url: lokiUrl, engagement: () => hub.policy()?.engagement ?? "none", log }); log(`log shipping: ${lokiUrl}`); }
  hub.benignSample = env("ANTEX_BENIGN_SAMPLE") === "1";
  if (hub.benignSample && !hub.gtfoHook) log("WARNING: ANTEX_BENIGN_SAMPLE needs ANTEX_GTFO_URL; no samples are sent");
  // Intel cycle with ARTREKHA (docs/INTEL-CYCLE.md): drafts of what is in force go out, drafts come in.
  const artrekhaUrl = env("ANTEX_ARTREKHA_URL")?.replace(/\/+$/, ""), artrekhaToken = env("ANTEX_ARTREKHA_TOKEN");
  if (!!artrekhaUrl !== !!artrekhaToken) log("WARNING: ANTEX_ARTREKHA_URL and ANTEX_ARTREKHA_TOKEN must be set together; no drafts are sent");
  if ((env("ANTEX_TRADECRAFT_TOKEN")?.length ?? 16) < 16) { log("fatal: ANTEX_TRADECRAFT_TOKEN must be at least 16 characters"); process.exit(2); }
  const tradecraft = new Tradecraft({
    path: join(dataDir, "tradecraft.json"), policy: () => hub.policy(), log, ...(artrekhaUrl && artrekhaToken ? { peer: { url: artrekhaUrl, token: artrekhaToken } } : {}),
    emit: (event, detail, actor) => hub.ingest([mkEvent("control", { event, client: "control", detail, actor })]),
  });
  if (artrekhaUrl && artrekhaToken) { void tradecraft.sync(); setInterval(() => void tradecraft.sync(), 60_000).unref(); log(`intel cycle: drafts go to ${artrekhaUrl}`); }
  process.on("exit", () => hub.engage.flush());
  if (hub.stateWarning) { log(`WARNING: ${hub.stateWarning}`); hub.ingest([mkEvent("control", { event: "state_quarantined", client: "control", detail: hub.stateWarning })]); }
  const { server, accounts, ensureSetupToken } = createControl(hub, { tradecraft, tradecraftToken: env("ANTEX_TRADECRAFT_TOKEN"), dataDir, ingestToken: S.ingestToken, webDir: join(ROOT, "web", "dist"), features, log, tls,
    // Exit after a delete/restore request: Docker (restart: unless-stopped) starts the console again and the
    // request is applied first thing. Run by hand, start it again yourself.
    restart: () => { log("exiting to apply the data request; restart: unless-stopped brings the console back"); process.exit(0); } });
  for (const spec of (env("ANTEX_BOOTSTRAP_USERS", "") ?? "").split(",").filter(Boolean)) {
    const [name, r, ...pw] = spec.split(":");
    try { accounts.create(name, pw.join(":"), r as Role); log(`bootstrap user ${name} (${r})`); } catch { /* exists */ }
  }
  if (!accounts.count) log("first run: open the console to start the setup wizard");
  ensureSetupToken(); // prints "ANTEX setup token: <token>" while the wizard is open (also in <data>/setup-token)
  if (features.length) log(`features: ${features.join(",")}`);
  const consoleListen = env("ANTEX_CONTROL_LISTEN", "127.0.0.1:8950")!;
  await listen(server, consoleListen, tls ? "control plane + console (HTTPS)" : "control plane + console");
  hub.ingest([mkEvent("control", { event: "listener_up", client: "control", kind: "console", listen: consoleListen })]);
  return hub;
}

function linkFor(hub?: Hub): Link {
  return hub ? new LocalLink(hub) : new HttpLink(env("ANTEX_CONTROL_URL", "http://127.0.0.1:8950")!, S.ingestToken, log);
}

async function waitPolicy(rt: EdgeRuntime): Promise<Policy> {
  for (;;) {
    await rt.tick();
    const p = rt.policy();
    if (p) return p;
    await new Promise((r) => setTimeout(r, 2_000));
  }
}

// Engage EAC0003: this container should run one program. Anything else in it is reported (containerAudit.ts).
function startContainerAudit(send: (e: AntexEvent) => void): void {
  if (env("ANTEX_CONTAINER_AUDIT", inContainer() ? "1" : "0") !== "1") return;
  const audit = new ContainerAudit();
  const once = () => {
    try {
      for (const p of audit.scan()) { log(`container audit: unexpected process ${p.pid} ${p.cmdline.slice(0, 120)}`); send(mkEvent(role, { event: "container_audit", client: "control", pid: p.pid, ppid: p.ppid, exe: p.exe, command: p.cmdline.slice(0, 200) })); }
    } catch (e) { log(`container audit: ${(e as Error).message}`); }
  };
  once();
  setInterval(once, 5_000).unref();
}

// Opt-in: serve nothing until the template and at least one persona carry a two-person signature.
const SIGNED_CONTENT = env("ANTEX_REQUIRE_SIGNED_CONTENT") === "1";
async function waitContent(rt: EdgeRuntime, cfg: EngineConfig): Promise<void> {
  for (let said = ""; ; await new Promise((r) => setTimeout(r, 2_000))) {
    await rt.tick();
    const { ok, unsigned } = rt.checkContent(cfg), line = unsigned.join(", ");
    if (line && line !== said) log(`engine content without a valid signature: ${line} (Learn > Engine content)`);
    said = line;
    if (ok) return;
  }
}

async function startEngine(link: Link, rt: EdgeRuntime): Promise<void> {
  // Wizard output (<data>/engine.json) wins over the example. The file is watched: changes apply without a restart.
  const wizardCfg = join(dataDir, "engine.json");
  const cfgFile = () => env("ANTEX_ENGINE_CONFIG") ?? (existsSync(wizardCfg) ? wizardCfg : join(ROOT, "config", "engine.example.json"));
  const cfgPath = cfgFile();
  log(`engine config ${cfgPath}`);
  const cfg = JSON.parse(readFileSync(cfgPath, "utf8")) as EngineConfig;
  cfg.secret = S.secret; cfg.edgeToken = S.edgeToken; cfg.mode = "off";
  let content: EngineConfig = cfg; // the last valid file: what an operator can propose for signing
  const reportContent = () => link.send(mkEvent("engine", { event: "engine_content", client: "control", items: contentItems(content) }));
  reportContent();
  setInterval(reportContent, 300_000).unref(); // a wiped control plane catches up, as with role_info
  if (SIGNED_CONTENT) await waitContent(rt, cfg);
  const { llm, llmFor, keySource } = llmFromEnv(process.env);
  log(llm ? `engine LLM: ${env("ANTEX_LLM_MODEL")} via ${env("ANTEX_LLM_URL")} (key from ${keySource})` : "engine LLM: off (set ANTEX_LLM_URL and ANTEX_LLM_MODEL); decoys answer deterministically");
  const box = sandboxFromEnv(process.env, (p) => readFileSync(p, "utf8"));
  log(box ? `sandbox hand-off: ${[box.url && "http", box.spool && "spool"].filter(Boolean).join(" + ")}` : "sandbox hand-off: off");
  const eng = createEngine(cfg, { sandbox: new Sandbox(box ?? {}), llm, llmFor, onEvent: (e) => link.send({ ...(e as unknown as AntexEvent), component: "engine" }) });
  setInterval(() => { const m = rt.policy()?.mode ?? "off"; if (eng.mode() !== m) { eng.setMode(m); log(`engine mode ${m}`); } }, 2_000);
  watchConfig(cfgFile, eng, env("ANTEX_ENGINE_LISTEN") ? null : cfg.listen, (file, r) => {
    log(r.ok ? `engine config reloaded from ${file}` : `engine config ${file} rejected, the previous one stays: ${r.errors.join("; ")}`);
    if (r.needsRestart.length) log(`engine config: ${r.needsRestart.join(", ")} changes at the next restart`);
    link.send(mkEvent("engine", { event: r.ok ? "config_reload" : "config_rejected", client: "control", errors: r.errors, needs_restart: r.needsRestart }));
  }, {
    seen: (next) => { content = next; reportContent(); },
    ...(SIGNED_CONTENT ? { unsigned: (next: EngineConfig) => { const c = rt.checkContent(next); return c.ok ? [] : c.unsigned; } } : {}),
  });
  const [h, p] = hostPort(env("ANTEX_ENGINE_LISTEN", `127.0.0.1:${cfg.listen.port}`)!);
  await listen(eng.server, `${h}:${p}`, "engine");
}

let beforeExit = async (): Promise<void> => {};
async function startEdges(link: Link, rt: EdgeRuntime, p: Policy): Promise<void> {
  const streams: StreamEdge[] = [];
  for (const app of p.protected_apps) {
    if (appOrigin(app)?.kind !== "http") { streams.push(await startStream(link, rt, app)); continue; }
    const edge = createEdge({ app, policy: rt.policy, secret: S.secret, engineUrl: env("ANTEX_ENGINE_URL", "http://127.0.0.1:8944")!, edgeToken: S.edgeToken, sink: (e) => link.send(e), classifier: rt.classifier, learner: rt.learner, trustForwardedFrom: trustedProxies(), xffOrder: (env("ANTEX_XFF_ORDER") ?? loadSetupRecord(dataDir)?.xff_order) === "rightmost" ? "rightmost" : "leftmost" });
    const edgeListen = env(`ANTEX_LISTEN_${app.name.toUpperCase()}`, app.listen)!;
    await listen(edge.server, edgeListen, `edge[${app.name}] -> ${app.real_origin}`);
    link.send(mkEvent("edge", { event: "listener_up", client: "control", kind: "edge", app: app.name, listen: edgeListen }));
  }
  if (!streams.length) return;
  await rt.addStreams(streams.map((s) => s.core));
  beforeExit = async () => { rt.saveStreams(); await link.flush(); };
  if (role === "all") for (const sig of ["SIGTERM", "SIGINT"] as const) process.prependOnceListener(sig, () => rt.saveStreams());
}
const trustedProxies = () => (env("ANTEX_TRUST_XFF") ?? (loadSetupRecord(dataDir)?.trust_xff ?? []).join(",")).split(",").map((x) => x.trim()).filter(Boolean);

// SSH, RDP, mail and SIP (docs/PROTOCOL-FRONTING.md).
async function startStream(link: Link, rt: EdgeRuntime, app: Policy["protected_apps"][number]): Promise<StreamEdge> {
  const key = app.name.toUpperCase().replace(/[^A-Z0-9]/g, "_"), origin = appOrigin(app);
  if (!origin) throw new Error(`${app.name}: real_origin ${app.real_origin} is not supported`);
  const certFile = env(`ANTEX_TLS_CERT_${key}`), keyFile = env(`ANTEX_TLS_KEY_${key}`);
  if (app.tls === "terminate" && !(certFile && keyFile)) throw new Error(`${app.name}: tls: terminate needs ANTEX_TLS_CERT_${key} and ANTEX_TLS_KEY_${key} (PEM paths)`);
  const edge = createStreamEdge({ app, policy: rt.policy, classifier: rt.classifier, sink: (e) => link.send(e), secret: S.secret, edgeToken: S.edgeToken, engineUrl: env("ANTEX_ENGINE_URL", "http://127.0.0.1:8944")!, trustForwardedFrom: trustedProxies(), log, ...(app.tls === "terminate" ? { tls: { cert: readFileSync(certFile!), key: readFileSync(keyFile!) } } : {}) });
  const at = env(`ANTEX_LISTEN_${key}`, env(`ANTEX_LISTEN_${app.name.toUpperCase()}`, app.listen))!;
  await listen(edge.server, at, `edge[${app.name}] -> ${app.real_origin}`);
  if (origin.kind === "sip") {
    const relay = createSipRelay(edge.core, (m, port, client) => edge.shadow.sipAnswer(m, port, client)), [h, port] = hostPort(at);
    await new Promise<void>((ok, no) => { relay.socket.once("error", (e: NodeJS.ErrnoException) => no(new Error(`edge[${app.name}] cannot listen on udp ${at}: ${e.code}`))); relay.socket.bind(port, h.replace(/^\[|\]$/g, ""), ok); });
    log(`edge[${app.name}] listening on udp ${at}`);
  }
  if ((origin.service === "smtp" || origin.service === "imap") && !app.proxy_protocol) log(`WARNING: ${app.name}: the mail server sees the edge's address for every client, so its SPF, blocklist and relay rules (mynetworks) judge the edge. Set proxy_protocol here and on the server`);
  link.send(mkEvent("edge", { event: "listener_up", client: "control", kind: "edge", app: app.name, listen: at }));
  return edge;
}

function startDecoys(link: Link, rt: EdgeRuntime): DecoyFleet {
  const scope = (env("ANTEX_DECOY_SCOPE", "all") as FleetScope);
  const addresses = new AddressManager({ manage: env("ANTEX_DECOY_MANAGE_ADDRESSES") === "1", defaultInterface: env("ANTEX_DECOY_INTERFACE", "eth0"), table: Number(env("ANTEX_DECOY_ROUTE_TABLE", "4210")), log });
  const fleet = new DecoyFleet({ rt, secret: S.secret, edgeToken: S.edgeToken, engineUrl: env("ANTEX_ENGINE_URL", "http://127.0.0.1:8944")!, sink: (e) => link.send(e), log, scope, addresses });
  fleet.start();
  const shutdown = () => void fleet.stopAll().finally(() => process.exit(0));
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
  log(`decoy fleet started (scope ${scope}${env("ANTEX_DECOY_MANAGE_ADDRESSES") === "1" ? ", managing adjacent addresses" : ""})`);
  return fleet;
}

async function main(): Promise<void> {
  log(`node ${process.version}, data ${dataDir}`);
  // Network self-awareness: each role reports its interfaces, container status, port publications and
  // the advertised host (shared/netinfo.ts); repeated so a restarted control plane catches up.
  const report = (send: (e: AntexEvent) => void) => {
    const once = () => { const i = localRoleInfo(role); send(mkEvent(role, { event: "role_info", client: "control", ...i })); };
    once();
    setInterval(once, 300_000).unref();
  };
  if (role === "control") { const h = await startControl(); report((e) => h.ingest([e])); startContainerAudit((e) => h.ingest([e])); return; }
  const hub = role === "all" ? await startControl() : undefined;
  const link = linkFor(hub);
  report((e) => link.send(e));
  startContainerAudit((e) => link.send(e));
  const rt = new EdgeRuntime(link, S.secret, env("ANTEX_POLICY_PUBKEY"), log);
  if (role === "all" && env("ANTEX_DEMO_ORIGIN", "1") === "1") await listen(createOrigin(), env("ANTEX_DEMO_ORIGIN_LISTEN", "127.0.0.1:8081")!, "demo origin");
  if (role === "engine" || role === "all") { const up = startEngine(link, rt); if (role === "engine" || !SIGNED_CONTENT) await up; else up.catch((e) => { log(`fatal: ${(e as Error).stack}`); process.exit(1); }); } // the real app never waits for a signature
  if (role === "engine") { rt.start(); return; }
  log("waiting for a signed policy (draft + second-person sign in the console)");
  const p = await waitPolicy(rt);
  rt.start();
  if (role === "edge" || role === "all") await startEdges(link, rt, p);
  if (role === "decoys" || role === "all") startDecoys(link, rt);
  if (!["edge", "decoys", "all"].includes(role)) { log(`unknown role ${role}`); process.exit(2); }
}

process.on("unhandledRejection", (e) => log(`unhandled rejection: ${(e as Error)?.stack ?? e}`));
process.on("uncaughtException", (e) => { log(`fatal uncaught: ${e.stack}`); process.exit(1); }); // the container restart policy brings it back
if (role !== "decoys" && role !== "all") for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => { setTimeout(() => process.exit(0), 2_000); void beforeExit().finally(() => process.exit(0)); });
main().catch((e) => { log(`fatal: ${(e as Error).stack}`); process.exit(1); });
