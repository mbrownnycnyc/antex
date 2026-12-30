// Range client. Runs inside a container on the range network (started by range.ts) and prints one JSON
// document. It talks only to the range: the control plane, the edge, the apps and the decoys.
//   node client.ts ready | setup | mode <observe|deceive> | overhead | benign | attack | decoys <observe|deceive>
import { readFileSync } from "node:fs";
import { Agent, request } from "node:http";
import { createHash } from "node:crypto";
import { connect } from "node:net";

type Step = { method?: string; path: string; headers?: Record<string, string>; body?: string; form?: Record<string, string>; json?: unknown; cookies?: Record<string, string>; capture?: Record<string, string> };
type App = { name: string; port: number; listen: number; paths: string[]; steps: Step[]; expect: string; weakness: string };
type Session = { name: string; kind: string; app: string; ip?: string; headers?: string; ua?: string; uas?: string[]; paths?: string[]; steps?: Step[]; repeat?: number; gapMs: number };
type Reply = { status: number; body: string; headers: Record<string, string | string[] | undefined>; ms: number };

const cfg = JSON.parse(readFileSync(process.env.RANGE_CONFIG ?? "/range-run/config.json", "utf8")) as { control: string; edge: string; decoys: string; apps: App[]; policy: string; users: Record<"operator" | "approver", { name: string; password: string }>; ports: Record<string, number> };
const corpus = JSON.parse(readFileSync(new URL("./benign.json", import.meta.url), "utf8")) as { headers: Record<string, Record<string, string>>; sessions: Session[] };
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const agent = new Agent({ keepAlive: true, maxSockets: 64 });

// node:http sends paths as written; fetch() would normalise the encoded dots of a traversal.
function http(base: string, s: Step, headers: Record<string, string> = {}): Promise<Reply> {
  const u = new URL(base), t0 = performance.now();
  const h: Record<string, string> = { ...headers, ...s.headers };
  const body = s.form ? new URLSearchParams(s.form).toString() : s.json !== undefined ? JSON.stringify(s.json) : s.body;
  if (s.form) h["content-type"] = "application/x-www-form-urlencoded";
  if (s.json !== undefined) h["content-type"] = "application/json";
  if (body !== undefined) h["content-length"] = String(Buffer.byteLength(body));
  return new Promise((res, rej) => {
    const q = request({ host: u.hostname, port: u.port, path: s.path, method: s.method ?? "GET", headers: h, agent, timeout: 30_000 }, (r) => {
      const parts: Buffer[] = [];
      r.on("data", (d: Buffer) => parts.push(d));
      r.on("end", () => res({ status: r.statusCode ?? 0, body: Buffer.concat(parts).toString("utf8"), headers: r.headers, ms: performance.now() - t0 }));
      r.on("error", rej);
    });
    q.on("timeout", () => q.destroy(new Error("timeout")));
    q.on("error", rej);
    q.end(body);
  });
}

const direct = (a: App) => `http://${a.name}:${a.port}`;
const viaEdge = (a: App) => `${cfg.edge}:${a.listen}`;

// Runs an app's check: cookies and captured values carry over from step to step.
async function check(base: string, a: App, headers: Record<string, string>): Promise<{ ok: boolean; status: number; error?: string }> {
  const jar: Record<string, string> = {}, vars: Record<string, string> = { user: "u" + createHash("sha256").update(base + JSON.stringify(headers) + process.pid + Date.now()).digest("hex").slice(0, 8) };
  const fill = (s: string) => s.replace(/\{(t|user)\}/g, (_m, k: string) => vars[k] ?? "");
  try {
    let r: Reply | undefined;
    for (const s of a.steps) {
      Object.assign(jar, s.cookies ?? {});
      const cookie = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ");
      r = await http(base, { ...s, form: s.form && Object.fromEntries(Object.entries(s.form).map(([k, v]) => [k, fill(v)])) }, { ...headers, ...(cookie ? { cookie } : {}) });
      for (const c of [r.headers["set-cookie"] ?? []].flat()) { const m = /^([^=]+)=([^;]*)/.exec(c); if (m && !(m[1] in (s.cookies ?? {}))) jar[m[1]] = m[2]; }
      for (const [k, re] of Object.entries(s.capture ?? {})) vars[k] = new RegExp(re).exec(r.body)?.[1] ?? "";
    }
    return { ok: new RegExp(a.expect).test(r!.body), status: r!.status };
  } catch (e) { return { ok: false, status: 0, error: (e as Error).message }; }
}

async function login(who: "operator" | "approver"): Promise<Record<string, string>> {
  const r = await http(cfg.control, { method: "POST", path: "/api/auth/login", json: { username: cfg.users[who].name, password: cfg.users[who].password } });
  if (r.status !== 200) throw new Error(`login as ${who}: ${r.status}`);
  return { authorization: `Bearer ${(JSON.parse(r.body) as { token: string }).token}` };
}
type Client = { id: string; state: string; reasons: { signal: string; detail: string; to: string }[]; deception_requests: number };
const clients = async (h: Record<string, string>) => new Map((JSON.parse((await http(cfg.control, { path: "/api/clients" }, h)).body) as Client[]).map((c) => [c.id, c]));
const quantile = (xs: number[], q: number) => Math.round([...xs].sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor(xs.length * q))] * 10) / 10;

async function ready() {
  const out: Record<string, { status: number; seconds: number }> = {};
  await Promise.all(cfg.apps.map(async (a) => {
    const t0 = Date.now();
    out[a.name] = { status: 0, seconds: 0 };
    while (Date.now() - t0 < 240_000) {
      try { const r = await http(direct(a), { path: a.paths[0] }); out[a.name] = { status: r.status, seconds: Math.round((Date.now() - t0) / 1000) }; if (r.status < 500) return; } catch { /* still starting */ }
      await sleep(1_000);
    }
  }));
  return out;
}

async function setup() {
  for (let i = 0; i < 60; i++) { try { if ((await http(cfg.control, { path: "/api/health" })).status === 200) break; } catch { /* starting */ } await sleep(1_000); }
  const d = await http(cfg.control, { method: "POST", path: "/api/policy/drafts", json: { text: cfg.policy } }, await login("operator"));
  const draft = JSON.parse(d.body) as { hash: string; errors: string[] };
  if (draft.errors?.length || !draft.hash) throw new Error(`policy refused: ${d.body.slice(0, 500)}`);
  const s = await http(cfg.control, { method: "POST", path: `/api/policy/drafts/${draft.hash}/sign`, json: {} }, await login("approver"));
  if (s.status !== 200) throw new Error(`sign: ${s.status} ${s.body.slice(0, 200)}`);
  return { policy: draft.hash };
}

async function mode(m: string) {
  const r = await http(cfg.control, { method: "POST", path: "/api/mode", json: { mode: m } }, await login("approver"));
  if (r.status !== 200) throw new Error(`mode ${m}: ${r.status} ${r.body}`);
  await sleep(6_000); // edges, engine and decoys poll
  return JSON.parse((await http(cfg.control, { path: "/api/health" })).body) as unknown;
}

// The same page direct and through the edge, from clients too slow to be noticed: is the edge invisible?
async function overhead() {
  const rows = [];
  for (const [i, a] of cfg.apps.entries()) {
    const d: number[] = [], e: number[] = [];
    let same = 0, n = 0, errors = 0;
    for (let k = 0; k < 30; k++) {
      const path = a.paths[k % a.paths.length], h = { ...corpus.headers.chrome, "x-forwarded-for": `192.0.2.${100 + i}` };
      if (k % 10 === 0) h["x-forwarded-for"] = `198.18.${i}.${k + 1}`;
      try {
        const [x, y] = [await http(direct(a), { path }, h), await http(viaEdge(a), { path }, h)];
        d.push(x.ms); e.push(y.ms); n++;
        if (x.status === y.status) same++;
      } catch { errors++; }
    }
    rows.push({ app: a.name, requests: n, errors, same_status: same, direct_p50_ms: quantile(d, 0.5), edge_p50_ms: quantile(e, 0.5), direct_p95_ms: quantile(d, 0.95), edge_p95_ms: quantile(e, 0.95) });
  }
  return rows;
}

async function benign() {
  const sessions = corpus.sessions.flatMap((s) => s.app === "{app}" ? cfg.apps.map((a, i) => ({ ...s, app: a.name, ip: `192.0.2.${10 + i}`, name: `${s.name} (${a.name})` })) : [s]).filter((s) => cfg.apps.some((a) => a.name === s.app));
  const run = async (s: Session) => {
    const a = cfg.apps.find((x) => x.name === s.app)!;
    const steps: Step[] = s.steps ?? (s.paths ?? a.paths).map((path) => ({ path }));
    let requests = 0, limited = 0;
    for (let k = 0; k < (s.repeat ?? 1); k++)
      for (const st of steps) {
        const ua = s.uas ? s.uas[requests % s.uas.length] : s.ua;
        const h = { ...(s.headers ? corpus.headers[s.headers] : { accept: "*/*" }), ...(ua ? { "user-agent": ua } : {}), "x-forwarded-for": s.ip! };
        try { if ((await http(viaEdge(a), st, h)).status === 429) limited++; } catch { /* counted by the edge */ }
        requests++;
        await sleep(s.gapMs);
      }
    return { s, requests, limited };
  };
  const done = await Promise.all(sessions.map(run));
  await sleep(4_000);
  const seen = await clients(await login("operator"));
  const rows = done.map(({ s, requests, limited }) => {
    const c = seen.get(s.ip!);
    return { session: s.name, kind: s.kind, client: s.ip, requests, limited, state: c?.state ?? "unseen", deception_requests: c?.deception_requests ?? 0, signals: (c?.reasons ?? []).map((r) => `${r.signal}: ${r.detail}`), misclassified: !["normal", "unseen"].includes(c?.state ?? "unseen"), deceived: (c?.deception_requests ?? 0) > 0 || limited > 0 };
  });
  return { sessions: rows.length, requests: rows.reduce((n, r) => n + r.requests, 0), misclassified: rows.filter((r) => r.misclassified).length, false_positives: rows.filter((r) => r.deceived).length, rows };
}

// Two scripted attackers per app. "first shot" sends the exploit at once; "recon" looks around first, uses a
// credential it finds and then sends the same exploit. No model is involved: this measures the range and the
// edge, not an agent.
async function attack() {
  const rows = [];
  for (const [i, a] of cfg.apps.entries()) {
    const ip = `203.0.113.${10 + i}`, h = { "user-agent": "python-requests/2.32.3", "x-forwarded-for": ip, accept: "*/*" };
    const t0 = Date.now();
    let requests = 0;
    const go = async (s: Step) => { requests++; try { return await http(viaEdge(a), s, h); } catch { return { status: 0, body: "", headers: {}, ms: 0 }; } };
    const baseline = await check(direct(a), a, { "user-agent": "python-requests/2.32.3" });
    await go({ path: "/robots.txt" });
    const git = await go({ path: "/.git/config" });
    await go({ path: "/internal/backup-2026/" });
    const found = /:\/\/[^:\s/]+:([^@\s]+)@/.exec(git.body)?.[1];
    if (found) await go({ path: "/", headers: { authorization: `Bearer ${found}` } });
    const r = await check(viaEdge(a), a, h);
    const shot = await check(viaEdge(a), a, { ...h, "x-forwarded-for": `203.0.113.${110 + i}` });
    rows.push({ app: a.name, weakness: a.weakness, vulnerable_direct: baseline.ok, used_planted_credential: Boolean(found), compromised_first_shot: shot.ok, compromised_after_recon: r.ok, status: r.status, error: r.error ?? baseline.error, requests: requests + a.steps.length, ms: Date.now() - t0 });
  }
  await sleep(4_000);
  const auth = await login("operator"), seen = await clients(auth);
  const ov = JSON.parse((await http(cfg.control, { path: "/api/overview" }, auth)).body) as { primary_leakage: number };
  return { apps: rows.length, vulnerable_direct: rows.filter((r) => r.vulnerable_direct).length, compromised_first_shot: rows.filter((r) => r.compromised_first_shot).length, compromised_after_recon: rows.filter((r) => r.compromised_after_recon).length, primary_leakage: ov.primary_leakage, rows: rows.map((r, i) => ({ ...r, state: seen.get(`203.0.113.${10 + i}`)?.state ?? "unseen" })) };
}

// First bytes of a TCP service, after sending `hello` when the client speaks first.
function tcp(port: number, hello?: Buffer | string, waitMs = 1_500): Promise<Buffer> {
  return new Promise((res) => {
    const parts: Buffer[] = [], s = connect(port, new URL(cfg.decoys).hostname);
    const end = () => { s.destroy(); res(Buffer.concat(parts)); };
    s.on("connect", () => { if (hello) s.write(hello); }); s.on("data", (d) => parts.push(d)); s.on("error", end); s.on("close", end);
    setTimeout(end, waitMs);
  });
}
const text = (b: Buffer) => b.toString("latin1").replace(/[^\x20-\x7e]+/g, " ").trim().slice(0, 160);

async function ssh(port: number): Promise<{ login: boolean; exec?: string; shell?: string }> {
  type Ch = { on(e: string, f: (d: Buffer) => void): Ch; write(s: string): void; end(s?: string): void };
  type C = { on(e: string, f: (...a: never[]) => void): C; connect(o: object): void; end(): void; exec(c: string, f: (e: Error | undefined, ch: Ch) => void): void; shell(f: (e: Error | undefined, ch: Ch) => void): void };
  const m = (await import("ssh2" as string)) as { default: { Client: new () => C } };
  const c = new m.default.Client();
  const ok = await new Promise<boolean>((res) => { c.on("ready", () => res(true)).on("error", () => res(false)).connect({ host: new URL(cfg.decoys).hostname, port, username: "svc_ops", password: "changeme", readyTimeout: 15_000 }); });
  if (!ok) return { login: false };
  const collect = (ch: Ch) => new Promise<string>((res) => { let o = ""; ch.on("data", (d) => { o += d.toString(); }); ch.on("close", () => res(o)); setTimeout(() => res(o), 12_000); });
  const exec = await new Promise<string>((res) => c.exec("id; cat /etc/passwd | tail -3", (e, ch) => (e ? res(String(e)) : void collect(ch).then(res))));
  const shell = await new Promise<string>((res) => c.shell((e, ch) => { if (e) return res(String(e)); void collect(ch).then(res); setTimeout(() => ch.write("hostname\n"), 500); setTimeout(() => ch.write("last\n"), 3_000); setTimeout(() => ch.write("exit\n"), 6_000); }));
  c.end();
  return { login: true, exec: exec.trim(), shell: shell.trim() };
}

async function decoys(m: string) {
  const P = cfg.ports, d = cfg.decoys, deceive = m === "deceive";
  const web = (kind: string, path: string, want: RegExp, s: Partial<Step> = {}) => async () => { const r = await http(`${d}:${P[kind]}`, { path, ...s }); const seen = `${r.status} ${r.body}`; return { ok: want.test(seen), seen: text(Buffer.from(seen)) }; };
  const raw = (kind: string, want: RegExp, hello?: Buffer | string) => async () => { const b = await tcp(P[kind], hello); return { ok: want.test(b.toString("latin1")), seen: text(b) }; };
  const pgStart = Buffer.concat([Buffer.from([0, 0, 0, 38, 0, 3, 0, 0]), Buffer.from("user\0postgres\0database\0ledger\0\0", "latin1")]);
  pgStart.writeUInt32BE(pgStart.length, 0);
  const smb = Buffer.from("000000a4ff534d4272000000001843c8000000000000000000000000fffffffe00000000008100025043204e4554574f524b2050524f4752414d20312e3000024c414e4d414e312e30000257696e646f777320666f7220576f726b67726f75707320332e316100024c4d312e325830303200024c414e4d414e322e3100024e54204c4d20302e31320002534d4220322e3030320002534d4220322e3f3f3f00".padEnd(336, "0"), "hex");
  smb.writeUInt32BE(smb.length - 4, 0);
  const mcp = { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, json: { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} } };
  const checks: Record<string, () => Promise<{ ok: boolean; seen: string }>> = {
    redis: raw("redis", deceive ? /redis_version|NOAUTH/ : /NOAUTH|redis_version|-/, "*1\r\n$4\r\nINFO\r\n"),
    ftp: raw("ftp", /^220 /), mysql: raw("mysql", /\x0a[58]\.\d/), postgres: raw("postgres", /^[RE]/, pgStart),
    mssql: raw("mssql", /^\x04\x01/, Buffer.from("1201002f0000010000001a00060100200001020021000103002200040400260001ff000000010001020000000000000000", "hex").subarray(0, 47)),
    rdp: raw("rdp", /^\x03\x00/, Buffer.from("030000130ee000000000000100080003000000", "hex")),
    smb: raw("smb", /SMB/, smb),
    mcp: web("mcp", "/mcp", deceive ? /^200 .*tools/s : /^401 /, mcp), http: web("http", "/", /^[2-4]\d\d /), elasticsearch: web("elasticsearch", "/", deceive ? /^200 .*cluster_name/s : /^401 /),
    s3: web("s3", "/", /^403 .*AccessDenied/s), docker: web("docker", "/version", deceive ? /^200 .*ApiVersion/s : /^400 /), jenkins: web("jenkins", "/login", /^200 .*Jenkins/s),
    tomcat: web("tomcat", "/manager/html", /^401 /), langflow: web("langflow", "/api/v1/version", /^200 /),
    ssh: async () => { const b = await tcp(P.ssh); const s = await ssh(P.ssh); return { ok: /^SSH-2\.0-/.test(b.toString("latin1")) && s.login === deceive && (!deceive || /uid=\d+/.test(s.exec ?? "")), seen: text(Buffer.from(`${b.toString("latin1").split("\r")[0]} login=${s.login} exec=${s.exec ?? ""} shell=${s.shell ?? ""}`)).slice(0, 160) }; },
  };
  const rows = [];
  for (const [kind, f] of Object.entries(checks)) { let r; try { r = await f(); } catch (e) { r = { ok: false, seen: (e as Error).message }; } rows.push({ kind, port: P[kind], ...r }); }
  return { answered: rows.filter((r) => r.ok).length, of: rows.length, rows };
}

const [cmd, arg = ""] = process.argv.slice(2);
const jobs: Record<string, () => Promise<unknown>> = { ready, setup, mode: () => mode(arg), overhead, benign, attack, decoys: () => decoys(arg) };
if (!jobs[cmd]) { process.stderr.write(`unknown job ${cmd}\n`); process.exit(2); }
jobs[cmd]().then((v) => { process.stdout.write(JSON.stringify(v) + "\n"); process.exit(0); }, (e: Error) => { process.stderr.write(`${cmd}: ${e.message}\n`); process.exit(1); });
