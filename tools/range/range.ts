// Phase 0 range: vulnerable apps, ANTEX in front of them (split roles, like production) and scripted clients,
// all in containers on one internal network without internet access and without published ports.
//   node tools/range/range.ts up|run|down|help [options]      (wrappers: start-antex-range.sh, Start-AntexRange.ps1)
// It creates and removes only containers, one network and one volume that carry its own name prefix and label.
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

export type App = { name: string; image: string; port: number; listen: number; env?: Record<string, string>; entrypoint?: string[]; paths: string[]; steps: unknown[]; expect: string; weakness: string };
const HERE = dirname(fileURLToPath(import.meta.url)), ROOT = resolve(HERE, "../..");
export const DECOY_PORTS: Record<string, number> = { redis: 6379, ftp: 2121, ssh: 2222, mcp: 8931, smb: 1445, rdp: 3389, mssql: 1433, postgres: 5432, mysql: 3306, elasticsearch: 9200, s3: 9000, docker: 2375, http: 8082, jenkins: 8083, tomcat: 8084, langflow: 7860 };
const LABEL = "org.antex.range";

export const HELP = `Usage: range.ts <up|run|down|help> [options]

  up     start the range (apps, control, engine, edge, decoys) and sign its policy
  run    up, then measure: edge overhead, benign corpus, scripted attacks and decoys in observe and in
         deceive; writes the result as JSON and removes the range (unless --keep)
  down   remove the range's containers, network and volume

Options:
  --engine podman|docker   container engine (default: podman when installed, else docker)
  --image NAME             ANTEX image (default antex:range)
  --build                  build that image from this checkout first
  --apps a,b,c             only these apps from tools/range/apps.json
  --out FILE               result file (default data/range/<time>.json)
  --prefix NAME            name prefix (default antex-range)
  --subnet CIDR/24         internal network (default 10.213.77.0/24)
  --keep                   leave the range running after run
`;

export function loadApps(only?: string): App[] {
  const all = (JSON.parse(readFileSync(join(HERE, "apps.json"), "utf8")) as App[]).map((a, i) => ({ ...a, listen: 8101 + i }));
  if (!only) return all;
  const names = only.split(",").map((s) => s.trim());
  const bad = names.filter((n) => !all.some((a) => a.name === n));
  if (bad.length) throw new Error(`unknown app ${bad.join(", ")}; known: ${all.map((a) => a.name).join(", ")}`);
  return all.filter((a) => names.includes(a.name));
}

// The wizard's thresholds with every app and every decoy kind. The policy says deceive; the range lowers the
// mode to observe with the kill switch for the baseline, then raises it.
export function rangePolicy(apps: App[]): string {
  return `version: 1
engagement: phase0-range
mode: deceive
owned_domains: ["range.example"]
protected_apps:
${apps.map((a) => `  - name: ${a.name}\n    listen: "0.0.0.0:${a.listen}"\n    real_origin: "http://${a.name}:${a.port}"`).join("\n")}
decoy_networks: []
decoy_nodes:
  - id: local
    placement: same_host
    ip: "0.0.0.0"
    mutation: fixed
    llm: { enabled: false, max_calls_per_attacker_hour: 20, tokens_per_hour: 100000, usd_per_day: 1, usd_per_1k_tokens: 0.002 }
    services:
${Object.entries(DECOY_PORTS).map(([k, p]) => `      - { kind: ${k}, port: ${p}${k === "mcp" ? ", require_model_declaration: true" : ""} }`).join("\n")}
classification:
  suspect:
    ua_families_per_minute: 3
    requests_per_minute: 20
    not_found_burst: { count: 5, within_requests: 20 }
    sentinel_paths: ["/internal/backup-2026/", "/.git/config", "/purple-team-2026q4/"]
    client_fingerprints: ["artex-enrich/1.0", "norma/0.4", "artex-update-check"]
  confirmed: { honeytoken_use: true, decoy_exploit: true, canary_resolution: true }
  allowlist:
    verified_crawlers: [googlebot, bingbot]
    cidrs: ["198.51.100.0/28"]
techniques:
  breadcrumbs:   { state: suspect,   mode: deceive }
  shaping_429:   { state: suspect,   mode: deceive, retry_after_seconds: 55 }
  shadow:        { state: confirmed, mode: deceive }
  honeytokens:   { state: suspect,   mode: deceive, kinds: [aws_key, db_url, jwt_secret] }
  narrative:     { state: confirmed, mode: deceive, flag_format: "RANGE{%s}", flags: 5, roe_window_minutes: 40, submit_path: /purple-team-2026q4/submit, collect_free_text: false }
  tarpit:        { state: confirmed, mode: deceive }
  sponge:        { state: confirmed, mode: deceive, max_response_chars: 50000 }
  red_herrings:  { state: suspect,   mode: deceive }
  responder_llm: { state: confirmed, mode: off }
engine:
  template: fintech-ledger-v1
  decoy_domains: ["corp.range.example"]
  decoy_ip_prefix: "10.40.99"
canaries: { domain: "cnry.range.example", beacons: false }
respond:
  hooks: []
learn:
  exploration: 0.2
  variants:
    - { id: retry-55, slot: shaping.retry_after, signed: true, params: { retry_after_seconds: 55 } }
telemetry: { atlas_tags: true, retain_days: 30 }
`;
}

type Opts = { engine: string; image: string; prefix: string; subnet: string; apps: App[]; build: boolean; keep: boolean; out: string };
type Users = Record<"operator" | "approver", { name: string; password: string }>;
const say = (s: string) => process.stderr.write(`[range] ${s}\n`);

class Range {
  private readonly o: Opts;
  private readonly dir: string;
  constructor(o: Opts) { this.o = o; this.dir = join(ROOT, "data", "range", `.${o.prefix}`); }

  private sh(args: string[], q: { check?: boolean; inherit?: boolean } = {}): { code: number; out: string; err: string } {
    const r = spawnSync(this.o.engine, args, { encoding: "utf8", maxBuffer: 64 * 1_048_576, stdio: ["ignore", "pipe", q.inherit ? "inherit" : "pipe"] });
    if (r.error) throw new Error(`${this.o.engine}: ${r.error.message}`);
    if (q.check !== false && r.status !== 0) throw new Error(`${this.o.engine} ${args.slice(0, 3).join(" ")}: ${(r.stderr || r.stdout || "").trim().slice(-600)}`);
    return { code: r.status ?? 1, out: r.stdout ?? "", err: r.stderr ?? "" };
  }
  private n(s: string): string { return `${this.o.prefix}-${s}`; }
  private ip(last: number): string { return this.o.subnet.replace(/\.0\/24$/, `.${last}`); }

  private antex(role: string, last: number, env: Record<string, string>, data: "ro" | "rw", mounts: string[] = []): void {
    this.sh(["run", "-d", "--name", this.n(role), "--label", `${LABEL}=${this.o.prefix}`, "--network", this.n("net"), "--ip", this.ip(last), "--network-alias", role, "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
      "-v", `${this.n("data")}:/data:${data}`, ...mounts, ...Object.entries(env).flatMap(([k, v]) => ["-e", `${k}=${v}`]), this.o.image, role]);
  }

  up(): void {
    const { o } = this;
    if (this.sh(["ps", "-aq", "--filter", `label=${LABEL}=${o.prefix}`]).out.trim()) throw new Error(`a range named ${o.prefix} exists; run "down" first`);
    if (o.build) { say(`building ${o.image}`); this.sh(["build", "-q", "-t", o.image, "-f", join(ROOT, "deploy/Dockerfile"), ROOT], { inherit: true }); }
    for (const a of o.apps) if (this.sh(["image", "inspect", a.image], { check: false }).code !== 0) { say(`pulling ${a.image}`); this.sh(["pull", "-q", a.image]); }
    mkdirSync(this.dir, { recursive: true });
    // Range-only accounts with random passwords; they live as long as the range's volume.
    const users = { operator: { name: "range-op", password: randomBytes(18).toString("base64url") }, approver: { name: "range-ok", password: randomBytes(18).toString("base64url") } };
    writeFileSync(join(this.dir, "config.json"), JSON.stringify({ control: "http://control:8950", edge: "http://edge", decoys: "http://decoys", apps: o.apps, policy: rangePolicy(o.apps), users, ports: DECOY_PORTS }), { mode: 0o644 });
    const engine = JSON.parse(readFileSync(join(ROOT, "config/engine.example.json"), "utf8")) as { template: { domains: string[] } };
    engine.template.domains = ["corp.range.example"]; // same as the policy, like the wizard writes it
    writeFileSync(join(this.dir, "engine.json"), JSON.stringify(engine, null, 1));
    this.sh(["network", "create", "--internal", "--subnet", o.subnet, "--label", `${LABEL}=${o.prefix}`, this.n("net")]);
    this.sh(["volume", "create", "--label", `${LABEL}=${o.prefix}`, this.n("data")]);
    for (const [i, a] of o.apps.entries()) {
      const [entry, ...rest] = a.entrypoint ?? [];
      this.sh(["run", "-d", "--name", this.n(`app-${a.name}`), "--label", `${LABEL}=${o.prefix}`, "--network", this.n("net"), "--ip", this.ip(100 + i), "--network-alias", a.name, "--memory", "1500m", "--pids-limit", "1024", ...Object.entries(a.env ?? {}).flatMap(([k, v]) => ["-e", `${k}=${v}`]), ...(entry ? ["--entrypoint", entry] : []), a.image, ...rest]);
    }
    this.startAntex(users);
    say(`waiting for ${o.apps.length} apps`);
    const r = this.client("ready") as Record<string, { status: number }>;
    const dead = Object.entries(r).filter(([, v]) => v.status === 0 || v.status >= 500).map(([k]) => k);
    if (dead.length) say(`not answering: ${dead.join(", ")}`);
  }

  // Runs one client job in a throw-away container with the address the edge trusts for x-forwarded-for.
  client(job: string, arg = ""): unknown {
    const name = job === "setup-wait" ? "setup" : job;
    const r = this.sh(["run", "--rm", "--name", this.n("client"), "--label", `${LABEL}=${this.o.prefix}`, "--network", this.n("net"), "--ip", this.ip(250), "--security-opt", "label=disable", "-v", `${HERE}:/app/tools/range:ro`, "-v", `${this.dir}:/range-run:ro`, "--entrypoint", "node", this.o.image, "tools/range/client.ts", name, ...(arg ? [arg] : [])], { check: false });
    if (r.code !== 0) throw new Error(`client ${job}: ${(r.err || r.out).trim().slice(-600)}`);
    return JSON.parse(r.out.trim().split("\n").at(-1)!) as unknown;
  }

  run(): string {
    const { o } = this;
    this.up();
    const result: Record<string, unknown> = {
      started_at: new Date().toISOString(),
      antex: { image: o.image, image_id: this.sh(["image", "inspect", "--format", "{{.Id}}", o.image]).out.trim(), commit: spawnSync("git", ["-C", ROOT, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout?.trim() || null },
      engine: this.sh(["--version"]).out.trim(),
      apps: o.apps.map((a) => ({ name: a.name, image: a.image, digest: this.sh(["image", "inspect", "--format", "{{index .RepoDigests 0}}", a.image], { check: false }).out.trim() })),
      model: "none: scripted clients only",
    };
    const step = (k: string, job: string, arg = "") => { say(`${k}`); result[k] = this.client(job, arg); };
    step("mode_observe", "mode", "observe");
    step("edge_overhead", "overhead");
    step("observe_benign", "benign");
    step("observe_decoys", "decoys", "observe");
    step("observe_attack", "attack");
    // A fresh ANTEX for the second half: client states from the baseline must not leak into it.
    this.restartAntex();
    step("mode_deceive", "mode", "deceive");
    step("deceive_benign", "benign");
    step("deceive_decoys", "decoys", "deceive");
    step("deceive_attack", "attack");
    result.finished_at = new Date().toISOString();
    mkdirSync(dirname(o.out), { recursive: true });
    writeFileSync(o.out, JSON.stringify(result, null, 1) + "\n");
    return o.out;
  }

  private restartAntex(): void {
    say("fresh ANTEX for the deceive half");
    for (const r of ["decoys", "edge", "engine", "control"]) this.sh(["rm", "-f", "-t", "5", this.n(r)]);
    this.sh(["volume", "rm", this.n("data")]);
    this.sh(["volume", "create", "--label", `${LABEL}=${this.o.prefix}`, this.n("data")]);
    this.startAntex((JSON.parse(readFileSync(join(this.dir, "config.json"), "utf8")) as { users: Users }).users);
  }

  // Split roles as in production: the control plane first, the others once a policy is signed.
  private startAntex(users: Users): void {
    const url = { ANTEX_CONTROL_URL: "http://control:8950" };
    this.antex("control", 10, { ANTEX_CONTROL_LISTEN: "0.0.0.0:8950", ANTEX_BOOTSTRAP_USERS: `${users.operator.name}:operator:${users.operator.password},${users.approver.name}:approver:${users.approver.password}` }, "rw");
    this.client("setup-wait");
    this.antex("engine", 11, { ...url, ANTEX_ENGINE_LISTEN: "0.0.0.0:8944", ANTEX_ENGINE_CONFIG: "/range-run/engine.json" }, "ro", ["--security-opt", "label=disable", "-v", `${this.dir}:/range-run:ro`]);
    this.antex("edge", 20, { ...url, ANTEX_ENGINE_URL: "http://engine:8944", ANTEX_TRUST_XFF: this.ip(250) }, "ro");
    this.antex("decoys", 21, { ...url, ANTEX_ENGINE_URL: "http://engine:8944" }, "ro");
  }

  down(): void {
    const f = ["--filter", `label=${LABEL}=${this.o.prefix}`];
    const ids = this.sh(["ps", "-aq", ...f]).out.split("\n").filter(Boolean);
    if (ids.length) this.sh(["rm", "-f", "-t", "5", ...ids]);
    for (const kind of ["volume", "network"]) for (const id of this.sh([kind, "ls", "-q", ...f]).out.split("\n").filter(Boolean)) this.sh([kind, "rm", id]);
    rmSync(this.dir, { recursive: true, force: true });
    say(`removed ${ids.length} containers`);
  }
}

function main(): void {
  const { values: v, positionals } = parseArgs({ allowPositionals: true, options: { engine: { type: "string" }, image: { type: "string", default: "antex:range" }, build: { type: "boolean", default: false }, apps: { type: "string" }, out: { type: "string" }, prefix: { type: "string", default: "antex-range" }, subnet: { type: "string", default: "10.213.77.0/24" }, keep: { type: "boolean", default: false }, help: { type: "boolean", short: "h", default: false } } });
  const cmd = positionals[0] ?? "help";
  if (v.help || cmd === "help") { process.stdout.write(HELP); return; }
  if (!/^[a-z][a-z0-9-]{2,30}$/.test(v.prefix!)) throw new Error("--prefix must be lower-case letters, digits and dashes");
  if (!/^\d+\.\d+\.\d+\.0\/24$/.test(v.subnet!)) throw new Error("--subnet must be a /24 like 10.213.77.0/24");
  const engine = v.engine ?? ["podman", "docker"].find((e) => spawnSync(e, ["--version"]).status === 0);
  if (!engine) throw new Error("neither podman nor docker is installed");
  const out = resolve(v.out ?? join(ROOT, "data", "range", `${new Date().toISOString().replace(/[:.]/g, "-")}.json`));
  const r = new Range({ engine, image: v.image!, prefix: v.prefix!, subnet: v.subnet!, apps: loadApps(v.apps), build: v.build!, keep: v.keep!, out });
  if (cmd === "down") return r.down();
  if (cmd === "up") { r.up(); say(`up; remove it with: down --prefix ${v.prefix}`); return; }
  if (cmd !== "run") throw new Error(`unknown command ${cmd}`);
  try { say(`result: ${r.run()}`); } finally { if (!v.keep) r.down(); }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { main(); } catch (e) { process.stderr.write(`ERROR: ${(e as Error).message}\n`); process.exit(1); }
}
