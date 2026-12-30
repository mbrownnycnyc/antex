// The Engage gap features: personas, activity, reset mail, audit records, sandbox hand-off, container audit
// and engine.json reload. Clocks and /proc are fakes, so nothing here depends on the day or the machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createEngine, validateEngineConfig, type Engine, type EngineConfig, type EngineEvent } from "../src/server.ts";
import { Activity, mbox } from "../src/activity.ts";
import { buildCast, validateCast } from "../src/people.ts";
import { auditExec, auditFile } from "../src/audit.ts";
import { Sandbox, privateAddress, sandboxFromEnv, type HandOff } from "../src/sandbox.ts";
import { ContainerAudit } from "../src/containerAudit.ts";
import { reloadFrom, watchConfig } from "../src/configFile.ts";
import { RESET_PATHS, ResetMail } from "../src/resetmail.ts";
import { testConfig } from "./helpers.ts";

const SECRET = "test-secret-0123456789abcdef";
const DOMAINS = ["corp.acme-defense.example"];
const WED = Date.UTC(2026, 11, 16, 15, 0, 0); // a Wednesday afternoon
const tmp = () => mkdtempSync(join(tmpdir(), "antex-eng-"));
const NODE = { id: "dn-1", hostname: "db-01.corp.acme-defense.example", mutation: "fixed", llm: { enabled: false, max_calls_per_attacker_hour: 0, tokens_per_hour: 0, usd_per_day: 0, usd_per_1k_tokens: 0 } };

async function up(over: Partial<EngineConfig> = {}, deps: Parameters<typeof createEngine>[1] = {}) {
  const events: EngineEvent[] = [];
  const cfg = testConfig(over);
  const eng = createEngine(cfg, { ...deps, onEvent: (e) => events.push(e) });
  await new Promise<void>((r) => eng.server.listen(0, "127.0.0.1", () => r()));
  const base = `http://127.0.0.1:${(eng.server.address() as AddressInfo).port}`;
  const h = (state = "confirmed", client = "203.0.113.9") => ({ "x-antex-edge-token": cfg.edgeToken, "x-antex-state": state, "x-antex-client": client, "x-antex-fp": "curl" });
  const op = async (body: Record<string, unknown>, client?: string) => (await (await fetch(`${base}/session`, { method: "POST", headers: h("confirmed", client), body: JSON.stringify({ node: NODE, ...body }) })).json()) as Record<string, string>;
  return { eng, cfg, events, base, h, op, close: () => { eng.server.closeAllConnections(); eng.server.close(); } };
}

test("personas: deterministic, defender-owned addresses, a written cast wins, bad entries are named", () => {
  const a = buildCast(SECRET, DOMAINS), b = buildCast(SECRET, DOMAINS);
  assert.deepEqual(a, b);
  assert.notDeepEqual(a, buildCast(SECRET + "x", DOMAINS));
  assert.equal(new Set(a.map((p) => p.user)).size, a.length);
  for (const p of a) assert.ok(p.email.endsWith("@" + DOMAINS[0]) && p.start < p.end);
  const own = buildCast(SECRET, DOMAINS, [{ name: "Mara Holm", role: "Exercise Coordinator", habit: "ops" }]);
  assert.deepEqual([own[0].user, own[0].role, own.length], ["mholm", "Exercise Coordinator", 1]);
  assert.deepEqual(validateCast([{ name: "Mara Holm" }], DOMAINS), []);
  assert.match(validateCast([{ name: "Mara Holm", email: "mara@somewhere-else.example" }], DOMAINS).join(), /defender-owned/);
  assert.match(validateCast([{ name: "root:x:0" }], DOMAINS).join(), /name is invalid/);
  assert.match(validateCast([{ name: "A B" }, { name: "A B" }], DOMAINS).join(), /duplicated/);
  assert.match(validateCast([{ name: "A B", start: 18, end: 9 }], DOMAINS).join(), /start must be before end/);
});

test("activity: history exists on arrival, only grows, and agrees across log, last and shell history", () => {
  const cast = buildCast(SECRET, DOMAINS);
  const act = () => new Activity({ secret: SECRET, host: NODE.hostname, cast, ipPrefix: "10.40.99" });
  const t0 = act().authLog(WED).current;
  assert.ok(t0.split("\n").length > 10, "the week so far is there");
  assert.equal(act().authLog(WED).current, t0, "same answer every time");
  let prev = "";
  for (let t = WED - 6 * 3_600_000; t <= WED + 24 * 3_600_000; t += 47 * 60_000) {
    const now = act().authLog(t).current;
    assert.ok(now.startsWith(prev), "a line that was shown never changes");
    prev = now;
  }
  assert.ok(prev.length > t0.length, "new lines appear while the attacker watches");
  // Nobody logs in from outside the decoy network, and every login in `last` is in a log.
  const logs = act().authLog(WED), all = logs.rotated + logs.current;
  for (const m of all.matchAll(/from (\S+) port/g)) assert.ok(m[1].startsWith("10.40.99."));
  const recent = act().logins(Date.UTC(2026, 11, 14), WED);
  assert.ok(recent.length > 0);
  for (const l of recent) assert.ok(logs.current.includes(`sshd[${l.pid}]: Accepted publickey for ${l.user} from ${l.ip}`));
  const user = recent[0].user;
  assert.match(act().last(WED), new RegExp(`^${user}\\s+pts/`, "m"));
  assert.ok(act().history(user, WED).trim().split("\n").length > 5);
  // Weekends are quiet: only the backup job.
  assert.equal(act().logins(Date.UTC(2026, 11, 19), Date.UTC(2026, 11, 20, 23)).length, 0);
  const mails = cast.flatMap((p) => act().mail(p.user, WED));
  assert.ok(mails.length > 0);
  for (const m of mails) assert.ok(m.at <= WED && m.to.endsWith("@" + DOMAINS[0]) && m.from.includes("@" + DOMAINS[0]));
  assert.match(mbox(mails.slice(0, 1)), /^From \S+ Wed|^From \S+ (Mon|Tue|Thu|Fri) /);
});

test("activity in a session: passwd, auth.log, last and mail agree; attacker files and deletions are respected", async () => {
  const x = await up();
  try {
    const cast = buildCast(x.cfg.secret, x.cfg.template.domains);
    const passwd = (await x.op({ op: "fs.read", path: "/etc/passwd" })).content;
    for (const p of cast) assert.ok(passwd.includes(`${p.user}:x:${p.uid}:`));
    assert.match((await x.op({ op: "fs.read", path: "/var/log/auth.log" })).content, /CRON|sshd|^$/);
    assert.match((await x.op({ op: "shell", cmd: "last" })).stdout, /wtmp begins/);
    assert.equal((await x.op({ op: "shell", cmd: "who" })).exit_code as unknown, 0);
    const list = (await x.op({ op: "fs.list", path: "/home" })) as unknown as { entries: { name: string }[] };
    for (const p of cast) assert.ok(list.entries.some((e) => e.name === p.user), p.user);
    // An upload over a generated path is the attacker's own file from then on.
    const sid = `${NODE.id}|203.0.113.9`, path = `/home/${cast[0].user}/.bash_history`;
    const f = x.eng.state.get(sid, "file", path)!;
    x.eng.state.restore(sid, { ...f, value: { content: "mine", uploaded: true } });
    x.eng.sessions.refresh(sid, { ...x.cfg.identity, host: NODE.hostname });
    assert.equal((x.eng.state.get(sid, "file", path)!.value as { content: string }).content, "mine");
  } finally { x.close(); }
});

test("reset mail: lands in the decoy mailbox only, token is a canary, link works once, nothing typed is kept", async () => {
  const x = await up();
  try {
    const who = buildCast(x.cfg.secret, x.cfg.template.domains)[1];
    const ask = (email: string) => fetch(`${x.base}/forgot-password`, { method: "POST", headers: { ...x.h(), "content-type": "application/json" }, body: JSON.stringify({ email }) });
    const known = await ask(who.email), unknown = await ask("someone.private@mail.example");
    assert.deepEqual([known.status, await known.text()], [unknown.status, await unknown.text()], "no account oracle");
    const issued = x.events.find((e) => e.event === "honeytoken_issued" && e.lure === "reset_mail")!;
    const token = (issued.tokens as string[])[0];
    const box = (await x.op({ op: "fs.read", path: `/var/mail/${who.user}` })).content;
    assert.ok(box.includes(`/reset-password?token=${token}`) && box.includes(`https://app.${x.cfg.template.domains[0]}/`));
    assert.ok(!((await x.op({ op: "fs.read", path: `/var/mail/${who.user}` }, "203.0.113.50")).content ?? "").includes(token), "another attacker's world does not have it");
    const form = await fetch(`${x.base}/reset-password?token=${token}`, { headers: x.h() });
    assert.match(await form.text(), /type="password"/);
    const redeem = () => fetch(`${x.base}/reset-password`, { method: "POST", headers: { ...x.h(), "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ token, password: "Attacker-Typed-1!" }).toString() });
    assert.equal((await redeem()).status, 200);
    assert.equal((await redeem()).status, 400, "single use");
    assert.ok(x.events.some((e) => e.event === "reset_mail_used" && e.user === who.user));
    const all = JSON.stringify(x.events);
    assert.ok(!all.includes("Attacker-Typed-1!") && !all.includes("someone.private"), "neither the typed password nor a foreign address is recorded");
    // RoE 3: only confirmed clients.
    assert.equal((await fetch(`${x.base}/forgot-password`, { headers: x.h("suspect") })).status, 404);
    assert.equal((await fetch(`${x.base}/forgot-password`, { headers: x.h("normal") })).status, 404);
  } finally { x.close(); }
});

test("reset mail: links expire, a mailbox cannot be flooded, paths are the usual ones", () => {
  let t = WED;
  const r = new ResetMail(SECRET, () => t), cast = buildCast(SECRET, DOMAINS);
  const ask = () => r.handle("c", { method: "POST", path: "/forgot", query: {}, body: `email=${encodeURIComponent(cast[0].email)}`, json: true }, cast, DOMAINS[0]);
  const token = (ask().events[1].tokens as string[])[0];
  t += 2 * 3_600_000;
  assert.equal(r.handle("c", { method: "GET", path: "/reset", query: { token }, body: "", json: false }, cast, DOMAINS[0]).status, 400);
  for (let i = 0; i < 50; i++) ask();
  assert.equal(r.mails("c").length, 20);
  for (const p of ["/forgot", "/account/forgot-password", "/users/password/reset", "/reset_password"]) assert.ok(RESET_PATHS.test(p), p);
  for (const p of ["/", "/reset/all", "/api/reset-password-policy", "/x/forgot"]) assert.ok(!RESET_PATHS.test(p), p);
});

test("system audit: one auditd-style record per action, with a rule key", async () => {
  const who = { user: "svc_ops", uid: 1001, cwd: "/home/svc_ops" };
  const key = (c: string) => auditExec(c, who, 0).key;
  assert.deepEqual(["sudo -l", "crontab -e", "cat ~/.aws/credentials", "rm -rf /var/log/auth.log", "curl http://x/y", "id", "true"].map(key),
    ["privilege_escalation", "persistence", "credential_access", "log_tampering", "ingress_tool_transfer", "discovery", "command"]);
  assert.deepEqual(auditExec(`grep "a b" f`, who, 1), { syscall: "execve", exe: "/usr/bin/grep", args: ["grep", "a b", "f"], auid: "svc_ops", uid: 1001, cwd: "/home/svc_ops", exit: 1, success: false, key: "command" });
  assert.equal(auditFile("/root/.ssh/id_rsa", "read", who, false).success, false);
  const x = await up();
  try {
    await x.op({ op: "shell", cmd: "id" });
    await x.op({ op: "fs.write", path: "/tmp/x.sh", content: "#!/bin/sh\n" });
    const a = x.events.filter((e) => e.event === "system_audit");
    assert.ok(a.some((e) => e.syscall === "execve" && e.exe === "/usr/bin/id"));
    assert.ok(a.some((e) => e.syscall === "openat" && e.file === "/tmp/x.sh" && e.access === "write"));
  } finally { x.close(); }
});

const collect = () => { const ev: HandOff[] = []; return { ev, report: (e: HandOff) => void ev.push(e), kinds: () => ev.map((e) => e.event) }; };

test("sandbox: off by default; spool gets exact bytes once, with limits", async () => {
  const data = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0, 0xff, 0xfe, 0x80]);
  const p = { data, name: "../../etc/x y.elf", client: "203.0.113.9", node: "dn-1", source: "sftp" };
  const off = collect();
  await new Sandbox().take(p, off.report);
  assert.deepEqual(off.kinds(), ["payload_captured"]);
  const dir = tmp();
  try {
    const c = collect(), s = new Sandbox({ spool: dir, maxBytes: 100, spoolMaxBytes: 700 });
    await s.take(p, c.report); await s.take(p, c.report);
    assert.deepEqual(c.kinds(), ["payload_captured", "sandbox_submitted", "payload_captured"]);
    const sha = c.ev[0].sha256;
    assert.deepEqual(readdirSync(dir).sort(), [`${sha}.bin`, `${sha}.json`]);
    assert.deepEqual(readFileSync(join(dir, `${sha}.bin`)), data);
    assert.equal(JSON.parse(readFileSync(join(dir, `${sha}.json`), "utf8")).source, "sftp");
    await s.take({ ...p, data: Buffer.alloc(101) }, c.report);
    assert.match(String(c.ev.at(-1)!.error), /larger than the limit/);
    writeFileSync(join(dir, "other"), Buffer.alloc(700));
    await s.take({ ...p, data: Buffer.from("next") }, c.report);
    assert.match(String(c.ev.at(-1)!.error), /full/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("sandbox: HTTP submission reaches the operator's sandbox and logs its task id; a failure is retried", async () => {
  let status = 500, got = Buffer.alloc(0), auth = "";
  const srv = createServer(async (q, r) => { const b: Buffer[] = []; for await (const c of q) b.push(c as Buffer); got = Buffer.concat(b); auth = q.headers.authorization ?? ""; r.writeHead(status, { "content-type": "application/json" }); r.end('{"data":{"task_ids":[42]}}'); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  try {
    const c = collect(), s = new Sandbox({ url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}/apiv2/tasks/create/file/`, token: "t0k" });
    const p = { data: Buffer.from([1, 0, 255, 2]), name: "a.bin", client: "c", node: "n", source: "ftp" };
    await s.take(p, c.report);
    assert.equal(c.ev.at(-1)!.event, "sandbox_error");
    status = 200;
    await s.take(p, c.report);
    assert.equal(c.ev.at(-1)!.task, "42");
    assert.equal(auth, "Token t0k");
    assert.ok(got.includes(p.data) && got.includes('filename="a.bin"'));
  } finally { srv.closeAllConnections(); srv.close(); }
});

test("sandbox: a public scanning service is refused, private and container names are fine", () => {
  for (const h of ["10.1.2.3", "127.0.0.1", "172.16.62.10", "172.20.0.4", "cape", "cape.lab.internal", "[fd00::1]"]) assert.ok(privateAddress(h), h);
  for (const h of ["8.8.8.8", "www.example.com", "172.32.0.1", "[2001:db8::1]"]) assert.ok(!privateAddress(h), h);
  assert.equal(sandboxFromEnv({}, () => ""), null);
  assert.throws(() => sandboxFromEnv({ ANTEX_SANDBOX_URL: "https://scan.example.com/api" }, () => ""), /not a private address/);
  assert.equal(sandboxFromEnv({ ANTEX_SANDBOX_URL: "https://scan.example.com/api", ANTEX_SANDBOX_OWNED: "1", ANTEX_SANDBOX_TOKEN_FILE: "f" }, () => "k\n")!.token, "k");
});

test("payload op: binary survives the trip and is only reported, never stored in the world", async () => {
  const dir = tmp();
  const x = await up({}, { sandbox: new Sandbox({ spool: dir }) });
  try {
    const data = Buffer.from([0, 159, 146, 150, 255]);
    await x.op({ op: "payload", name: "shell.war", source: "tomcat", data: data.toString("base64") });
    await new Promise((r) => setTimeout(r, 20));
    const e = x.events.find((y) => y.event === "sandbox_submitted")!;
    assert.deepEqual(readFileSync(join(dir, `${e.sha256}.bin`)), data);
  } finally { x.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("container audit: a stray process is reported once; node, healthcheck and ip are expected", () => {
  const proc = tmp();
  const add = (pid: number, cmd: string[]) => { mkdirSync(join(proc, String(pid)), { recursive: true }); writeFileSync(join(proc, String(pid), "status"), `Name:\tx\nPPid:\t1\n`); writeFileSync(join(proc, String(pid), "cmdline"), cmd.join("\0") + "\0"); };
  try {
    add(1, ["node", "platform/src/main.ts", "decoys"]);
    add(20, ["node", "platform/src/healthcheck.ts", "http://127.0.0.1:8950/healthz"]);
    add(21, ["ip", "-4", "addr", "show"]);
    mkdirSync(join(proc, "sys"));
    const a = new ContainerAudit({ proc, self: 1 });
    assert.deepEqual(a.scan(), []);
    add(33, ["/bin/sh", "-c", "id"]);
    add(34, ["node", "-e", "require('net')"]);
    assert.deepEqual(a.scan().map((p) => p.pid).sort(), [33, 34]);
    assert.deepEqual(a.scan(), [], "reported once");
    rmSync(join(proc, "33"), { recursive: true });
    a.scan();
    add(33, ["/bin/sh", "-c", "id"]);
    assert.equal(a.scan().length, 1, "a new process with an old pid is new");
  } finally { rmSync(proc, { recursive: true, force: true }); }
});

test("reload: new content applies at once; worlds, mode, secrets and tokens stay; a bad file changes nothing", async () => {
  const x = await up();
  const dir = tmp();
  try {
    const before = (await x.op({ op: "fs.read", path: "/etc/passwd" })).content;
    const file = join(dir, "engine.json");
    const next = structuredClone(x.cfg) as EngineConfig;
    next.mode = "off"; next.secret = "another-secret-0123456789"; next.edgeToken = "another-token-0123456789";
    next.template.tables.push({ name: "invoices", rows: 50, fields: { id: { kind: "id" } } });
    next.listen = { host: "127.0.0.1", port: 9 };
    writeFileSync(file, "{ half a file");
    assert.equal(reloadFrom(file, x.eng, null).ok, false);
    writeFileSync(file, JSON.stringify({ ...next, template: { ...next.template, domains: ["not a domain"] } }));
    assert.match(reloadFrom(file, x.eng, null).errors.join(), /invalid domain/);
    assert.equal((await fetch(`${x.base}/api/v1/invoices`, { headers: x.h() })).status, 404);
    writeFileSync(file, JSON.stringify(next));
    assert.deepEqual(reloadFrom(file, x.eng, x.cfg.listen), { ok: true, errors: [], needsRestart: ["listen"] });
    assert.equal((await fetch(`${x.base}/api/v1/invoices`, { headers: x.h() })).status, 200, "same edge token, still deceive");
    assert.equal(x.eng.mode(), "deceive");
    assert.equal((await x.op({ op: "fs.read", path: "/etc/passwd" })).content, before, "a world already shown does not change");
    for (const bad of [null, [], {}, { ...next, drip: undefined }, { ...next, personas: [] }, { ...next, cast: [{ name: ":" }] }]) assert.ok(validateEngineConfig(bad).length > 0);
  } finally { x.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("reload: the watcher follows a changed file and the wizard's file when it first appears", async () => {
  const dir = tmp(), a = join(dir, "example.json"), b = join(dir, "engine.json");
  writeFileSync(a, JSON.stringify(testConfig()));
  const seen: unknown[] = [];
  const fake: Pick<Engine, "reload"> = { reload: (n) => { seen.push((n as EngineConfig).herringDepth); return []; } };
  let wake = () => {};
  const put = (p: string, s: string) => { writeFileSync(p + ".tmp", s); renameSync(p + ".tmp", p); }; // the poll never sees half a file
  const next = () => new Promise<void>((r) => { wake = r; });
  const stop = watchConfig(() => (existsSync(b) ? b : a), fake, null, () => wake(), {}, 10);
  try {
    let w = next(); put(a, JSON.stringify(testConfig({ herringDepth: 71 }))); await w;
    w = next(); put(b, JSON.stringify(testConfig({ herringDepth: 72 }))); await w;
    assert.deepEqual(seen.filter((v) => v !== undefined).slice(-2), [71, 72]);
  } finally { stop(); rmSync(dir, { recursive: true, force: true }); }
});

test("reload: with signatures required, an edited file waits for its signature and then loads by itself", async () => {
  const dir = tmp(), file = join(dir, "engine.json");
  writeFileSync(file, JSON.stringify(testConfig()));
  const loaded: unknown[] = [], proposed: unknown[] = [], results: string[] = [];
  const fake: Pick<Engine, "reload"> = { reload: (n) => { loaded.push((n as EngineConfig).herringDepth); return []; } };
  let signed = false, wake = () => {};
  const next = () => new Promise<void>((r) => { wake = r; });
  const stop = watchConfig(() => file, fake, null, (_p, r) => { results.push(r.ok ? "loaded" : r.errors.join()); wake(); }, {
    seen: (c) => proposed.push(c.herringDepth),
    unsigned: () => (signed ? [] : ["engine.template acme"]),
  }, 10);
  try {
    let w = next(); writeFileSync(file + ".tmp", JSON.stringify(testConfig({ herringDepth: 71 }))); renameSync(file + ".tmp", file); await w;
    await new Promise((r) => setTimeout(r, 60));
    assert.deepEqual([loaded, proposed, results], [[], [71], ["not signed yet: engine.template acme"]], "not loaded, offered for signing, reported once");
    w = next(); signed = true; await w;
    assert.deepEqual([loaded, proposed, results.at(-1)], [[71], [71], "loaded"]);
  } finally { stop(); rmSync(dir, { recursive: true, force: true }); }
});

test("shell: what everybody types first works like bash, over the attacker's own world", async () => {
  const x = await up();
  const sh = async (cmd: string) => { const r = await x.op({ op: "shell", cmd }); return [r.stdout, r.stderr, r.exit_code as unknown] as const; };
  try {
    assert.deepEqual(await sh("echo 'a  b' \"$USER\" $HOME"), ["a  b svc_ops /home/svc_ops\n", "", 0]);
    assert.match((await sh("date +%Y-%m-%d"))[0], /^\d{4}-\d\d-\d\d\n$/);
    assert.match((await sh("date"))[0], /^\w{3} \w{3} [ \d]\d \d\d:\d\d:\d\d [AP]M UTC \d{4}\n$/);
    assert.match((await sh("env"))[0], /^PATH=/m);
    assert.equal((await sh("cat /etc/passwd | wc -l"))[0], (await x.op({ op: "fs.read", path: "/etc/passwd" })).content.trim().split("\n").length + "\n");
    assert.equal((await sh("tail -n 1 /etc/passwd | cut -d: -f7"))[0], "/bin/bash\n");
    assert.equal((await sh("grep -c bash /etc/passwd"))[0], (await sh("cat /etc/passwd | grep bash | wc -l"))[0]);
    assert.deepEqual(await sh("grep nobody_here /etc/passwd"), ["", "", 1]);
    assert.equal((await sh("last | head -2"))[0].trim().split("\n").length, 2);
    assert.match((await sh("cat /etc/pass* | sort | uniq | head -1"))[0], /:x:/);
    assert.deepEqual(await sh("cat /etc/nope 2>/dev/null"), ["", "", 1]);
    assert.equal((await sh("cat /etc/nope 2>&1"))[0], "cat: /etc/nope: No such file or directory\n");
    // A file written by redirection is there afterwards, can be appended to and replaced by its author.
    assert.deepEqual(await sh("echo one > /tmp/n.txt && echo two >> /tmp/n.txt && cat /tmp/n.txt"), ["one\ntwo\n", "", 0]);
    assert.deepEqual(await sh("echo three > /tmp/n.txt; cat /tmp/n.txt"), ["three\n", "", 0]);
    assert.match((await sh("echo x > /nodir/f"))[1], /No such file or directory/);
    assert.match((await sh("echo x > /etc/passwd"))[1], /Permission denied/);
    assert.deepEqual(await sh("echo 'a|b>c;d'"), ["a|b>c;d\n", "", 0]);
  } finally { x.close(); }
});

test("shell: an attacker's grep pattern cannot stall the engine", async () => {
  const x = await up();
  try {
    await x.op({ op: "fs.write", path: "/tmp/a", content: ("a".repeat(5_000) + "\n").repeat(12) });
    const t0 = Date.now();
    for (const p of ["(a|a)*b", "(a+)+b", "a*a*a*a*a*b", "a*a*b"]) await x.op({ op: "shell", cmd: `grep -E '${p}' /tmp/a` });
    assert.ok(Date.now() - t0 < 5_000, `${Date.now() - t0} ms`);
  } finally { x.close(); }
});
