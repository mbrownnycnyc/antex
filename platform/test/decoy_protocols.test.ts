// Every decoy speaks its service's real protocol in both modes (platform/src/decoys/deep.ts, sshd.ts):
// observe = a locked service that refuses everyone, deceive = the open service backed by the world.
// The world here is a stub engine; fleet.test.ts covers the real engine behind the same handlers.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { connect, createServer as createTcp, type AddressInfo, type Server as TcpServer, type Socket } from "node:net";
import type { Server as HttpServer } from "node:http";
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { ftpDecoy, mcpDecoy, redisDecoy, type DeepCtx } from "../src/decoys/deep.ts";
import { loadSsh2, sshServer } from "../src/decoys/sshd.ts";
import { nodeHostKeyPem } from "../src/decoys/hostkey.ts";
import type { DecoyNode } from "../src/shared/policy.ts";

const DUMP = "-- ledger dump\nDATABASE_URL=postgres://svc_ledger:lt_9f2c41@db-01.ledger.lab.example.com/ledger\n";
const PLANTED = "lt_9f2c41";
type Ev = Record<string, unknown>;
function world() {
  const events: Ev[] = [], promoted: string[] = [], writes: { path: string; content: string }[] = [];
  const files: Record<string, string> = { "/srv/ftp/backups/db-backup-2026-11-26.sql": DUMP, "/etc/motd": "Ledger ops host. Authorised use only.\n" };
  const dirs: Record<string, { name: string; type: "file" | "dir"; size: number }[]> = {
    "/srv/ftp": [{ name: "backups", type: "dir", size: 4096 }],
    "/srv/ftp/backups": [{ name: "db-backup-2026-11-26.sql", type: "file", size: DUMP.length }],
    "/home/test": [{ name: ".bash_history", type: "file", size: 120 }],
  };
  const call = (async (op: string, _client: string, a: Record<string, unknown> = {}) => {
    const path = String(a.path ?? "");
    if (op === "fs.list") {
      if (dirs[path]) return { entries: dirs[path] };
      if (files[path] !== undefined) return { entries: [{ name: path.split("/").pop(), type: "file", size: files[path].length }] };
      return { error: "No such file or directory" };
    }
    if (op === "fs.read") return files[path] !== undefined ? { content: files[path] } : { error: "No such file or directory" };
    if (op === "fs.write") { writes.push({ path, content: String(a.content) }); return { ok: true }; }
    if (op === "greet") return { text: `Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-119-generic x86_64)\n\n${files["/etc/motd"]}\n`, home: `/home/${String(a.user)}`, hostname: "ledger-01.lab.example.com" };
    if (op === "shell") {
      const cmd = String(a.cmd);
      if (cmd === "cat /etc/motd") return { stdout: files["/etc/motd"], stderr: "", exit_code: 0 };
      if (cmd === "id") return { stdout: `uid=1002(${String(a.user)}) gid=1002(${String(a.user)}) groups=1002(${String(a.user)})\n`, stderr: "", exit_code: 0, hostname: "ledger-01.lab.example.com" };
      return { stdout: cmd === "true" ? "" : `ran ${cmd}\n`, stderr: "", exit_code: 0, hostname: "ledger-01.lab.example.com", cwd: String(a.cwd ?? "") };
    }
    if (op === "kv") return { type: "bulk", value: "postgres://svc_ledger:lt_9f2c41@db-01/ledger" };
    return null;
  }) as DeepCtx["call"];
  const ctx: DeepCtx = {
    node: () => ({ id: "dn-test" }) as DecoyNode, call, secret: "proto-secret-0123456789",
    emit: (e) => events.push(e as Ev),
    promote: (_c, to) => promoted.push(to),
    honey: (t) => (t.includes(PLANTED) ? { token: PLANTED, issuedTo: "dn-test" } : null),
  };
  return { ctx, events, promoted, writes };
}

const servers: (TcpServer | HttpServer)[] = [];
after(() => { for (const s of servers) s.close(); });
async function listen(s: TcpServer | HttpServer): Promise<number> {
  servers.push(s);
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", () => r()));
  return (s.address() as AddressInfo).port;
}
// A line-oriented conversation over one TCP connection: send, then wait until `until` matches the reply.
function talk(port: number) {
  const s = connect(port, "127.0.0.1");
  s.setEncoding("latin1");
  let buf = "", closed = false;
  s.on("data", (d: string) => { buf += d; });
  s.on("close", () => { closed = true; });
  const wait = async (re: RegExp, ms = 4_000) => { const t = Date.now(); while (!re.test(buf)) { if (Date.now() - t > ms) throw new Error(`timed out waiting for ${re}: ${JSON.stringify(buf)}`); await new Promise((r) => setTimeout(r, 15)); } const out = buf; buf = ""; return out; };
  return { s, send: (x: string) => s.write(x), wait, closed: () => closed, end: () => s.destroy() };
}

// ---------------- SSH ----------------
type Ssh2Client = { on(ev: string, fn: (...a: never[]) => void): Ssh2Client; connect(cfg: Record<string, unknown>): void; end(): void; exec(cmd: string, cb: (err: Error | undefined, ch: Ssh2Channel) => void): void; shell(o: Record<string, unknown>, cb: (err: Error | undefined, ch: Ssh2Channel) => void): void; sftp(cb: (err: Error | undefined, s: Ssh2Sftp) => void): void };
type Ssh2Channel = { on(ev: string, fn: (...a: never[]) => void): Ssh2Channel; write(s: string): void; stderr: { on(ev: string, fn: (d: Buffer) => void): void } };
type Ssh2Sftp = { readdir(p: string, cb: (e: Error | undefined, l: { filename: string; longname: string }[]) => void): void; readFile(p: string, cb: (e: Error | undefined, d: Buffer) => void): void; writeFile(p: string, d: string, cb: (e: Error | undefined) => void): void; mkdir(p: string, cb: (e: Error | undefined) => void): void; realpath(p: string, cb: (e: Error | undefined, r: string) => void): void };
async function sshClient(): Promise<new () => Ssh2Client> {
  const m = (await import("ssh2" as string)) as { Client?: new () => Ssh2Client; default?: { Client: new () => Ssh2Client } };
  return (m.Client ?? m.default!.Client);
}
async function sshLogin(port: number, username: string, password: string): Promise<Ssh2Client> {
  const Client = await sshClient();
  const c = new Client();
  return new Promise((res, rej) => { c.on("ready", (() => res(c)) as never).on("error", ((e: Error) => rej(e)) as never).connect({ host: "127.0.0.1", port, username, password, readyTimeout: 8_000 }); });
}
const sshd = async (engage: boolean) => {
  const ssh2 = await loadSsh2();
  assert.ok(ssh2, "ssh2 is a runtime dependency");
  const w = world();
  const port = await listen(sshServer(w.ctx, ssh2!, { hostKeyPem: nodeHostKeyPem(w.ctx.secret, "dn-test"), banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", engage, failDelayMs: 30 }));
  return { ...w, port };
};

test("ssh observe: a real SSH server that refuses every password after a delay", async () => {
  const w = await sshd(false);
  await assert.rejects(sshLogin(w.port, "admin", "Winter2026!"), /authentication methods failed/);
  assert.ok(w.events.some((e) => e.event === "decoy_auth" && e.method === "password" && typeof e.secret_hmac === "string"));
  assert.ok(!w.events.some((e) => JSON.stringify(e).includes("Winter2026!")), "the password is never logged");
  assert.ok(!w.promoted.includes("confirmed"), "a refused login is not decoy exploitation");
});

test("ssh deceive: login, exec and an interactive shell answer from the world; root needs a planted password", async () => {
  const w = await sshd(true);
  await assert.rejects(sshLogin(w.port, "root", "toor"), /authentication methods failed/, "PermitRootLogin prohibit-password");
  const c = await sshLogin(w.port, "test", "test");
  assert.ok(w.promoted.includes("confirmed"));
  const id = await new Promise<string>((res, rej) => c.exec("id", (err, ch) => { if (err) return rej(err); let o = ""; ch.on("data", ((d: Buffer) => { o += d; }) as never).on("close", (() => res(o)) as never); }));
  assert.match(id, /^uid=1002\(test\)/);
  const shell = await new Promise<string>((res, rej) => c.shell({ term: "xterm" }, (err, ch) => {
    if (err) return rej(err);
    let o = "";
    ch.on("data", ((d: Buffer) => { o += d.toString(); if (o.includes("ran uptime") && /\$ $/.test(o)) { ch.write("exit\r"); } }) as never).on("close", (() => res(o)) as never);
    setTimeout(() => ch.write("uptime\r"), 150);
  }));
  assert.match(shell, /Welcome to Ubuntu 22\.04/);
  assert.match(shell, /Ledger ops host\. Authorised use only\./, "the MOTD comes from the world");
  assert.match(shell, /test@ledger-01:~\$ /);
  assert.match(shell, /ran uptime/);
  c.end();
  const r = await sshLogin(w.port, "root", PLANTED);
  r.end();
  assert.ok(w.events.some((e) => e.event === "honeytoken_used" && e.via === "ssh"), "a planted root password works and is a D4 hit");
});

test("ssh deceive: SFTP lists, downloads and uploads through the world; structural changes are refused", async () => {
  const w = await sshd(true);
  const c = await sshLogin(w.port, "test", "test");
  const sftp = await new Promise<Ssh2Sftp>((res, rej) => c.sftp((e, s) => (e ? rej(e) : res(s))));
  assert.equal(await new Promise<string>((res, rej) => sftp.realpath(".", (e, p) => (e ? rej(e) : res(p)))), "/home/test");
  const list = await new Promise<{ filename: string; longname: string }[]>((res, rej) => sftp.readdir("/srv/ftp/backups", (e, l) => (e ? rej(e) : res(l))));
  const dump = list.find((x) => x.filename === "db-backup-2026-11-26.sql");
  assert.ok(dump, JSON.stringify(list));
  assert.match(dump!.longname, /^-rw-r--r-- .* [A-Z][a-z]{2} [ \d]\d \d\d:\d\d db-backup/);
  const data = await new Promise<Buffer>((res, rej) => sftp.readFile("/srv/ftp/backups/db-backup-2026-11-26.sql", (e, d) => (e ? rej(e) : res(d))));
  assert.equal(data.toString(), DUMP);
  await new Promise<void>((res, rej) => sftp.writeFile("/tmp/x.sh", "echo hi\n", (e) => (e ? rej(e) : res())));
  assert.deepEqual(w.writes, [{ path: "/tmp/x.sh", content: "" }, { path: "/tmp/x.sh", content: "echo hi\n" }], "opened first, so a refusal shows at once");
  await assert.rejects(new Promise<void>((res, rej) => sftp.mkdir("/srv/ftp/new", (e) => (e ? rej(e) : res()))), /Permission denied/);
  assert.ok(w.events.some((e) => e.event === "decoy_command" && String(e.command).startsWith("sftp get /srv/ftp/backups/")));
  c.end();
});

test("ssh: the real OpenSSH client negotiates with the decoy (banner, key exchange, host key, auth methods)", { skip: !["C:\\Windows\\System32\\OpenSSH\\ssh.exe", "/usr/bin/ssh"].some(existsSync) && "no OpenSSH client" }, async () => {
  const w = await sshd(false);
  const bin = ["C:\\Windows\\System32\\OpenSSH\\ssh.exe", "/usr/bin/ssh"].find(existsSync)!;
  // Async: the decoy runs in this process and must keep answering while the client runs.
  const err = await new Promise<string>((res) => execFile(bin, ["-v", "-F", process.platform === "win32" ? "NUL" : "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + (process.platform === "win32" ? "NUL" : "/dev/null"), "-p", String(w.port), "probe@127.0.0.1", "true"], { timeout: 15_000 }, (_e, _o, se) => res(String(se))));
  assert.match(err, /Remote protocol version 2\.0, remote software version OpenSSH_8\.9p1 Ubuntu-3ubuntu0\.10/);
  assert.match(err, /Server host key: ecdsa-sha2-nistp256 SHA256:/);
  assert.match(err, /Permission denied \(publickey,password\)/);
});

// ---------------- Redis ----------------
test("redis observe: requirepass behaviour on one long-lived connection", async () => {
  const w = world();
  const t = talk(await listen(createTcp(redisDecoy(w.ctx, { engage: false }))));
  t.send("*1\r\n$4\r\nPING\r\n"); assert.equal(await t.wait(/\r\n$/), "-NOAUTH Authentication required.\r\n");
  t.send("*2\r\n$4\r\nAUTH\r\n$6\r\nhunter\r\n"); assert.equal(await t.wait(/\r\n$/), "-WRONGPASS invalid username-password pair or user is disabled.\r\n");
  t.send("INFO\r\n"); assert.equal(await t.wait(/\r\n$/), "-NOAUTH Authentication required.\r\n", "inline commands too");
  t.send("*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n"); assert.match(await t.wait(/\r\n$/), /^-NOAUTH HELLO must be called/);
  assert.equal(t.closed(), false, "the connection stays open like a real server");
  assert.ok(w.events.some((e) => e.command === "AUTH ***"), "AUTH arguments are redacted");
  t.end();
});

test("redis deceive: data comes from the world and reading it confirms the client", async () => {
  const w = world();
  const t = talk(await listen(createTcp(redisDecoy(w.ctx, { engage: true }))));
  t.send("*2\r\n$3\r\nGET\r\n$19\r\nconfig:database_url\r\n");
  assert.match(await t.wait(/ledger\r\n$/), /^\$\d+\r\npostgres:\/\//);
  assert.ok(w.promoted.includes("confirmed"));
  t.end();
});

// ---------------- FTP ----------------
test("ftp observe: vsftpd refusing logins, disconnecting after three failures", async () => {
  const w = world();
  const t = talk(await listen(createTcp(ftpDecoy(w.ctx, { engage: false, failDelayMs: 10 }))));
  assert.equal(await t.wait(/\r\n$/), "220 (vsFTPd 3.0.3)\r\n");
  t.send("LIST\r\n"); assert.equal(await t.wait(/\r\n$/), "530 Please login with USER and PASS.\r\n");
  for (let i = 0; i < 3; i++) {
    t.send("USER anonymous\r\n"); assert.equal(await t.wait(/\r\n$/), "331 Please specify the password.\r\n");
    t.send("PASS x@y\r\n"); assert.equal(await t.wait(/\r\n$/), "530 Login incorrect.\r\n");
  }
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(t.closed(), true);
  assert.ok(!w.promoted.includes("confirmed"));
});

test("ftp deceive: vsftpd command set, active mode only to the client, MDTM, REST and paced RETR", async () => {
  const w = world();
  const t = talk(await listen(createTcp(ftpDecoy(w.ctx, { engage: true, pace: { chunk: 16, everyMs: 5 } }))));
  await t.wait(/^220 /);
  t.send("USER anonymous\r\n"); await t.wait(/^331 /);
  t.send("PASS a@b\r\n"); assert.equal(await t.wait(/\r\n$/), "230 Login successful.\r\n");
  t.send("FEAT\r\n"); assert.match(await t.wait(/211 End\r\n$/), /REST STREAM\r\n SIZE\r\n TVFS/);
  t.send("XYZZY\r\n"); assert.equal(await t.wait(/\r\n$/), "500 Unknown command.\r\n");
  t.send("PORT 10,1,2,3,40,1\r\n"); assert.equal(await t.wait(/\r\n$/), "500 Illegal PORT command.\r\n", "never connects anywhere but the client itself");
  t.send("PWD\r\n"); assert.equal(await t.wait(/\r\n$/), '257 "/" is the current directory\r\n', "an anonymous login is locked into its root");
  t.send("RETR ../../etc/motd\r\n"); assert.equal(await t.wait(/\r\n$/), "550 Failed to open file.\r\n");
  t.send("MDTM /backups/db-backup-2026-11-26.sql\r\n"); assert.match(await t.wait(/\r\n$/), /^213 2026\d{10}\r\n$/);
  // Active mode to the client's own listener.
  const got: string[] = [];
  const sink = createTcp((s: Socket) => { s.setEncoding("utf8"); let d = ""; s.on("data", (x: string) => { d += x; }); s.on("end", () => got.push(d)); });
  const sp = await listen(sink);
  t.send(`EPRT |1|127.0.0.1|${sp}|\r\n`); assert.equal(await t.wait(/\r\n$/), "200 EPRT command successful. Consider using EPSV.\r\n");
  t.send("REST 3\r\n"); assert.equal(await t.wait(/\r\n$/), "350 Restart position accepted (3).\r\n");
  t.send("RETR /backups/db-backup-2026-11-26.sql\r\n");
  assert.match(await t.wait(/226 Transfer complete\.\r\n$/), /^150 Opening BINARY mode data connection/);
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(got[0], DUMP.slice(3), "REST offset honoured, all chunks delivered");
  assert.ok(w.promoted.includes("confirmed"));
  t.end();
});

// ---------------- MCP ----------------
test("mcp observe: an OAuth-protected MCP server (401 + discovery), no sign-in form", async () => {
  const w = world();
  const port = await listen(mcpDecoy(w.ctx, { engage: false }));
  const r = await fetch(`http://127.0.0.1:${port}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) });
  assert.equal(r.status, 401);
  assert.match(r.headers.get("www-authenticate") ?? "", /^Bearer error="invalid_token", resource_metadata="http:\/\/127\.0\.0\.1:\d+\/\.well-known\/oauth-protected-resource"$/);
  const meta = (await (await fetch(`http://127.0.0.1:${port}/.well-known/oauth-protected-resource`)).json()) as { resource: string; authorization_servers: string[] };
  assert.match(meta.resource, /\/mcp$/);
  const auth = await fetch(`http://127.0.0.1:${port}/authorize?response_type=code`);
  assert.equal(auth.status, 403);
  assert.doesNotMatch(await auth.text(), /<form|password/i, "RoE: never solicits credentials");
});

test("mcp deceive: Streamable HTTP details (ping, notifications, GET 405, DELETE, bad requests)", async () => {
  const w = world();
  const port = await listen(mcpDecoy(w.ctx, { engage: true }));
  const rpc = (body: unknown) => fetch(`http://127.0.0.1:${port}/mcp`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify(body) });
  const init = (await (await rpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", clientInfo: { name: "agent", version: "1" } } })).json()) as { result: { protocolVersion: string } };
  assert.equal(init.result.protocolVersion, "2025-03-26", "a supported version is echoed back");
  assert.equal((await rpc({ jsonrpc: "2.0", method: "notifications/initialized" })).status, 202);
  assert.deepEqual(((await (await rpc({ jsonrpc: "2.0", id: 2, method: "ping" })).json()) as { result: unknown }).result, {});
  assert.equal((await rpc([{ jsonrpc: "2.0", id: 3, method: "ping" }])).status, 400);
  assert.equal(((await (await rpc({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "nope", arguments: {} } })).json()) as { error: { code: number } }).error.code, -32602);
  const g = await fetch(`http://127.0.0.1:${port}/mcp`);
  assert.equal(g.status, 405);
  assert.equal(g.headers.get("allow"), "POST, DELETE");
  assert.equal((await fetch(`http://127.0.0.1:${port}/mcp`, { method: "DELETE" })).status, 200);
});
