// SSH and RDP through the stream edge. The SSH tests use the real OpenSSH server and client when this
// machine has them; the sizes that tell a refused session from a login were measured with them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, copyFileSync } from "node:fs";
import { createServer, connect } from "node:net";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { interrogate } from "../src/edge/stream/probe.ts";
import { startLab, TOKEN } from "./support/lab.ts";
import { Peer, bench, listenOn, until, wait } from "./support/stream.ts";

const SSHD = ["/usr/sbin/sshd", "/usr/bin/sshd"].find(existsSync);
const skip = !SSHD || spawnSync("ssh", ["-V"]).error ? "no OpenSSH on this machine" : false;
const freePort = async () => { const s = createServer(), p = await listenOn(s); await new Promise((r) => s.close(r)); return p; };
async function sshd(): Promise<{ port: number; dir: string; stop(): void }> {
  const dir = mkdtempSync(join(tmpdir(), "antex-sshd-")), port = await freePort();
  for (const k of ["host", "good", "bad1", "bad2", "bad3", "bad4", "bad5"]) spawnSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", join(dir, k)]);
  copyFileSync(join(dir, "good.pub"), join(dir, "ak"));
  writeFileSync(join(dir, "conf"), `Port ${port}\nListenAddress 127.0.0.1\nHostKey ${dir}/host\nAuthorizedKeysFile ${dir}/ak\nPidFile none\nStrictModes no\nPasswordAuthentication yes\nSubsystem sftp internal-sftp\n`);
  const p: ChildProcess = spawn(SSHD!, ["-D", "-f", join(dir, "conf"), "-E", join(dir, "log")]);
  for (let i = 0; i < 100; i++) { const ok = await new Promise<boolean>((r) => { const s = connect(port, "127.0.0.1", () => { s.destroy(); r(true); }); s.on("error", () => r(false)); }); if (ok) break; await wait(50); }
  return { port, dir, stop() { p.kill(); rmSync(dir, { recursive: true, force: true }); } };
}
const run = (cmd: string, args: string[]) => new Promise<{ code: number; out: string; err: string }>((r) => { const c = execFile(cmd, args, { timeout: 20_000 }, (e, out, err) => r({ code: e ? 1 : 0, out, err })); c.stdin?.end(); });
const opts = (from: string, ...keys: string[]) => ["-F", "none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", `BindAddress=${from}`, ...keys.flatMap((k) => ["-i", k])];

test("ssh: login, command and sftp work through the edge; refused keys count, logins do not", { skip }, async () => {
  const d = await sshd(), b = await bench({ real_origin: `ssh://127.0.0.1:${d.port}`, auth_failures: 3 }), k = (n: string) => join(d.dir, n), me = `${userInfo().username}@127.0.0.1`;
  try {
    const ok = await run("ssh", [...opts("127.0.0.60", k("good")), "-p", String(b.port), me, "echo through"]);
    assert.equal(ok.out.trim(), "through", ok.err);
    writeFileSync(k("batch"), `get ${k("ak")} ${k("copy")}\n`);
    const ftp = await run("sftp", [...opts("127.0.0.60", k("good")), "-P", String(b.port), "-b", k("batch"), me]);
    assert.equal(ftp.code, 0, ftp.err);
    assert.equal(readFileSync(k("copy"), "utf8"), readFileSync(k("ak"), "utf8"));
    for (let i = 0; i < 4; i++) await run("ssh", [...opts("127.0.0.60", k("good")), "-p", String(b.port), me, "true"]);
    assert.equal(b.state("127.0.0.60"), "normal", "short logins are not failures");
    // one refused key, and the largest refusal: five keys in one session
    for (const keys of [["bad1"], ["bad1", "bad2", "bad3", "bad4", "bad5"], ["bad2"]]) assert.equal((await run("ssh", [...opts("127.0.0.61", ...keys.map(k)), "-p", String(b.port), me, "true"])).code, 1);
    await until(() => b.state("127.0.0.61") === "suspect", "three refused sessions make a suspect");
  } finally { b.close(); d.stop(); }
});

test("ssh: interrogation, and a confirmed client meets a decoy that looks the same", { skip }, async () => {
  const d = await sshd(), lab = await startLab([]), engine = lab.engineUrl;
  const b = await bench({ real_origin: `ssh://127.0.0.1:${d.port}`, calibration: { cidrs: ["127.0.0.77/32"], until: "2099-01-01T00:00:00Z" } }, { engineUrl: engine, token: TOKEN }), k = (n: string) => join(d.dir, n), me = `${userInfo().username}@127.0.0.1`;
  try {
    const p = await interrogate(b.edge.core.app());
    assert.match(p.ssh!.banner, /^SSH-2\.0-OpenSSH_/);
    assert.equal(p.ssh!.kex.length, 10);
    assert.ok(p.ssh!.methods.includes("publickey") && p.ssh!.methods.includes("password"), String(p.ssh!.methods));
    assert.ok(p.ssh!.failMs > 0);
    b.edge.core.profiler.refresh(p);
    for (let i = 0; i < 3; i++) await run("ssh", [...opts("127.0.0.77", k("bad1")), "-p", String(b.port), me, "true"]);
    await until(() => b.edge.core.simulator(), `ready: ${b.edge.core.profiler.missing()}`);
    assert.ok(p && b.edge.core.profiler.profile.calibration!.failedMax! > 500);
    b.classifier.promote("127.0.0.62", "confirmed", "test", "t");
    const c = await Peer.open(b.port, "127.0.0.62");
    assert.equal((await c.ask(null, /\r\n/)).split("\r\n")[0], p.ssh!.banner);
    c.close();
    const v = await run("ssh", ["-v", ...opts("127.0.0.62", k("good")), "-p", String(b.port), me, "true"]);
    assert.equal(v.code, 1, "the key that opens the real server opens nothing here");
    const log = readFileSync(k("log"), "utf8");
    await wait(50);
    assert.equal(readFileSync(k("log"), "utf8"), log);
    assert.ok(b.of("request").some((e) => e.route === "shadow"));
  } finally { b.close(); d.stop(); await lab.close(); }
});

test("ssh: garbage is refused before the server sees it, and passes in observe", async () => {
  const got: string[] = [], o = createServer((s) => { s.write("SSH-2.0-OpenSSH_9.9\r\n"); s.on("data", (x) => got.push(x.toString("latin1"))); s.on("error", () => {}); }), port = await listenOn(o);
  const b = await bench({ real_origin: `ssh://127.0.0.1:${port}` });
  const p = await Peer.open(b.port);
  p.s.write("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
  await until(() => p.closed, "closed");
  assert.equal(got.join(""), "");
  b.setMode("observe");
  const q = await Peer.open(b.port);
  q.s.write("GET / HTTP/1.1\r\n\r\n");
  await until(() => got.join("").includes("GET / HTTP/1.1\r\n\r\n"), "passed on");
  q.close(); b.close(); o.close();
});

test("rdp: interrogation learns the names, and the simulator presents them", async () => {
  const lab = await startLab(["rdp"]);
  const b = await bench({ real_origin: `rdp://127.0.0.1:${lab.ports.rdp}`, calibration: { cidrs: ["127.0.0.77/32"], until: "2099-01-01T00:00:00Z" } }, { engineUrl: lab.engineUrl, token: TOKEN });
  const p = await interrogate(b.edge.core.app());
  assert.ok(p.rdp!.names!.netbiosHost && p.rdp!.names!.dnsHost, JSON.stringify(p.rdp));
  assert.ok(p.rdp!.cn && p.rdp!.refusal);
  b.edge.core.profiler.refresh({ ...p, rdp: { ...p.rdp!, names: { netbiosHost: "TS07", netbiosDomain: "CORP", dnsHost: "ts07.corp.test", dnsDomain: "corp.test" }, cn: "ts07.corp.test" } });
  const neg = Buffer.from("030000130ee000000000000100080003000000", "hex");
  for (let i = 0; i < 3; i++) { const c = await Peer.open(b.port, "127.0.0.77"); c.s.write(neg); await until(() => c.buf.length >= 19, "confirm"); c.close(); await wait(50); }
  await until(() => b.edge.core.simulator(), `ready: ${b.edge.core.profiler.missing()}`);
  // Ask the simulator through the edge, as a confirmed client, with the same interrogation.
  b.classifier.promote("127.0.0.1", "confirmed", "test", "t");
  const s = await interrogate({ name: "sim", listen: "", real_origin: `rdp://127.0.0.1:${b.port}` });
  assert.deepEqual([s.rdp!.names, s.rdp!.cn, s.rdp!.flags, s.rdp!.refusal], [{ netbiosHost: "TS07", netbiosDomain: "CORP", dnsHost: "ts07.corp.test", dnsDomain: "corp.test" }, "ts07.corp.test", p.rdp!.flags, p.rdp!.refusal]);
  b.close(); await lab.close();
});
