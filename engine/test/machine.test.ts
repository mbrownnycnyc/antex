// What a decoy detector compares: uptime, memory, load and processes, across commands, days, hosts and addresses.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createEngine } from "../src/server.ts";
import { Machine } from "../src/machine.ts";
import { runLocal, worldOf } from "../src/shellcmds.ts";
import { StateStore } from "../src/state.ts";
import type { NodeSpec } from "../src/session.ts";
import { testConfig } from "./helpers.ts";

const T = Date.UTC(2027, 0, 14, 10, 7, 31), DAY = 86_400_000, K = "5.15.0-122-generic";
const host = (i: number) => new Machine("s".repeat(20), `app-${i}.int.example`, K);
const node = (id: string): NodeSpec => ({ id, mutation: "fixed", llm: { enabled: false, max_calls_per_attacker_hour: 0, tokens_per_hour: 0, usd_per_day: 0, usd_per_1k_tokens: 0 } });
const ctx = (client: string) => ({ client, state: "confirmed", fp: "x" });
const num = (s: string, re: RegExp) => { const m = re.exec(s); assert.ok(m, `${re} in ${s}`); return Number(m[1]); };

test("boot time: uptime grows with the clock, hosts differ, a reboot is rare and never in the future", () => {
  const ups = new Set<number>();
  for (let i = 0; i < 40; i++) {
    const m = host(i);
    let reboots = 0, prev = m.boot(T);
    ups.add(Math.floor((T - prev) / DAY));
    for (let t = T; t < T + 400 * DAY; t += DAY / 4) {
      const b = m.boot(t);
      assert.ok(b <= t && b >= prev, "boot time never moves back or ahead of now");
      if (b !== prev) { reboots++; prev = b; }
    }
    assert.ok(reboots >= 2 && reboots <= 10, `${reboots} reboots in 400 days`);
  }
  assert.ok(ups.size > 20, `only ${ups.size} different uptimes on 40 hosts`);
});

test("memory and load stay plausible at any time, and change between looks", () => {
  for (let i = 0; i < 60; i++) for (const at of [0, 0.01, 3, 50, 200]) {
    const m = host(i), now = T + at * DAY, x = m.mem(now), b = m.boot(now);
    for (const y of [x, m.mem(b), m.mem(b + 60_000)]) {
      assert.ok(Object.values(y).every((v) => Number.isInteger(v) && v >= 0), JSON.stringify(y));
      assert.ok(y.free > 0 && y.available > y.free && y.available < y.total && y.swapFree <= y.swapTotal, JSON.stringify(y));
    }
    for (const l of m.load(now)) assert.ok(l >= 0 && l < m.cpus + 1, String(l));
  }
  const m = host(1);
  assert.notEqual(m.free(T, "k"), m.free(T + 4_000, "k"));
  assert.notDeepEqual(m.load(T), m.load(T + 600_000));
  assert.ok(Math.abs(m.load(T)[2] - m.load(T + 5_000)[2]) < 0.1, "the 15-minute load does not jump");
});

test("uptime text at its edges", () => {
  const m = host(3), b = m.boot(T), up = (ms: number, n = 1) => m.uptime(b + ms, n);
  assert.match(up(5 * 60_000), / up 5 min,  1 user, /);
  assert.match(up(65 * 60_000, 0), / up  1:05,  0 users, /);
  assert.match(up(DAY + 30_000), / up 1 day, 0 min,  1 user, /);
  assert.match(up(3 * DAY + 11 * 3_600_000 + 120_000, 2), / up 3 days, 11:02,  2 users, /);
});

test("free, /proc, ps, w, nproc and Redis agree with each other", async () => {
  let now = T;
  const eng = createEngine(testConfig(), { now: () => now });
  const sh = async (cmd: string, c = "c1", n = "n1") => (await eng.sessions.shell(node(n), ctx(c), { cmd })).stdout;
  const meminfo = await sh("cat /proc/meminfo"), free = await sh("free"), total = num(meminfo, /MemTotal:\s+(\d+) kB/);
  assert.equal(num(free, /Mem:\s+(\d+)/), total);
  assert.equal(num(free, /Mem:\s+\d+\s+\d+\s+(\d+)/), num(meminfo, /MemFree:\s+(\d+)/));
  assert.equal(num(await sh("free -m"), /Mem:\s+(\d+)/), Math.floor(total / 1024));
  assert.match(await sh("free -h"), /Mem:\s+[\d.]+Gi/);
  assert.equal(num(await sh("grep MemTotal /proc/meminfo"), /(\d+) kB/), total);
  const [, used, fr, , cache] = /Mem:(.*)/.exec(free)![1].trim().split(/\s+/).map(Number);
  assert.equal(used + fr + cache, total);

  const up = num(await sh("cat /proc/uptime"), /^([\d.]+) /), line = await sh("uptime");
  assert.ok(up > DAY / 1000, "this host has been up for days, or the next line tests nothing");
  assert.equal(num(line, /up (\d+) day/), Math.floor(up / 86_400));
  assert.equal((await sh("w")).split("\n")[0] + "\n", line);
  assert.equal(num(line, / (\d+) users?,/), (await sh("who")).split("\n").filter(Boolean).length);
  assert.deepEqual(/average: (.*), (.*), (.*)\n/.exec(line)!.slice(1), (await sh("cat /proc/loadavg")).split(" ").slice(0, 3));
  const btime = num(await sh("cat /proc/stat"), /btime (\d+)/);
  assert.ok(Math.abs(btime - (now / 1000 - up)) <= 1);
  assert.equal((await sh("uptime -s")).trim(), new Date(btime * 1000).toISOString().slice(0, 19).replace("T", " "));
  const info = String((await eng.sessions.kv(node("n1"), ctx("c1"), { args: ["INFO"] })).value);
  const redis = num(info, /uptime_in_seconds:(\d+)/);
  assert.ok(redis <= up && up - redis < 60);
  assert.equal(num(info, /uptime_in_days:(\d+)/), Math.floor(redis / 86_400));
  assert.equal(Number(await sh("nproc")), Number(await sh("grep -c processor /proc/cpuinfo")));
  assert.ok((await sh("cat /proc/version")).includes((await sh("uname -r")).trim()));

  const ps = await sh("ps aux"), pids = ps.split("\n").slice(1).filter(Boolean).map((l) => l.split(/\s+/)[1]);
  assert.ok(pids.length > 40); assert.equal(new Set(pids).size, pids.length, "no pid twice");
  assert.deepEqual(pids.map(Number), pids.map(Number).sort((a, b) => a - b), "listed by pid");
  assert.equal(total % 4, 0, "memory comes in 4 kB pages");
  for (const re of [/\[kthreadd\]/, /\/sbin\/init\n/, /systemd-journald/, /\/usr\/sbin\/sshd -D/, / ps aux$/m]) assert.match(ps, re);
  assert.ok((await sh("ls /proc")).split("\n").includes("812"));
  assert.match(await sh("cat /proc/1/comm"), /^systemd\n$/);
  assert.match(await sh("ps -ef"), /^UID +PID +PPID/);
  assert.equal((await sh("ps")).split("\n").length, 4, "only the caller's own shell and ps");

  // Another address sees the same machine; another node is another machine; time moves everything together.
  assert.equal(await sh("uptime", "c2"), line); assert.equal(await sh("cat /proc/cpuinfo", "c2"), await sh("cat /proc/cpuinfo"));
  const others = await Promise.all(["n2", "n3", "n4", "n5"].map((n) => sh("uptime -s", "c1", n)));
  assert.equal(new Set([...others, await sh("uptime -s")]).size, 5);
  const before = await sh("uptime -s");
  now += 3_600_000;
  assert.equal(await sh("uptime -s"), before);
  assert.equal(Math.round(num(await sh("cat /proc/uptime"), /^([\d.]+) /) - up), 3_600);
});

test("/proc through file access: live content, size 0, read only, unknown paths absent", async () => {
  const eng = createEngine(testConfig(), { now: () => T }), s = eng.sessions, n = node("n1"), c = ctx("c1");
  assert.match((await s.fsRead(n, c, { path: "/proc/meminfo" })).content ?? "", /^MemTotal:/);
  assert.deepEqual((await s.fsList(n, c, { path: "/proc" })).entries?.find((e) => e.name === "meminfo"), { name: "meminfo", type: "file", size: 0 });
  assert.equal((await s.fsRead(n, c, { path: "/proc/nope" })).error, "not found");
  assert.equal((await s.fsWrite(n, c, { path: "/proc/meminfo", content: "x" })).ok, false);
  assert.match((await s.fsRead(n, c, { path: "/proc/meminfo" })).content ?? "", /^MemTotal:/);
  assert.equal((await s.shell(n, c, { cmd: "cd /proc" })).cwd, "/proc");
  assert.match((await s.shell(n, c, { cmd: "cat /proc/99999/comm" })).stderr, /No such file/);
});

test("`last` shows a recent reboot, so it does not contradict `uptime`", async () => {
  const cfg = testConfig();
  let now = T;
  const eng = createEngine(cfg, { now: () => now });
  const sh = async (cmd: string) => (await eng.sessions.shell(node("n1"), ctx("c1"), { cmd })).stdout;
  const host1 = (await sh("hostname")).trim(), m = new Machine(cfg.secret, host1, cfg.identity.kernel);
  now = m.boot(T + 200 * DAY) + 2 * DAY;
  assert.match(await sh("uptime"), / up 2 days/);
  assert.match(await sh("last"), /^reboot +system boot +5\.15/m);
  now += 20 * DAY;
  assert.doesNotMatch(await sh("last"), /reboot/);
});

test("unknown options are not answered wrongly", () => {
  const st = new StateStore(), w = worldOf(st, "a", { user: "root", uid: 0, host: "h", kernel: K, cwd: "/" }, "secret-secret-secret", T);
  for (const c of ["free --bogus", "ps --forest -o pid", "uptime --bogus"]) assert.equal(runLocal(c, w), null, c);
});
