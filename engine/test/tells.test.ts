// What an attacker compares to tell a decoy from a server: the same fact seen through different commands and
// services, the shell's grammar, and whether a database or interpreter computes or only recites.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createEngine } from "../src/server.ts";
import type { NodeSpec } from "../src/session.ts";
import { osOf, type Os } from "../src/host.ts";
import { testConfig } from "./helpers.ts";

const node: NodeSpec = { id: "n1", hostname: "ledger-app-02.int.example.test", ip: "10.40.99.21", mutation: "fixed", services: [{ kind: "ssh", port: 22 }, { kind: "redis", port: 6379 }], llm: { enabled: false, max_calls_per_attacker_hour: 0, tokens_per_hour: 0, usd_per_day: 0, usd_per_1k_tokens: 0 } } as NodeSpec;
const eng = createEngine({ ...testConfig(), timeScale: 0 }, { sleep: async () => {} } as never), ctx = { client: "203.0.113.9", fp: "x", state: "confirmed" };
const login = { ip: "203.0.113.9", port: 51_022, at: Date.now() - 60_000 };
const sh = async (cmd: string, o: Record<string, unknown> = {}) => eng.sessions.shell(node, ctx, { cmd, user: "root", ...o });
const out = async (cmd: string, o: Record<string, unknown> = {}) => { const r = await sh(cmd, o); return r.stdout + r.stderr; };
const sql = (query: string, o: Record<string, unknown> = {}) => eng.sessions.sql(node, ctx, { query, dialect: "postgres", user: "postgres", ...o } as never) as Promise<{ rows?: Record<string, unknown>[]; cells?: unknown[][]; error?: string; code?: string }>;
const kv = async (...args: string[]) => eng.sessions.kv(node, ctx, { args });

test("shell grammar: lists, pipes, loops, substitution, redirection and here-documents", async () => {
  for (const [cmd, want] of [
    ["for i in 1 2 3; do echo $((i*i)); done", "1\n4\n9\n"], ["false || echo no && echo yes", "no\nyes\n"], ["echo a b c | wc -w", "3\n"], ["x=5; echo ${x}y", "5y\n"], ["echo $(echo inner | tr a-z A-Z)", "INNER\n"],
    ["echo one > /tmp/t1; echo two >> /tmp/t1; cat /tmp/t1", "one\ntwo\n"], ["cat <<X\nhi $((1+1))\nX", "hi 2\n"], ["cat <<X\na \"b\" c\\\"d \\\\ e\nX", "a \"b\" c\\\"d \\ e\n"], ["if [ -f /etc/passwd ]; then echo y; else echo n; fi", "y\n"], ["ls /nope 2>/dev/null; echo $?", "2\n"], ["(cd /tmp; pwd); pwd", "/tmp\n/root\n"], ["echo {1..3}", "1 2 3\n"],
  ] as const) assert.equal(await out(cmd), want, cmd);
});

test("one file, one size, owner and hash, whatever reads it", async () => {
  const p = "/var/backups/db", day = (await out(`ls ${p}`)).trim().split(/\s+/)[0], f = `${p}/${day}`;
  const manifest = /^(\S+) (\d+) sha256 (\w+)/.exec(await out(`cat ${f}/MANIFEST`))!;
  assert.equal((await out(`stat -c %s ${f}/${manifest[1]}`)).trim(), manifest[2]);
  assert.equal((await out(`wc -c < ${f}/${manifest[1]}`)).trim(), manifest[2]);
  assert.equal((await out(`sha256sum ${f}/${manifest[1]}`)).slice(0, 64), manifest[3]);
  await out(`cp ${f}/${manifest[1]} /tmp/copy.gz`);
  for (const c of ["sha256sum < /tmp/copy.gz", "base64 /tmp/copy.gz | base64 -d | sha256sum", `cat ${f}/${manifest[1]} | sha256sum`]) assert.equal((await out(c)).slice(0, 64), manifest[3], c);
  const sums = await out("md5sum /bin/true; md5sum < /bin/true; cat /bin/true | md5sum; cp /bin/true /tmp/tr; md5sum /tmp/tr");
  assert.equal(new Set(sums.trim().split("\n").map((l) => l.slice(0, 32))).size, 1, sums);
  assert.equal(await out("bash", { stdin: "echo from-stdin\n" }), "from-stdin\n");
  const raw = eng.sessions as unknown as { fsRead(n: NodeSpec, c: typeof ctx, q: { path: string; user?: string }): Promise<{ content?: string; b64?: string }> };
  const got = await raw.fsRead(node, ctx, { path: `${f}/${manifest[1]}`, user: "root" });
  assert.equal(createHash("sha256").update(got.b64 ? Buffer.from(got.b64, "base64") : Buffer.from(got.content ?? "", "utf8")).digest("hex"), manifest[3], "the file protocols serve the same bytes");
});

test("root can change owners, modes and make links; ping counts as told", async () => {
  await out("echo a > /tmp/own; chown www-data:www-data /tmp/own; chmod 640 /tmp/own; ln -s /tmp/own /tmp/lnk");
  assert.match(await out("ls -l /tmp/own"), /^-rw-r----- 1 www-data www-data 2 /);
  assert.match(await out("ls -l /tmp/lnk"), /^lrwxrwxrwx .* \/tmp\/lnk -> \/tmp\/own/);
  assert.equal(await out("cat /tmp/lnk"), "a\n");
  assert.match(await out("ping -c1 127.0.0.1"), /1 packets transmitted, 1 received/);
  assert.match(await out("ls -l /proc/self/fd"), /3 -> \/proc\/\d+\/fd/);
});

test("persistence works as on a server and shows up where one would look", async () => {
  assert.match(await out("crontab -l"), /^no crontab for root/);
  assert.equal(await out("(crontab -l 2>/dev/null; echo '* * * * * /tmp/x') | crontab -; crontab -l"), "* * * * * /tmp/x\n");
  assert.match(await out("cat /var/spool/cron/crontabs/root"), /DO NOT EDIT[\s\S]*\/tmp\/x/);
  assert.equal(await out("useradd -m -s /bin/bash evil"), "");
  assert.match(await out("tail -1 /etc/passwd; ls -ld /home/evil; id evil"), /^evil:x:\d+:.*\/bin\/bash\n.* evil evil .*\nuid=\d+\(evil\)/);
  assert.equal(await out("redis-cli ping; redis-cli set rc 7; redis-cli get rc", { tty: true }), 'PONG\nOK\n"7"\n');
  assert.equal(await out("seq 1 3 | paste -sd+"), "1+2+3\n");
  assert.equal(await out("printf 'a\\nb\\n' > /tmp/d1; printf 'a\\nc\\n' > /tmp/d2; diff /tmp/d1 /tmp/d2"), "2c2\n< b\n---\n> c\n");
});

test("processes, sockets and /proc agree; the login is visible everywhere", async () => {
  const ss = await out("ss -tlnp", { login, tty: true }), pid = /:6379 .*pid=(\d+)/.exec(ss)?.[1];
  assert.ok(pid, ss);
  assert.match(await out(`ps -p ${pid} -o comm= || true; ps aux`), /redis-server/);
  assert.match(await out(`cat /proc/${pid}/comm`), /redis-server/);
  for (const c of ["who", "w", "last"]) assert.match(await out(c, { login, tty: true }), /203\.0\.113\.9/, c);
  assert.match(await out("grep Accepted /var/log/auth.log", { login, tty: true }), /203\.0\.113\.9 port 51022/);
});

test("logs are text, dated by the host's last boot, and the same as the commands", async () => {
  const boot = Date.parse((await out("uptime -s")).trim().replace(" ", "T") + "Z");
  for (const f of ["dmesg", "kern.log", "dpkg.log", "cloud-init.log", "alternatives.log", "apt/history.log"]) {
    const t = await out(`cat /var/log/${f}`);
    assert.ok(t.length > 200 && !/[^\x09\x0a\x20-\x7e]/.test(t), f);
    assert.equal((await out(`stat -c %s /var/log/${f}`)).trim(), String(t.length), f);
  }
  assert.equal(await out("dmesg"), await out("cat /var/log/dmesg"));
  const at = Number(await out("stat -c %Y /var/log/kern.log")) * 1_000;
  assert.ok(at >= boot && at - boot < 120_000, "the kernel log was written at boot");
  const last = (await out("tail -1 /var/log/dpkg.log")).slice(0, 19);
  assert.ok(Date.parse(last.replace(" ", "T") + "Z") < boot);
  assert.match(await out("file /var/log/wtmp"), /: data/);
  assert.match(await out("cat /etc/redis/redis.conf"), /^dir \/var\/lib\/redis$/m);
});

test("every installed command answers, and python and perl compute", async () => {
  const names = (await out("ls /usr/bin")).trim().split(/\s+/);
  assert.ok(names.length > 200);
  const r = await Promise.all(names.slice(0, 400).filter((n) => !/^(sh|bash|dash|\[|watch|sleep|time|yes|top|tail|cat)$/.test(n)).map(async (n) => [n, await out(`${n} --help < /dev/null`)] as const));
  assert.deepEqual(r.filter(([, t]) => /command not found/.test(t)).map(([n]) => n), []);
  for (const [cmd, want] of [
    [`python3 -c 'print(7*191, 2**100)'`, "1337 1267650600228229401496703205376\n"], [`python3 -c "import os; print(os.getuid()); os.system('hostname -s')"`, "0\nledger-app-02\n"], [`python3 -c "print([x*x for x in range(5) if x%2==0])"`, "[0, 4, 16]\n"], [`python3 -c "for i in range(2): print(i)"`, "0\n1\n"],
    [`echo 'print("hi")' | python3`, "hi\n"], [`perl -e 'print 6*7, "\\n"'`, "42\n"],
  ] as const) assert.equal(await out(cmd), want, cmd);
  assert.match(await out(`python3 -c "import nosuch"`), /ModuleNotFoundError: No module named 'nosuch'/);
  assert.match(await out(`python3 -c "import socket; socket.socket().connect(('198.51.100.7',443))"`), /No route to host/);
});

test("SQL computes: filters, joins, arithmetic; a write never pretends to have worked", async () => {
  const v = async (q: string) => (await sql(q)).cells![0][0];
  assert.equal(Number(await v("select 6*7 as x")), 42);
  assert.equal(Number(await v("select count(*) from users where id between 10 and 19")), 10);
  assert.equal(Number(await v("select count(*) from users a join users b on a.id = b.id where a.id < 6")), 5);
  assert.equal((await sql("select id from users order by id desc limit 3")).cells!.length, 3);
  for (const q of ["delete from users", "drop table payments", "update users set role = 'admin'"]) assert.equal((await sql(q)).code, "55P03", q);
  assert.equal((await sql("select * from nosuch")).code, "42P01");
});

test("Redis keeps what it is told and refuses what its rules refuse", async () => {
  assert.equal((await kv("SET", "probe", "1")).value, "OK");
  assert.equal((await kv("INCR", "probe")).value, 2);
  assert.equal((await kv("EXPIRE", "probe", "50")).value, 1);
  assert.ok(Number((await kv("TTL", "probe")).value) > 45);
  assert.equal((await kv("RPUSH", "lst", "a", "b")).value, 2);
  assert.deepEqual((await kv("LRANGE", "lst", "0", "-1")).value, ["a", "b"]);
  assert.match(String((await kv("GET", "lst")).value), /^WRONGTYPE/);
  const n = (await kv("DBSIZE")).value;
  const f = await kv("FLUSHALL");
  assert.match(String(f.value), /^NOPERM/);
  assert.ok(f.exploit);
  assert.match(JSON.stringify((await kv("ACL", "LIST")).value), /-flushall/, "the rule behind the refusal is listed");
  assert.equal((await kv("DBSIZE")).value, n);
  assert.match(String((await kv("NOSUCH", "a")).value), /^ERR unknown command 'NOSUCH', with args beginning with: 'a' /);
  assert.equal((await kv("EVAL", "return 1", "0")).value, 1);
});

test("a container has its image's files, the host only through a mount, and keeps what is written", async () => {
  const c = { container: "abcdef012345", box: { image: "alpine:latest", mounts: [{ src: "", dst: "/host" }], cmd: "sh" } };
  assert.equal(await out("hostname; cat /etc/hostname", c), "abcdef012345\nabcdef012345\n");
  assert.match(await out("cat /etc/os-release", c), /Alpine Linux/);
  assert.equal(await out("cat /host/etc/hostname", c), await out("cat /etc/hostname"));
  assert.equal(await out("chroot /host cat /etc/hostname", c), await out("cat /etc/hostname"));
  assert.match(await out("bash -c id", c), /bash: not found/);
  await out("echo layer > /tmp/mine; echo owned > /host/tmp/escape", c);
  assert.equal(await out("cat /tmp/mine", c), "layer\n");
  assert.match(await out("cat /tmp/mine"), /No such file/);
  assert.equal(await out("cat /tmp/escape"), "owned\n");
});

test("a CentOS persona is CentOS all the way, and no system answers for tools it lacks", async () => {
  const el = createEngine({ ...testConfig(), timeScale: 0 }, { sleep: async () => {} } as never), on = async (cmd: string) => { const r = await el.sessions.shell(node, ctx, { cmd, user: "root", login, tty: true }); return r.stdout + r.stderr; };
  (el.sessions as unknown as { os(): Os }).os = () => osOf("SSH-2.0-OpenSSH_7.4", "5.15.0-122-generic");
  for (const c of ["apt update", "dpkg -l", "lsb_release -a", "ufw status"]) assert.match(await on(c), /command not found/, c);
  assert.match(await on("rpm -qa"), /^audit-[\s\S]*centos-release-7-9/);
  assert.match(await on("ls /var/log"), /messages[\s\S]*secure/);
  assert.doesNotMatch(await on("ls /var/log; cat /etc/passwd /etc/group; ps aux; systemctl list-units; ls /etc"), /auth\.log|^syslog|_apt|systemd-resolve|dpkg|netplan|Debian|Ubuntu/im);
  assert.match(await on("tail -1 /var/log/secure"), /session opened for user root/);
  assert.match(await on("cat /proc/version"), /centos\.org.*Red Hat/);
  const users = new Set((await on("cut -d: -f1 /etc/passwd")).trim().split("\n"));
  for (const u of (await on("ps -eo user= | sort -u")).trim().split("\n")) assert.ok(users.has(u.trim()), `process owner ${u} is an account`);
  for (const c of ["rpm -qa", "yum list", "getenforce"]) assert.match(await out(c), /command not found/, `${c} on Ubuntu`);
});

test("a login without a terminal, and without root, looks like one", async () => {
  const me = (cmd: string) => out(cmd, { user: "deploy", login });
  assert.doesNotMatch(await me("ps -ef; ps; env"), /pts\/4|TERM=/);
  assert.match(await me("ls /root"), /Permission denied/);
  assert.match(await me("sudo id"), /a (terminal|password) is required/);
  assert.equal(await me("echo abcdef | cut -c2-4; printf 'hi\\n' | od -c; echo x > /tmp/g; gzip -c /tmp/g > /tmp/g.gz; gzip -t /tmp/g.gz; ls /tmp/g.gz"), "bcd\n0000000   h   i  \\n\n0000003\n/tmp/g.gz\n");
  assert.match(await me("/bin/nosuch"), /^bash: \/bin\/nosuch: No such file or directory/);
  assert.match(await me("</dev/tcp/10.40.99.1/22"), /No route to host/);
  for (const l of (await me("lastlog")).split("\n").filter((x) => /\+0000/.test(x))) assert.ok(Date.parse(l.slice(-30).replace(/^\D*?(\w{3} +\d+ [\d:]+) \+0000 (\d+)$/, "$1 $2 UTC")) <= Date.now() || Number.isNaN(Date.parse(l)), l);
  assert.equal((await me("grep -rl DATABASE_URL / --include=*.sh 2>/dev/null")).trim(), "/usr/local/bin/db-backup.sh");
});

test("a pattern that backtracks without end cannot stop the process, and ordinary ones still match", async () => {
  const a = "a".repeat(60), alt = "(a|a)".repeat(24) + "c", opt = "a?".repeat(28) + "a".repeat(28) + "c", star = "*a".repeat(12) + "*c", t = Date.now();
  for (const c of [`echo ${a} | grep -E '${alt}'`, `echo ${a}b | grep -E '(a+)+$'`, `echo ${a} > /tmp/x; grep -rE '${opt}' /tmp/x`, `[[ ${a} =~ ${opt} ]]`, `[[ ${a + a} == ${star} ]]`,
    `case ${a + a} in ${star}) echo y;; esac`, `find /tmp -name '${star}'`, `echo ${a} | sed -E 's/${alt}/x/'`, `echo ${a} | awk '/${alt}/{print}'`, `v=${a + a}; echo \${v##${star}}`]) await out(c);
  await sql(`select '${a}' ~ '${alt}', '${a + a}' like '${"%a".repeat(12)}%c'`);
  await kv("SET", a + a, "1"); await kv("KEYS", star);
  assert.ok(Date.now() - t < 15_000, `${Date.now() - t} ms`);
  assert.equal(await out("printf 'abab\\nac\\nxx\\n' | grep -nE '^(ab)+$|c$'"), "1:abab\n2:ac\n");
  assert.equal(await out("echo 'key = (abc)' | sed -E 's/([a-z]+) = \\((a|b|c)+\\)/\\1:\\2/'"), "key:c\n");
  assert.match(await out("grep -rE '^(root|daemon):[^:]*:[0-9]+:' /etc/passwd"), /root:x:0:0/);
});
