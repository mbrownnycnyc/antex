// One attacker's view of one decoy host: state.ts facts first, then /proc, then the files every machine has (host.ts).
// Shell, FTP, SFTP, SMB and S3 all read through this, so size, owner, mode and date of a file agree everywhere.
import { elGroup, elLog, elNames, elPasswd, elPath, isElLog } from "./centos.ts";
import { createHash, randomBytes } from "node:crypto";
import { Activity, stamp } from "./activity.ts";
import { baseOf, elfBytes, groupFile, idsOf, netOf, osOf, passwdFile, SKEL, type Base, type Ids, type Net, type Node, type Os } from "./host.ts";
import { logFile, utmp, type LogHost } from "./logs.ts";
import { packagesOf } from "./hostcmds.ts";
import type { Identity } from "./latency.ts";
import { Machine, SHELL_PID, TTY, type Extra, type Proc } from "./machine.ts";
import type { Person } from "./people.ts";
import { FULL, type Fact, type StateStore } from "./state.ts";

const DAY = 86_400_000, MIN = 60_000;
export type Login = { ip: string; port: number; at: number };
export type Service = { kind: string; port: number };
// tty: the output goes to a terminal (ls in columns); pty: the login has one (a pipe does not change that).
export type WorldOpts = { os?: Os; net?: Net; cast?: Person[]; domain?: string; prefix?: string; ip?: string; vars?: Record<string, string>; tty?: boolean; pty?: boolean; login?: Login; services?: Service[]; hostKeys?: string[]; container?: string; pid1?: { cmd: string; start: number }; history?: string[] };
export type Meta = { type: Node["type"]; mode: number; user: string; group: string; size: number; mtime: number; link?: string };
export type Port = { port: number; pid: number; name: string; user: string };
export type World = {
  who: Identity; now: number; os: Os; net: Net; machine: Machine; vars: Record<string, string>; tty: boolean; pty: boolean; login?: Login; container?: string; history: string[];
  http: string; // the Server header of the web server on this host
  read(path: string): string | null; // null: no such file
  bytes(path: string): Buffer | null;
  isDir(path: string): boolean;
  list(dir: string): string[]; // names in a directory
  meta(path: string): Meta | null; // not following a link at the end of the path
  denied(path: string, want?: "r" | "w"): boolean;
  write(path: string, content: string | Buffer): string | null; // null: done, else the reason
  mkdir(path: string): string | null;
  remove(path: string): string | null;
  chmod(path: string, mode: number): string | null;
  chown(path: string, user: string, group: string): string | null; // "" keeps what it is
  link(path: string, target: string): string | null; // makes the file just written show as a link
  procs(cmd: string): Proc[];
  ports(): Port[];
  logins(): string; // what `who` prints
  last(): string;
  ids(user: string): Ids | null;
  as(user: string): World;
};

const SVC: Record<string, [string, string]> = { // kind -> account, command line
  redis: ["redis", "/usr/bin/redis-server 0.0.0.0:6379"], postgres: ["postgres", "/usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main -c config_file=/etc/postgresql/16/main/postgresql.conf"], mysql: ["mysql", "/usr/sbin/mysqld"],
  ftp: ["root", "/usr/sbin/vsftpd /etc/vsftpd.conf"], elasticsearch: ["elasticsearch", "/usr/share/elasticsearch/jdk/bin/java -Xms2g -Xmx2g -Des.path.home=/usr/share/elasticsearch org.elasticsearch.bootstrap.Elasticsearch -p /var/run/elasticsearch/elasticsearch.pid --quiet"],
  mcp: ["svc_ops", "/usr/bin/node /opt/ledger-ops-mcp/server.js"], s3: ["minio-user", "/usr/local/bin/minio server --address :9000 /data"], docker: ["root", "/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock"],
  jenkins: ["jenkins", "/usr/bin/java -Djava.awt.headless=true -jar /usr/share/java/jenkins.war --webroot=/var/cache/jenkins/war --httpPort=8080"], tomcat: ["tomcat", "/usr/lib/jvm/java-17-openjdk-amd64/bin/java -Dcatalina.base=/opt/tomcat org.apache.catalina.startup.Bootstrap start"],
  langflow: ["langflow", "/opt/langflow/venv/bin/python -m langflow run --host 0.0.0.0 --port 7860"], mssql: ["mssql", "/opt/mssql/bin/sqlservr"], smb: ["root", "/usr/sbin/smbd --foreground --no-process-group"],
};
const resolve = (p: string) => p.replace(/^\/(bin|sbin|lib|lib64)(?=\/|$)/, "/usr/$1").replace(/^\/var\/run(?=\/|$)/, "/run").replace(/^\/usr\/bin\/sh$/, "/usr/bin/dash");
export const hashOf = (...p: string[]) => createHash("sha256").update(p.join("\x1f")).digest().readUInt32LE(0);

// Dates in a name (2026-11-27, 2026q3) are when the file was made: a dump of November must not be dated March.
function nameDate(path: string): number | null {
  const d = /(20\d\d)-(\d\d)-(\d\d)/.exec(path);
  if (d) return Date.UTC(Number(d[1]), Number(d[2]) - 1, Number(d[3]), 2, 14, 9 + (path.length % 40));
  const q = /(20\d\d)q([1-4])/.exec(path);
  return q ? Date.UTC(Number(q[1]), Number(q[2]) * 3, 3, 9, 41, path.length % 60) : null;
}
const isBin = (v: unknown): v is { type: "elf" } => (v as { type?: unknown } | null)?.type === "elf";

export function worldOf(st: StateStore, sid: string, who: Identity, secret: string, now: number, o: WorldOpts = {}): World {
  const os = o.os ?? osOf("", who.kernel), cast = o.cast ?? [], domain = /^[^.]+\.(.+)$/.exec(who.host)?.[1] ?? o.domain ?? "localdomain", net = o.net ?? netOf(secret, who.host, o.prefix ?? "10.40.99", domain, o.ip);
  const hw = who.host, name = o.container ?? who.host; // a container has its own name on the host's hardware
  const machine = new Machine(secret, hw, os.kernel, os.build), base: Base = baseOf(secret, hw, os, net, domain, [...(o.services ?? []).map((s) => s.kind), ...st.list(sid, "process").map((f) => (f.value as { binary?: string } | null)?.binary?.split("/").pop() ?? "").filter((b) => /^(apache2|nginx)$/.test(b))], machine.cpus), boot = machine.boot(now);
  const activity = () => new Activity({ secret, host: hw, cast, ipPrefix: o.prefix ?? "10.40.99", kernel: os.kernel });
  const fact = (p: string): Fact | undefined => st.get(sid, "file", p) ?? st.get(sid, "dir", p);
  const text = (p: string): string => { const f = st.get(sid, "file", p); return typeof (f?.value as { content?: unknown } | null)?.content === "string" ? (f!.value as { content: string }).content : ""; };
  const passwd = () => { const t = text("/etc/passwd"); return t.startsWith(who.user + ":") || t.includes(`\n${who.user}:`) ? t : passwdFile(who.user, cast, t); };
  who = { ...who, uid: idsOf(who.user, passwd())?.uid ?? who.uid }; // the uid /etc/passwd gives
  const homeUser = (p: string) => /^\/home\/([^/]+)(\/|$)/.exec(p)?.[1];
  const skel = (p: string): string | null => { const m = /^(\/home\/[^/]+|\/root)\/(\.bash_logout|\.bashrc|\.profile)$/.exec(p); return m && (m[1] === "/root" ? m[2] !== ".bash_logout" : Boolean(st.get(sid, "dir", m[1]))) ? SKEL[m[2]] : null; };

  const extra = (): Extra[] => {
    if (o.container) return [{ pid: 1, user: "root", cmd: "/bin/sh" }];
    const facts = st.list(sid, "process").filter((f) => /^\d+$/.test(f.key) && f.value !== null).map((f) => { const v = f.value as { user?: string; binary: string; args?: string }; return { pid: Number(f.key), user: v.user ?? "root", cmd: v.binary + (v.args ? " " + v.args : "") }; });
    const svc = (o.services ?? []).filter((s) => SVC[s.kind]).map((s) => ({ pid: svcPid(s.kind), user: SVC[s.kind][0], cmd: SVC[s.kind][1] }));
    const shells = rows().flatMap((l): Extra[] => { const pid = 9_000 + (hashOf(l.user, l.tty, String(l.at)) % 11_000); return [{ pid, user: "root", cmd: `sshd: ${l.user} [priv]`, ppid: 812, start: l.at }, { pid: pid + 1, user: l.user, cmd: `sshd: ${l.user}@${l.tty}`, ppid: pid, start: l.at, stat: "S" }, { pid: pid + 2, user: l.user, cmd: "-bash", ppid: pid + 1, tty: l.tty, start: l.at, stat: "Ss+" }]; });
    const own: Extra[] = o.login ? [{ pid: SHELL_PID - 7, user: "root", cmd: `sshd: ${who.user} [priv]`, ppid: 812, start: o.login.at }, { pid: SHELL_PID - 1, user: who.user, cmd: `sshd: ${who.user}@${o.pty ? TTY : "notty"}`, ppid: SHELL_PID - 7, start: o.login.at, stat: "S" }] : [];
    const seen = new Set<number>();
    return [...facts, ...svc, ...shells, ...own].filter((e) => !seen.has(e.pid) && seen.add(e.pid));
  };
  const svcPid = (kind: string) => 1_100 + (hashOf(hw, kind) % 700);
  const whoText = () => { const f = st.get(sid, "banner", "cmd:who"); return typeof f?.value === "string" && !o.container ? f.value : ""; };
  const rows = () => whoText().split("\n").map((l) => /^(\S+)\s+(pts\/\d) +(\S+ \d\d:\d\d)/.exec(l)).filter((m) => m !== null).map((m) => ({ user: m[1], tty: m[2], at: Date.parse(m[3].replace(" ", "T") + ":00Z") }));
  const procs = (cmd: string): Proc[] => {
    const all = machine.ps(now, extra(), { user: who.user, cmd, tty: o.login && !o.pty ? "?" : undefined });
    if (!o.container) return all;
    return [{ ...all.find((p) => p.pid === 1)!, cmd: o.pid1?.cmd ?? "/bin/sh", vsz: 2_892, rss: 980, cpuSec: 0, start: o.pid1?.start ?? now - 400, stat: "Ss" }, ...all.slice(-1).map((p) => ({ ...p, pid: 14, ppid: 1, tty: "?" }))];
  };
  const logHost = (): LogHost => ({ secret, host: hw, kernel: os.kernel, build: os.build, cmdline: machine.proc("/proc/cmdline", now, () => []) ?? "", cpus: machine.cpus, memKb: machine.mem(now).total, mac: net.mac, ip: net.ip, boot, installed: base.installed, packages: packagesOf(os).map((p) => [p[0], p[1]]), codename: os.codename, pretty: os.pretty });
  const logged = (p: string) => (p.startsWith("/var/log/") && base.get(p)?.type === "file" ? logFile(p, logHost()) : null);
  const wtmp = (): Buffer => utmp(w.last().split("\n").map((l) => /^(\S+)\s+(\S+(?: boot)?)\s+(\S+)\s+\w{3} (\w{3}\s+\d+ \d\d:\d\d)/.exec(l)).filter((m) => m !== null).reverse().map((m) => ({ type: m[1] === "reboot" ? 2 : 7, pid: m[1] === "reboot" ? 0 : 2_000 + (hashOf(m[1], m[4]) % 20_000), line: m[1] === "reboot" ? "~" : m[2], user: m[1], host: m[3], at: stampMs(m[4] + ":00") ?? boot })));
  const syslog = () => {
    const from = Math.max(boot, Math.floor(now / DAY) * DAY), h = hw.split(".")[0], out: string[] = [];
    for (let t = Math.floor(from / 3_600_000) * 3_600_000; t <= now; t += 3_600_000) for (const [m, l] of [[17, "CRON[#]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)"], [hashOf(hw, String(t)) % 16, "systemd[1]: Started Daily apt download activities."], [38, "systemd[1]: fwupd-refresh.service: Deactivated successfully."]] as [number, string][]) { const at = t + m * MIN + (m % 7) * 1_000; if (at >= from && at <= now) out.push(`${stamp(at)} ${h} ${l.replace("#", String(20_000 + (hashOf(h, String(at)) % 9_000)))}`); }
    return out.sort((a, b) => a.slice(7).localeCompare(b.slice(7))).map((l) => l + "\n").join("");
  };

  const bytes = (raw: string): Buffer | null => {
    const p = resolve(raw), f = st.get(sid, "file", p) ?? st.get(sid, "file", raw);
    if (f) {
      if (f.value === null) return null;
      const v = f.value as { content?: unknown; b64?: string };
      if (v.b64) return Buffer.from(v.b64, "base64");
      if (isBin(f.value)) return elfBytes(p, 180_000 + (hashOf(p) % 40_000) * 8);
      if (typeof v.content === "string") return Buffer.from(v.content, "utf8");
      return Buffer.alloc(0);
    }
    if (p === "/var/log/wtmp") return wtmp();
    if (p === "/var/log/btmp") return Buffer.alloc(0);
    if (p === "/var/log/lastlog" || p === "/var/log/faillog") return Buffer.alloc(base.get(p)?.size ?? 0);
    const t = read(raw);
    if (t !== null) return Buffer.from(t, t.includes("\0") ? "latin1" : "utf8"); // a program read as text is one character per byte
    const b = base.get(p);
    return b?.type === "file" && b.size !== undefined ? elfBytes(p, Math.min(b.size, 1_048_576)) : null;
  };
  const read = (raw: string): string | null => {
    const p = resolve(raw);
    if (p.startsWith("/proc/")) return o.container && /^\/proc\/(1|self)\/cgroup$/.test(p) ? "0::/\n" : machine.proc(p, now, () => procs("cat " + raw)) ?? procNet(p);
    if (p === "/dev/null") return "";
    if (p === "/dev/zero") return "\0".repeat(4_096);
    if (p === "/dev/urandom" || p === "/dev/random") return randomBytes(4_096).toString("latin1");
    if (o.container) { if (p === "/etc/hostname") return name + "\n"; if (p === "/.dockerenv") return ""; }
    const key = /^\/etc\/ssh\/ssh_host_(rsa|ecdsa|ed25519)_key\.pub$/.exec(p), line = key && o.hostKeys?.find((k) => typeof k === "string" && k.length < 1_200 && k.startsWith(key[1] === "ecdsa" ? "ecdsa-" : `ssh-${key[1]} `));
    if (line) return `${line} root@${hw.split(".")[0]}\n`; // the keys sshd on this host shows
    const f = st.get(sid, "file", p);
    if (f) {
      if (f.value === null) return null;
      const c = (f.value as { content?: unknown; b64?: string });
      if (c.b64 || isBin(f.value)) return bytes(p)!.toString("latin1");
      const own = p === "/var/log/auth.log" && o.login ? `${stamp(o.login.at)} ${hw.split(".")[0]} sshd[${SHELL_PID - 7}]: Accepted password for ${who.user} from ${o.login.ip} port ${o.login.port} ssh2\n${stamp(o.login.at)} ${hw.split(".")[0]} sshd[${SHELL_PID - 7}]: pam_unix(sshd:session): session opened for user ${who.user} by (uid=0)\n` : "";
      return (typeof c.content === "string" ? c.content : "") + own;
    }
    if (st.get(sid, "dir", p)?.value === null) return null;
    if (p === "/etc/group") return groupFile(passwd());
    if (p === "/etc/passwd") return passwd();
    if (p === "/etc/shadow" || p === "/etc/gshadow") {
      const day = Math.floor(base.installed / DAY), b64 = (n: number, k: string) => createHash("sha512").update(`${secret}|${hw}|${k}`).digest("base64").replace(/[+=]/g, ".").slice(0, n);
      const lines = passwd().split("\n").filter(Boolean).map((l) => l.split(":"));
      if (p === "/etc/gshadow") return groupFile(passwd()).split("\n").filter(Boolean).map((l) => { const g = l.split(":"); return `${g[0]}:${Number(g[2]) < 1_000 ? "*" : "!"}::${g[3]}\n`; }).join("");
      return lines.map(([u, , uid]) => `${u}:${u === who.user && who.uid ? `$6$${b64(16, u + "salt")}$${b64(86, u)}` : Number(uid) >= 1_000 && Number(uid) < 60_000 ? "!" : "*"}:${day}:0:99999:7:::\n`).join("");
    }
    if (p === "/var/log/syslog") return syslog();
    if (/^\/var\/log\/(wtmp|btmp|lastlog|faillog)$/.test(p) && base.get(p)) return bytes(p)!.toString("latin1");
    const lg = logged(p);
    if (lg) return lg.text;
    const s = skel(p);
    if (s !== null) return s;
    const b = base.get(p);
    if (b?.type === "link" && b.link) return base.get(b.link)?.text ?? null;
    if (b?.type !== "file") return null;
    // The web server listens where its socket is, not where the package put it.
    const web = b.text !== undefined && /^\/etc\/(apache2|nginx)\//.test(p) ? ports().find((x) => /^(apache2|nginx)$/.test(x.name))?.port : undefined;
    if (web && web !== 80) return b.text!.replace(/\b80\b/g, String(web));
    return b.text !== undefined ? b.text : elfBytes(p, Math.min(b.size ?? 0, 1_048_576)).toString("latin1");
  };
  const procNet = (p: string): string | null => {
    if (p === "/proc/mounts" || p === "/proc/self/mounts") return `${o.container ? "overlay / overlay rw,relatime,lowerdir=/var/lib/docker/overlay2/l,upperdir=/var/lib/docker/overlay2/diff,workdir=/var/lib/docker/overlay2/work 0 0\n" : ""}sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\nudev /dev devtmpfs rw,nosuid,relatime,size=${Math.floor(machine.mem(now).total / 2)}k,mode=755,inode64 0 0\ndevpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0\ntmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=${Math.floor(machine.mem(now).total / 10)}k,mode=755,inode64 0 0\n${o.container ? "/dev/vda1 /etc/hosts ext4 rw,relatime,discard,errors=remount-ro 0 0" : "/dev/vda1 / ext4 rw,relatime,discard,errors=remount-ro 0 0"}\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64 0 0\ncgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot 0 0\n`;
    const of = /^\/proc\/(self|\d+)\/(\w+)$/.exec(p);
    if (of) {
      const all = procs("cat " + p), me = of[1] === "self" ? all.at(-1)! : all.find((x) => String(x.pid) === of[1]);
      if (!me) return null;
      const uid = idsOf(me.user, passwd())?.uid ?? 0, kthread = me.cmd.startsWith("["), nm = kthread ? me.cmd.slice(1, -1) : me.pid === 1 ? "systemd" : (me.cmd.split(" ")[0].split("/").pop() ?? "").slice(0, 15), caps = uid ? "0000000000000000" : "000001ffffffffff", four = (k: number) => String(k).padStart(8);
      switch (of[2]) {
        case "status": return `Name:\t${nm}\nUmask:\t${of[1] === "self" && who.uid ? "0002" : "0022"}\nState:\t${of[1] === "self" ? "R (running)" : "S (sleeping)"}\nTgid:\t${me.pid}\nNgid:\t0\nPid:\t${me.pid}\nPPid:\t${me.ppid}\nTracerPid:\t0\nUid:\t${[0, 1, 2, 3].map(() => uid).join("\t")}\nGid:\t${[0, 1, 2, 3].map(() => idsOf(me.user, passwd())?.gid ?? 0).join("\t")}\nFDSize:\t256\n${kthread ? "" : `VmPeak:\t${four(me.vsz)} kB\nVmSize:\t${four(me.vsz)} kB\nVmRSS:\t${four(me.rss)} kB\n`}Threads:\t1\nCapInh:\t0000000000000000\nCapPrm:\t${caps}\nCapEff:\t${caps}\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t0\nCpus_allowed_list:\t0-${machine.cpus - 1}\n`;
        case "environ": return of[1] === "self" ? Object.entries({ SHELL: "/bin/bash", PWD: who.cwd, LOGNAME: who.user, HOME: who.user === "root" ? "/root" : passwd().split("\n").find((l) => l.startsWith(who.user + ":"))?.split(":")[5] ?? "/", LANG: "C.UTF-8", USER: who.user, SHLVL: "1", ...(o.login ? { SSH_CLIENT: `${o.login.ip} ${o.login.port} 22` } : {}), PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" }).map(([k, v]) => `${k}=${v}\0`).join("") : "LANG=C.UTF-8\0PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\0";
        case "maps": return kthread ? "" : ((h) => `${h}000-${h}005 r--p 00000000 fc:01 ${1_500_000 + (hashOf(nm) % 90_000)}                    /usr/bin/${nm}\n${h}005-${h}019 r-xp 00005000 fc:01 ${1_500_000 + (hashOf(nm) % 90_000)}                    /usr/bin/${nm}\n7f2c${h.slice(4)}000-7f2c${h.slice(4)}1e5 r-xp 00022000 fc:01 ${1_600_000 + (hashOf("libc") % 9_000)}                    /usr/lib/x86_64-linux-gnu/libc.so.6\n7ffd${h.slice(4)}000-7ffd${h.slice(4)}021 rw-p 00000000 00:00 0                          [stack]\n`)("55" + createHash("sha256").update(`${hw}${me.pid}${boot}`).digest("hex").slice(0, 7));
        case "limits": return "Limit                     Soft Limit           Hard Limit           Units     \nMax cpu time              unlimited            unlimited            seconds   \nMax stack size            8388608              unlimited            bytes     \nMax processes             63497                63497                processes \nMax open files            1024                 1048576              files     \n";
        case "loginuid": return of[1] === "self" && o.login ? String(who.uid) : "4294967295";
        case "oom_score": return me.pid === 1 ? "0\n" : "666\n";
        case "mounts": case "mountinfo": return procNet("/proc/mounts");
        case "stat": return `${me.pid} (${nm}) ${me.stat[0]} ${me.ppid} ${me.pid} ${me.pid} 0 -1 4194304 ${100 + (me.pid % 900)} 0 0 0 ${me.cpuSec * 60} ${me.cpuSec * 40} 0 0 20 0 1 0 ${Math.max(0, Math.floor((me.start - boot) / 10))} ${me.vsz * 1_024} ${Math.floor(me.rss / 4)} 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 ${me.pid % machine.cpus} 0 0 0 0 0 0 0 0 0 0 0 0 0\n`;
      }
      return null;
    }
    const hexIp = (ip: string) => ip.split(".").reverse().map((x) => Number(x).toString(16).toUpperCase().padStart(2, "0")).join(""), hx = (n: number) => n.toString(16).toUpperCase().padStart(4, "0");
    if (p === "/proc/net/tcp") return "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" + [...ports().map((x) => [`00000000:${hx(x.port)}`, "00000000:0000", "0A", idsOf(x.user, passwd())?.uid ?? 0] as const), ...(o.login ? [[`${hexIp(net.ip)}:0016`, `${hexIp(o.login.ip)}:${hx(o.login.port)}`, "01", 0] as const] : [])].map(([l, r, s, u], i) => `${String(i).padStart(4)}: ${l} ${r} ${s} 00000000:00000000 00:00000000 00000000 ${String(u).padStart(5)}        0 ${20_000 + (hashOf(l, r) % 9_000)} 1 0000000000000000 100 0 0 10 0\n`).join("");
    if (p === "/proc/net/tcp6") return `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n${ports().some((x) => x.port === 22) ? `   0: ${"0".repeat(32)}:0016 ${"0".repeat(32)}:0000 0A 00000000:00000000 00:00000000 00000000     0        0 ${20_000 + (hashOf(hw, "tcp6") % 9_000)} 1 0000000000000000 100 0 0 10 0\n` : ""}`;
    if (p === "/proc/net/route") return `Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t${hexIp(net.gw)}\t0003\t0\t0\t0\t00000000\t0\t0\t0\neth0\t${hexIp(net.ip.replace(/\d+$/, "0"))}\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n`;
    if (p === "/proc/net/arp") return `IP address       HW type     Flags       HW address            Mask     Device\n${net.gw.padEnd(16)} 0x1         0x2         ${gwMac}     *        eth0\n`;
    if (p === "/proc/net/dev") { const up = (now - boot) / 1_000, k = 900 + (hashOf(hw, "rx") % 4_000); return `Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: ${Math.floor(up * 210)} ${Math.floor(up * 1.4)}    0    0    0     0          0         0 ${Math.floor(up * 210)} ${Math.floor(up * 1.4)}    0    0    0     0       0          0\n  eth0: ${Math.floor(up * k)} ${Math.floor(up * k / 310)}    0    0    0     0          0         0 ${Math.floor(up * k * 0.7)} ${Math.floor(up * k / 420)}    0    0    0     0       0          0\n`; }
    if (p === "/proc/filesystems") return "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tcgroup2\nnodev\tdevpts\n\text4\n\tvfat\nnodev\toverlay\n";
    if (p === "/proc/sys/kernel/hostname") return name + "\n";
    if (p === "/proc/sys/kernel/osrelease") return os.kernel + "\n";
    return null;
  };
  const gwMac = `00:1c:73:${[9, 10, 11].map((i) => (hashOf(net.gw, String(i)) % 256).toString(16).padStart(2, "0")).join(":")}`;
  const PROC_MORE = ["filesystems", "mounts"];

  const isDir = (raw: string): boolean => {
    const p = resolve(raw), d = st.get(sid, "dir", p);
    if (p === "/") return true;
    const fd = fds(p);
    if (fd) return fd.n === undefined;
    if (d) return d.value !== null;
    return base.get(p)?.type === "dir" || p === "/proc/net" || machine.procList(p, () => procs("ls")) !== null;
  };
  const list = (raw: string): string[] => {
    const p = resolve(raw);
    if (p === "/proc") return [...machine.procList(p, () => procs("ls"))!, "net", ...PROC_MORE];
    if (fds(p)?.n === undefined && fds(p)) return ["0", "1", "2", "3"];
    if (p === "/proc/net") return ["arp", "dev", "route", "tcp", "tcp6"];
    const pl = machine.procList(p, () => procs("ls"));
    if (pl) return pl;
    const out = new Set(base.kids(p));
    for (const f of st.children(sid, p)) { const n = f.key.split("/").pop() ?? ""; if (f.value === null) out.delete(n); else out.add(n); }
    for (const n of Object.keys(SKEL)) { const at = `${p}/${n}`; if (skel(at) !== null && st.get(sid, "file", at)?.value !== null) out.add(n); }
    if (p === "/") { out.delete(""); if (o.container) { out.add(".dockerenv"); out.delete("swapfile"); } }
    return [...out];
  };
  const lastLineOf = (log: string, user: string): number | null => {
    const l = log.split("\n").filter((x) => x.includes(` user ${user}`)).at(-1);
    return l ? stampMs(l.slice(0, 15)) : null;
  };
  const stampMs = (s: string): number | null => { const y = new Date(now).getUTCFullYear(), t = Date.parse(`${s.replace(/\s+/g, " ").replace(/^(\w+) (\d+) /, `$1 $2 ${y} `)} UTC`); return Number.isNaN(t) ? null : t > now + DAY ? Date.parse(`${s.replace(/\s+/g, " ").replace(/^(\w+) (\d+) /, `$1 $2 ${y - 1} `)} UTC`) : t; };
  const mtime = (p: string, f: Fact | undefined, depth = 0): number => {
    const v = f?.value as { uploaded?: boolean; mtime?: number } | null | undefined;
    if (v?.mtime) return v.mtime;
    if (v?.uploaded) return f!.at;
    if (/^\/(proc|sys)(\/|$)/.test(p)) return now;
    if (/^\/(dev|run|tmp\/(\.|systemd-private))(\/|$)?/.test(p) && !f) return boot + 4_000;
    if (p === "/var/log/auth.log") return stampMs((text(p).split("\n").filter(Boolean).at(-1) ?? "").slice(0, 15)) ?? boot;
    if (p === "/var/log/auth.log.1") return stampMs((text(p).split("\n").filter(Boolean).at(-1) ?? "").slice(0, 15)) ?? boot;
    if (p === "/var/log/syslog" || p === "/var/log/wtmp" || p === "/var/log/lastlog") return Math.floor(now / 3_600_000) * 3_600_000 - 2_580_000;
    const lg = f ? null : logged(p);
    if (lg) return lg.at;
    if (/^\/var\/log\/(apt|journal|btmp)$/.test(p)) return p.endsWith("apt") ? logged("/var/log/apt/history.log")?.at ?? boot : boot + 9_000;
    const hist = /^\/home\/([^/]+)\/\.bash_history$/.exec(p);
    if (hist) return lastLineOf(text("/var/log/auth.log.1") + text("/var/log/auth.log"), hist[1]) ?? now - 9 * DAY;
    if (p.startsWith("/var/mail/")) { const d = text(p).split("\n").filter((l) => l.startsWith("Date: ")).at(-1); return d ? Date.parse(d.slice(6)) : base.installed; }
    const named = nameDate(p);
    if (named !== null && named <= now) return named;
    const own = base.installed + (hashOf(hw, p) % (60 * DAY));
    if (depth > 0 || f?.kind === "file" || (!f && base.get(p)?.type !== "dir")) return own;
    // A directory is as young as the newest thing put into it.
    return Math.max(/^\/(tmp|var\/tmp)$/.test(p) ? boot + 60_000 : own, ...st.children(sid, p).map((c) => (c.value === null ? 0 : mtime(c.key, c, depth + 1))));
  };
  // Open files of a process: the terminal or pipes, and for `ls /proc/self/fd` the directory it is reading.
  const fds = (p: string): { pr: Proc; n?: number } | null => { const m = /^\/proc\/(self|\d+)\/fd(?:\/(\d+))?$/.exec(p); if (!m) return null; const all = procs("ls"), pr = m[1] === "self" ? all.at(-1) : all.find((x) => String(x.pid) === m[1]); return pr ? { pr, n: m[2] === undefined ? undefined : Number(m[2]) } : null; };
  const meta = (raw: string): Meta | null => {
    const fd = fds(raw);
    if (fd) { const own = { user: fd.pr.user, group: fd.pr.user, size: 0, mtime: now }; if (fd.n === undefined) return { type: "dir", mode: 0o500, ...own }; if (fd.n > 3) return null; const mine = fd.pr.pid === procs("ls").at(-1)!.pid; return { type: "link", mode: fd.n ? 0o700 : 0o500, ...own, link: fd.n === 3 ? (mine ? `/proc/${fd.pr.pid}/fd` : `socket:[${20_000 + (hashOf(hw, String(fd.pr.pid)) % 9_000)}]`) : mine ? (o.pty ? `/dev/${TTY}` : `pipe:[${41_000 + fd.n + (fd.pr.pid % 900)}]`) : "/dev/null" }; }
    const pl = /^\/proc\/(self|\d+)\/(exe|cwd)$/.exec(raw);
    if (pl) {
      const all = procs("ls"), me = pl[1] === "self" ? all.at(-1) : all.find((x) => String(x.pid) === pl[1]);
      if (!me) return null;
      const bin = me.pid === 1 ? "/usr/lib/systemd/systemd" : me.cmd.startsWith("/") ? me.cmd.split(" ")[0] : `/usr/bin/${me.cmd.replace(/^-/, "").split(/[ :]/)[0]}`;
      return { type: "link", mode: 0o777, user: me.user, group: me.user, size: 0, mtime: now, ...(who.uid && me.user !== who.user ? {} : { link: pl[2] === "exe" ? bin : pl[1] === "self" ? who.cwd : "/" }) };
    }
    if (raw === "/proc/self") return { type: "link", mode: 0o777, user: "root", group: "root", size: 0, mtime: now, link: String(procs("ls").at(-1)!.pid) };
    const exact = base.get(raw);
    if (exact?.type === "link" && !st.get(sid, "file", raw)) return { type: "link", mode: 0o777, user: "root", group: "root", size: exact.link!.length, mtime: base.installed, link: exact.link };
    const p = resolve(raw), f = fact(p), b = base.get(p);
    if (f?.value === null) return null;
    const v = f?.value as { mode?: string; owner?: string; group?: string; link?: string; uploaded?: boolean } | undefined, dir = isDir(p);
    if (v?.link) return { type: "link", mode: 0o777, user: v.owner ?? "root", group: v.group ?? v.owner ?? "root", size: v.link.length, mtime: mtime(p, f), link: v.link };
    if (!dir && !f && !b && read(p) === null) return null;
    let user = b?.user ?? "root", group = b?.group ?? user, mode = b?.mode ?? (dir ? 0o755 : 0o644);
    if (/^\/proc\//.test(p)) { if (!dir) mode = 0o444; else { mode = 0o555; const pr = procs("ls").find((x) => String(x.pid) === p.split("/")[2]); if (pr) user = group = pr.user; } const pr = /^\/proc\/(\d+)\/(environ|maps|limits)$/.exec(p), own = pr && procs("ls").find((x) => String(x.pid) === pr[1]); if (own) { user = group = own.user; mode = 0o400; } }
    const h = homeUser(p);
    if (!b && h) { user = group = h; if (/\/\.ssh(\/|$)/.test(p)) mode = dir ? 0o700 : 0o600; else if (/\/\.bash_history$/.test(p)) mode = 0o644; }
    if (!b && p.startsWith("/var/mail/")) { user = p.split("/")[3]; group = "mail"; mode = 0o644; }
    if (!b && /^\/var\/backups\/db/.test(p)) user = group = "svc_backup";
    if (!b && /^\/srv\/ftp\//.test(p)) user = group = "ftp";
    if (!b && /^\/var\/log\/auth\.log/.test(p)) { user = "syslog"; group = "adm"; mode = 0o640; }
    if (isBin(f?.value)) { user = group = "root"; mode = 0o755; }
    if (v?.owner) user = group = v.owner;
    if (v?.group) group = v.group;
    if (v?.mode && /^0?[0-7]{3,4}$/.test(v.mode)) mode = parseInt(v.mode, 8);
    const size = dir ? (p.startsWith("/proc") ? 0 : 4_096) : b?.type === "char" || p.startsWith("/proc/") ? 0 : b?.size !== undefined && !f && !/^\/var\/log\/[wb]tmp$/.test(p) ? b.size : bytes(p)?.length ?? 0;
    return { type: dir ? "dir" : b?.type === "char" && !f ? "char" : "file", mode, user, group, size, mtime: mtime(p, f) };
  };
  const ids = (user: string) => idsOf(user, passwd());
  const denied = (raw: string, want: "r" | "w" = "r"): boolean => {
    if (who.uid === 0) return false;
    const m = meta(raw);
    if (!m) return false;
    const bit = want === "r" ? 4 : 2, real = m.type === "link" ? meta(resolve(raw)) ?? m : m;
    if (real.user === who.user) return !(real.mode & (bit << 6));
    if (real.group === who.user || ids(who.user)?.groups.some(([, g]) => g === real.group)) return !(real.mode & (bit << 3)) && !(real.mode & bit);
    return !(real.mode & bit);
  };
  const parent = (p: string) => p.slice(0, p.lastIndexOf("/")) || "/";
  const put = (p: string, kind: "file" | "dir", value: unknown): string | null => {
    const have = st.get(sid, kind, p);
    if (have) { st.restore(sid, { ...have, value, at: now }); return null; }
    const other = st.get(sid, kind === "file" ? "dir" : "file", p);
    if (other) return other.value === null ? "Operation not permitted" : kind === "file" ? "Is a directory" : "File exists";
    const r = st.lock(sid, { kind, key: p, value });
    return r.ok ? null : r.reason === FULL ? FULL : "Operation not permitted";
  };
  const place = (p: string): string | null => (!isDir(parent(p)) ? "No such file or directory" : /^\/(proc|sys)(\/|$)/.test(p) || denied(parent(p), "w") ? "Permission denied" : null);
  const ports = (): Port[] => {
    if (o.container) return [];
    const seen = new Map<number, Port>();
    for (const s of o.services ?? []) if (SVC[s.kind]) seen.set(s.port, { port: s.port, pid: svcPid(s.kind), name: (SVC[s.kind][1].split(" ")[0].split("/").pop() ?? "").slice(0, 15), user: SVC[s.kind][0] });
    for (const f of st.list(sid, "port")) { const port = Number(f.key.split("/")[1]), pid = Number((f.value as { pid?: number } | null)?.pid ?? 0), pr = st.get(sid, "process", String(pid))?.value as { binary?: string; user?: string } | undefined; if (port && !seen.has(port)) seen.set(port, { port, pid, name: pr?.binary?.split("/").pop() ?? "-", user: pr?.user ?? "root" }); }
    return [...seen.values()].sort((a, b) => a.port - b.port);
  };
  const ownRow = () => (o.login && o.pty ? `${who.user.padEnd(8)} ${TTY.padEnd(12)} ${new Date(o.login.at).toISOString().slice(0, 16).replace("T", " ")} (${o.login.ip})\n` : "");
  const w: World = {
    who: o.container ? { ...who, host: name } : who, now, os, net, machine, vars: o.vars ?? {}, tty: o.tty ?? false, pty: o.pty ?? o.tty ?? false, login: o.login, container: o.container, history: o.history ?? [], http: String(st.get(sid, "banner", "http")?.value ?? "Apache"),
    read, bytes, isDir, list, meta, denied, procs, ports, ids,
    write: (p, content) => {
      if (isDir(p)) return "Is a directory";
      const e = meta(p) ? (denied(p, "w") || /^\/(proc|sys)\//.test(p) ? "Permission denied" : null) : place(p);
      if (e) return e;
      if (base.get(p)?.type === "char") return null;
      const old = st.get(sid, "file", p)?.value as { mode?: string; owner?: string } | null | undefined;
      return put(p, "file", { ...(typeof content === "string" ? { content: content.slice(0, 65_536) } : { b64: content.subarray(0, 1_048_576).toString("base64") }), uploaded: true, owner: old?.owner ?? meta(p)?.user ?? who.user, ...(old?.mode ? { mode: old.mode } : {}) });
    },
    mkdir: (p) => (meta(p) ? "File exists" : place(p) ?? put(p, "dir", { owner: who.user, mtime: now })),
    remove: (p) => {
      const m = meta(p), d = meta(parent(p));
      if (!m) return "No such file or directory";
      if (denied(parent(p), "w") || /^\/(proc|sys|dev)(\/|$)/.test(p)) return "Permission denied";
      if (d && d.mode & 0o1000 && m.user !== who.user && who.uid) return "Operation not permitted";
      if (m.type === "dir" && list(p).length) return "Directory not empty";
      const kind = m.type === "dir" ? "dir" : "file", have = st.get(sid, kind, p);
      st.restore(sid, { kind, key: p, value: null, source: have?.source ?? "engine", at: now });
      return null;
    },
    chmod: (p, mode) => {
      const m = meta(p), f = fact(p);
      if (!m) return "No such file or directory";
      if (who.uid && m.user !== who.user) return "Operation not permitted";
      const v = f && f.value && typeof f.value === "object" ? f.value : { content: read(p) ?? "" };
      st.restore(sid, { kind: m.type === "dir" ? "dir" : "file", key: p, source: "engine", at: f?.at ?? now, value: { ...v, mode: "0" + mode.toString(8).padStart(3, "0"), mtime: m.mtime } });
      return null;
    },
    chown: (p, user, group) => {
      const m = meta(p), f = fact(p);
      if (!m) return "No such file or directory";
      if (who.uid || /^\/(proc|sys)\//.test(p)) return "Operation not permitted";
      const v = f && f.value && typeof f.value === "object" ? f.value : m.type === "dir" ? {} : m.type === "file" && m.size < 65_536 ? { b64: (bytes(p) ?? Buffer.alloc(0)).toString("base64") } : null;
      if (!v) return "Operation not permitted";
      st.restore(sid, { kind: m.type === "dir" ? "dir" : "file", key: p, source: "engine", at: f?.at ?? now, value: { ...v, owner: user || m.user, group: group || m.group, mode: (v as { mode?: string }).mode ?? "0" + m.mode.toString(8).padStart(3, "0"), mtime: m.mtime } });
      return null;
    },
    link: (p, target) => { const f = st.get(sid, "file", p); if (!f?.value) return "Operation not permitted"; st.restore(sid, { ...f, value: { ...(f.value as object), link: target.slice(0, 300) } }); return null; },
    logins: () => whoText() + ownRow(),
    last: () => {
      const f = st.get(sid, "banner", "cmd:last"), t = typeof f?.value === "string" ? f.value : cast.length ? activity().last(now) : "\nwtmp begins " + new Date(boot).toUTCString().replace(/^(\w+), 0?(\d+) (\w+) (\d+) (.*) GMT$/, (_x, a: string, b: string, c: string, y: string, t: string) => `${a} ${c} ${b.padStart(2)} ${t} ${y}`) + "\n";
      const d = o.login ? new Date(o.login.at) : null;
      return (d && o.pty ? `${who.user.padEnd(8)} ${TTY.padEnd(12)} ${o.login!.ip.padEnd(16)} ${d.toUTCString().slice(0, 3)} ${d.toUTCString().slice(8, 11)} ${String(d.getUTCDate()).padStart(2)} ${d.toISOString().slice(11, 16)}   still logged in\n` : "") + t;
    },
    as: (user) => worldOf(st, sid, { ...who, user, uid: ids(user)?.uid ?? 0 }, secret, now, o),
  };
  const { write, remove } = w;
  if (os.id === "centos" && !o.container) {
    const t = (p: string) => elPath(p), runs = () => (o.services ?? []).map((s) => s.kind);
    Object.assign(w, {
      read: (p: string) => { if (p === "/etc/passwd") return elPasswd(read(p) ?? passwd(), runs()); if (p === "/etc/group") { const f = st.get(sid, "file", p); return f ? read(p) : elGroup(w.read("/etc/passwd")!); } if (p === "/var/log/cron" && !st.get(sid, "file", p)) return (read("/var/log/syslog") ?? "").split("\n").filter((l) => /CRON\[/.test(l)).map((l) => l.replace("CRON[", "CROND[").replace(/CMD \(.*\)$/, "CMD (run-parts /etc/cron.hourly)") + "\n").join("");
        const x = read(t(p)); return x !== null && isElLog(p) ? elLog(p, x) : x; },
      bytes: (p: string) => { if (!isElLog(p) && p !== "/var/log/cron" && p !== "/etc/passwd" && p !== "/etc/group") return bytes(t(p)); const x = w.read(p); return x === null ? null : Buffer.from(x, "utf8"); },
      meta: (p: string) => { const m = meta(t(p)); if (m && p === "/var/log") return { ...m, group: "root", mode: 0o755 }; return m && (isElLog(p) || p === "/var/log/cron" || p === "/etc/passwd" || p === "/etc/group") ? { ...m, size: w.bytes(p)?.length ?? 0, ...(isElLog(p) ? { user: "root", group: "root", mode: 0o600 } : {}) } : m; },
      denied: (p: string, want?: "r" | "w") => (isElLog(p) ? who.uid !== 0 : denied(t(p), want)), isDir: (p: string) => isDir(t(p)), list: (p: string) => elNames(resolve(p), list(p)),
      ids: (user: string) => idsOf(user, w.read("/etc/passwd")!), write: (p: string, c: string | Buffer) => write(t(p), c), remove: (p: string) => remove(t(p)),
    } satisfies Partial<World>);
  }
  return w;
}
