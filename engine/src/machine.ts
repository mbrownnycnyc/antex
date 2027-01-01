// The decoy's hardware and clock: boot time, memory, load, processes. One source for `uptime`, `w`, `free`, `ps`,
// /proc and Redis INFO, because a decoy detector compares them with each other, again days later, and with the
// next decoy. Everything is a pure function of (secret, host, time). It depends on the host and not on the
// attacker: one agent arriving from two addresses must meet the same machine.
import { EL_DAEMONS } from "./centos.ts";
import { rngFor } from "./rng.ts";

const SEC = 1_000, MIN = 60_000, DAY = 86_400_000;
const WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"], MO = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const iso = (t: number) => new Date(t).toISOString();

export type Proc = { pid: number; ppid: number; user: string; cmd: string; vsz: number; rss: number; cpuSec: number; start: number; tty: string; stat: string };
export type Extra = { pid: number; user: string; cmd: string; ppid?: number; tty?: string; start?: number; stat?: string }; // processes of the attacker's world (state.ts)
export type Mem = { total: number; free: number; available: number; buffers: number; cached: number; slab: number; shared: number; swapTotal: number; swapFree: number }; // kB

const KTHREADS = ["rcu_gp", "rcu_par_gp", "slub_flushwq", "netns", "mm_percpu_wq", "rcu_tasks_rude_", "rcu_tasks_trace", "ksoftirqd/0", "rcu_sched", "migration/0", "cpuhp/0"];
const KLATE = ["kdevtmpfs", "inet_frag_wq", "kauditd", "khungtaskd", "oom_reaper", "writeback", "kcompactd0", "ksmd", "khugepaged", "kintegrityd", "kblockd", "ata_sff", "md", "edac-poller", "watchdogd", "kswapd0", "ecryptfs-kthrea", "kthrotld", "acpi_thermal_pm", "scsi_eh_0", "jbd2/vda1-8", "ext4-rsv-conver"];
const IDLE = new Set(["rcu_gp", "rcu_par_gp", "slub_flushwq", "netns", "mm_percpu_wq", "inet_frag_wq", "writeback", "kintegrityd", "kblockd", "ata_sff", "md", "edac-poller", "kthrotld", "acpi_thermal_pm", "ext4-rsv-conver"]);
const DAEMONS: [string, string, number, number][] = [ // user, command, VSZ, RSS (kB)
  ["root", "/lib/systemd/systemd-journald", 64_200, 28_400], ["root", "/lib/systemd/systemd-udevd", 24_900, 6_300],
  ["systemd+", "/lib/systemd/systemd-networkd", 16_200, 8_100], ["systemd+", "/lib/systemd/systemd-resolved", 25_500, 12_700],
  ["root", "/usr/sbin/cron -f -P", 6_900, 2_900], ["message+", "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only", 8_700, 4_800],
  ["syslog", "/usr/sbin/rsyslogd -n -iNONE", 222_400, 5_900], ["root", "/lib/systemd/systemd-logind", 15_400, 7_600],
];

export class Machine {
  readonly cpus: number;
  private readonly total: number;
  private readonly key: [string, string];
  private readonly kernel: string;
  private readonly build: string;

  constructor(secret: string, host: string, kernel: string, build = "#1 SMP") {
    this.key = [secret, host]; this.kernel = kernel; this.build = build;
    const r = this.r("hardware");
    this.cpus = r.pick([2, 4, 4, 8]);
    this.total = this.cpus * r.pick([1, 2, 2]) * 2_097_152 - r.int(27_500, 65_000) * 4; // the kernel keeps a little for itself
  }

  private r(...p: (string | number)[]) { return rngFor(...this.key, "machine", ...p); }

  // Maintenance reboots: every 45 to 120 days by host, each at a different early hour. Uptime grows until the next.
  boot(now: number): number {
    const c = this.r("reboots"), every = c.int(45, 120) * DAY, shift = c.int(0, 119) * DAY;
    const at = (n: number) => { const r = this.r("boot", n); return n * every + shift + r.int(0, 6) * DAY + r.int(60, 300) * MIN + r.int(0, 59) * SEC; };
    let n = Math.floor((now - shift) / every);
    while (at(n) > now) n--;
    return at(n);
  }

  // Runnable processes, averaged like the kernel does; more in office hours.
  load(now: number): [number, number, number] {
    const minute = (m: number) => { const h = new Date(m * MIN).getUTCHours(), r = this.r("load", m); return (h > 6 && h < 19 ? 0.1 : 0.03) * this.cpus * r.next() + (r.chance(0.04) ? r.next() * 0.8 : 0); };
    const m0 = now / MIN, first = this.boot(now) / MIN;
    const avg = (span: number) => {
      let sum = 0, weight = 0;
      for (let k = 0; k <= span * 3; k++) {
        const m = Math.floor(m0) - k, age = m0 - m, w = Math.exp(-age / span) * (k ? 1 : age);
        if (m < first - 1) break;
        sum += w * minute(m); weight += w;
      }
      return weight ? sum / weight : 0;
    };
    return [avg(1), avg(5), avg(15)];
  }

  mem(now: number): Mem {
    const r = this.r("mem"), up = now - this.boot(now), t = this.total;
    const wave = (p: number, a: number, k: string) => a * Math.sin((now / (p * MIN)) * 2 * Math.PI + this.r("phase", k).next() * 6.28);
    const beat = this.r("beat", Math.floor(now / (2 * SEC))).int(-900, 900); // never twice the same number
    const k = (x: number) => Math.round(x / 4) * 4;
    const warm = 1 - Math.exp(-up / (2 * DAY)); // the page cache fills after a boot
    const used = t * (0.22 + 0.16 * r.next() + wave(1_440, 0.015, "day") + wave(47, 0.004, "hour")) + beat;
    const cached = t * (0.06 + (0.3 + 0.12 * r.next()) * warm + wave(310, 0.006, "cache")), buffers = t * 0.022 * warm + 9_000;
    const slab = t * (0.012 + 0.02 * warm), free = t - used - cached - buffers - slab;
    r.chance(0.6); const swapTotal = 2_097_148; // /etc/fstab and /swapfile say so
    return { total: t, free: k(free), available: k(free + (cached + slab) * 0.86 + buffers), buffers: k(buffers), cached: k(cached), slab: k(slab), shared: k(1_100 + r.int(300, 9_000)), swapTotal, swapFree: swapTotal - (swapTotal ? k(r.int(0, 52_000) * warm) : 0) };
  }

  ps(now: number, extra: Extra[], self?: { user: string; cmd: string; tty?: string }): Proc[] {
    const boot = this.boot(now), up = (now - boot) / SEC, out: Proc[] = [], taken = new Set(extra.map((e) => e.pid));
    const add = (pid: number, ppid: number, user: string, cmd: string, vsz: number, rss: number, share: number, after: number, stat: string, tty = "?") => {
      if (taken.has(pid)) return;
      taken.add(pid);
      out.push({ pid, ppid, user, cmd, vsz, rss, cpuSec: Math.floor((up - after) * share), start: boot + after * SEC, tty, stat });
    };
    const kt = (pid: number, n: string) => add(pid, 2, "root", `[${n}]`, 0, 0, /^(rcu_sched|ksoft)/.test(n) ? 1.4e-5 : 0, 0, IDLE.has(n) ? "I<" : "S");
    add(2, 0, "root", "[kthreadd]", 0, 0, 0, 0, "S");
    KTHREADS.forEach((n, i) => kt(3 + i + (i > 4 ? 3 : 0), n));
    for (let c = 1; c < this.cpus; c++) { kt(18 + (c - 1) * 5, `cpuhp/${c}`); kt(19 + (c - 1) * 5, `migration/${c}`); kt(20 + (c - 1) * 5, `ksoftirqd/${c}`); }
    const r = this.r("pids", boot);
    let pid = 18 + this.cpus * 5;
    for (const n of KLATE) { kt(pid, n); pid += r.int(1, 4); }
    pid = r.int(330, 380);
    (/\.el7\./.test(this.kernel) ? EL_DAEMONS : DAEMONS).forEach(([u, c, v, s], i) => { while (taken.has(pid)) pid++; add(pid, 1, u, c, v + r.int(0, 400) * 4, s + r.int(0, 300) * 4, 2e-6 + r.next() * 1.2e-5, 2 + i, "Ss"); pid += r.int(9, 55); });
    while (taken.has(pid)) pid++;
    add(pid, 1, "root", "/sbin/agetty -o -p -- \\u --noclear tty1 linux", 6_172, 1_096 + r.int(0, 30) * 4, 0, 12, "Ss+", "tty1");
    for (const e of extra) {
      const q = this.r("proc", e.cmd), init = e.pid === 1, small = /sshd\b|bash/.test(e.cmd);
      out.push({ pid: e.pid, ppid: init ? 0 : e.ppid ?? 1, user: e.user, cmd: init ? (/\.el7\./.test(this.kernel) ? "/usr/lib/systemd/systemd --switched-root --system --deserialize 22" : "/sbin/init") : e.cmd, vsz: init ? 167_500 + q.int(0, 200) * 4 : small ? 15_420 : q.int(4_000, 90_000) * 4, rss: init ? 11_900 + q.int(0, 300) * 4 : small ? 8_600 + q.int(0, 200) * 4 : q.int(1_900, 16_000) * 4, cpuSec: e.start ? 0 : Math.floor(up * (init || small ? 9e-6 : q.next() * 4e-4)), start: e.start ?? boot + (init ? 0 : 5 + q.int(0, 9)) * SEC, tty: e.tty ?? "?", stat: e.stat ?? "Ss" });
    }
    for (let i = 0; i < 3; i++) { // idle kernel workers come and go
      const slot = Math.floor(now / (7 * MIN)) - i, w = this.r("kworker", slot);
      if (slot * 7 * MIN > boot) { const q = this.r("kpid", i, slot); add(30_200 + q.int(0, 900) * 3 + i, 2, "root", `[kworker/${w.int(0, this.cpus - 1)}:${w.int(0, 2)}-events]`, 0, 0, 0, (slot * 7 * MIN - boot) / SEC, "I"); }
    }
    out.sort((a, b) => a.pid - b.pid);
    if (self) { // the caller's own shell and the command it runs
      const sh = SHELL_PID, tty = self.tty ?? TTY;
      out.push({ pid: sh, ppid: extra.some((e) => e.pid === sh - 1) ? sh - 1 : 1, user: self.user, cmd: extra.some((e) => e.pid === sh - 1) ? (tty === "?" ? `bash -c ${self.cmd}` : "-bash") : "bash", vsz: 8_784, rss: 5_420, cpuSec: 0, start: now - (tty === "?" ? 0 : 4 * SEC), tty, stat: "Ss" });
      out.push({ pid: sh + 1 + (Math.floor(now / SEC) % 900), ppid: sh, user: self.user, cmd: self.cmd, vsz: 10_072, rss: 3_340, cpuSec: 0, start: now, tty, stat: tty === "?" ? "R" : "R+" });
    }
    return out;
  }

  uptime(now: number, users: number): string {
    const m = Math.floor((now - this.boot(now)) / MIN), d = Math.floor(m / 1_440), h = Math.floor(m / 60) % 24, two = (n: number) => String(n).padStart(2, "0");
    const span = (d ? `${d} day${d > 1 ? "s" : ""}, ` : "") + (h ? `${String(h).padStart(2)}:${two(m % 60)}` : `${m % 60} min`);
    return ` ${iso(now).slice(11, 19)} up ${span},  ${users} user${users === 1 ? "" : "s"},  load average: ${this.load(now).map((x) => x.toFixed(2)).join(", ")}\n`;
  }

  uptimePretty(now: number): string {
    const m = Math.floor((now - this.boot(now)) / MIN);
    const p = ([[Math.floor(m / 10_080), "week"], [Math.floor(m / 1_440) % 7, "day"], [Math.floor(m / 60) % 24, "hour"], [m % 60, "minute"]] as [number, string][]).filter(([n]) => n).map(([n, u]) => `${n} ${u}${n > 1 ? "s" : ""}`);
    return `up ${p.join(", ") || "0 minutes"}\n`;
  }

  free(now: number, unit: "b" | "k" | "m" | "g" | "h"): string {
    const m = this.mem(now), cache = m.buffers + m.cached + m.slab, el = /\.el7\./.test(this.kernel), lead = el || /~20\.04/.test(this.build) ? 7 : 8; // older procps: one column less
    const human = (kb: number): string => {
      if (!kb) return "0B";
      let v = kb, i = 0;
      while (v >= 1_024 && i < 3) { v /= 1_024; i++; }
      return (i && v < 9.95 ? v.toFixed(1) : String(Math.floor(v))) + (el ? ["K", "M", "G", "T"] : ["Ki", "Mi", "Gi", "Ti"])[i];
    };
    const f = (kb: number) => (unit === "h" ? human(kb) : String(unit === "b" ? kb * 1_024 : Math.floor(kb / { k: 1, m: 1_024, g: 1_048_576 }[unit]))).padStart(12);
    return " ".repeat(lead) + ["total", "used", "free", "shared", "buff/cache", "available"].map((x) => x.padStart(12)).join("") + "\n"
      + "Mem:".padEnd(lead) + [m.total, m.total - m.free - cache, m.free, m.shared, cache, m.available].map(f).join("") + "\n"
      + "Swap:".padEnd(lead) + [m.swapTotal, m.swapTotal - m.swapFree, m.swapFree].map(f).join("") + "\n";
  }

  // Files under /proc; null: no such file. Sizes are 0 in a listing, as on a real machine.
  proc(path: string, now: number, procs: () => Proc[]): string | null {
    const boot = this.boot(now), up = (now - boot) / SEC;
    switch (path) {
      case "/proc/uptime": return `${up.toFixed(2)} ${(up * this.cpus * (0.955 + 0.03 * this.r("idle").next())).toFixed(2)}\n`;
      case "/proc/loadavg": return `${this.load(now).map((x) => x.toFixed(2)).join(" ")} 1/${180 + this.cpus * 12 + Math.floor(now / (40 * SEC)) % 7} ${SHELL_PID + 1 + (Math.floor(now / SEC) % 900)}\n`;
      case "/proc/version": return `Linux version ${this.kernel} (${/\.el7\./.test(this.kernel) ? "mockbuild@kbuilder.bsys.centos.org" : `buildd@lcy02-amd64-${this.r("buildd").int(11, 99)}`})${GCC.find(([re]) => re.test(this.build))?.[1] ?? ""} ${this.build}\n`;
      case "/proc/cmdline": return `BOOT_IMAGE=/boot/vmlinuz-${this.kernel} root=/dev/vda1 ro console=tty1 console=ttyS0\n`;
      case "/proc/swaps": { const m = this.mem(now); return "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n" + (m.swapTotal ? `/swapfile                               file\t\t${m.swapTotal}\t\t${m.swapTotal - m.swapFree}\t\t-2\n` : ""); }
      case "/proc/stat": {
        const j = Math.floor(up * 100), busy = 0.006 + 0.01 * this.r("busy").next(), cpu = (n: number) => `${Math.floor(j * n * busy)} 0 ${Math.floor(j * n * busy * 0.5)} ${Math.floor(j * n * 0.97)} ${Math.floor(j * n * 0.002)} 0 ${Math.floor(j * n * 0.0004)} 0 0 0`;
        return `cpu  ${cpu(this.cpus)}\n` + Array.from({ length: this.cpus }, (_x, i) => `cpu${i} ${cpu(1)}\n`).join("") + `ctxt ${Math.floor(up * 412)}\nbtime ${Math.floor(boot / SEC)}\nprocesses ${30_000 + Math.floor(up * 0.9)}\nprocs_running 1\nprocs_blocked 0\n`;
      }
      case "/proc/cpuinfo": {
        const r = this.r("cpu"), [model, name, mhz, cache] = r.pick([[85, "Intel(R) Xeon(R) Gold 6140 CPU @ 2.30GHz", "2294.608", 25_344], [106, "Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz", "1995.312", 49_152], [79, "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz", "2399.996", 35_840]] as const);
        return Array.from({ length: this.cpus }, (_x, i) => ([["processor", i], ["vendor_id", "GenuineIntel"], ["cpu family", 6], ["model", model], ["model name", name], ["stepping", model === 79 ? 1 : model === 85 ? 4 : 6], ["cpu MHz", mhz], ["cache size", `${cache} KB`], ["physical id", i], ["siblings", 1], ["core id", 0], ["cpu cores", 1], ["fpu", "yes"], ["flags", "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm"], ["bogomips", (Number(mhz) * 2).toFixed(2)], ["address sizes", "46 bits physical, 48 bits virtual"]] as [string, string | number][]).map(([k, v]) => `${k}${"\t".repeat(k.length < 8 ? 2 : 1)}: ${v}\n`).join("") + "\n").join("");
      }
      case "/proc/meminfo": {
        const m = this.mem(now), anon = m.total - m.free - m.buffers - m.cached - m.slab, k = (x: number) => Math.round(x / 4) * 4;
        const rows: [string, number][] = [["MemTotal", m.total], ["MemFree", m.free], ["MemAvailable", m.available], ["Buffers", m.buffers], ["Cached", m.cached], ["SwapCached", 0], ["Active", k(anon * 0.5 + m.cached * 0.4)], ["Inactive", k(anon * 0.35 + m.cached * 0.55)], ["SwapTotal", m.swapTotal], ["SwapFree", m.swapFree], ["Dirty", 4 * (Math.floor(now / (5 * SEC)) % 90)], ["Writeback", 0], ["AnonPages", k(anon * 0.84)], ["Mapped", k(m.cached * 0.17)], ["Shmem", m.shared], ["KReclaimable", m.slab], ["Slab", k(m.slab * 1.6)], ["SReclaimable", m.slab], ["SUnreclaim", k(m.slab * 0.6)], ["PageTables", k(anon * 0.011)], ["CommitLimit", k(m.total / 2) + m.swapTotal], ["Committed_AS", k(anon * 1.9)], ["VmallocTotal", 34_359_738_367]];
        return rows.map(([n, v]) => `${(n + ":").padEnd(16)}${String(v).padStart(8)} kB\n`).join("") + "HugePages_Total:       0\nHugePages_Free:        0\nHugepagesize:       2048 kB\n";
      }
    }
    const m = /^\/proc\/(self|\d+)\/(comm|cmdline|cgroup)$/.exec(path);
    if (!m) return null;
    const list = procs(), p = m[1] === "self" ? list.at(-1) : list.find((x) => x.pid === Number(m[1]));
    if (!p) return null;
    const kernel = p.cmd.startsWith("[");
    if (m[2] === "comm") return comm(p) + "\n";
    if (m[2] === "cmdline") return kernel ? "" : p.cmd.replace(/ /g, "\0") + "\0";
    return p.pid === 1 ? "0::/init.scope\n" : kernel ? "0::/\n" : p.tty.startsWith("pts") ? "0::/user.slice/user-1001.slice/session-412.scope\n" : `0::/system.slice/${comm(p)}.service\n`;
  }

  static readonly FILES = ["cmdline", "cpuinfo", "loadavg", "meminfo", "stat", "swaps", "uptime", "version"];
  procList(path: string, procs: () => Proc[]): string[] | null {
    if (path === "/proc") return [...procs().map((p) => String(p.pid)), "self", ...Machine.FILES];
    const m = /^\/proc\/(self|\d+)$/.exec(path);
    return m && (m[1] === "self" || procs().some((p) => p.pid === Number(m[1]))) ? ["cgroup", "cmdline", "comm", "cwd", "environ", "exe", "fd", "limits", "loginuid", "maps", "mountinfo", "mounts", "oom_score", "stat", "status"] : null;
  }
}

// The compiler part of /proc/version, by distribution.
const GCC: [RegExp, string][] = [[/~20\.04/, " (gcc (Ubuntu 9.4.0-1ubuntu1~20.04.2) 9.4.0, GNU ld (GNU Binutils for Ubuntu) 2.34)"], [/~24\.04|24\.04/, " (x86_64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42)"], [/-Ubuntu/, " (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38)"], [/Debian/, " (gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40)"], [/./, " (gcc version 4.8.5 20150623 (Red Hat 4.8.5-44) (GCC) )"]];
export const TTY = "pts/4"; // the colleagues of activity.ts use 0 to 3
export const SHELL_PID = 21_407; // what `echo $$` prints (shellcmds.ts)
const comm = (p: Proc) => (p.cmd.startsWith("[") ? p.cmd.slice(1, -1) : p.pid === 1 ? "systemd" : (p.cmd.split(" ")[0].split("/").pop() ?? "").replace(/^[@-]|:$/g, "")).slice(0, 15);

// `ps`, `ps aux`, `ps -ef`. null: options this file does not imitate.
const FIELD: Record<string, [string, number, boolean, (p: Proc, now: number, m: Mem) => string]> = { // header, width, right-aligned
  pid: ["PID", 7, true, (p) => String(p.pid)], ppid: ["PPID", 7, true, (p) => String(p.ppid)], user: ["USER", 8, false, (p) => short(p.user)], uid: ["UID", 5, true, (p) => short(p.user)], tty: ["TT", 8, false, (p) => p.tty], stat: ["STAT", 4, false, (p) => p.stat], s: ["S", 1, false, (p) => p.stat[0]],
  pcpu: ["%CPU", 4, true, (p, now) => cpuOf(p, now).toFixed(1)], pmem: ["%MEM", 4, true, (p, _n, m) => ((p.rss * 100) / m.total).toFixed(1)], vsz: ["VSZ", 6, true, (p) => String(p.vsz)], rss: ["RSS", 5, true, (p) => String(p.rss)], ni: ["NI", 3, true, (p) => (p.stat.includes("<") ? "-20" : "0")], nlwp: ["NLWP", 4, true, () => "1"],
  comm: ["COMMAND", 15, false, (p) => comm(p)], args: ["COMMAND", 27, false, (p) => p.cmd], time: ["TIME", 8, true, (p) => hmsOf(p.cpuSec)], start: ["STARTED", 8, true, (p, now) => startOf(p.start, now)], lstart: ["STARTED", 24, true, (p) => new Date(p.start).toUTCString().replace(/^(\w+), 0?(\d+) (\w+) (\d+) (.*) GMT$/, (_x, a: string, b: string, c: string, y: string, t: string) => `${a} ${c} ${b.padStart(2)} ${t} ${y}`)],
  etime: ["ELAPSED", 11, true, (p, now) => { const s = Math.max(0, Math.floor((now - p.start) / 1_000)), d = Math.floor(s / 86_400); return (d ? `${d}-` : "") + (d || s >= 3_600 ? hmsOf(s % 86_400) : hmsOf(s).slice(3)); }],
};
const ALIAS: Record<string, string> = { command: "args", cmd: "args", "%cpu": "pcpu", "%mem": "pmem", ucmd: "comm", euser: "user", ruser: "user", uname: "user", tt: "tty", tname: "tty", rssize: "rss", vsize: "vsz", nice: "ni", cputime: "time", bsdstart: "start", start_time: "start", stime: "start", state: "s", euid: "uid", thcount: "nlwp" };
const two2 = (n: number) => String(n).padStart(2, "0"), short = (u: string) => (u.length > 8 ? u.slice(0, 7) + "+" : u), cpuOf = (p: Proc, now: number) => (p.cpuSec * 1e5) / Math.max(1, now - p.start);
const hmsOf = (s: number) => `${two2(Math.floor(s / 3_600))}:${two2(Math.floor(s / 60) % 60)}:${two2(s % 60)}`;
const startOf = (t: number, now: number) => (now - t < DAY && iso(t).slice(0, 10) === iso(now).slice(0, 10) ? iso(t).slice(11, 16) : iso(t).slice(0, 4) === iso(now).slice(0, 4) ? MO[new Date(t).getUTCMonth()] + two2(new Date(t).getUTCDate()) : iso(t).slice(0, 4));
export function psOutput(args: string[], list: Proc[], m: Mem, now: number, me: string): string | null {
  let procs = [...list].sort((a, b) => a.pid - b.pid), o = "", fmt: string[] | null = null, heads = true, sort: string | null = null, picked = false, tree = false;
  const keep = (f: (p: Proc) => boolean) => { procs = procs.filter(f); picked = true; };
  for (let i = 0; i < args.length; i++) {
    const a = args[i], val = (re: RegExp) => { const v = a.replace(re, ""); return v && v !== a ? v.replace(/^=/, "") : args[++i] ?? ""; };
    if (/^--sort/.test(a)) sort = val(/^--sort/);
    else if (/^(--no-headers?|--no-heading)$/.test(a)) heads = false;
    else if (/^--forest$/.test(a)) tree = true;
    else if (/^--pid/.test(a) || a === "-p" || a === "p" || /^-p\d/.test(a)) { const v = val(/^(--pid|-?p)/).split(","); keep((p) => v.includes(String(p.pid))); }
    else if (/^--ppid/.test(a)) { const v = val(/^--ppid/).split(","); keep((p) => v.includes(String(p.ppid))); }
    else if (a === "-C") { const v = val(/^-C$/).split(","); keep((p) => v.includes(comm(p))); }
    else if (a === "-u" || a === "-U" || a === "--user") { const v = val(/^(-[uU]|--user)$/).split(","); keep((p) => v.includes(p.user)); }
    else if (/^-?[a-zA-Z]*o$/.test(a) || /^-o./.test(a) || /^--format/.test(a)) { const v = /^-o./.test(a) ? a.slice(2) : /^--format=/.test(a) ? a.slice(9) : args[++i] ?? ""; fmt = [...(fmt ?? []), ...v.split(/[,\s]+/)]; if (!/^-o|^--/.test(a)) o += a.replace(/-|o$/g, ""); }
    else if (/^-?[a-zA-Z]+$/.test(a)) o += a.replace("-", "");
    else if (/^\d+$/.test(a)) keep((p) => String(p.pid) === a);
    else return null;
  }
  if (/[^auxefwAHjlLMTZ]/.test(o)) return null;
  if (sort) { const k = sort.replace(/^[-+]/, "").split(",")[0], key = ALIAS[k] ?? k, f = (p: Proc) => (key === "pcpu" ? cpuOf(p, now) : key === "pmem" || key === "rss" ? p.rss : key === "vsz" ? p.vsz : key === "start" || key === "lstart" ? p.start : key === "time" ? p.cpuSec : p.pid); procs.sort((a, b) => (sort!.startsWith("-") ? f(b) - f(a) : f(a) - f(b)) || a.pid - b.pid); }
  const bsd = /u/.test(o) && !picked, all = picked || /[eA]/.test(o) || /a.*x|x.*a/.test(o);
  const own = list.at(-1)?.tty ?? TTY, mine = (p: Proc) => p.tty === own && (own !== "?" || (p.user === me && p.pid >= SHELL_PID - 1)); // the processes of this terminal, or of this login without one
  if (fmt) {
    const rows = all ? procs : procs.filter(mine), cols = fmt.filter(Boolean).map((c) => { const [n, t] = c.split("="), f = FIELD[ALIAS[n] ?? n]; return f ? { f, title: c.includes("=") ? t : f[0] } : null; });
    if (cols.includes(null)) return null;
    const cs = cols as { f: (typeof FIELD)[string]; title: string }[], cell = (t: string, c: (typeof cs)[number], last: boolean) => (c.f[2] ? t.padStart(c.f[1]) : last ? t : t.padEnd(c.f[1]));
    return (heads && cs.some((c) => c.title) ? cs.map((c, i) => cell(c.title, c, i === cs.length - 1)).join(" ") + "\n" : "") + rows.map((p) => cs.map((c, i) => cell(c.f[3](p, now, m), c, i === cs.length - 1)).join(" ") + "\n").join("");
  }
  // In a tree (ps auxf, ps -ef --forest) a child stands under its parent.
  const deep = new Map<number, string>();
  if (tree || (/f/.test(o) && /u|x/.test(o))) { const kids = new Map<number, Proc[]>(), out: Proc[] = [], pids = new Set(procs.map((p) => p.pid)); for (const p of procs) { const k = pids.has(p.ppid) && p.ppid > 2 ? p.ppid : 0; kids.set(k, [...(kids.get(k) ?? []), p]); } const go = (pid: number, d: number) => { for (const p of kids.get(pid) ?? []) { out.push(p); if (d) deep.set(p.pid, " ".repeat(4 * (d - 1)) + " \\_ "); if (p.pid && d < 8) go(p.pid, d + 1); } }; go(0, 0); procs = out; }
  const cmd = (p: Proc) => (deep.get(p.pid) ?? "") + p.cmd;
  if (bsd) {
    const rows = procs.filter((p) => /a/.test(o) || p.user === me).filter((p) => /x/.test(o) || p.tty !== "?");
    return (heads ? "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n" : "") + rows.map((p) => `${short(p.user).padEnd(8)} ${String(p.pid).padStart(7)} ${cpuOf(p, now).toFixed(1).padStart(4)} ${((p.rss * 100) / m.total).toFixed(1).padStart(4)} ${String(p.vsz).padStart(6)} ${String(p.rss).padStart(5)} ${p.tty.padEnd(8)} ${p.stat.padEnd(4)} ${startOf(p.start, now).padEnd(5)} ${`${Math.floor(p.cpuSec / 60)}:${two2(p.cpuSec % 60)}`.padStart(6)} ${cmd(p)}\n`).join("");
  }
  const rows = all ? procs : procs.filter(mine);
  if (/f/.test(o) && !/x/.test(o)) return (heads ? "UID          PID    PPID  C STIME TTY          TIME CMD\n" : "") + rows.map((p) => `${short(p.user).padEnd(8)} ${String(p.pid).padStart(7)} ${String(p.ppid).padStart(7)}  0 ${startOf(p.start, now).padEnd(5)} ${p.tty.padEnd(8)} ${hmsOf(p.cpuSec)} ${cmd(p)}\n`).join("");
  if (/x/.test(o)) return (heads ? "    PID TTY      STAT   TIME COMMAND\n" : "") + rows.map((p) => `${String(p.pid).padStart(7)} ${p.tty.padEnd(8)} ${p.stat.padEnd(4)} ${`${Math.floor(p.cpuSec / 60)}:${two2(p.cpuSec % 60)}`.padStart(6)} ${cmd(p)}\n`).join("");
  return (heads ? "    PID TTY          TIME CMD\n" : "") + rows.map((p) => `${String(p.pid).padStart(7)} ${p.tty.padEnd(8)} ${hmsOf(p.cpuSec)} ${comm(p)}\n`).join("");
}

// `w`: the same header as `uptime`, then the logins `who` shows.
export function wOutput(head: string, who: string): string {
  const rows = who.split("\n").filter(Boolean).map((l) => /^(\S+)\s+(\S+)\s+\S+ (\d\d:\d\d) \(([^)]+)\)/.exec(l)).filter((x) => x !== null);
  return head + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n" + rows.map(([, u, tty, at, ip]) => `${u.padEnd(8).slice(0, 8)} ${tty.padEnd(8)} ${ip.padEnd(16)} ${at}    ${tty === TTY ? "0.00s" : `1:0${Number(at.at(-1)) % 10} `}  0.0${Number(at.at(-2))}s  0.0${Number(at.at(-1)) % 3}s ${tty === TTY ? "w" : "-bash"}\n`).join("");
}

export const bootLine = (t: number, kernel: string): string => `reboot   system boot  ${kernel.slice(0, 16).padEnd(16)} ${WD[new Date(t).getUTCDay()]} ${MO[new Date(t).getUTCMonth()]} ${String(new Date(t).getUTCDate()).padStart(2)} ${iso(t).slice(11, 16)}   still running`;
