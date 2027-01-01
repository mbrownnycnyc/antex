// Activity generator (MITRE Engage EAC0008 Burn-In): the cast's working days as logs, shell histories,
// logins and mail. Everything is a pure function of (secret, host, person, day), cut off at "now". So
// history is there when an attacker arrives, new lines appear while it stays, and a line that was once
// shown never changes. Logs rotate weekly like logrotate, which is why old lines may move to `.1`.
import { createHash } from "node:crypto";
import { rngFor } from "./rng.ts";
import { bootLine, Machine } from "./machine.ts";
import { passwdFile } from "./host.ts";
import type { Habit, Person } from "./people.ts";
import type { StateStore } from "./state.ts";

const DAY = 86_400_000, MIN = 60_000;
const HISTORY_DAYS = 21, HISTORY_LINES = 200;

export type Login = { user: string; ip: string; pid: number; tty: string; from: number; to: number };
export type Command = { user: string; at: number; cmd: string };
export type Mail = { to: string; from: string; at: number; subject: string; body: string };

const COMMANDS: Record<Habit, string[]> = {
  ops: ["uptime", "df -h", "journalctl -u ledger-api --since -1h", "sudo systemctl status nginx", "tail -f /var/log/syslog", "htop", "sudo systemctl reload nginx", "ls -lh /var/backups/db", "ss -tlnp", "cat /opt/runbooks/restore.md"],
  dba: ["psql -d ledger", "ls -lh /var/backups/db", "du -sh /var/lib/postgresql", "pg_dump -Fc ledger -f /tmp/ledger.dump", "psql -d ledger -c 'select count(*) from orders'", "rm /tmp/ledger.dump", "cat /opt/runbooks/restore.md"],
  developer: ["cd /srv/ledger-api", "git pull", "git log --oneline -5", "npm test", "vim src/routes/orders.ts", "git status", "curl -s localhost:8080/healthz", "docker compose logs --tail 50 api", "exit"],
  analyst: ["cd /srv/exports", "ls -lt | head", "wc -l orders.csv", "python3 report.py", "head -3 orders.csv", "cp orders.csv ~/", "exit"],
};
const THREADS: ((p: Person, q: Person) => [string, string])[] = [
  (p, q) => ["Backup job last night", `Hi ${first(p)},\n\nthe dump finished at 02:14 but the offload was slow again. Can you look at it today?\n`],
  (p) => ["Quarter close", `${first(p)},\n\nplease keep the exports under /srv/exports until finance has signed off.\n`],
  (p, q) => ["Re: restore test", `Hi ${first(p)},\n\nrestore test went through on the standby. Notes are in /opt/runbooks/restore.md.\n`],
  (p) => ["Maintenance window", `${first(p)},\n\nnginx reload on Thursday after 18:00 UTC, no downtime expected.\n`],
];
const first = (p: Person) => p.name.split(" ")[0];

const dayStart = (t: number) => Math.floor(t / DAY) * DAY;
const weekday = (d: number) => new Date(d).getUTCDay();
const weekStart = (t: number) => dayStart(t) - weekday(dayStart(t)) * DAY; // Sunday 00:00 UTC (logrotate weekly)

export class Activity {
  private readonly secret: string;
  private readonly host: string;
  private readonly cast: Person[];
  private readonly ipPrefix: string;
  private readonly kernel: string;

  constructor(o: { secret: string; host: string; cast: Person[]; ipPrefix: string; kernel?: string }) {
    this.secret = o.secret; this.host = o.host; this.cast = o.cast; this.ipPrefix = o.ipPrefix; this.kernel = o.kernel ?? "";
  }

  // One person's logins and commands on one UTC day.
  private day(p: Person, d: number): { logins: Login[]; commands: Command[] } {
    if (weekday(d) === 0 || weekday(d) === 6 || /^\d+-(01-01|12-2[456])/.test(new Date(d).toISOString())) return { logins: [], commands: [] };
    const r = rngFor(this.secret, "activity", this.host, p.user, d);
    if (r.chance(0.12)) return { logins: [], commands: [] }; // a day off
    const logins: Login[] = [], commands: Command[] = [];
    const ip = `${this.ipPrefix}.${20 + (p.uid % 200)}`; // everyone has one workstation
    const span = (p.end - p.start) * 60;
    const n = r.int(1, 2), slot = Math.floor(span / n);
    for (let i = 0; i < n; i++) {
      const from = d + (p.start * 60 + i * slot + r.int(0, Math.max(1, Math.floor(slot / 2)))) * MIN + r.int(0, 59) * 1000;
      const len = r.int(6, Math.max(8, Math.floor(slot / 2) - 1)) * MIN;
      logins.push({ user: p.user, ip, pid: r.int(2_000, 29_000), tty: `pts/${(p.uid + i) % 4}`, from, to: from + len });
      const k = r.int(3, 9);
      for (let j = 0; j < k; j++) commands.push({ user: p.user, at: from + Math.floor(((j + r.next()) * len) / k), cmd: r.pick(COMMANDS[p.habit]) });
    }
    return { logins, commands };
  }

  private *days(from: number, now: number): Generator<number> { for (let d = dayStart(from); d <= now; d += DAY) yield d; }

  logins(from: number, now: number): Login[] {
    const out: Login[] = [];
    for (const d of this.days(from, now)) for (const p of this.cast) out.push(...this.day(p, d).logins.filter((l) => l.from <= now));
    return out.sort((a, b) => a.from - b.from);
  }

  history(user: string, now: number): string {
    const p = this.cast.find((x) => x.user === user);
    if (!p) return "";
    const out: string[] = [];
    for (const d of this.days(now - HISTORY_DAYS * DAY, now)) out.push(...this.day(p, d).commands.filter((c) => c.at <= now).map((c) => c.cmd));
    return out.slice(-HISTORY_LINES).map((c) => c + "\n").join("");
  }

  private authLines(from: number, now: number): string {
    const lines: [number, string][] = [];
    const host = this.host.split(".")[0];
    for (const l of this.logins(from, now)) {
      lines.push([l.from, `${stamp(l.from)} ${host} sshd[${l.pid}]: Accepted publickey for ${l.user} from ${l.ip} port ${40_000 + (l.pid % 20_000)} ssh2`]);
      lines.push([l.from + 1, `${stamp(l.from)} ${host} sshd[${l.pid}]: pam_unix(sshd:session): session opened for user ${l.user} by (uid=0)`]);
      if (l.to <= now) lines.push([l.to, `${stamp(l.to)} ${host} sshd[${l.pid}]: pam_unix(sshd:session): session closed for user ${l.user}`]);
    }
    for (const d of this.days(from, now)) {
      const at = d + 2 * 3_600_000 + 14 * MIN; // the nightly backup every other decoy file mentions
      if (at <= now) lines.push([at, `${stamp(at)} ${host} CRON[${3_000 + (d / DAY * 7_919) % 24_000}]: pam_unix(cron:session): session opened for user svc_backup by (uid=0)`]);
    }
    return lines.sort((a, b) => a[0] - b[0]).map(([, l]) => l + "\n").join("");
  }

  // The current log holds this week, the rotated one last week.
  authLog(now: number): { current: string; rotated: string } {
    const w = weekStart(now);
    return { current: this.authLines(w, now), rotated: this.authLines(w - 7 * DAY, w - 1) };
  }

  last(now: number): string {
    const since = weekStart(now) - 21 * DAY + 6 * 3_600_000 + 25 * MIN + 7_000, logins = this.logins(since, now).filter((l) => l.from >= since).reverse();
    const rows = logins.map((l) => {
      const t = new Date(l.from);
      const when = `${WD[t.getUTCDay()]} ${MO[t.getUTCMonth()]} ${String(t.getUTCDate()).padStart(2)} ${hm(l.from)}`;
      const dur = Math.floor((l.to - l.from) / MIN);
      return `${l.user.padEnd(8)} ${l.tty.padEnd(12)} ${l.ip.padEnd(16)} ${when}${l.to > now ? "   still logged in" : ` - ${hm(l.to)}  (${String(Math.floor(dur / 60)).padStart(2, "0")}:${String(dur % 60).padStart(2, "0")})`}`;
    });
    // A recent reboot belongs in this list, or `last` contradicts `uptime`.
    const boot = this.kernel ? new Machine(this.secret, this.host, this.kernel).boot(now) : 0, older = logins.findIndex((l) => l.from < boot);
    if (boot > since) rows.splice(older < 0 ? rows.length : older, 0, bootLine(boot, this.kernel));
    return rows.concat("", `wtmp begins ${new Date(since).toUTCString().replace(/^(\w+), 0?(\d+) (\w+) (\d+) (.*) GMT$/, (_x, a: string, b: string, c: string, y: string, t: string) => `${a} ${c} ${b.padStart(2)} ${t} ${y}`)}`).join("\n") + "\n";
  }

  who(now: number): string {
    return this.logins(now - DAY, now).filter((l) => l.to > now).map((l) => `${l.user.padEnd(8)} ${l.tty.padEnd(12)} ${new Date(l.from).toISOString().slice(0, 10)} ${hm(l.from)} (${l.ip})\n`).join("");
  }

  mail(user: string, now: number): Mail[] {
    const p = this.cast.find((x) => x.user === user);
    if (!p || this.cast.length < 2) return [];
    const others = this.cast.filter((x) => x !== p);
    const out: Mail[] = [];
    for (const d of this.days(now - 14 * DAY, now)) {
      if (weekday(d) === 0 || weekday(d) === 6) continue;
      const r = rngFor(this.secret, "mail", this.host, p.user, d);
      if (!r.chance(0.35)) continue;
      const q = r.pick(others), [subject, body] = r.pick(THREADS)(p, q);
      const at = d + (q.start * 60 + r.int(0, (q.end - q.start) * 60 - 1)) * MIN;
      if (at <= now) out.push({ to: p.email, from: `${q.name} <${q.email}>`, at, subject, body: `${body}\n${first(q)}\n-- \n${q.name}, ${q.role}\n` });
    }
    return out;
  }

  // They log in with a key (auth.log), so the key is there. The bytes are ours: nobody holds the private half.
  authorizedKey(p: Person): string {
    const key = createHash("sha256").update(`${this.secret}|authorized|${p.user}`).digest(), head = Buffer.from("0000000b7373682d6564323535313900000020", "hex");
    return `ssh-ed25519 ${Buffer.concat([head, key]).toString("base64")} ${p.email}\n`;
  }

  passwd(extra: { user: string; uid: number }, old = ""): string { return passwdFile(extra.user, this.cast, old); }
}

const WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MO = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const hm = (t: number) => new Date(t).toISOString().slice(11, 16);
export function stamp(t: number): string {
  const d = new Date(t);
  return `${MO[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2)} ${d.toISOString().slice(11, 19)}`;
}

export function mbox(mails: Mail[]): string {
  return [...mails].sort((a, b) => a.at - b.at).map((m) => {
    const d = new Date(m.at), addr = /<([^>]+)>/.exec(m.from)?.[1] ?? m.from;
    return `From ${addr} ${WD[d.getUTCDay()]} ${MO[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2)} ${d.toISOString().slice(11, 19)} ${d.getUTCFullYear()}\nDate: ${d.toUTCString().replace("GMT", "+0000")}\nFrom: ${m.from}\nTo: ${m.to}\nSubject: ${m.subject}\n\n${m.body}\n`;
  }).join("");
}

// Writes the generated files into one attacker's world. A file the attacker has written itself is left alone.
export function refreshWorld(st: StateStore, sid: string, a: Activity, cast: Person[], who: { user: string; uid: number }, now: number, resets: Mail[]): void {
  const put = (path: string, content: string) => {
    const f = st.get(sid, "file", path);
    if (!f) { st.lock(sid, { kind: "file", key: path, value: { content } }); return; }
    if (f.value === null) return; // the attacker deleted it
    if ((f.value as { uploaded?: boolean } | null)?.uploaded || (f.value as { content?: string } | null)?.content === content) return;
    st.restore(sid, { ...f, value: { content } });
  };
  const auth = a.authLog(now);
  const had = (st.get(sid, "file", "/etc/passwd")?.value as { content?: string } | null | undefined)?.content;
  put("/etc/passwd", a.passwd(who, had));
  put("/var/log/auth.log", auth.current);
  put("/var/log/auth.log.1", auth.rotated);
  for (const p of cast) {
    st.lock(sid, { kind: "dir", key: `/home/${p.user}`, value: {} });
    put(`/home/${p.user}/.bash_history`, a.history(p.user, now));
    put(`/home/${p.user}/.ssh/authorized_keys`, a.authorizedKey(p));
    put(`/var/mail/${p.user}`, mbox([...a.mail(p.user, now), ...resets.filter((m) => m.to === p.email)]));
  }
  // `last` and `who` are command output, not files: kept under a kind no listing shows.
  for (const [key, value] of [["cmd:last", a.last(now)], ["cmd:who", a.who(now)]]) st.restore(sid, { kind: "banner", key, value, source: "engine", at: now });
}
