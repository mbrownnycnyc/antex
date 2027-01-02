// What differs on a CentOS 7 host: accounts, groups, log names, daemons, packages, unit names. The rest of the
// engine keeps one set of names (Debian's); world.ts translates at its edge, so both views stay one world.
import { VisitorRe } from "./visitorre.ts";

const NOLOGIN = "/sbin/nologin";
const SYS: [string, number, number, string, string, string?][] = [
  ["root", 0, 0, "root", "/root", "/bin/bash"], ["bin", 1, 1, "bin", "/bin"], ["daemon", 2, 2, "daemon", "/sbin"], ["adm", 3, 4, "adm", "/var/adm"], ["lp", 4, 7, "lp", "/var/spool/lpd"], ["sync", 5, 0, "sync", "/sbin", "/bin/sync"], ["shutdown", 6, 0, "shutdown", "/sbin", "/sbin/shutdown"], ["halt", 7, 0, "halt", "/sbin", "/sbin/halt"],
  ["mail", 8, 12, "mail", "/var/spool/mail"], ["operator", 11, 0, "operator", "/root"], ["games", 12, 100, "games", "/usr/games"], ["ftp", 14, 50, "FTP User", "/var/ftp"], ["nobody", 99, 99, "Nobody", "/"], ["systemd-network", 192, 192, "systemd Network Management", "/"], ["dbus", 81, 81, "System message bus", "/"],
  ["polkitd", 999, 998, "User for polkitd", "/"], ["sshd", 74, 74, "Privilege-separated SSH", "/var/empty/sshd"], ["postfix", 89, 89, "", "/var/spool/postfix"], ["chrony", 998, 996, "", "/var/lib/chrony"],
];
const DEBIAN = new Set(["sys", "man", "news", "uucp", "proxy", "backup", "list", "irc", "gnats", "systemd-resolve", "messagebus", "systemd-timesync", "syslog", "_apt", "tss", "uuidd", "tcpdump", "pollinate", "postgres", "redis", "mysql"]);
const SERVICES = new Set(["postgres", "redis", "mysql"]);
// `t` is either the engine's file or one this function has made already.
export function elPasswd(t: string, runs: string[]): string {
  const own = new Set(SYS.map((s) => s[0])), rest = t.split("\n").filter((l) => { const u = l.split(":")[0]; return u && !own.has(u) && (!DEBIAN.has(u) || (SERVICES.has(u) && runs.includes(u))); });
  return [...SYS.map(([u, id, g, c, h, s]) => `${u}:x:${id}:${g}:${c}:${h}:${s ?? NOLOGIN}`), ...rest.map((l) => l.replace(/\/usr\/sbin\/nologin$/, NOLOGIN))].join("\n") + "\n";
}
export function elGroup(passwd: string): string {
  const fixed: [string, number][] = [["root", 0], ["bin", 1], ["daemon", 2], ["sys", 3], ["adm", 4], ["tty", 5], ["disk", 6], ["lp", 7], ["mem", 8], ["kmem", 9], ["wheel", 10], ["cdrom", 11], ["mail", 12], ["man", 15], ["dialout", 18], ["floppy", 19], ["games", 20], ["tape", 33], ["video", 39], ["ftp", 50], ["lock", 54], ["audio", 63], ["nobody", 99], ["users", 100], ["utmp", 22], ["utempter", 35], ["input", 999], ["systemd-journal", 190], ["systemd-network", 192], ["dbus", 81], ["polkitd", 998], ["ssh_keys", 997], ["sshd", 74], ["postdrop", 90], ["postfix", 89], ["chrony", 996]];
  const names = new Set(fixed.map((f) => f[0])), us = passwd.split("\n").filter(Boolean).map((l) => l.split(":")), people = us.filter((u) => Number(u[2]) >= 1_000 && Number(u[2]) < 2_000 && (u[4] || us.findIndex((x) => x[0] === "svc_backup") > us.indexOf(u))).map((u) => u[0]).join(",");
  return [...fixed, ...us.filter((u) => !names.has(u[0]) && Number(u[2]) >= 100 && !["halt", "operator", "shutdown", "sync"].includes(u[0])).map((u) => [u[0], Number(u[3])] as [string, number])].map(([n, g]) => `${n}:x:${g}:${n === "adm" ? people : n === "mail" ? "postfix" : ""}\n`).join("");
}

// The two logs that have another name there.
const LOGS: Record<string, string> = { "/var/log/secure": "/var/log/auth.log", "/var/log/messages": "/var/log/syslog" }, GONE = new Set(Object.values(LOGS).concat("/var/log/auth.log.1"));
export const elPath = (p: string): string => LOGS[p] ?? (GONE.has(p) ? "/var/log/.none" : p);
export const elNames = (dir: string, names: string[]): string[] => (dir === "/var/log" ? names.flatMap((n) => { const k = Object.keys(LOGS).find((l) => LOGS[l] === `/var/log/${n}`); return k ? [k.slice(9)] : GONE.has(`/var/log/${n}`) ? [] : [n]; }) : names);
export const isElLog = (p: string): boolean => p in LOGS;
// journald's Debian-only messages and sshd lines, as rsyslog writes them on CentOS.
export const elLog = (p: string, t: string): string => (p === "/var/log/messages" ? t.replace(/CRON\[\d+\]: \(root\) CMD \(.*\)$/gm, (x) => `systemd: Started Session ${100 + (Number(/\d+/.exec(x)![0]) % 900)} of user root.`).replace(/systemd\[1\]: Started Daily apt download activities\./g, "systemd: Starting Cleanup of Temporary Directories...").replace(/systemd\[1\]: fwupd-refresh\.service: Deactivated successfully\./g, "systemd: Removed slice User Slice of root.") : t.replace(/CRON\[/g, "crond[").replace(/pam_unix\(cron:session\)/g, "pam_unix(crond:session)"));

export const EL_DAEMONS: [string, string, number, number][] = [
  ["root", "/usr/lib/systemd/systemd-journald", 39_100, 6_300], ["root", "/usr/lib/systemd/systemd-udevd", 45_500, 2_300], ["root", "/sbin/auditd", 55_500, 1_100],
  ["polkitd", "/usr/lib/polkit-1/polkitd --no-debug", 612_200, 14_200], ["dbus", "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation", 58_200, 2_500],
  ["root", "/usr/lib/systemd/systemd-logind", 26_400, 1_800], ["chrony", "/usr/sbin/chronyd", 117_800, 1_700], ["root", "/usr/sbin/crond -n", 126_300, 1_600], ["root", "/usr/sbin/NetworkManager --no-daemon", 550_200, 10_700],
  ["root", "/usr/bin/python2 -Es /usr/sbin/tuned -l -P", 574_200, 17_300], ["root", "/usr/sbin/rsyslogd -n", 218_500, 5_100], ["root", "/usr/libexec/postfix/master -w", 89_700, 2_100],
];
export const EL_UNITS: [string, string, RegExp][] = [["auditd", "Security Auditing Service", /auditd/], ["chronyd", "NTP client/server", /chronyd/], ["crond", "Command Scheduler", /crond /], ["dbus", "D-Bus System Message Bus", /dbus-daemon/], ["NetworkManager", "Network Manager", /NetworkManager/], ["polkit", "Authorization Manager", /polkitd/], ["postfix", "Postfix Mail Transport Agent", /postfix\/master/], ["rsyslog", "System Logging Service", /rsyslogd/], ["sshd", "OpenSSH server daemon", /\/sshd\b.*-D/], ["systemd-journald", "Journal Service", /journald/], ["systemd-logind", "Login Service", /logind/], ["systemd-udevd", "udev Kernel Device Manager", /udevd/], ["tuned", "Dynamic System Tuning Daemon", /tuned/]];

export const EL_PACKAGES = ["audit-2.8.5-4.el7.x86_64", "basesystem-10.0-7.el7.centos.noarch", "bash-4.2.46-35.el7_9.x86_64", "bind-libs-lite-9.11.4-26.P2.el7_9.15.x86_64", "ca-certificates-2023.2.60_v7.0.306-72.el7_9.noarch", "centos-release-7-9.2009.1.el7.centos.x86_64", "chrony-3.4-1.el7.x86_64", "coreutils-8.22-24.el7_9.2.x86_64", "cronie-1.4.11-24.el7_9.x86_64", "curl-7.29.0-59.el7_9.2.x86_64", "dbus-1.10.24-15.el7.x86_64", "filesystem-3.2-25.el7.x86_64", "firewalld-0.6.3-13.el7_9.noarch", "git-1.8.3.1-25.el7_9.x86_64", "glibc-2.17-326.el7_9.3.x86_64", "glibc-common-2.17-326.el7_9.3.x86_64", "grep-2.20-3.el7.x86_64", "initscripts-9.49.53-1.el7_9.1.x86_64", "iproute-4.11.0-30.el7.x86_64", "iptables-1.4.21-35.el7.x86_64", "kernel-3.10.0-1160.119.1.el7.x86_64", "libselinux-2.5-15.el7.x86_64", "net-tools-2.0-0.25.20131004git.el7.x86_64", "NetworkManager-1.18.8-2.el7_9.x86_64", "openssh-7.4p1-23.el7_9.x86_64", "openssh-clients-7.4p1-23.el7_9.x86_64", "openssh-server-7.4p1-23.el7_9.x86_64", "openssl-1.0.2k-26.el7_9.x86_64", "openssl-libs-1.0.2k-26.el7_9.x86_64", "perl-5.16.3-299.el7_9.x86_64", "polkit-0.112-26.el7_9.1.x86_64", "postfix-2.10.1-9.el7.x86_64", "procps-ng-3.3.10-28.el7.x86_64", "python-2.7.5-94.el7_9.x86_64", "python3-3.6.8-21.el7_9.x86_64", "rpm-4.11.3-48.el7_9.x86_64", "rsyslog-8.24.0-57.el7_9.3.x86_64", "setup-2.8.71-11.el7.noarch", "shadow-utils-4.6-5.el7.x86_64", "sudo-1.8.23-10.el7_9.3.x86_64", "systemd-219-78.el7_9.9.x86_64", "tar-1.26-35.el7.x86_64", "tuned-2.11.0-12.el7_9.noarch", "tzdata-2024a-1.el7.noarch", "util-linux-2.23.2-65.el7_9.1.x86_64", "wget-1.14-18.el7_6.1.x86_64", "yum-3.4.3-168.el7.centos.noarch", "zlib-1.2.7-21.el7_9.x86_64"];
const BUILT = (d: number) => new Date(d).toUTCString().replace(/^(\w+), (\d+) (\w+) (\d+) (\S+) GMT$/, "$1 $2 $3 $4 $5 AM UTC");
type Out = { stdout: string; stderr: string; exit_code: number };
const say = (stdout: string, stderr = "", exit_code = 0): Out => ({ stdout, stderr, exit_code });
export function rpm(args: string[], root: boolean, installed: number): Out {
  const fl = args.filter((a) => a.startsWith("-")).join(""), names = args.filter((a) => !a.startsWith("-")), base = (p: string) => p.replace(/-[^-]+-[^-]+$/, "");
  if (/version/.test(fl)) return say("RPM version 4.11.3\n");
  if (/^-\w*q/.test(fl) && /a/.test(fl)) { const re = names.map((n) => new VisitorRe(`^${n.slice(0, 200).replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`)); return say(EL_PACKAGES.filter((p) => !re.length || re.some((x) => x.test(p) || x.test(base(p)))).map((p) => p + "\n").join("")); }
  if (/^-\w*q/.test(fl)) {
    if (!names.length) return say("", "rpm: no arguments given for query\n", 1);
    const miss = names.filter((n) => !EL_PACKAGES.some((p) => base(p) === n));
    return say(names.map((n) => { const p = EL_PACKAGES.find((x) => base(x) === n); if (!p) return `package ${n} is not installed\n`; const m = /^(.*)-([^-]+)-([^-]+)\.(\w+)$/.exec(p)!; return /i/.test(fl) ? `Name        : ${m[1]}\nVersion     : ${m[2]}\nRelease     : ${m[3]}\nArchitecture: ${m[4]}\nInstall Date: ${BUILT(installed)}\nVendor      : CentOS\nPackager    : CentOS BuildSystem <http://bugs.centos.org>\n` : p + "\n"; }).join(""), "", miss.length);
  }
  return names.length ? say("", root ? names.map((n) => `error: open of ${n} failed: No such file or directory\n`).join("") : "error: can't create transaction lock on /var/lib/rpm/.rpm.lock (Permission denied)\n", 1) : say("RPM version 4.11.3\nCopyright (C) 1998-2002 - Red Hat, Inc.\nThis program may be freely redistributed under the terms of the GNU GPL\n", "", 1);
}
export function yum(args: string[], root: boolean): Out {
  const a = args.filter((x) => !x.startsWith("-")), head = "Loaded plugins: fastestmirror\n";
  if (args.includes("--version")) return say("3.4.3\n  Installed: rpm-4.11.3-48.el7_9.x86_64\n  Installed: yum-3.4.3-168.el7.centos.noarch\n");
  if (a[0] === "list" && a[1] === "installed") return say(head + "Installed Packages\n" + EL_PACKAGES.map((p) => { const m = /^(.*)-([^-]+-[^-]+)\.(\w+)$/.exec(p)!; return `${(m[1] + "." + m[3]).padEnd(40)} ${m[2].padEnd(30)} @base\n`; }).join(""));
  if (!a.length) return say(head + "Usage: yum [options] COMMAND\n", "You need to give some command\n", 1);
  if (!root && /^(install|update|upgrade|remove|erase|makecache)$/.test(a[0])) return say(head, "You need to be root to perform this command.\n", 1);
  return say(head + "Determining fastest mirrors\n", "Could not retrieve mirrorlist http://mirrorlist.centos.org/?release=7&arch=x86_64&repo=os&infra=stock error was\n14: curl#6 - \"Could not resolve host: mirrorlist.centos.org; Unknown error\"\n\n Cannot find a valid baseurl for repo: base/7/x86_64\n", 1);
}
