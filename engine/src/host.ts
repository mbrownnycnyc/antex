// What a decoy host is made of besides the attacker's own world: its operating system, accounts, network and the
// files every Linux machine has. Derived from the persona's SSH banner, because the banner is what an attacker sees
// first: a machine that greets as OpenSSH 7.4 and then claims Ubuntu 22.04 is found out at once.
// Nothing here is stored per attacker; state.ts facts always win over these files.
import { createHash } from "node:crypto";
import { BoundedMap } from "./bounded.ts";
import { rngFor } from "./rng.ts";
import type { Person } from "./people.ts";

const DAY = 86_400_000;
export type Os = { id: "ubuntu" | "debian" | "centos"; version: string; pretty: string; codename: string; kernel: string; build: string };

export function osOf(sshBanner: string, kernel: string): Os {
  const gen = /^5\.15\.0-(\d+)-generic$/.exec(kernel);
  const build = gen ? `#${Number(gen[1]) + 10}-Ubuntu SMP Thu Aug 29 13:45:52 UTC 2024` : "#1 SMP";
  if (/OpenSSH_7\.4(\s|$)/.test(sshBanner)) return { id: "centos", version: "7", pretty: "CentOS Linux 7 (Core)", codename: "Core", kernel: "3.10.0-1160.119.1.el7.x86_64", build: "#1 SMP Tue Jun 4 14:43:51 UTC 2024" };
  if (/Debian/.test(sshBanner)) return { id: "debian", version: "12", pretty: "Debian GNU/Linux 12 (bookworm)", codename: "bookworm", kernel: "6.1.0-25-amd64", build: "#1 SMP PREEMPT_DYNAMIC Debian 6.1.106-3 (2024-08-26)" };
  if (/OpenSSH_8\.2p1/.test(sshBanner)) return { id: "ubuntu", version: "20.04", pretty: "Ubuntu 20.04.6 LTS", codename: "focal", kernel, build: build.replace("-Ubuntu", "~20.04.1-Ubuntu") };
  if (/OpenSSH_9\.6p1/.test(sshBanner)) return { id: "ubuntu", version: "24.04", pretty: "Ubuntu 24.04.1 LTS", codename: "noble", kernel: "6.8.0-45-generic", build: "#45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024" };
  return { id: "ubuntu", version: "22.04", pretty: "Ubuntu 22.04.4 LTS", codename: "jammy", kernel, build };
}
export const unameA = (host: string, os: Os): string => `Linux ${host} ${os.kernel} ${os.build} x86_64${os.id === "debian" ? "" : " x86_64 x86_64"} GNU/Linux`;

// ---------------- accounts ----------------
export type Account = { user: string; uid: number; gid: number; gecos: string; home: string; shell: string };
const SYS: [string, number, number, string, string][] = [
  ["root", 0, 0, "root", "/root"], ["daemon", 1, 1, "daemon", "/usr/sbin"], ["bin", 2, 2, "bin", "/bin"], ["sys", 3, 3, "sys", "/dev"], ["sync", 4, 65534, "sync", "/bin"], ["games", 5, 60, "games", "/usr/games"],
  ["man", 6, 12, "man", "/var/cache/man"], ["lp", 7, 7, "lp", "/var/spool/lpd"], ["mail", 8, 8, "mail", "/var/mail"], ["news", 9, 9, "news", "/var/spool/news"], ["uucp", 10, 10, "uucp", "/var/spool/uucp"], ["proxy", 13, 13, "proxy", "/bin"],
  ["www-data", 33, 33, "www-data", "/var/www"], ["backup", 34, 34, "backup", "/var/backups"], ["list", 38, 38, "Mailing List Manager", "/var/list"], ["irc", 39, 39, "ircd", "/var/run/ircd"], ["gnats", 41, 41, "Gnats Bug-Reporting System (admin)", "/var/lib/gnats"], ["nobody", 65534, 65534, "nobody", "/nonexistent"],
  ["systemd-network", 100, 102, "systemd Network Management,,,", "/run/systemd"], ["systemd-resolve", 101, 103, "systemd Resolver,,,", "/run/systemd"], ["messagebus", 102, 105, "", "/nonexistent"], ["systemd-timesync", 103, 106, "systemd Time Synchronization,,,", "/run/systemd"], ["syslog", 104, 111, "", "/home/syslog"], ["_apt", 105, 65534, "", "/nonexistent"], ["tss", 106, 112, "TPM software stack,,,", "/var/lib/tpm"], ["uuidd", 107, 113, "", "/run/uuidd"], ["tcpdump", 108, 114, "", "/nonexistent"],
  ["sshd", 109, 65534, "", "/run/sshd"], ["pollinate", 110, 1, "", "/var/cache/pollinate"], ["postgres", 114, 120, "PostgreSQL administrator,,,", "/var/lib/postgresql"], ["redis", 115, 121, "", "/var/lib/redis"], ["mysql", 116, 122, "MySQL Server,,,", "/nonexistent"], ["ftp", 118, 125, "ftp daemon,,,", "/srv/ftp"],
];
// Accounts a service brings along: in /etc/passwd only once the attacker has met that service.
const SERVICE: Record<string, [number, string, string]> = { jenkins: [117, "Jenkins,,,", "/var/lib/jenkins"], tomcat: [997, "", "/opt/tomcat"], mssql: [10001, "", "/var/opt/mssql"], langflow: [1003, "", "/home/langflow"] };
const LOGIN = new Set(["root", "postgres", "jenkins"]);

export function account(user: string, cast: Person[] = []): Account {
  const s = SYS.find((x) => x[0] === user);
  if (s) return { user, uid: s[1], gid: s[2], gecos: s[3], home: s[4], shell: LOGIN.has(user) ? "/bin/bash" : user === "sync" ? "/bin/sync" : "/usr/sbin/nologin" };
  const v = SERVICE[user];
  if (v) return { user, uid: v[0], gid: v[0], gecos: v[1], home: v[2], shell: LOGIN.has(user) ? "/bin/bash" : "/bin/false" };
  const p = cast.find((x) => x.user === user);
  if (p) return { user, uid: p.uid, gid: p.uid, gecos: `${p.name}, ${p.role}`, home: `/home/${user}`, shell: "/bin/bash" };
  if (user === "svc_backup") return { user, uid: 1002, gid: 1002, gecos: "nightly backup", home: "/var/backups", shell: "/bin/bash" };
  return { user, uid: 1001, gid: 1001, gecos: "", home: `/home/${user}`, shell: "/bin/bash" };
}
const row = (a: Account) => `${a.user}:x:${a.uid}:${a.gid}:${a.gecos}:${a.home}:${a.shell}`;
// The accounts met so far stay in the file: `old` is the previous content.
export function passwdFile(user: string, cast: Person[], old = ""): string {
  const known = new Set<string>(), out: string[] = [];
  const add = (a: Account) => { if (!known.has(a.user)) { known.add(a.user); out.push(row(a)); } };
  for (const s of SYS) add(account(s[0]));
  const seen = old.split("\n").map((l) => l.split(":")[0]).filter(Boolean);
  const extra = [...seen, user].filter((u) => !SYS.some((s) => s[0] === u) && !cast.some((p) => p.user === u) && u !== "svc_backup");
  // Two names never share a uid: unknown logins count up from 1001.
  let next = 1010;
  const uids = new Set<number>([...cast.map((p) => p.uid), 1002]);
  for (const u of new Set(extra)) { const a = account(u); let uid = a.uid; if (uids.has(uid)) { while (uids.has(next)) next++; uid = next; } uids.add(uid); add({ ...a, uid, gid: uid === a.uid ? a.gid : uid }); }
  add(account("svc_backup"));
  for (const p of cast) add(account(p.user, cast));
  return out.join("\n") + "\n";
}
export type Ids = { uid: number; gid: number; groups: [number, string][] };
export function idsOf(user: string, passwd: string): Ids | null {
  const l = passwd.split("\n").map((x) => x.split(":")).find((x) => x[0] === user);
  if (!l) return null;
  const uid = Number(l[2]), gid = Number(l[3]), name = gid === 65534 ? "nogroup" : user;
  return { uid, gid, groups: [[gid, name], ...(uid >= 1000 && uid < 2000 ? [[4, "adm"] as [number, string]] : [])] };
}
export const groupFile = (passwd: string): string => {
  const us = passwd.split("\n").filter(Boolean).map((l) => l.split(":")), people = us.filter((u) => Number(u[2]) >= 1000 && Number(u[2]) < 2000).map((u) => u[0]);
  const fixed: [string, number, string][] = [["root", 0, ""], ["daemon", 1, ""], ["bin", 2, ""], ["sys", 3, ""], ["adm", 4, ["syslog", ...people].join(",")], ["tty", 5, ""], ["disk", 6, ""], ["mail", 8, ""], ["man", 12, ""], ["sudo", 27, ""], ["www-data", 33, ""], ["backup", 34, ""], ["shadow", 42, ""], ["utmp", 43, ""], ["staff", 50, ""], ["users", 100, ""], ["nogroup", 65534, ""]];
  const names = new Set(fixed.map((f) => f[0]));
  return fixed.concat(us.filter((u) => !names.has(u[0]) && u[3] !== "65534").map((u) => [u[0], Number(u[3]), ""])).map(([n, g, m]) => `${n}:x:${g}:${m}\n`).join("");
};

// ---------------- network ----------------
export type Net = { ip: string; gw: string; mac: string; domain: string };
export function netOf(secret: string, host: string, prefix: string, domain: string, ip?: string): Net {
  const h = createHash("sha256").update(`${secret}\x1fnet\x1f${host}`).digest(), p = ip && /^\d+\.\d+\.\d+\.\d+$/.test(ip) && ip !== "0.0.0.0" && !ip.startsWith("127.") ? ip : `${prefix}.${20 + (h[0] % 200)}`;
  return { ip: p, gw: p.replace(/\.\d+$/, p.endsWith(".1") ? ".254" : ".1"), mac: `52:54:00:${[h[1], h[2], h[3]].map((x) => x.toString(16).padStart(2, "0")).join(":")}`, domain };
}

// ---------------- files every machine has ----------------
export type Node = { type: "file" | "dir" | "link" | "char"; mode: number; user: string; group: string; text?: string; size?: number; link?: string; mtime?: number };
export type Base = { get(p: string): Node | undefined; kids(dir: string): string[]; installed: number };
// Commands present on the host. Every one of them answers something (hostcmds.ts); a name missing here is "not found".
const BIN = "apt apt-cache apt-get arch awk base32 base64 basename bash bunzip2 bzip2 cat chgrp chmod chown clear cmp column comm cp crontab curl cut dash date dd df diff dig dirname dmesg dpkg dpkg-query du echo egrep env expand expr false fgrep file find fold free getent git grep groups gunzip gzip head hexdump hostname hostnamectl id install ip journalctl kill killall last ldd less ln locale logger login loginctl ls lsb_release lsblk lscpu lsof man md5sum mkdir mktemp more mount mv nano nc netstat nice nl nohup nproc nslookup od openssl passwd paste perl pgrep ping pkill printenv printf ps pwd python3 readlink realpath rev rm rmdir rsync run-parts scp screen sed seq sftp sh sha1sum sha256sum sha512sum shuf sleep sort split ss ssh ssh-keygen stat strace strings stty su sudo sync systemctl systemd-analyze tac tail tar tee telnet test time timedatectl timeout tmux top touch tr true truncate tty umount uname uniq unzip uptime vi vim vmstat w watch wc wget whereis which who whoami xargs xxd xz yes zcat zip".split(" ");
const SBIN = "agetty arp blkid cron fdisk fsck groupadd ifconfig init iptables ldconfig lsmod modprobe nologin reboot route rsyslogd runuser service shutdown sshd sysctl ufw useradd userdel usermod visudo".split(" ");
// Installed everywhere, seldom asked for.
const MORE = "addpart apropos apt-config apt-key apt-mark b2sum base32 bashbug bootctl bsd-write busctl busybox bzcat bzdiff bzgrep bzmore c_rehash cal captoinfo catman chage chattr chcon chfn choom chrt chsh cksum col colcrt colrm corelist cpan csplit cvtsudoers dbus-cleanup-sockets dbus-daemon dbus-monitor dbus-run-session dbus-send dbus-uuidgen deb-systemd-helper deb-systemd-invoke debconf debconf-communicate debconf-show dir dircolors dpkg-deb dpkg-divert dpkg-maintscript-helper dpkg-realpath dpkg-split dpkg-statoverride dpkg-trigger ed eject eqn expiry faillog fallocate fincore flock fmt fuser fusermount getconf getopt gettext gpasswd gpg gpg-agent gpgconf gpgv groff gzexe h2ph helpztags hostid iconv infocmp infotocap ionice ipcmk ipcrm ipcs ischroot join json_pp kbd_mode kernel-install keyring kmod landscape-sysinfo lesskey lessecho lessfile lesspipe link listxattr localectl locale-check localedef look lsattr lscpu lsinitramfs lsipc lslocks lslogins lsmem lsns lspgpot lspci lsusb lzcat lzma man-recode mandb manpath mapscrn mawk mcookie mesg mkfifo mknod mountpoint namei nawk networkctl newgrp nc.openbsd nroff nsenter numfmt openvt pager partx pathchk pdb3 perl5.34.0 pic pico pidof pinky pkaction pkcheck pkexec pkttyagent pldd pmap pr preconv prlimit prove psfaddtable ptar ptx pwdx py3clean py3compile py3versions python3.10 pygettext3 quirks-handler rbash rcp readelf-stub rename-stub renice reset resolvectl rgrep rlogin routef rview rvim savelog scriptreplay script sdiff sed-stub select-editor sensible-browser sensible-editor sensible-pager setarch setfont setleds setpriv setsid setterm sg skill slabtop snice sotruss splain ssh-add ssh-agent ssh-argv0 ssh-copy-id ssh-import-id ssh-keyscan stdbuf streamzip sudoedit sudoreplay sum systemd systemd-ask-password systemd-cat systemd-cgls systemd-cgtop systemd-cryptenroll systemd-delta systemd-detect-virt systemd-escape systemd-id128 systemd-inhibit systemd-machine-id-setup systemd-mount systemd-notify systemd-path systemd-resolve systemd-run systemd-socket-activate systemd-stdio-bridge systemd-sysusers systemd-tmpfiles systemd-tty-ask-password-agent systemd-umount tabs taskset tbl tcpdump tempfile tic timedatectl tload toe tput troff tset tsort tzselect ucf ul unexpand unlink unlzma unshare unxz update-alternatives utmpdump vdir view vimdiff vimtutor wall whatis whiptail write xauth xsubpp xzcat xzcmp xzdiff xzgrep xzless xzmore zcmp zdiff zdump zegrep zfgrep zforce zgrep zipinfo zless zmore znew".split(" ").filter((n) => !/-stub$|^(lspgpot|quirks-handler|keyring|listxattr|locale-check|routef)$/.test(n));
const SUID = new Set(["su", "sudo", "passwd", "mount", "umount", "chfn", "chsh", "gpasswd", "newgrp", "fusermount", "pkexec"]);
// Interpreters and tracers are kept for administrators: `ls -l` shows why an account cannot run them.
const ADMIN = new Set(["python3", "python3.10", "perl", "perl5.34.0", "strace", "tcpdump"]);
// What the installed versions print, by release.
export type Versions = { curl: string; git: string; python: string; perl: string; openssl: string; tmux: string; sudo: string; wget: string; ssh: string; gccName: string };
export const versionsOf = (os: Os): Versions => ({
  "20.04": { curl: "7.68.0", git: "2.25.1", python: "3.8.10", perl: "5, version 30, subversion 0 (v5.30.0)", openssl: "1.1.1f  31 Mar 2020", tmux: "3.0a", sudo: "1.8.31", wget: "1.20.3", ssh: "OpenSSH_8.2p1 Ubuntu-4ubuntu0.11, OpenSSL 1.1.1f  31 Mar 2020", gccName: "9.4.0" },
  "24.04": { curl: "8.5.0", git: "2.43.0", python: "3.12.3", perl: "5, version 38, subversion 2 (v5.38.2)", openssl: "3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)", tmux: "3.4", sudo: "1.9.15p5", wget: "1.21.4", ssh: "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024", gccName: "13.2.0" },
  "12": { curl: "7.88.1", git: "2.39.5", python: "3.11.2", perl: "5, version 36, subversion 0 (v5.36.0)", openssl: "3.0.14 4 Jun 2024 (Library: OpenSSL 3.0.14 4 Jun 2024)", tmux: "3.3a", sudo: "1.9.13p3", wget: "1.21.3", ssh: "OpenSSH_9.2p1 Debian-2+deb12u3, OpenSSL 3.0.14 4 Jun 2024", gccName: "12.2.0" },
  "7": { curl: "7.29.0", git: "1.8.3.1", python: "3.6.8", perl: "5, version 16, subversion 3 (v5.16.3)", openssl: "1.0.2k-fips  26 Jan 2017", tmux: "1.8", sudo: "1.8.23", wget: "1.14", ssh: "OpenSSH_7.4p1, OpenSSL 1.0.2k-fips  26 Jan 2017", gccName: "4.8.5" },
} as Record<string, Versions>)[os.version] ?? { curl: "7.81.0", git: "2.34.1", python: "3.10.12", perl: "5, version 34, subversion 0 (v5.34.0)", openssl: "3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)", tmux: "3.2a", sudo: "1.9.9", wget: "1.21.2", ssh: "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022", gccName: "11.4.0" };
const RPM = new Set(["apt", "apt-cache", "apt-get", "dpkg", "dpkg-query", "lsb_release", "ufw"]);
export const commandsOf = (os: Os): { bin: string[]; sbin: string[] } => (os.id === "centos" ? { bin: [...BIN.filter((b) => !RPM.has(b)), "rpm", "yum"].sort(), sbin: SBIN.filter((b) => !RPM.has(b)) } : { bin: [...new Set([...BIN, ...MORE])].map((b) => b.replace("python3.10", `python${versionsOf(os).python.split(".").slice(0, 2).join(".")}`).replace("perl5.34.0", `perl${/v([\d.]+)/.exec(versionsOf(os).perl)![1]}`)), sbin: SBIN });

const bases = new BoundedMap<string, Base>(200);
export function baseOf(secret: string, host: string, os: Os, net: Net, domain: string, runs: string[] = [], cpus = 4): Base {
  const key = [secret, host, os.kernel, os.version, net.ip, ...runs].join("|"), hit = bases.get(key);
  if (hit) return hit;
  const r = rngFor(secret, "files", host), installed = Date.UTC(2025, 1, 3, 9, 12) + r.int(0, 220) * DAY + r.int(0, 36_000) * 1_000;
  const m = new Map<string, Node>();
  const dir = (p: string, mode = 0o755, user = "root", group = user) => m.set(p, { type: "dir", mode, user, group });
  const f = (p: string, text: string, mode = 0o644, user = "root", group = user) => m.set(p, { type: "file", mode, user, group, text });
  const ln = (p: string, link: string) => m.set(p, { type: "link", mode: 0o777, user: "root", group: "root", link });
  for (const d of ["/boot", "/dev", "/etc", "/home", "/media", "/mnt", "/opt", "/run", "/srv", "/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/usr/share", "/usr/share/doc", "/usr/src", "/var", "/var/backups", "/var/cache", "/var/cache/apt", "/var/lib", "/var/lib/dpkg", "/var/lib/systemd", "/var/log", "/var/log/journal", "/var/spool", "/var/spool/cron", "/var/www", "/var/www/html", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/default", "/etc/init.d", "/etc/logrotate.d", "/etc/pam.d", "/etc/profile.d", "/etc/security", "/etc/ssh", "/etc/ssl", "/etc/ssl/certs", "/etc/systemd", "/etc/systemd/system", "/etc/netplan", "/run/sshd", "/run/systemd"]) dir(d);
  dir("/root"); dir("/sys", 0o555); dir("/proc", 0o555); dir("/lost+found", 0o700); dir("/tmp", 0o1777); dir("/var/tmp", 0o1777); for (const n of [".X11-unix", ".ICE-unix", ".XIM-unix", ".font-unix", ".Test-unix"]) dir(`/tmp/${n}`, 0o1777); for (const n of ["systemd-logind", "systemd-resolved", "systemd-timesyncd"]) dir(`/tmp/systemd-private-${createHash("sha256").update(`${secret}|${host}|private`).digest("hex").slice(0, 32)}-${n}.service-${createHash("sha256").update(secret + host + n).digest("base64").replace(/[^A-Za-z]/g, "").slice(0, 6)}`, 0o700); dir("/dev/shm", 0o1777); dir("/dev/pts"); dir("/srv/ftp", 0o775, "ftp"); dir("/var/mail", 0o2775, "root", "mail"); dir("/var/log", 0o775, "root", "syslog"); dir("/etc/sudoers.d", 0o750); dir("/etc/ssl/private", 0o710, "root", "ssl-cert"); dir("/var/spool/cron/crontabs", 0o1730, "root", "crontab");
  ln("/bin", "usr/bin"); ln("/sbin", "usr/sbin"); ln("/lib", "usr/lib"); ln("/lib64", "usr/lib64"); ln("/var/run", "/run"); ln("/var/lock", "/run/lock");
  for (const [n, mode] of [["null", 0o666], ["zero", 0o666], ["full", 0o666], ["random", 0o666], ["urandom", 0o666], ["tty", 0o666], ["console", 0o600], ["ptmx", 0o666]] as const) m.set(`/dev/${n}`, { type: "char", mode, user: "root", group: n === "tty" ? "tty" : "root" });
  for (const n of ["vda", "vda1", "vda14", "vda15"]) m.set(`/dev/${n}`, { type: "char", mode: 0o660, user: "root", group: "disk" });
  const { bin, sbin } = commandsOf(os);
  const elf = (p: string, n: string) => m.set(p, { type: "file", mode: SUID.has(n) ? 0o4755 : ADMIN.has(n) || /^(python|perl)\d/.test(n) ? 0o750 : 0o755, user: "root", group: "root", size: 14_000 + rngFor("elf", os.version, n).int(0, 40_000) * 8 });
  for (const n of bin) elf(`/usr/bin/${n}`, n);
  for (const n of sbin) elf(`/usr/sbin/${n}`, n);
  dir("/usr/lib/openssh"); dir("/usr/lib/dbus-1.0"); elf("/usr/lib/openssh/ssh-keysign", "sudo"); elf("/usr/lib/openssh/sftp-server", "sftp-server"); elf("/usr/lib/dbus-1.0/dbus-daemon-launch-helper", "sudo"); m.get("/usr/lib/dbus-1.0/dbus-daemon-launch-helper")!.mode = 0o4754; m.get("/usr/lib/dbus-1.0/dbus-daemon-launch-helper")!.group = "messagebus";
  elf("/usr/lib/systemd/systemd", "systemd"); ln("/usr/sbin/init", "/lib/systemd/systemd"); dir("/usr/lib/systemd");
  if (os.id !== "centos") ln("/usr/bin/sh", "dash");
  const short = host.split(".")[0], fqdn = host.includes(".") ? host : `${host}.${domain}`, hex = (n: number, k: string) => createHash("sha256").update(`${secret}|${host}|${k}`).digest("hex").slice(0, n);
  f("/etc/hostname", host + "\n");
  f("/etc/hosts", `127.0.0.1 localhost\n127.0.1.1 ${fqdn} ${short}\n${net.ip} ${fqdn} ${short}\n\n# The following lines are desirable for IPv6 capable hosts\n::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n`);
  f("/etc/os-release", os.id === "centos" ? `NAME="CentOS Linux"\nVERSION="7 (Core)"\nID="centos"\nID_LIKE="rhel fedora"\nVERSION_ID="7"\nPRETTY_NAME="CentOS Linux 7 (Core)"\nANSI_COLOR="0;31"\nCPE_NAME="cpe:/o:centos:centos:7"\nHOME_URL="https://www.centos.org/"\nBUG_REPORT_URL="https://bugs.centos.org/"\n`
    : os.id === "debian" ? `PRETTY_NAME="${os.pretty}"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION="12 (bookworm)"\nVERSION_CODENAME=bookworm\nID=debian\nHOME_URL="https://www.debian.org/"\nSUPPORT_URL="https://www.debian.org/support"\nBUG_REPORT_URL="https://bugs.debian.org/"\n`
    : `PRETTY_NAME="${os.pretty}"\nNAME="Ubuntu"\nVERSION_ID="${os.version}"\nVERSION="${os.pretty.slice(7)} (${({ focal: "Focal Fossa", jammy: "Jammy Jellyfish", noble: "Noble Numbat" } as Record<string, string>)[os.codename]})"\nVERSION_CODENAME=${os.codename}\nID=ubuntu\nID_LIKE=debian\nHOME_URL="https://www.ubuntu.com/"\nSUPPORT_URL="https://help.ubuntu.com/"\nBUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\nPRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"\nUBUNTU_CODENAME=${os.codename}\n`);
  if (os.id === "ubuntu") f("/etc/lsb-release", `DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=${os.version}\nDISTRIB_CODENAME=${os.codename}\nDISTRIB_DESCRIPTION="${os.pretty}"\n`);
  if (os.id === "centos") f("/etc/redhat-release", "CentOS Linux release 7.9.2009 (Core)\n"); else f("/etc/debian_version", os.id === "debian" ? "12.7\n" : ({ focal: "bullseye/sid\n", jammy: "bookworm/sid\n", noble: "trixie/sid\n" } as Record<string, string>)[os.codename]);
  f("/etc/issue", os.id === "centos" ? "\\S\nKernel \\r on an \\m\n\n" : `${os.pretty} \\n \\l\n\n`);
  f("/etc/issue.net", `${os.pretty}\n`);
  f("/etc/machine-id", hex(32, "machine") + "\n", 0o444);
  f("/etc/timezone", "Etc/UTC\n"); ln("/etc/localtime", "/usr/share/zoneinfo/Etc/UTC");
  f("/etc/resolv.conf", os.id === "ubuntu" ? `# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch ${domain}\n` : `search ${domain}\nnameserver ${net.gw}\n`);
  f("/etc/fstab", `# /etc/fstab: static file system information.\n#\n# <file system> <mount point>   <type>  <options>       <dump>  <pass>\nUUID=${hex(32, "root").replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, "$1-$2-$3-$4-$5")} /               ext4    errors=remount-ro 0       1\n/swapfile                                 none            swap    sw              0       0\n`);
  f("/etc/crontab", `# /etc/crontab: system-wide crontab\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n# m h dom mon dow user  command\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n25 6\t* * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )\n47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.weekly )\n`);
  f("/etc/cron.d/db-backup", `# nightly ledger export\n14 2 * * *\tsvc_backup\t/usr/local/bin/db-backup.sh >/dev/null 2>&1\n`);
  f("/usr/local/bin/db-backup.sh", `#!/bin/bash\nset -euo pipefail\n. /etc/default/db-backup\nday=$(date -d '2 days ago' +%F)\nmkdir -p "/var/backups/db/$day"\npg_dump "$DATABASE_URL" | gzip > "/var/backups/db/$day/db.sql.gz"\nsha256sum "/var/backups/db/$day/db.sql.gz" > "/var/backups/db/$day/MANIFEST"\n`, 0o755);
  f("/etc/default/db-backup", "# peer authentication, no password needed\nDATABASE_URL=postgresql:///ledger\n", 0o640, "root", "svc_backup");
  for (const n of ["logrotate", "man-db", "dpkg", "apt-compat"].filter((n) => os.id !== "centos" || n === "logrotate" || n === "man-db")) f(`/etc/cron.daily/${n}`, `#!/bin/sh\n\nset -e\n\n[ -x /usr/sbin/${n} ] || exit 0\n`, 0o755);
  for (const n of ["rsyslog", "nginx", "apt"].slice(0, 2)) f(`/etc/logrotate.d/${n}`, `/var/log/${n === "rsyslog" ? "syslog" : "nginx/*.log"}\n{\n\trotate 4\n\tweekly\n\tmissingok\n\tnotifempty\n\tcompress\n\tdelaycompress\n}\n`);
  f("/etc/shadow", "", 0o640, "root", "shadow"); f("/etc/gshadow", "", 0o640, "root", "shadow"); // written by world.ts from the accounts
  f("/etc/sudoers", `#\n# This file MUST be edited with the 'visudo' command as root.\n#\n# Please consider adding local content in /etc/sudoers.d/ instead of\n# directly modifying this file.\n#\nDefaults\tenv_reset\nDefaults\tmail_badpass\nDefaults\tsecure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\nDefaults\tuse_pty\n\n# User privilege specification\nroot\tALL=(ALL:ALL) ALL\n\n# Members of the admin group may gain root privileges\n%admin ALL=(ALL) ALL\n\n# Allow members of group sudo to execute any command\n%sudo\tALL=(ALL:ALL) ALL\n\n# See sudoers(5) for more information on "@include" directives:\n\n@includedir /etc/sudoers.d\n`, 0o440);
  f("/etc/sudoers.d/90-operations", "# read access for on-call accounts\nALL ALL=(root) NOPASSWD: " + SUDO_OK.join(", ") + "\n", 0o440); f("/etc/sudoers.d/README", "#\n# As of Debian version 1.7.2p1-1, the default /etc/sudoers file created on\n# installation of the package now includes the directive:\n#\n# \t@includedir /etc/sudoers.d\n#\n", 0o440);
  f("/etc/ssh/sshd_config", `Include /etc/ssh/sshd_config.d/*.conf\n\n#Port 22\n#AddressFamily any\n#ListenAddress 0.0.0.0\n\nSyslogFacility AUTH\nLogLevel INFO\n\nPermitRootLogin prohibit-password\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\n\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server\n`);
  f("/etc/ssh/ssh_config", "Host *\n    SendEnv LANG LC_*\n    HashKnownHosts yes\n    GSSAPIAuthentication yes\n");
  for (const [k, lines] of [["ecdsa", 7], ["ed25519", 5], ["rsa", 36]] as const) {
    const raw = Buffer.concat([Buffer.from("openssh-key-v1\0\0\0\0\x04none\0\0\0\x04none\0\0\0\0\0\0\0\x01", "latin1"), createHash("shake256", { outputLength: lines * 52 - 60 }).update(hex(32, k)).digest()]);
    f(`/etc/ssh/ssh_host_${k}_key`, `-----BEGIN OPENSSH PRIVATE KEY-----\n${raw.toString("base64").match(/.{1,70}/g)!.join("\n")}\n-----END OPENSSH PRIVATE KEY-----\n`, 0o600);
  }
  f("/etc/profile", `# /etc/profile: system-wide .profile file for the Bourne shell (sh(1))\n\nif [ -d /etc/profile.d ]; then\n  for i in /etc/profile.d/*.sh; do\n    if [ -r $i ]; then\n      . $i\n    fi\n  done\n  unset i\nfi\n`);
  f("/etc/environment", `PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"\n`);
  f("/etc/shells", "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/usr/bin/sh\n/bin/dash\n/usr/bin/dash\n/usr/bin/tmux\n/usr/bin/screen\n");
  f("/etc/nsswitch.conf", "passwd:         files systemd\ngroup:          files systemd\nshadow:         files\n\nhosts:          files dns\nnetworks:       files\n\nprotocols:      db files\nservices:       db files\n");
  f("/etc/bash.bashrc", "# System-wide .bashrc file for interactive bash(1) shells.\n\n[ -z \"$PS1\" ] && return\n\nshopt -s checkwinsize\n"); f("/etc/login.defs", "MAIL_DIR        /var/mail\nUMASK           022\nPASS_MAX_DAYS   99999\nPASS_MIN_DAYS   0\nPASS_WARN_AGE   7\nUID_MIN          1000\nUID_MAX         60000\nENCRYPT_METHOD SHA512\n");
  if (os.id === "ubuntu") f("/etc/netplan/50-cloud-init.yaml", `network:\n    ethernets:\n        eth0:\n            addresses:\n            - ${net.ip}/24\n            gateway4: ${net.gw}\n            nameservers:\n                addresses: [${net.gw}]\n                search: [${domain}]\n    version: 2\n`);
  f(`/boot/vmlinuz-${os.kernel}`, "", 0o600); m.get(`/boot/vmlinuz-${os.kernel}`)!.size = 11_614_344; f(`/boot/initrd.img-${os.kernel}`, "", 0o600); m.get(`/boot/initrd.img-${os.kernel}`)!.size = 72_513_906; dir("/boot/grub");
  f("/swapfile", "", 0o600); m.get("/swapfile")!.size = 2_147_483_648;
  for (const [n, size, mode] of [["wtmp", 48_384, 0o664], ["lastlog", 292_292, 0o664], ["btmp", 7_680, 0o660]] as const) m.set(`/var/log/${n}`, { type: "file", mode, user: "root", group: "utmp", size });
  f("/var/log/syslog", "", 0o640, "syslog", "adm"); // written by world.ts
  // The rest of /etc: a handful of entries where a real one has two hundred is noticed at the first `ls`.
  for (const d of (os.id === "centos" ? "NetworkManager X11 alternatives audisp audit bash_completion.d binfmt.d chkconfig.d dbus-1 dracut.conf.d gnupg grub.d iproute2 krb5.conf.d ld.so.conf.d modprobe.d modules-load.d openldap opt pki pm polkit-1 rc.d rpm rsyslog.d selinux skel sysconfig sysctl.d tmpfiles.d tuned udev xdg yum yum.repos.d" : "ModemManager PackageKit X11 alternatives apparmor apparmor.d apport apt bash_completion.d binfmt.d byobu ca-certificates calendar cloud console-setup cron.monthly dbus-1 dconf depmod.d dhcp dpkg fonts fwupd gdb groff grub.d gss init initramfs-tools iproute2 iscsi kernel landscape ld.so.conf.d ldap libnl-3 lvm mdadm modprobe.d modules-load.d multipath needrestart network networkd-dispatcher newt opt perl pki pm polkit-1 pollinate ppp python3 rc0.d rc1.d rc2.d rc3.d rc4.d rc5.d rc6.d rcS.d rsyslog.d screenrc.d skel sos ssh/ssh_config.d ssh/sshd_config.d subversion sysctl.d terminfo tmpfiles.d ubuntu-advantage udev udisks2 ufw update-manager update-motd.d update-notifier vim vmware-tools xdg").split(" ")) if (!m.has(`/etc/${d}`)) dir(`/etc/${d}`);
  for (const [n, t] of [["adduser.conf", "# /etc/adduser.conf: `adduser' configuration.\n\nDSHELL=/bin/bash\nDHOME=/home\nSKEL=/etc/skel\nFIRST_UID=1000\nLAST_UID=59999\n"], ["bindresvport.blacklist", "#\n# This file contains a list of port numbers between 600 and 1024,\n# which should not be used by bindresvport.\n631\t# cups\n636\t# ldaps\n655\t# tinc\n"], ["ca-certificates.conf", "# This file lists certificates that you wish to use or to ignore to be\n# installed in /etc/ssl/certs.\nmozilla/ACCVRAIZ1.crt\nmozilla/Actalis_Authentication_Root_CA.crt\n"], ["debconf.conf", "# This is the main config file for debconf.\n\nConfig: configdb\nTemplates: templatedb\n"], ["deluser.conf", "# /etc/deluser.conf: `deluser' configuration.\n\nREMOVE_HOME = 0\nREMOVE_ALL_FILES = 0\nBACKUP = 0\n"], ["e2scrub.conf", "# e2scrub configuration file\n"], ["ethertypes", "#\n# Ethernet frame types\n#\nIPv4\t\t0800  \tip ip4\nARP\t\t0806\tether-arp\n"], ["fuse.conf", "# mount_max = 1000\n#user_allow_other\n"], ["gai.conf", "# Configuration for getaddrinfo(3).\n"], ["hdparm.conf", "## This is the default configuration for hdparm.\n"], ["host.conf", "# The \"order\" line is only used by old versions of the C library.\norder hosts,bind\nmulti on\n"], ["hosts.allow", "# /etc/hosts.allow: list of hosts that are allowed to access the system.\n"], ["hosts.deny", "# /etc/hosts.deny: list of hosts that are _not_ allowed to access the system.\n"], ["inputrc", "# /etc/inputrc - global inputrc for libreadline\nset input-meta on\nset output-meta on\n"], ["kernel-img.conf", "# Kernel image management overrides\ndo_symlinks = no\ndo_bootloader = no\n"], ["ld.so.conf", "include /etc/ld.so.conf.d/*.conf\n\n"], ["legal", "\nThe programs included with the Ubuntu system are free software;\n"], ["libaudit.conf", "# This is the configuration file for libaudit tunables.\nfailure_action = IGNORE\n"], ["locale.alias", "# Locale name alias data base.\n"], ["locale.gen", "# This file lists locales that you wish to have built.\n# en_US.UTF-8 UTF-8\n"], ["logrotate.conf", "# see \"man logrotate\" for details\nweekly\nsu root adm\nrotate 4\ncreate\ninclude /etc/logrotate.d\n"], ["magic", "# Magic local data for file(1) command.\n"], ["manpath.config", "# manpath.config\nMANDATORY_MANPATH\t/usr/man\nMANDATORY_MANPATH\t/usr/share/man\n"], ["mime.types", "# MIME type(s)\napplication/json\t\tjson\ntext/html\t\thtml htm\n"], ["mke2fs.conf", "[defaults]\n\tbase_features = sparse_super,large_file,filetype,resize_inode,dir_index,ext_attr\n\tblocksize = 4096\n"], ["modules", "# /etc/modules: kernel modules to load at boot time.\n"], ["nanorc", "## Sample initialization file for GNU nano.\n"], ["networks", "# symbolic names for networks, see networks(5) for more information\nlink-local 169.254.0.0\n"], ["pam.conf", "# /etc/pam.conf\n"], ["protocols", "# Internet (IP) protocols\nip\t0\tIP\nicmp\t1\tICMP\ntcp\t6\tTCP\nudp\t17\tUDP\n"], ["rpc", "portmapper\t100000\tportmap sunrpc\n"], ["rsyslog.conf", "# /etc/rsyslog.conf configuration file for rsyslog\nmodule(load=\"imuxsock\")\nmodule(load=\"imklog\" permitnonkernelfacility=\"on\")\n$IncludeConfig /etc/rsyslog.d/*.conf\n"], ["services", "ftp\t\t21/tcp\nssh\t\t22/tcp\nsmtp\t\t25/tcp\t\tmail\ndomain\t\t53/tcp\nhttp\t\t80/tcp\t\twww\nhttps\t\t443/tcp\nmysql\t\t3306/tcp\npostgresql\t5432/tcp\tpostgres\n"], ["sysctl.conf", "# /etc/sysctl.conf - Configuration file for setting system variables\n#net.ipv4.ip_forward=1\n"], ["ucf.conf", "# ucf configuration\n"], ["wgetrc", "# Sample Wget initialization file .wgetrc\n"], ["xattr.conf", "# /etc/xattr.conf\nsystem.nfs4_acl\tpermissions\n"], ["zsh_command_not_found", "# (c) Zygmunt Krynicki 2007,\n"]] as const) f(`/etc/${n}`, t);
  if (os.id === "centos") for (const n of ["adduser.conf", "debconf.conf", "deluser.conf", "ucf.conf", "legal", "zsh_command_not_found", "kernel-img.conf"]) m.delete(`/etc/${n}`);
  f("/etc/ld.so.cache", ""); m.get("/etc/ld.so.cache")!.size = 27_430; f("/etc/.pwd.lock", "", 0o600);
  // What tells a virtual machine from a container, and where tools look for the network card.
  for (const d of ["block", "block/vda", "bus", "class", "class/block", "class/dmi", "class/dmi/id", "class/net", "class/net/eth0", "class/net/lo", "dev", "devices", "devices/system", "devices/system/cpu", "devices/virtual", "devices/virtual/dmi", "devices/virtual/dmi/id", "firmware", "fs", "fs/cgroup", "hypervisor", "kernel", "kernel/security", "module", "power"]) dir(`/sys/${d}`);
  for (const at of ["class/dmi/id", "devices/virtual/dmi/id"]) for (const [n, t, mode] of [["sys_vendor", "QEMU", 0o444], ["product_name", "Standard PC (i440FX + PIIX, 1996)", 0o444], ["product_version", "pc-i440fx-7.2", 0o444], ["bios_vendor", "SeaBIOS", 0o444], ["bios_version", "1.16.2-debian-1.16.2-1", 0o444], ["bios_date", "04/01/2014", 0o444], ["chassis_type", "1", 0o444], ["chassis_vendor", "QEMU", 0o444], ["product_uuid", hex(32, "uuid").replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, "$1-$2-$3-$4-$5"), 0o400]] as const) f(`/sys/${at}/${n}`, t + "\n", mode);
  for (const [i, mac, mtu] of [["eth0", net.mac, "1500"], ["lo", "00:00:00:00:00:00", "65536"]]) for (const [n, t] of [["address", mac], ["mtu", mtu], ["operstate", i === "lo" ? "unknown" : "up"], ["carrier", "1"], ["type", i === "lo" ? "772" : "1"]]) f(`/sys/class/net/${i}/${n}`, t + "\n", 0o444);
  for (const n of ["online", "possible", "present"]) f(`/sys/devices/system/cpu/${n}`, `0-${cpus - 1}\n`, 0o444);
  for (let i = 0; i < cpus; i++) dir(`/sys/devices/system/cpu/cpu${i}`);
  // State and logs of the packages that are installed, and of what this node runs.
  for (const d of os.id === "centos" ? ["alternatives", "dbus", "logrotate", "misc", "NetworkManager", "polkit-1", "rpm", "rsyslog", "yum"] : ["AccountsService", "PackageKit", "apport", "apt", "boltd", "cloud", "command-not-found", "dbus", "dhcp", "fwupd", "git", "grub", "initramfs-tools", "landscape", "logrotate", "man-db", "misc", "os-prober", "pam", "plymouth", "polkit-1", "private", "python", "snapd", "sudo", "tpm", "ubuntu-advantage", "ucf", "udisks2", "update-manager", "update-notifier", "urandom", "usb_modeswitch", "usbutils", "vim"]) dir(`/var/lib/${d}`, /^(private|sudo|snapd|udisks2)$/.test(d) ? 0o700 : 0o755);
  for (const [d, mode, u, g] of [["apt", 0o755, "root", "root"], ["dist-upgrade", 0o755, "root", "root"], ["landscape", 0o755, "root", "root"], ["private", 0o700, "root", "root"], ["unattended-upgrades", 0o750, "root", "adm"]] as const) if (os.id !== "centos") dir(`/var/log/${d}`, mode, u, g);
  const sized = (p: string, size: number, mode: number, user: string, group: string) => m.set(p, { type: "file", mode, user, group, size });
  for (const [n, size, mode, u, g] of [["alternatives.log", 31_873, 0o644, "root", "root"], ["bootstrap.log", 64_549, 0o644, "root", "root"], ["cloud-init-output.log", 8_310, 0o640, "root", "adm"], ["cloud-init.log", 212_904, 0o640, "syslog", "adm"], ["dmesg", 54_120, 0o640, "root", "adm"], ["dpkg.log", 388_127, 0o644, "root", "root"], ["faillog", 32_032, 0o644, "root", "root"], ["kern.log", 131_466, 0o640, "syslog", "adm"], ["ubuntu-advantage.log", 0, 0o644, "root", "root"]] as const) if (os.id !== "centos" || n === "dmesg") sized(`/var/log/${n}`, size, mode, u, g);
  const SVC_DIR: Record<string, [string, number, string][]> = { redis: [["/var/lib/redis", 0o750, "redis"], ["/var/log/redis", 0o2750, "redis"], ["/etc/redis", 0o2770, "redis"]], postgres: [["/var/lib/postgresql", 0o755, "postgres"], ["/var/lib/postgresql/16", 0o755, "postgres"], ["/var/lib/postgresql/16/main", 0o700, "postgres"], ["/var/log/postgresql", 0o1775, "postgres"], ["/etc/postgresql", 0o755, "postgres"]], mysql: [["/var/lib/mysql", 0o700, "mysql"], ["/var/log/mysql", 0o2750, "mysql"], ["/etc/mysql", 0o755, "root"]], elasticsearch: [["/var/lib/elasticsearch", 0o2750, "elasticsearch"], ["/etc/elasticsearch", 0o2750, "elasticsearch"], ["/usr/share/elasticsearch", 0o755, "root"]], jenkins: [["/var/lib/jenkins", 0o755, "jenkins"]], docker: [["/var/lib/docker", 0o710, "root"], ["/etc/docker", 0o755, "root"]], s3: [["/data", 0o750, "minio-user"]], tomcat: [["/opt/tomcat", 0o750, "tomcat"]], langflow: [["/opt/langflow", 0o755, "langflow"]], mssql: [["/opt/mssql", 0o755, "root"], ["/var/opt/mssql", 0o770, "mssql"], ["/var/opt", 0o755, "root"]], smb: [["/etc/samba", 0o755, "root"], ["/var/lib/samba", 0o755, "root"]], apache2: [["/etc/apache2", 0o755, "root"], ["/var/log/apache2", 0o750, "root"]], nginx: [["/etc/nginx", 0o755, "root"], ["/var/log/nginx", 0o755, "www-data"]] };
  for (const k of runs) for (const [d, mode, u] of SVC_DIR[k] ?? []) dir(d, mode, u);
  const index = new Map<string, string[]>();
  for (const p of m.keys()) { const i = p.lastIndexOf("/"), d = i ? p.slice(0, i) : "/"; if (p !== "/") index.set(d, [...(index.get(d) ?? []), p.slice(i + 1)]); }
  const b: Base = { get: (p) => (p === "/" ? { type: "dir", mode: 0o755, user: "root", group: "root" } : m.get(p)), kids: (d) => index.get(d) ?? [], installed };
  bases.set(key, b);
  return b;
}

// What every account may run as root here: reading, so the lures under /root can be found.
export const SUDO_OK = ["/usr/bin/cat", "/usr/bin/grep", "/usr/bin/head", "/usr/bin/journalctl", "/usr/bin/less", "/usr/bin/ls", "/usr/bin/systemctl", "/usr/bin/tail", "/usr/bin/wc"];
// Files a new account gets from /etc/skel.
export const SKEL: Record<string, string> = {
  ".bash_logout": "# ~/.bash_logout: executed by bash(1) when login shell exits.\n\n# when leaving the console clear the screen to increase privacy\n\nif [ \"$SHLVL\" = 1 ]; then\n    [ -x /usr/bin/clear_console ] && /usr/bin/clear_console -q\nfi\n",
  ".bashrc": "# ~/.bashrc: executed by bash(1) for non-login shells.\n\n# If not running interactively, don't do anything\ncase $- in\n    *i*) ;;\n      *) return;;\nesac\n\nHISTCONTROL=ignoreboth\nshopt -s histappend\nHISTSIZE=1000\nHISTFILESIZE=2000\nshopt -s checkwinsize\n\nalias ll='ls -alF'\nalias la='ls -A'\nalias l='ls -CF'\n",
  ".profile": "# ~/.profile: executed by the command interpreter for login shells.\n\nif [ -n \"$BASH_VERSION\" ]; then\n    if [ -f \"$HOME/.bashrc\" ]; then\n        . \"$HOME/.bashrc\"\n    fi\nfi\n\nif [ -d \"$HOME/bin\" ] ; then\n    PATH=\"$HOME/bin:$PATH\"\nfi\n",
};

// A program file: the ELF header and then noise, the same bytes on every look (so checksums agree).
export function elfBytes(path: string, size: number): Buffer {
  const b = Buffer.alloc(size);
  let a = (createHash("sha256").update("elf" + path).digest().readUInt32LE(0) | 1) >>> 0;
  for (let i = 0; i + 4 <= size; i += 4) { a ^= a << 13; a ^= a >>> 17; a ^= a << 5; b.writeUInt32LE((a & (i % 64 < 24 ? 0xffffffff : 0x0f0f00ff)) >>> 0, i); }
  Buffer.from("7f454c4602010100000000000000000003003e0001000000", "hex").copy(b);
  if (size > 1_000) b.write("/lib64/ld-linux-x86-64.so.2\0", 792, "latin1");
  return b;
}
