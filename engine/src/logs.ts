// Text of the logs and configuration files an installed server has. Logs follow the host's own dates: packages were
// last upgraded just before the last boot, the kernel wrote its lines at that boot.
import { createHash } from "node:crypto";
import { rngFor } from "./rng.ts";

const pad = (n: number, w = 2) => String(n).padStart(w, "0");
const iso = (t: number) => new Date(t).toISOString().slice(0, 19).replace("T", " ");
const stamp = (t: number) => { const d = new Date(t); return `${d.toUTCString().slice(8, 11)} ${String(d.getUTCDate()).padStart(2)} ${d.toISOString().slice(11, 19)}`; };
export type LogHost = { secret: string; host: string; kernel: string; build: string; cmdline: string; cpus: number; memKb: number; mac: string; ip: string; boot: number; installed: number; packages: [string, string][]; codename: string; pretty: string };

export function kernelLines(h: LogHost): [number, string][] {
  const r = rngFor(h.secret, "kernel", h.host), out: [number, string][] = [];
  let at = 0;
  const add = (s: string, step = 0) => { at += step ? step * (0.6 + r.int(0, 80) / 100) : 0; out.push([at, s]); };
  add(`Linux version ${h.kernel} ${h.build}`); add(`Command line: ${h.cmdline.trim()}`); add("KERNEL supported cpus:"); add("  Intel GenuineIntel"); add("  AMD AuthenticAMD");
  add("BIOS-provided physical RAM map:"); add("BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff] usable"); add("BIOS-e820: [mem 0x00000000000f0000-0x00000000000fffff] reserved"); add(`BIOS-e820: [mem 0x0000000000100000-0x${(0x100000 + h.memKb * 1_024 - 1).toString(16).padStart(16, "0")}] usable`);
  add("NX (Execute Disable) protection: active"); add("SMBIOS 2.8 present."); add("DMI: QEMU Standard PC (i440FX + PIIX, 1996), BIOS 1.15.0-1 04/01/2014"); add("Hypervisor detected: KVM"); add("kvm-clock: Using msrs 4b564d01 and 4b564d00"); add("tsc: Detected 2593.906 MHz processor", 0.00001);
  add(`smpboot: Allowing ${h.cpus} CPUs, 0 hotplug CPUs`, 0.008); add("Booting paravirtualized kernel on KVM", 0.01); add(`Memory: ${h.memKb - 61_204}K/${h.memKb}K available (16393K kernel code, 4378K rwdata, 10844K rodata, 3264K init, 18748K bss, 61204K reserved, 0K cma-reserved)`, 0.04);
  add(`SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=${h.cpus}, Nodes=1`, 0.002); add("Calibrating delay loop (skipped) preset value.. 5187.81 BogoMIPS (lpj=10375624)", 0.03); add("LSM: Security Framework initializing", 0.001); add("AppArmor: AppArmor initialized", 0.0002); add(`smp: Brought up 1 node, ${h.cpus} CPUs`, 0.09);
  add("NET: Registered PF_NETLINK/PF_ROUTE protocol family", 0.01); add("ACPI: bus type PCI registered", 0.02); add("PCI: Using configuration type 1 for base access", 0.01); add("SCSI subsystem initialized", 0.2); add("clocksource: Switched to clocksource kvm-clock", 0.1); add("NET: Registered PF_INET protocol family", 0.05); add("TCP: Hash tables configured (established 32768 bind 32768)", 0.01);
  add("Trying to unpack rootfs image as initramfs...", 0.02); add("Freeing initrd memory: 55316K", 0.7); add("Serial: 8250/16550 driver, 32 ports, IRQ sharing enabled", 0.1); add("virtio_blk virtio1: [vda] 83886080 512-byte logical blocks (42.9 GB/40.0 GiB)", 0.2); add(" vda: vda1 vda14 vda15", 0.01); add(`virtio_net virtio0 ens3: renamed from eth0`, 0.3);
  add("Run /init as init process", 0.4); add("EXT4-fs (vda1): mounted filesystem with ordered data mode. Opts: (null). Quota mode: none.", 1.1); add("systemd[1]: Inserted module 'autofs4'", 0.6); add("systemd[1]: Detected virtualization kvm.", 0.05); add("systemd[1]: Detected architecture x86-64.", 0.0001); add(`systemd[1]: Hostname set to <${h.host.split(".")[0]}>.`, 0.01); add("systemd[1]: Mounted Huge Pages File System.", 0.6);
  add("EXT4-fs (vda1): re-mounted. Opts: discard,errors=remount-ro. Quota mode: none.", 0.1); add("cryptd: max_cpu_qlen set to 1000", 0.9); add("AVX2 version of gcm_enc/dec engaged.", 0.02); add('audit: type=1400 audit: apparmor="STATUS" operation="profile_load" profile="unconfined" name="lsb_release" comm="apparmor_parser"', 1.2); add("IPv6: ADDRCONF(NETDEV_CHANGE): eth0: link becomes ready", 0.9); add("loop0: detected capacity change from 0 to 129976", 2.1);
  return out;
}
export const dmesg = (h: LogHost) => kernelLines(h).map(([t, s]) => `[${t.toFixed(6).padStart(12)}] ${s}\n`).join("");

const STEPS = ["status half-configured", "status unpacked", "status half-installed", "status unpacked"];
function upgrades(h: LogHost): { at: number; list: [string, string, string][] }[] {
  const r = rngFor(h.secret, "upgrades", h.host), out: { at: number; list: [string, string, string][] }[] = [], older = (v: string) => v.replace(/(\d+)(?!.*\d)/, (x) => String(Math.max(0, Number(x) - 1)));
  const last = h.boot - 540_000;
  for (let t = last - 9 * 27 * 86_400_000; t <= last; t += 27 * 86_400_000) if (t > h.installed) out.push({ at: t, list: h.packages.filter(() => t === last || r.chance(0.3)).slice(0, t === last ? 6 : 4).map(([n, v]) => [n, older(v), v]) });
  return out.filter((u) => u.list.length);
}
export function dpkgLog(h: LogHost): string {
  return upgrades(h).map((u) => { let t = u.at; const l = [`${iso(t)} startup archives unpack`]; for (const [n0, a, b] of u.list) { const n = n0.includes(":") ? n0 : `${n0}:amd64`; t += 1_000; l.push(`${iso(t)} upgrade ${n} ${a} ${b}`, ...STEPS.map((s, i) => `${iso(t)} ${s} ${n} ${i < 3 ? a : b}`)); } l.push(`${iso(t += 1_000)} startup packages configure`); for (const [n0, , b] of u.list) { const n = n0.includes(":") ? n0 : `${n0}:amd64`; t += 1_000; l.push(`${iso(t)} configure ${n} ${b} <none>`, `${iso(t)} status half-configured ${n} ${b}`, `${iso(t)} status installed ${n} ${b}`); } return l.join("\n") + "\n"; }).join("");
}
export const aptHistory = (h: LogHost) => upgrades(h).map((u) => `\nStart-Date: ${iso(u.at - 2_000).replace(" ", "  ")}\nCommandline: /usr/bin/unattended-upgrade\nUpgrade: ${u.list.map(([n, a, b]) => `${n.includes(":") ? n : n + ":amd64"} (${a}, ${b})`).join(", ")}\nEnd-Date: ${iso(u.at + (u.list.length * 2 + 2) * 1_000).replace(" ", "  ")}\n`).join("");

// path -> text and when it was last written; null for a file this does not cover.
export function logFile(p: string, h: LogHost): { text: string; at: number } | null {
  const short = h.host.split(".")[0], last = upgrades(h).at(-1)?.at ?? h.installed, mid = createHash("md5").update(h.secret + h.host).digest("hex");
  switch (p) {
    case "/var/log/dmesg": return { text: dmesg(h), at: h.boot + 11_000 };
    case "/var/log/kern.log": return { text: kernelLines(h).map(([t, s]) => `${stamp(h.boot + 4_000 + t * 1_000)} ${short} kernel: [${t.toFixed(6).padStart(12)}] ${s}\n`).join(""), at: h.boot + 16_000 };
    case "/var/log/dpkg.log": return { text: dpkgLog(h), at: last + 14_000 };
    case "/var/log/apt/history.log": return { text: aptHistory(h), at: last + 14_000 };
    case "/var/log/alternatives.log": return { text: ["awk /usr/bin/mawk /usr/share/man/man1/mawk.1.gz 5", "pager /usr/bin/less /usr/share/man/man1/less.1.gz 77", "editor /bin/nano /usr/share/man/man1/nano.1.gz 40", "vi /usr/bin/vim.basic /usr/share/man/man1/vim.1.gz 30"].map((l) => { const [n, b] = l.split(" "); return `update-alternatives ${iso(h.installed)}: run with --quiet --install /usr/bin/${n} ${l.replace(/^(\S+) /, "$1 ")}\nupdate-alternatives ${iso(h.installed)}: link group ${n} updated to point to ${b}\n`; }).join(""), at: h.installed };
    case "/var/log/bootstrap.log": return { text: h.packages.map(([n, v]) => `Selecting previously unselected package ${n}.\nUnpacking ${n} (${v}) ...\nSetting up ${n} (${v}) ...\n`).join(""), at: h.installed - 86_400_000 };
    case "/var/log/cloud-init-output.log": return { text: `Cloud-init v. 24.1.3 running 'init-local' at ${new Date(h.boot + 6_000).toUTCString().replace("GMT", "+0000")}. Up 6.11 seconds.\nCloud-init v. 24.1.3 running 'init' at ${new Date(h.boot + 9_000).toUTCString().replace("GMT", "+0000")}. Up 9.02 seconds.\nci-info: ++++++++++++++++++++++++++Net device info+++++++++++++++++++++++++++\nci-info: |  eth0  | True | ${h.ip} | 255.255.255.0 | global | ${h.mac} |\nci-info: |   lo   | True |  127.0.0.1  |   255.0.0.0   |  host  |         .         |\nCloud-init v. 24.1.3 finished at ${new Date(h.boot + 15_000).toUTCString().replace("GMT", "+0000")}. Datasource DataSourceNoCloud [seed=/dev/vdb][dsmode=net].  Up 15.38 seconds\n`, at: h.boot + 15_000 };
    case "/var/log/cloud-init.log": return { text: ["util.py[DEBUG]: Cloud-init v. 24.1.3 running 'init-local'", "handlers.py[DEBUG]: start: init-local/check-cache: attempting to read from cache [check]", `stages.py[DEBUG]: cache invalid in datasource: DataSourceNoCloud`, "util.py[DEBUG]: Reading from /proc/uptime (quiet=False)", `__init__.py[DEBUG]: Using instance id ${mid.slice(0, 8)}-${mid.slice(8, 12)}`, "cc_ssh.py[DEBUG]: Skipping module named ssh, no applicable config", "util.py[DEBUG]: cloud-init mode 'modules' took 0.412 seconds"].map((l, i) => `${iso(h.boot + 6_000 + i * 1_300)},${pad((i * 137) % 1_000, 3)} - ${l}\n`).join(""), at: h.boot + 15_000 };
  }
  return null;
}

// wtmp and btmp as login(1) writes them: 384 bytes a record.
export function utmp(rows: { type: number; pid: number; line: string; user: string; host: string; at: number }[]): Buffer {
  return Buffer.concat(rows.slice(-400).map((r) => { const b = Buffer.alloc(384); b.writeInt32LE(r.type, 0); b.writeInt32LE(r.pid, 4); b.write(r.line.slice(0, 31), 8, "latin1"); b.write(r.line.replace(/^(pts|tty)/, "ts").slice(-4), 40, "latin1"); b.write(r.user.slice(0, 31), 44, "latin1"); b.write(r.host.slice(0, 255), 76, "latin1"); b.writeInt32LE(Math.floor(r.at / 1_000), 340); const ip = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(r.host); if (ip) for (let i = 0; i < 4; i++) b[348 + i] = Number(ip[i + 1]); return b; }));
}

// Configuration of the services this node runs: path -> [text, mode, owner, group].
export function serviceFiles(kind: string, host: string): Record<string, [string, number, string, string]> {
  const short = host.split(".")[0];
  switch (kind) {
    case "redis": return { "/etc/redis/redis.conf": ["# Redis configuration file\nbind 0.0.0.0\nprotected-mode no\nport 6379\ntcp-backlog 511\nunixsocket /run/redis/redis-server.sock\ntimeout 0\ntcp-keepalive 300\ndaemonize no\nsupervised systemd\npidfile /run/redis/redis-server.pid\nloglevel notice\nlogfile /var/log/redis/redis-server.log\ndatabases 16\nstop-writes-on-bgsave-error yes\nrdbcompression yes\nrdbchecksum yes\ndbfilename dump.rdb\ndir /var/lib/redis\nreplica-read-only yes\nappendonly no\nappendfilename \"appendonly.aof\"\nappendfsync everysec\n", 0o640, "redis", "redis"] };
    case "postgres": return { "/etc/postgresql/16/main/postgresql.conf": [`data_directory = '/var/lib/postgresql/16/main'\nhba_file = '/etc/postgresql/16/main/pg_hba.conf'\nident_file = '/etc/postgresql/16/main/pg_ident.conf'\nexternal_pid_file = '/var/run/postgresql/16-main.pid'\nlisten_addresses = '*'\nport = 5432\nmax_connections = 100\nunix_socket_directories = '/var/run/postgresql'\nssl = on\nshared_buffers = 128MB\nlog_line_prefix = '%m [%p] %q%u@%d '\nlog_timezone = 'Etc/UTC'\ncluster_name = '16/main'\ndatestyle = 'iso, mdy'\ntimezone = 'Etc/UTC'\n`, 0o644, "postgres", "postgres"], "/etc/postgresql/16/main/pg_hba.conf": ["local   all             postgres                                peer\nlocal   all             all                                     peer\nhost    all             all             127.0.0.1/32            scram-sha-256\nhost    all             all             0.0.0.0/0               scram-sha-256\nhost    all             all             ::1/128                 scram-sha-256\n", 0o640, "postgres", "postgres"], "/var/lib/postgresql/16/main/PG_VERSION": ["16\n", 0o600, "postgres", "postgres"] };
    case "mysql": return { "/etc/mysql/my.cnf": ["!includedir /etc/mysql/conf.d/\n!includedir /etc/mysql/mysql.conf.d/\n", 0o644, "root", "root"], "/etc/mysql/mysql.conf.d/mysqld.cnf": ["[mysqld]\nuser            = mysql\nbind-address            = 0.0.0.0\nmysqlx-bind-address     = 127.0.0.1\nkey_buffer_size         = 16M\nsuper_read_only         = ON\nsecure_file_priv        = /var/lib/mysql-files/\nlog_error = /var/log/mysql/error.log\nmax_binlog_size   = 100M\n", 0o644, "root", "root"] };
    case "elasticsearch": return { "/etc/elasticsearch/elasticsearch.yml": [`cluster.name: ledger-prod\nnode.name: ${short}\npath.data: /var/lib/elasticsearch\npath.logs: /var/log/elasticsearch\npath.repo: ["/srv/es-snapshots"]\nnetwork.host: 0.0.0.0\ndiscovery.type: single-node\n`, 0o660, "root", "elasticsearch"] };
    case "docker": return { "/etc/docker/daemon.json": ['{\n  "log-driver": "json-file",\n  "log-opts": { "max-size": "50m", "max-file": "3" }\n}\n', 0o644, "root", "root"] };
    case "smb": return { "/etc/samba/smb.conf": [`[global]\n   workgroup = ${(host.split(".")[1] ?? "WORKGROUP").toUpperCase().slice(0, 15)}\n   server string = ${short}\n   log file = /var/log/samba/log.%m\n   max log size = 1000\n   server role = standalone server\n   map to guest = bad user\n`, 0o644, "root", "root"] };
    case "ftp": return { "/etc/vsftpd.conf": ["listen=YES\nanonymous_enable=YES\nlocal_enable=YES\nwrite_enable=YES\nanon_root=/srv/ftp\nlocal_root=/srv/ftp\ndirmessage_enable=YES\nuse_localtime=YES\nxferlog_enable=YES\nconnect_from_port_20=YES\nsecure_chroot_dir=/var/run/vsftpd/empty\npam_service_name=vsftpd\n", 0o644, "root", "root"] };
    case "apache2": return { "/etc/apache2/apache2.conf": ["DefaultRuntimeDir ${APACHE_RUN_DIR}\nPidFile ${APACHE_PID_FILE}\nTimeout 300\nKeepAlive On\nMaxKeepAliveRequests 100\nKeepAliveTimeout 5\nUser ${APACHE_RUN_USER}\nGroup ${APACHE_RUN_GROUP}\nHostnameLookups Off\nErrorLog ${APACHE_LOG_DIR}/error.log\nLogLevel warn\nIncludeOptional mods-enabled/*.load\nIncludeOptional mods-enabled/*.conf\nInclude ports.conf\nIncludeOptional conf-enabled/*.conf\nIncludeOptional sites-enabled/*.conf\n", 0o644, "root", "root"], "/etc/apache2/ports.conf": ["Listen 80\n\n<IfModule ssl_module>\n\tListen 443\n</IfModule>\n", 0o644, "root", "root"], "/etc/apache2/sites-enabled/000-default.conf": ["<VirtualHost *:80>\n\tServerAdmin webmaster@localhost\n\tDocumentRoot /var/www/html\n\tErrorLog ${APACHE_LOG_DIR}/error.log\n\tCustomLog ${APACHE_LOG_DIR}/access.log combined\n</VirtualHost>\n", 0o644, "root", "root"] };
    case "nginx": return { "/etc/nginx/nginx.conf": ["user www-data;\nworker_processes auto;\npid /run/nginx.pid;\ninclude /etc/nginx/modules-enabled/*.conf;\n\nevents {\n\tworker_connections 768;\n}\n\nhttp {\n\tsendfile on;\n\ttcp_nopush on;\n\tinclude /etc/nginx/mime.types;\n\tdefault_type application/octet-stream;\n\taccess_log /var/log/nginx/access.log;\n\terror_log /var/log/nginx/error.log;\n\tgzip on;\n\tinclude /etc/nginx/conf.d/*.conf;\n\tinclude /etc/nginx/sites-enabled/*;\n}\n", 0o644, "root", "root"], "/etc/nginx/sites-enabled/default": ["server {\n\tlisten 80 default_server;\n\tlisten [::]:80 default_server;\n\troot /var/www/html;\n\tindex index.html index.htm;\n\tserver_name _;\n\tlocation / {\n\t\ttry_files $uri $uri/ =404;\n\t}\n}\n", 0o644, "root", "root"] };
  }
  return {};
}
