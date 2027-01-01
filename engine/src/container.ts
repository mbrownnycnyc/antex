// What a process inside a container sees: the files of its image, its bind mounts (which are the host's files) and a
// writable layer. The layer lives below /var/lib/docker/overlay2 on the host, as on a real one.
import { createHash } from "node:crypto";
import type { Meta, World } from "./world.ts";

export type Box = { image: string; mounts: { src: string; dst: string }[]; host_pid?: boolean; cmd?: string; started?: number };
export function boxOf(v: unknown): Box | undefined {
  const b = v as { image?: unknown; mounts?: unknown; host_pid?: unknown; cmd?: unknown; started?: unknown } | null, path = (x: unknown): x is string => typeof x === "string" && /^\/[^\0\n]{0,300}$/.test(x);
  if (!b || typeof b !== "object" || typeof b.image !== "string") return undefined;
  const clean = (x: string) => x.replace(/\/+$/, "");
  const mounts = (Array.isArray(b.mounts) ? b.mounts : []).slice(0, 20).filter((m: { src?: unknown; dst?: unknown }) => path(m?.src) && path(m?.dst)).map((m: { src: string; dst: string }) => ({ src: clean(m.src), dst: clean(m.dst) }));
  return { image: b.image.slice(0, 200), mounts, host_pid: b.host_pid === true, cmd: typeof b.cmd === "string" && b.cmd ? b.cmd.slice(0, 300) : undefined, started: Number(b.started) || undefined };
}
const USERS = ["root:x:0:0:root:/root:/bin/sh", "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin", "bin:x:2:2:bin:/bin:/usr/sbin/nologin", "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin", "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin", "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin"];
function imageFiles(image: string, name: string, gw: string): Record<string, string> {
  const f: Record<string, string> = {
    "/.dockerenv": "", "/etc/hostname": name + "\n", "/etc/resolv.conf": `nameserver ${gw}\n`,
    "/etc/hosts": `127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\nfe00::0\tip6-localnet\nff00::0\tip6-mcastprefix\nff02::1\tip6-allnodes\nff02::2\tip6-allrouters\n172.17.0.3\t${name}\n`,
    "/etc/passwd": USERS.join("\n") + "\n", "/etc/group": USERS.map((l) => l.split(":")).map((u) => `${u[0]}:x:${u[3]}:`).join("\n") + "\n", "/etc/shadow": USERS.map((l) => `${l.split(":")[0]}:*::0:::::`).join("\n") + "\n", "/etc/shells": "/bin/sh\n",
  };
  const ver = image.split(":")[1] ?? "latest";
  if (/^busybox/.test(image)) return f;
  if (/^alpine/.test(image)) { const v = ver === "3.19" ? "3.19.1" : "3.20.3"; f["/etc/alpine-release"] = v + "\n"; f["/etc/os-release"] = `NAME="Alpine Linux"\nID=alpine\nVERSION_ID=${v}\nPRETTY_NAME="Alpine Linux v${v.slice(0, 4)}"\nHOME_URL="https://alpinelinux.org/"\nBUG_REPORT_URL="https://gitlab.alpinelinux.org/alpine/aports/-/issues"\n`; f["/etc/issue"] = `Welcome to Alpine Linux ${v.slice(0, 4)}\nKernel \\r on an \\m (\\l)\n\n`; }
  else if (/^ubuntu/.test(image)) { const [v, c, n] = ver === "22.04" ? ["22.04", "jammy", "Jammy Jellyfish"] : ["24.04", "noble", "Noble Numbat"]; f["/etc/os-release"] = `PRETTY_NAME="Ubuntu ${v} LTS"\nNAME="Ubuntu"\nVERSION_ID="${v}"\nVERSION="${v} LTS (${n})"\nVERSION_CODENAME=${c}\nID=ubuntu\nID_LIKE=debian\nHOME_URL="https://www.ubuntu.com/"\nUBUNTU_CODENAME=${c}\n`; f["/etc/debian_version"] = (c === "noble" ? "trixie" : "bookworm") + "/sid\n"; }
  else { f["/etc/os-release"] = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION="12 (bookworm)"\nVERSION_CODENAME=bookworm\nID=debian\nHOME_URL="https://www.debian.org/"\n'; f["/etc/debian_version"] = "12.6\n"; }
  return f;
}
const DIRS = ["/bin", "/dev", "/etc", "/home", "/lib", "/media", "/mnt", "/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var", "/var/cache", "/var/lib", "/var/log", "/var/run", "/var/tmp"];
const SYSTEM = /^\/(bin|dev|lib|lib64|proc|sbin|sys|usr)(\/|$)/; // served by the machine's own tree

// host: the machine without the container. con: the same with the container's name, processes and network.
export function containerWorld(host: World, con: World, box: Box): World {
  const root = host.as("root"), name = con.who.host, files = imageFiles(box.image, name, host.net.gw), layer = `/var/lib/docker/overlay2/${createHash("sha256").update(name).digest("hex")}/merged`;
  const mounts = [...box.mounts].sort((a, b) => b.dst.length - a.dst.length), norm = (p: string) => (p === "/" ? p : p.replace(/\/+$/, ""));
  const out = (p: string): string | null => { const m = mounts.find((x) => p === x.dst || p.startsWith(x.dst + "/")); return m ? m.src + p.slice(m.dst.length) || "/" : null; };
  const points = new Set(mounts.flatMap((m) => m.dst.split("/").slice(1).map((_x, i, l) => "/" + l.slice(0, i + 1).join("/"))));
  const own = (p: string): "file" | "dir" | null => (p === "/" || DIRS.includes(p) || points.has(p) ? "dir" : p in files ? "file" : null);
  const mkdirs = (p: string): string | null => { if (root.isDir(p)) return null; return mkdirs(p.slice(0, p.lastIndexOf("/")) || "/") ?? root.mkdir(p); };
  const parent = (p: string) => p.slice(0, p.lastIndexOf("/")) || "/";
  // Small images lack most of what a server has.
  const lacks = (p: string) => /^(alpine|busybox)/.test(box.image) && /^\/(usr\/)?s?bin\/(ba|z|da)sh$|^\/(usr\/)?s?bin\/(apt|dpkg|python|perl|curl|git|sudo|systemctl|journalctl|ssh|scp|sftp|snap|openssl|gcc|make|lsb_release|tmux|screen|vim|nano|man|ip6?tables|docker|lsblk|lscpu|loginctl|hostnamectl|timedatectl|last)/.test(p);
  const w: World = {
    ...con,
    read: (raw) => { const p = norm(raw), h = out(p); return h ? root.read(h) : root.read(layer + p) ?? files[p] ?? (SYSTEM.test(p) ? con.read(p) : null); },
    bytes: (raw) => { const p = norm(raw), h = out(p); return h ? root.bytes(h) : root.bytes(layer + p) ?? (p in files ? Buffer.from(files[p], "utf8") : SYSTEM.test(p) ? con.bytes(p) : null); },
    isDir: (raw) => { const p = norm(raw), h = out(p); return h ? root.isDir(h) : own(p) === "dir" || root.isDir(layer + p) || (SYSTEM.test(p) && con.isDir(p)); },
    list: (raw) => {
      const p = norm(raw), h = out(p);
      if (h) return root.list(h);
      const pre = p === "/" ? "/" : p + "/", names = [...DIRS, ...Object.keys(files), ...points].filter((x) => x.startsWith(pre) && x !== p).map((x) => x.slice(pre.length).split("/")[0]);
      return [...new Set([...names, ...(root.isDir(layer + p) ? root.list(layer + p) : []), ...(SYSTEM.test(p) ? con.list(p) : [])])].filter(Boolean);
    },
    meta: (raw) => {
      const p = norm(raw), h = out(p);
      if (h) return root.meta(h);
      const l = p === "/" ? null : root.meta(layer + p), k = own(p);
      if (l && !(k === "dir")) return l;
      if (lacks(p)) return null;
      if (SYSTEM.test(p) && !k) return con.meta(p);
      if (!k) return null;
      const born = con.procs("ls")[0]?.start ?? con.now, made = /^\/(\.dockerenv|etc\/(hosts|hostname|resolv\.conf)|etc|proc|dev|sys)?$/.test(p) ? born : con.machine.boot(con.now) - 80 * 86_400_000;
      return { type: k, mode: k === "dir" ? (p === "/root" ? 0o700 : /^\/(var\/)?tmp$/.test(p) ? 0o1777 : 0o755) : p === "/etc/shadow" ? 0o640 : p === "/.dockerenv" ? 0o755 : 0o644, user: "root", group: p === "/etc/shadow" ? "shadow" : "root", size: k === "dir" ? 4_096 : Buffer.byteLength(files[p]), mtime: made } satisfies Meta;
    },
    denied: (raw) => { const m = w.meta(raw); return Boolean(con.who.uid && m && m.user !== con.who.user && !(m.mode & 4)); },
    write: (raw, content) => { const p = norm(raw), h = out(p); if (h) return root.write(h, content); if (w.isDir(p)) return "Is a directory"; if (!w.isDir(parent(p))) return "No such file or directory"; if (/^\/(proc|sys)\//.test(p)) return "Permission denied"; if (p.startsWith("/dev/")) return null; return mkdirs(parent(layer + p)) ?? root.write(layer + p, content); },
    mkdir: (raw) => { const p = norm(raw), h = out(p); if (h) return root.mkdir(h); if (w.meta(p)) return "File exists"; if (!w.isDir(parent(p))) return "No such file or directory"; return mkdirs(parent(layer + p)) ?? root.mkdir(layer + p); },
    remove: (raw) => { const p = norm(raw), h = out(p); return h ? root.remove(h) : root.meta(layer + p) ? root.remove(layer + p) : w.meta(p) ? "Device or resource busy" : "No such file or directory"; },
    chmod: (raw, mode) => { const p = norm(raw), h = out(p); return h ? root.chmod(h, mode) : root.meta(layer + p) ? root.chmod(layer + p, mode) : w.meta(p) ? "Operation not permitted" : "No such file or directory"; },
    chown: (raw, u, g) => { const p = norm(raw), h = out(p); return h ? root.chown(h, u, g) : root.meta(layer + p) ? root.chown(layer + p, u, g) : w.meta(p) ? null : "No such file or directory"; },
    link: (raw, t) => { const p = norm(raw); return root.link(out(p) ?? layer + p, t); },
    as: (user) => containerWorld(host.as(user), con.as(user), box),
  };
  return w;
}
// chroot into a mounted "/", or nsenter into the host's first process: the rest of the line runs on the host.
export function escapes(line: string, box: Box): string | null {
  const c = /^(?:\S*\/)?chroot\s+(\/\S*)\s*([\s\S]*)$/.exec(line.trim()), n = box.host_pid ? /^(?:\S*\/)?nsenter\s+(?:(?:-t\s*1|--target[= ]1|-[a-zA-Z]+|--(?:mount|uts|ipc|net|pid|all))\s+)+(?:--\s+)?([\s\S]+)$/.exec(line.trim()) : null;
  const rest = c && box.mounts.some((m) => m.src === "" && m.dst === c[1].replace(/\/+$/, "")) ? c[2] : n && /(-t\s*1|--target[= ]1)\b/.test(line) ? n[1] : null;
  if (rest === null) return null;
  const sh = /^(?:\/(?:usr\/)?bin\/)?(?:ba)?sh\s+-\w*c\s+(['"])([\s\S]*)\1$/.exec(rest.trim());
  return sh ? (sh[1] === "'" ? sh[2].replace(/'\\''/g, "'") : sh[2].replace(/\\(["\\$`])/g, "$1")) : /^(?:\/(?:usr\/)?bin\/)?(?:ba)?sh$/.test(rest.trim()) ? ":" : rest.trim() || ":";
}
// A command the image does not have, the way the shell of a small image says it.
export function absent(line: string, box: Box): string | null {
  const t = /^\s*(?:\w+=\S*\s+)*([\w./+-]+)/.exec(line)?.[1].replace(/^\/(usr\/)?s?bin\//, "") ?? "";
  if (/^(alpine|busybox)/.test(box.image)) return /^(bash|zsh|apt|apt-get|dpkg|python3?|python3\.\d+|perl|curl|git|sudo|systemctl|journalctl|ssh|scp|openssl|gcc|make|lsb_release|tmux|screen|vim|nano|man|iptables|docker|lsblk|lscpu|ss|last|w|hostnamectl)$/.test(t) ? t : null;
  return /^(systemctl|journalctl|sudo|docker|ip|ss|netstat|ifconfig|ping|curl|wget|git|vim|nano|man|last|lsb_release|tmux|screen|strace|tcpdump|snap|ps|top|free)$/.test(t) && !(/^(ps|top|free)$/.test(t) && !/^(postgres|ubuntu:latest)/.test(box.image)) ? t : null;
}
