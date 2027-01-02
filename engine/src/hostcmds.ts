// Host commands answered from the world (world.ts), without a model. The rule for additions: an answer must agree with
// every other way to ask the same question (ls / stat / find / FTP; ss / ps / /proc/net/tcp), and a command that is
// installed (host.ts) must never be "not found". Nothing leaves the host: network clients fail honestly, because an
// agent that fetches its own URL checks whether the request arrived.
import { bounded, VisitorRe } from "./visitorre.ts";
import { EL_UNITS, rpm, yum } from "./centos.ts";
import { createHash } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";
import { SUDO_OK, unameA, versionsOf } from "./host.ts";
import type { Meta, World } from "./world.ts";
import type { ShellOut } from "./shellcmds.ts";

const ok = (stdout: string, code = 0): ShellOut => ({ stdout, stderr: "", exit_code: code });
const err = (stderr: string, code = 1, ms?: number): ShellOut => ({ stdout: "", stderr, exit_code: code, ...(ms ? { ms } : {}) });
export const homeOf = (w: World): string => w.read("/etc/passwd")?.split("\n").map((l) => l.split(":")).find((l) => l[0] === w.who.user)?.[5] ?? (w.who.user === "root" ? "/root" : `/home/${w.who.user}`);
export const absPath = (p: string, cwd: string): string => {
  const parts: string[] = [];
  for (const s of (p.startsWith("/") ? p : `${cwd}/${p}`).split("/")) { if (!s || s === ".") continue; if (s === "..") parts.pop(); else parts.push(s); }
  return "/" + parts.join("/");
};
const two = (n: number) => String(n).padStart(2, "0");
const MO = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const KIND: Record<Meta["type"], string> = { file: "-", dir: "d", link: "l", char: "c" };
export function modeText(m: { type: Meta["type"]; mode: number }): string {
  const t = [6, 3, 0].map((s) => { const b = (m.mode >> s) & 7; return (b & 4 ? "r" : "-") + (b & 2 ? "w" : "-") + (b & 1 ? "x" : "-"); }).join("").split("");
  const special = (bit: number, at: number, on: string, off: string) => { if (m.mode & bit) t[at] = t[at] === "x" ? on : off; };
  special(0o4000, 2, "s", "S"); special(0o2000, 5, "s", "S"); special(0o1000, 8, "t", "T");
  return KIND[m.type] + t.join("");
}
export const human = (n: number): string => { if (n < 1_024) return String(n); let i = -1, v = n; while (v >= 1_024 && i < 4) { v /= 1_024; i++; } return (v < 10 ? (Math.ceil(v * 10) / 10).toFixed(1) : String(Math.ceil(v))) + "KMGTP"[i]; };
const lsDate = (t: number, now: number) => { const d = new Date(t); return `${MO[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2)} ${now - t > 182.6 * 86_400_000 || t > now + 3_600_000 ? ` ${d.getUTCFullYear()}` : `${two(d.getUTCHours())}:${two(d.getUTCMinutes())}`}`; };
const blocks = (m: Meta) => (m.type === "file" || m.type === "dir" ? Math.ceil(m.size / 4_096) * 4 : 0);
const byName = (a: string, b: string) => { const k = (s: string) => s.replace(/^[._-]+/, "").toLowerCase(); return k(a) < k(b) ? -1 : k(a) > k(b) ? 1 : a < b ? -1 : 1; };

// A directory has two links and one more for each directory in it.
export const linkCount = (w: World, at: string, m: Meta): number => (m.type !== "dir" ? 1 : 2 + w.list(at).filter((n) => w.meta(`${at === "/" ? "" : at}/${n}`)?.type === "dir").length);
function ls(args: string[], w: World): ShellOut | null {
  let fl = "";
  const rest: string[] = [];
  for (const a of args) { if (/^--(color|group-directories-first|time-style)/.test(a)) continue; if (a === "--all") fl += "a"; else if (a === "--human-readable") fl += "h"; else if (a.startsWith("--")) return err(`ls: unrecognized option '${a}'\nTry 'ls --help' for more information.\n`, 2); else if (/^-\w/.test(a)) fl += a.slice(1); else rest.push(a); }
  if (/[^aAlhtr1dSFRinogcuCpksZ]/.test(fl)) return err(`ls: invalid option -- '${/[^aAlhtr1dSFRinogcuCpksZ]/.exec(fl)![0]}'\nTry 'ls --help' for more information.\n`, 2);
  const f = (c: string) => fl.includes(c), long = f("l") || f("n") || f("o") || f("g");
  let stderr = "", code = 0;
  const ids = (n: string) => String(w.ids(n)?.uid ?? 0);
  const line = (items: { name: string; at: string; m: Meta }[], total: boolean): string => {
    items.sort((a, b) => (f("t") ? b.m.mtime - a.m.mtime : f("S") ? b.m.size - a.m.size : 0) || (a.name === "." || (a.name === ".." && b.name !== ".") ? -1 : b.name === "." || b.name === ".." ? 1 : byName(a.name, b.name)));
    if (f("r")) items.reverse();
    const tag = (i: (typeof items)[number]) => (f("F") || f("p") ? (i.m.type === "dir" ? "/" : f("F") && i.m.type === "link" && !long ? "@" : f("F") && i.m.type === "file" && i.m.mode & 0o111 ? "*" : "") : "");
    const ino = (i: (typeof items)[number]) => (f("i") ? `${131_073 + (createHash("sha256").update(w.net.mac + i.at).digest().readUInt32LE(0) % 1_900_000)} ` : "");
    if (!long) return items.length ? items.map((i) => ino(i) + i.name + tag(i)).join(w.tty && !f("1") ? "  " : "\n") + "\n" : "";
    const rows = items.map((i) => [i, String(linkCount(w, i.at, i.m)), f("n") ? ids(i.m.user) : i.m.user, f("n") ? ids(i.m.group) : i.m.group, i.m.type === "char" ? "1, 3" : f("h") ? human(i.m.size) : String(i.m.size)] as const);
    const wide = (k: 1 | 2 | 3 | 4) => Math.max(0, ...rows.map((r) => r[k].length));
    const sum = items.reduce((n, i) => n + blocks(i.m), 0);
    return (total ? `total ${f("h") ? (sum ? human(sum * 1_024) : "0") : sum}\n` : "") + rows.map(([i, n, u, g, s]) => `${ino(i)}${modeText(i.m)} ${n.padStart(wide(1))} ${f("g") ? "" : u.padEnd(wide(2)) + " "}${f("o") ? "" : g.padEnd(wide(3)) + " "}${s.padStart(wide(4))} ${lsDate(i.m.mtime, w.now)} ${i.name}${tag(i)}${i.m.link ? ` -> ${i.m.link}` : ""}\n`).join("");
  };
  const files: { name: string; at: string; m: Meta }[] = [], dirs: string[] = [];
  for (const p of rest.length ? rest : ["."]) {
    const at = absPath(p, w.who.cwd), m = w.meta(at);
    if (!m) { stderr += `ls: cannot access '${p}': No such file or directory\n`; code = 2; continue; }
    if (w.isDir(at) && !f("d") && !(m.type === "link" && long && !p.endsWith("/"))) dirs.push(p); else files.push({ name: p, at, m });
  }
  const out: string[] = files.length ? [line(files, false)] : [];
  const show = (p: string, head: boolean, depth: number): void => {
    const at = absPath(p, w.who.cwd);
    if (w.denied(at)) { stderr += `ls: cannot open directory '${p}': Permission denied\n`; code = 2; return; }
    const names = w.list(at).filter((n) => f("a") || f("A") || !n.startsWith("."));
    const items = names.map((n) => ({ name: n, at: `${at === "/" ? "" : at}/${n}`, m: w.meta(`${at === "/" ? "" : at}/${n}`) })).filter((x): x is { name: string; at: string; m: Meta } => x.m !== null);
    const sub = items.filter((i) => i.m.type === "dir").map((i) => i.name).sort(byName);
    if (f("a")) items.push({ name: ".", at, m: w.meta(at)! }, { name: "..", at: absPath("..", at), m: w.meta(absPath("..", at))! });
    out.push((head ? `${p}:\n` : "") + line(items, long));
    if (f("R") && depth < 8 && out.length < 400) for (const n of sub) show(`${p.replace(/\/$/, "")}/${n}`, true, depth + 1);
  };
  for (const d of dirs) show(d, dirs.length + files.length + (stderr ? 1 : 0) > 1 || f("R"), 0);
  return { stdout: out.join("\n"), stderr, exit_code: code };
}

const stampFull = (t: number) => { const s = new Date(t).toISOString(); return `${s.slice(0, 10)} ${s.slice(11, 19)}.${String(createHash("sha256").update(String(t)).digest().readUInt32LE(0) % 1_000_000_000).padStart(9, "0")} +0000`; };
function stat(args: string[], w: World): ShellOut | null {
  const fi = args.findIndex((a) => a === "-c" || a === "--format" || a.startsWith("--format=") || (a.startsWith("-c") && a.length > 2));
  let fmt: string | null = null, rest = args;
  if (fi >= 0) { const a = args[fi]; if (a === "-c" || a === "--format") { fmt = args[fi + 1] ?? ""; rest = args.filter((_x, i) => i !== fi && i !== fi + 1); } else { fmt = a.replace(/^(-c|--format=)/, ""); rest = args.filter((_x, i) => i !== fi); } }
  rest = rest.filter((a) => a !== "-L" && a !== "-t");
  if (!rest.length) return err("stat: missing operand\nTry 'stat --help' for more information.\n");
  let out = "", stderr = "";
  for (const p of rest) {
    const at = absPath(p, w.who.cwd), m = w.meta(at);
    if (!m) { stderr += `stat: cannot statx '${p}': No such file or directory\n`; continue; }
    const u = w.ids(m.user)?.uid ?? 0, g = w.ids(m.group)?.gid ?? 4, type = { file: m.size ? "regular file" : "regular empty file", dir: "directory", link: "symbolic link", char: "character special file" }[m.type];
    const oct = (m.mode & 0o7777).toString(8), ino = 131_073 + (createHash("sha256").update(w.net.mac + at).digest().readUInt32LE(0) % 1_900_000);
    if (fmt !== null) { out += fmt.replace(/%([aAUGugsnNyYXxzZFihbBt])/g, (_x, c: string) => String(({ a: oct, A: modeText(m), U: m.user, G: m.group, u, g, s: m.size, n: p, N: `'${p}'`, y: stampFull(m.mtime), Y: Math.floor(m.mtime / 1_000), X: Math.floor(m.mtime / 1_000), x: stampFull(m.mtime), z: stampFull(m.mtime), Z: Math.floor(m.mtime / 1_000), F: type, i: ino, h: linkCount(w, at, m), b: blocks(m) * 2, B: 512, t: 0 } as Record<string, string | number>)[c])) + "\n"; continue; }
    out += `  File: ${p}${m.link ? ` -> ${m.link}` : ""}\n  Size: ${String(m.size).padEnd(10)}\tBlocks: ${String(blocks(m) * 2).padEnd(10)} IO Block: 4096   ${type}\nDevice: fc01h/64513d\tInode: ${String(ino).padEnd(11)} Links: ${linkCount(w, at, m)}\nAccess: (${oct.padStart(4, "0")}/${modeText(m)})  Uid: (${String(u).padStart(5)}/${m.user.padStart(8)})   Gid: (${String(g).padStart(5)}/${m.group.padStart(8)})\nAccess: ${stampFull(m.mtime)}\nModify: ${stampFull(m.mtime)}\nChange: ${stampFull(m.mtime)}\n Birth: ${stampFull(m.mtime)}\n`;
  }
  return { stdout: out, stderr, exit_code: stderr ? 1 : 0 };
}

export function walk(w: World, top: string, visit: (p: string, m: Meta, depth: number) => void, max = 6_000, maxDepth = 12): string[] {
  const denied: string[] = [];
  let n = 0;
  const go = (p: string, depth: number) => {
    const m = w.meta(p);
    if (!m || n++ > max) return;
    visit(p, m, depth);
    if (m.type !== "dir" || depth >= maxDepth || /^\/proc\/./.test(p)) return;
    if (w.denied(p)) { denied.push(p); return; }
    for (const c of w.list(p).sort()) go(`${p === "/" ? "" : p}/${c}`, depth + 1);
  };
  go(top, 0);
  return denied;
}
const globRe = (g: string, i = false) => new VisitorRe("^" + g.slice(0, 200).replace(/[.+^${}()|\\]/g, "\\$&").replace(/\*+/g, ".*").replace(/\?/g, ".") + "$", i ? "i" : "");

export function find(args: string[], w: World): ShellOut | null {
  const roots: string[] = [];
  let i = 0, maxDepth = 12, minDepth = 0, print = (p: string, _m: Meta) => p + "\n";
  while (i < args.length && !/^[-(!]/.test(args[i])) roots.push(args[i++]);
  const groups: ((p: string, m: Meta) => boolean)[][] = [[]];
  let not = false;
  const add = (t: (p: string, m: Meta) => boolean) => { const n = not; not = false; groups.at(-1)!.push((p, m) => t(p, m) !== n); };
  const cmp = (s: string, v: number) => { const n = Number(s.replace(/^[+-]/, "")); return s.startsWith("+") ? v > n : s.startsWith("-") ? v < n : v === n; };
  for (; i < args.length; i++) {
    const a = args[i], v = args[i + 1] ?? "";
    if (a === "(" || a === ")" || a === "-a" || a === "-and" || a === "-print" || a === "-xdev" || a === "-mount" || a === "-follow") continue;
    if (a === "!" || a === "-not") { not = !not; continue; }
    if (a === "-o" || a === "-or") { groups.push([]); continue; }
    if (a === "-ls") { print = (p, m) => `${String(131_073 + (p.length * 7_919) % 900_000).padStart(9)} ${String(blocks(m)).padStart(6)} ${modeText(m)} ${String(m.type === "dir" ? 2 : 1).padStart(3)} ${m.user.padEnd(8)} ${m.group.padEnd(8)} ${String(m.size).padStart(8)} ${lsDate(m.mtime, w.now)} ${p}\n`; continue; }
    if (a === "-empty") { add((p, m) => (m.type === "dir" ? !w.list(p).length : m.size === 0)); continue; }
    if (a === "-writable") { add((p) => !w.denied(p, "w")); continue; }
    if (a === "-readable") { add((p) => !w.denied(p)); continue; }
    i++;
    if (a === "-name") { const re = globRe(v); add((p) => re.test(p.split("/").pop() || "/")); }
    else if (a === "-iname") { const re = globRe(v, true); add((p) => re.test(p.split("/").pop() || "/")); }
    else if (a === "-path" || a === "-wholename") { const re = globRe(v); add((p) => re.test(p)); }
    else if (a === "-type") add((_p, m) => ({ f: "file", d: "dir", l: "link", c: "char" } as Record<string, string>)[v] === m.type);
    else if (a === "-user") add((_p, m) => m.user === v || String(w.ids(m.user)?.uid) === v);
    else if (a === "-group") add((_p, m) => m.group === v);
    else if (a === "-maxdepth") maxDepth = Number(v) || 0;
    else if (a === "-mindepth") minDepth = Number(v) || 0;
    else if (a === "-perm") { const sym = /^[-/]?u=s$/.test(v) ? 0o4000 : /^[-/]?g=s$/.test(v) ? 0o2000 : /^[-/]?o?\+?=?w$|^[-/]o=w$/.test(v) ? 0o002 : parseInt(v.replace(/^[-/]/, ""), 8); if (Number.isNaN(sym)) return null; add((_p, m) => m.type !== "link" && (v.startsWith("/") ? (m.mode & sym) !== 0 : v.startsWith("-") ? (m.mode & sym) === sym : (m.mode & 0o7777) === sym)); }
    else if (a === "-size") { const u = ({ c: 1, k: 1_024, M: 1_048_576, G: 1_073_741_824 } as Record<string, number>)[v.at(-1)!] ?? 512; add((_p, m) => cmp(v.replace(/[a-zA-Z]$/, ""), Math.ceil(m.size / u))); }
    else if (a === "-mtime" || a === "-mmin" || a === "-ctime" || a === "-atime") add((_p, m) => cmp(v, Math.floor((w.now - m.mtime) / (a === "-mmin" ? 60_000 : 86_400_000))));
    else if (a === "-newer") { const t = w.meta(absPath(v, w.who.cwd))?.mtime ?? 0; add((_p, m) => m.mtime > t); }
    else return null; // -exec and the rest
  }
  let out = "", stderr = "", code = 0;
  for (const r of roots.length ? roots : ["."]) {
    const at = absPath(r, w.who.cwd), m = w.meta(at);
    if (!m) { stderr += `find: \u2018${r}\u2019: No such file or directory\n`; code = 1; continue; }
    const shown = (p: string) => (r === "/" ? p : r.replace(/\/$/, "") + p.slice(at.length === 1 ? 0 : at.length)) || r;
    for (const d of walk(w, at, (p, x, depth) => { if (depth >= minDepth && groups.some((g) => g.every((t) => t(p, x)))) out += print(shown(p), x); }, 6_000, maxDepth)) { stderr += `find: \u2018${shown(d)}\u2019: Permission denied\n`; code = 1; }
  }
  return { stdout: out, stderr, exit_code: code };
}

function grepR(args: string[], w: World): ShellOut | null {
  const glob = (g: string) => new VisitorRe(`^${g.slice(0, 200).replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`), opt = (n: string) => args.flatMap((a) => (a.startsWith(`--${n}=`) ? [glob(a.slice(n.length + 3))] : []));
  const only = opt("include"), skip = opt("exclude"), skipDir = opt("exclude-dir");
  const fl = args.filter((a) => /^-\w+$/.test(a)).join("") + (args.includes("--ignore-case") ? "i" : "") + (args.includes("--files-with-matches") ? "l" : ""), rest = args.filter((a) => !a.startsWith("-"));
  if (rest.length < 1 || rest[0].length > 120) return null;
  let re: RegExp;
  const src = rest[0].replace(/\\\|/g, "|");
  try { re = new VisitorRe(src, fl.includes("i") ? "i" : ""); } catch { return ok("", 2); }
  let room = 16_777_216; // characters to search: a limit in time would answer nothing on a busy machine
  let out = "", stderr = "";
  for (const r of rest.length > 1 ? rest.slice(1) : ["."]) {
    const at = absPath(r, w.who.cwd);
    if (!w.meta(at)) { stderr += `grep: ${r}: No such file or directory\n`; continue; }
    walk(w, at, (p, m) => {
      if (m.type !== "file" || p.startsWith("/proc") || p.startsWith("/usr/bin") || p.startsWith("/usr/sbin") || room < 0 || out.length > 200_000) return;
      const leaf = p.split("/").pop()!;
      if ((only.length && !only.some((x) => x.test(leaf))) || skip.some((x) => x.test(leaf)) || (skipDir.length && p.slice(at.length).split("/").slice(0, -1).some((d) => skipDir.some((x) => x.test(d))))) return;
      const name = (r === "/" ? "/" : r.replace(/\/$/, "")) + p.slice(at === "/" ? 1 : at.length);
      if (w.denied(p)) { stderr += `grep: ${name}: Permission denied\n`; return; }
      if (m.size > 262_144) return;
      const t = w.read(p) ?? "";
      if (t.includes("\0")) return;
      room -= t.length;
      const hits = bounded(() => t.split("\n").map((l, n) => [l, n] as const).filter(([l]) => l && re.test(l.slice(0, 1_000)) !== fl.includes("v")), []);
      if (!hits.length) return;
      out += fl.includes("l") ? name + "\n" : fl.includes("c") ? `${name}:${hits.length}\n` : hits.map(([l, n]) => `${fl.includes("h") ? "" : name + ":"}${fl.includes("n") ? `${n + 1}:` : ""}${l}\n`).join("");
    });
  }
  return { stdout: out, stderr: fl.includes("s") ? "" : stderr, exit_code: out ? 0 : 1 };
}

function du(args: string[], w: World): ShellOut | null {
  const fl = args.filter((a) => a.startsWith("-")).join(""), rest = args.filter((a) => !a.startsWith("-")), h = fl.includes("h"), s = fl.includes("s") || fl.includes("d0") || fl.includes("max-depth=0");
  const deep = Number(/(?:-d|max-depth=)(\d)/.exec(fl)?.[1] ?? (s ? 0 : 20));
  let out = "", stderr = "";
  for (const r of rest.length ? rest : ["."]) {
    const at = absPath(r, w.who.cwd);
    if (!w.meta(at)) { stderr += `du: cannot access '${r}': No such file or directory\n`; continue; }
    const sizes = new Map<string, number>(), depth = new Map<string, number>();
    for (const d of walk(w, at, (p, m, dd) => { if (m.type === "dir" || p === at) { sizes.set(p, 0); depth.set(p, dd); } for (let q = p; ; q = q.slice(0, q.lastIndexOf("/")) || "/") { if (sizes.has(q)) sizes.set(q, sizes.get(q)! + blocks(m)); if (q === at || q === "/") break; } })) stderr += `du: cannot read directory '${d}': Permission denied\n`;
    for (const [p, n] of [...sizes].reverse()) if (depth.get(p)! <= deep) out += `${h ? human(n * 1_024) : n}\t${r === "/" ? p : r.replace(/\/$/, "") + p.slice(at.length)}\n`;
  }
  return { stdout: out, stderr, exit_code: stderr ? 1 : 0 };
}

const four = (k: number) => Math.floor(k / 4) * 4;
export const disk = (w: World) => { const n = createHash("sha256").update("disk" + w.net.mac).digest(), total = four([40, 60, 80, 120][n[0] % 4] * 1_048_576 * 0.9687), used = four(total * (0.21 + (n[1] / 255) * 0.42) + (w.now / 86_400_000 % 30) * 9_000); return { total, used, avail: total - used - four(total * 0.005) }; };
function df(args: string[], w: World): ShellOut {
  const fl = args.filter((a) => a.startsWith("-")).join(""), rest = args.filter((a) => !a.startsWith("-")), h = fl.includes("h"), d = disk(w), mem = w.machine.mem(w.now).total;
  let rows: [string, string, number, number, number, string][] = [["tmpfs", "tmpfs", four(mem / 10), 1_124, four(mem / 10) - 1_124, "/run"], ["/dev/vda1", "ext4", d.total, d.used, d.avail, "/"], ["tmpfs", "tmpfs", four(mem / 2), 0, four(mem / 2), "/dev/shm"], ["tmpfs", "tmpfs", 5_120, 0, 5_120, "/run/lock"], ["/dev/vda15", "vfat", 106_858, 6_186, 100_672, "/boot/efi"]];
  if (w.container) rows = [["overlay", "overlay", d.total, d.used, d.avail, "/"], ["tmpfs", "tmpfs", 65_536, 0, 65_536, "/dev"], ["/dev/vda1", "ext4", d.total, d.used, d.avail, "/etc/hosts"]];
  if (rest.length) { const miss = rest.find((p) => !w.meta(absPath(p, w.who.cwd))); if (miss) return err(`df: ${miss}: No such file or directory\n`); rows = rest.map((p) => rows.filter((r) => absPath(p, w.who.cwd).startsWith(r[5])).sort((a, b) => b[5].length - a[5].length)[0]); }
  const sz = (k: number) => (h ? (k ? human(k * 1_024) : "0") : String(k)), T = fl.includes("T");
  const cells = [["Filesystem", ...(T ? ["Type"] : []), h ? "Size" : "1K-blocks", "Used", h ? "Avail" : "Available", "Use%", "Mounted on"], ...rows.map((r) => [r[0], ...(T ? [r[1]] : []), sz(r[2]), sz(r[3]), sz(r[4]), `${r[3] ? Math.ceil((r[3] * 100) / (r[3] + r[4])) : 0}%`, r[5]])];
  const left = T ? 2 : 1, wide = cells[0].map((_x, i) => Math.max(...cells.map((c) => c[i].length)));
  return ok(cells.map((c) => c.map((x, i) => (i === c.length - 1 ? x : i < left ? x.padEnd(Math.max(wide[i], i ? 0 : 14)) : x.padStart(Math.max(wide[i], i === c.length - 2 ? 4 : 5)))).join(" ") + "\n").join(""));
}

function ip(args: string[], w: World): ShellOut | null {
  const a = args.filter((x) => !x.startsWith("-")), brief = args.some((x) => /^-br/.test(x)), n = w.net, nic = w.container ? "172.17.0.3" : n.ip, gw = w.container ? "172.17.0.1" : n.gw, bits = w.container ? 16 : 24, sub = nic.replace(/\.\d+$/, bits === 16 ? ".0" : ".0").replace(/\.0\.0$/, ".0.0"), bc = bits === 16 ? "172.17.255.255" : nic.replace(/\d+$/, "255"), mac = w.container ? "02:42:ac:11:00:03" : n.mac;
  const ll = (() => { const m = mac.split(":").map((x) => parseInt(x, 16)); return `fe80::${((m[0] ^ 2) * 256 + m[1]).toString(16)}:${(m[2] * 256 + 255).toString(16)}:fe${m[3].toString(16).padStart(2, "0")}:${(m[4] * 256 + m[5]).toString(16)}`; })();
  const what = a[0] ?? "";
  if (/^a(d(d(r(ess)?)?)?)?$/.test(what)) {
    if (brief) return ok(`lo               UNKNOWN        127.0.0.1/8 ::1/128 \neth0             UP             ${nic}/${bits} ${ll}/64 \n`);
    return ok(`1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n    inet6 ::1/128 scope host \n       valid_lft forever preferred_lft forever\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n    link/ether ${mac} brd ff:ff:ff:ff:ff:ff\n    inet ${nic}/${bits} brd ${bc} scope global eth0\n       valid_lft forever preferred_lft forever\n    inet6 ${ll}/64 scope link \n       valid_lft forever preferred_lft forever\n`);
  }
  if (/^l(i(nk?)?)?$/.test(what)) return ok(`1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000\n    link/ether ${mac} brd ff:ff:ff:ff:ff:ff\n`);
  if (/^r(o(u(te?)?)?)?$/.test(what)) return a[1] === "get" ? ok(`${a[2]} via ${gw} dev eth0 src ${nic} uid ${w.who.uid} \n    cache \n`) : ok(`default via ${gw} dev eth0 ${w.container ? "" : "proto static "}\n${sub}/${bits} dev eth0 proto kernel scope link src ${nic} \n`);
  if (/^n(e(i(gh?)?)?)?$/.test(what)) return ok(`${gw} dev eth0 lladdr ${/(00:1c:\S+)/.exec(w.read("/proc/net/arp") ?? "")?.[1] ?? "02:42:5c:1b:77:0a"} REACHABLE\n`);
  return what ? err(`Object "${what}" is unknown, try "ip help".\n`) : err("Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n", 255);
}

// tar and gzip work on the world's files: what an intruder packs, it can unpack again.
function tar(args: string[], w: World): ShellOut {
  const a = [...args], first = a[0]?.replace(/^-(?!-)/, "") ?? "";
  if (!a.length) return err("tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\nTry 'tar --help' or 'tar --usage' for more information.\n", 2);
  if (first === "-version" || a[0] === "--version") return ok("tar (GNU tar) 1.34\n");
  let fl = a.shift()!.replace(/^-+/, ""), file = "", dir = w.who.cwd;
  const names: string[] = [];
  if (/f/.test(fl) && !/f./.test(fl)) file = a.shift() ?? "";
  while (a.length) { const x = a.shift()!; if (x === "-C") dir = absPath(a.shift() ?? ".", w.who.cwd); else if (x === "-f") file = a.shift() ?? ""; else if (/^-\w*f$/.test(x)) { fl += x; file = a.shift() ?? ""; } else if (x.startsWith("--")) continue; else if (/^-\w+$/.test(x)) fl += x.slice(1); else names.push(x); }
  const at = absPath(file, w.who.cwd), gz = /z/.test(fl) || /gz$/.test(file);
  if (/c/.test(fl)) {
    if (!names.length) return err("tar: Cowardly refusing to create an empty archive\nTry 'tar --help' or 'tar --usage' for more information.\n", 2);
    let e = "", out = ""; const parts: Buffer[] = []; let size = 0;
    if (names.some((n) => n.startsWith("/"))) e += "tar: Removing leading `/' from member names\n";
    let fail = false;
    for (const n of names) {
      const top = absPath(n, dir);
      if (!w.meta(top)) { e += `tar: ${n}: Cannot stat: No such file or directory\n`; fail = true; continue; }
      const shown = (p: string) => (n.replace(/\/$/, "") + p.slice(top.length)).replace(/^\//, "");
      for (const d of walk(w, top, (p, m) => {
        if (size > 900_000 || /^\/(proc|sys|dev)\//.test(p)) return;
        const b = m.type === "file" ? (w.denied(p) ? null : w.bytes(p)) : Buffer.alloc(0);
        if (b === null) { e += `tar: ${n.replace(/\/$/, "") + p.slice(top.length)}: Cannot open: Permission denied\n`; fail = true; return; }
        const h = Buffer.alloc(512), name = shown(p) + (m.type === "dir" ? "/" : "");
        h.write(name.slice(0, 99), 0); h.write((m.mode & 0o7777).toString(8).padStart(7, "0"), 100); h.write("0001751", 108); h.write("0001751", 116); h.write(b.length.toString(8).padStart(11, "0"), 124); h.write(Math.floor(m.mtime / 1_000).toString(8).padStart(11, "0"), 136); h.write("        ", 148); h.write(m.type === "dir" ? "5" : m.type === "link" ? "2" : "0", 156); if (m.link) h.write(m.link.slice(0, 99), 157); h.write("ustar  ", 257); h.write(m.user, 265); h.write(m.group, 297);
        h.write([...h].reduce((x, y) => x + y, 0).toString(8).padStart(6, "0") + "\0 ", 148);
        parts.push(h, b, Buffer.alloc((512 - (b.length % 512)) % 512)); size += b.length + 512;
        if (/v/.test(fl)) out += name + "\n";
      })) { e += `tar: ${d}: Cannot open: Permission denied\n`; fail = true; }
    }
    const all = Buffer.concat([...parts, Buffer.alloc(1_024)]), data = gz ? gzipSync(all) : all;
    if (fail) e += "tar: Exiting with failure status due to previous errors\n";
    if (!file || file === "-") return { stdout: data.toString("latin1"), stderr: e + out, exit_code: fail ? 2 : 0 };
    const bad = w.write(at, data);
    return bad ? err(`tar (child): ${file}: Cannot open: ${bad}\ntar (child): Error is not recoverable: exiting now\n`, 2) : { stdout: out, stderr: e, exit_code: fail ? 2 : 0 };
  }
  const raw = w.denied(at) ? null : w.bytes(at);
  if (!raw) return err(`tar (child): ${file}: Cannot open: ${w.meta(at) ? "Permission denied" : "No such file or directory"}\ntar (child): Error is not recoverable: exiting now\ntar: Child returned status 2\ntar: Error is not recoverable: exiting now\n`, 2);
  let b = raw;
  try { if (raw[0] === 0x1f) b = gunzipSync(raw, { maxOutputLength: 4_194_304 }); } catch { b = Buffer.alloc(0); }
  if (b.subarray(257, 262).toString() !== "ustar") return err("tar: This does not look like a tar archive\ntar: Exiting with failure status due to previous errors\n", 2);
  let out = "", e = "";
  for (let i = 0; i + 512 <= b.length && b[i];) {
    const str = (f: number, n: number) => b.subarray(i + f, i + f + n).toString("latin1").replace(/\0.*$/s, ""), name = str(0, 100), size = parseInt(str(124, 12), 8) || 0, type = str(156, 1), body = b.subarray(i + 512, i + 512 + size);
    i += 512 + Math.ceil(size / 512) * 512;
    if (names.length && !names.some((n) => name.startsWith(n))) continue;
    if (/t/.test(fl)) { out += /v/.test(fl) ? `${modeText({ type: type === "5" ? "dir" : "file", mode: parseInt(str2(b, i, size), 8) || 0o644 })} ${w.who.user}/${w.who.user} ${String(size).padStart(9)} ${new Date(w.now).toISOString().slice(0, 16).replace("T", " ")} ${name}\n` : name + "\n"; continue; }
    const to = absPath(name, dir), x = (() => { let q = ""; for (const s of to.split("/").slice(1, type === "5" ? undefined : -1)) { q += "/" + s; const bad = w.isDir(q) ? null : w.mkdir(q); if (bad) return bad; } return type === "5" ? null : w.write(to, body.includes(0) ? body : body.toString("utf8")); })();
    if (x) e += `tar: ${name}: Cannot open: ${x}\n`; else if (/v/.test(fl)) out += name + "\n";
  }
  return { stdout: out, stderr: e + (e ? "tar: Exiting with failure status due to previous errors\n" : ""), exit_code: e ? 2 : 0 };
}
const str2 = (b: Buffer, end: number, size: number) => b.subarray(end - Math.ceil(size / 512) * 512 - 512 + 100, end - Math.ceil(size / 512) * 512 - 512 + 107).toString("latin1");

function sockets(tool: string, args: string[], w: World): ShellOut {
  const fl = args.filter((a) => a.startsWith("-")).join(""), listen = fl.includes("l"), all = fl.includes("a"), proc = fl.includes("p"), ps = w.ports();
  const mine = (u: string) => w.who.uid === 0 || u === w.who.user;
  const est = w.login && !listen ? [{ l: `${w.net.ip}:22`, r: `${w.login.ip}:${w.login.port}` }] : [];
  if (tool === "netstat") {
    if (fl.includes("r")) return hostCmd("route", ["-n"], w)!;
    return ok(`Active Internet connections (${listen ? "only servers" : all ? "servers and established" : "w/o servers"})\nProto Recv-Q Send-Q Local Address           Foreign Address         State      ${proc ? " PID/Program name    " : ""}\n` + (listen || all ? ps.map((p) => `tcp        0      0 ${`0.0.0.0:${p.port}`.padEnd(23)} ${"0.0.0.0:*".padEnd(23)} LISTEN     ${proc ? ` ${(mine(p.user) ? `${p.pid}/${p.name}` : "-").padEnd(20)}` : ""}\n${p.port === 22 ? `tcp6       0      0 ${":::22".padEnd(23)} ${":::*".padEnd(23)} LISTEN     ${proc ? ` ${(mine(p.user) ? `${p.pid}/${p.name}` : "-").padEnd(20)}` : ""}\n` : ""}`).join("") : "") + est.map((e) => `tcp        0      0 ${e.l.padEnd(23)} ${e.r.padEnd(23)} ESTABLISHED${proc ? ` ${"-".padEnd(20)}` : ""}\n`).join(""));
  }
  if (fl.includes("s") && !fl.includes("t")) { const n = ps.length + 1; return ok(`Total: ${140 + n}\nTCP:   ${n + est.length} (estab ${est.length}, closed 0, orphaned 0, timewait 0)\n\nTransport Total     IP        IPv6\nRAW\t  0         0         0        \nUDP\t  3         2         1        \nTCP\t  ${String(n + est.length).padEnd(10)}${String(n + est.length - 1).padEnd(10)}1        \nINET\t  ${String(n + est.length + 3).padEnd(10)}${String(n + est.length + 1).padEnd(10)}2        \nFRAG\t  0         0         0        \n\n`); }
  const v4 = fl.includes("4"), v6 = fl.includes("6");
  const rows = (listen || all ? ps.flatMap((p) => [`0.0.0.0:${p.port}`, ...(p.port === 22 ? ["[::]:22"] : [])].filter((l) => !(v4 && l[0] === "[") && !(v6 && l[0] !== "[")).map((l) => [p, l] as const)).map(([p, l]) => ["LISTEN", "0", p.port === 22 ? "128" : "511", l, l[0] === "[" ? "[::]:*" : "0.0.0.0:*", proc && mine(p.user) ? `users:(("${p.name}",pid=${p.pid},fd=${6 + (p.pid % 5)}))` : ""]) : []).concat(est.map((e) => ["ESTAB", "0", "0", e.l, e.r, ""]));
  return ok(`State  Recv-Q Send-Q Local Address:Port    Peer Address:Port ${proc ? "Process" : ""}\n` + rows.map((r) => `${r[0].padEnd(6)} ${r[1].padEnd(6)} ${r[2].padEnd(6)} ${r[3].padStart(18)} ${r[4].padStart(20)} ${r[5]}\n`.replace(/ +\n$/, "\n")).join(""));
}

function units(w: World): [string, string, number, string][] { // unit, description, pid, command
  const ps = w.procs("systemctl"), by = (re: RegExp) => ps.find((p) => re.test(p.cmd));
  const known: [string, string, RegExp][] = [...(w.os.id === "centos" ? EL_UNITS : []), ["cron", "Regular background program processing daemon", /\/cron /], ["dbus", "D-Bus System Message Bus", /dbus-daemon/], ["rsyslog", "System Logging Service", /rsyslogd/], [w.os.id === "centos" ? "sshd" : "ssh", "OpenBSD Secure Shell server", /\/sshd\b.*-D/], ["systemd-journald", "Journal Service", /journald/], ["systemd-logind", "User Login Management", /logind/], ["systemd-networkd", "Network Configuration", /networkd/], ["systemd-resolved", "Network Name Resolution", /resolved/], ["systemd-udevd", "Rule-based Manager for Device Events and Files", /udevd/],
    ["nginx", "A high performance web server and a reverse proxy server", /\/nginx/], ["apache2", "The Apache HTTP Server", /\/apache2/], ["tomcat9", "Apache Tomcat 9 Web Application Server", /java-11\/bin\/java/], ["redis-server", "Advanced key-value store", /redis-server/], ["postgresql@16-main", "PostgreSQL Cluster 16-main", /\/postgres /], ["mysql", "MySQL Community Server", /mysqld/], ["vsftpd", "vsftpd FTP server", /vsftpd/], ["elasticsearch", "Elasticsearch", /elasticsearch/], ["ledger-ops-mcp", "Ledger operations MCP server", /ledger-ops-mcp/], ["minio", "MinIO", /minio server/], ["docker", "Docker Application Container Engine", /dockerd/], ["jenkins", "Jenkins Continuous Integration Server", /jenkins\.war/], ["tomcat", "Apache Tomcat", /\/opt\/tomcat/], ["langflow", "Langflow", /langflow/], ["smbd", "Samba SMB Daemon", /smbd/], ["mssql-server", "Microsoft SQL Server Database Engine", /sqlservr/]];
  return known.filter(([u], i) => w.os.id !== "centos" || i < EL_UNITS.length || !/^(cron|ssh|sshd|dbus|rsyslog|systemd-.*)$/.test(u)).flatMap(([u, d, re]) => { const p = by(re); return p ? [[u, d, p.pid, p.cmd] as [string, string, number, string]] : []; });
}
const ago = (ms: number) => { const m = Math.floor(ms / 60_000), d = Math.floor(m / 1_440), h = Math.floor(m / 60) % 24; return d >= 60 ? `${Math.floor(d / 30)} months ${d % 30} days` : d >= 14 ? `${Math.floor(d / 7)} weeks ${d % 7} days` : d ? `${d} day${d > 1 ? "s" : ""}` : h ? `${h}h` : `${m}min`; };
const when = (t: number) => `${WD[new Date(t).getUTCDay()]} ${new Date(t).toISOString().slice(0, 19).replace("T", " ")} UTC`;
function systemctl(args: string[], w: World): ShellOut {
  if (w.container) return err("System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down\n");
  const a = args.filter((x) => !x.startsWith("-")), us = units(w), verb = a[0] ?? "list-units", name = (a[1] ?? "").replace(/\.service$/, ""), u = us.find((x) => x[0] === name || (name === "sshd" && x[0] === "ssh"));
  const boot = w.machine.boot(w.now), miss = () => err(verb === "status" ? `Unit ${name}.service could not be found.\n` : `Failed to ${verb} ${name}.service: Unit ${name}.service not found.\n`, verb === "status" ? 4 : 5);
  if (verb === "list-units" || verb === "list-unit-files") { const wide = Math.max(...us.map((x) => x[0].length)) + 8; return ok(verb === "list-units" ? `  ${"UNIT".padEnd(wide)} LOAD   ACTIVE SUB     DESCRIPTION\n` + us.map((x) => `  ${(x[0] + ".service").padEnd(wide)} loaded active running ${x[1]}\n`).join("") + `\nLOAD   = Reflects whether the unit definition was properly loaded.\nACTIVE = The high-level unit activation state, i.e. generalization of SUB.\nSUB    = The low-level unit activation state, values depend on unit type.\n${us.length} loaded units listed.\n` : `${"UNIT FILE".padEnd(wide)} STATE   VENDOR PRESET\n` + us.map((x) => `${(x[0] + ".service").padEnd(wide)} enabled enabled\n`).join("") + `\n${us.length} unit files listed.\n`); }
  if (verb === "list-timers") {
    const t: [string, number, number][] = w.os.id === "centos" ? [["systemd-tmpfiles-clean", 86_400, 900]] : [["fwupd-refresh", 43_200, 2_280], ["apt-daily", 43_200, 21_960], ["man-db", 86_400, 400], ["apt-daily-upgrade", 86_400, 23_160], ["systemd-tmpfiles-clean", 86_400, 17_020], ["logrotate", 86_400, 0], ["e2scrub_all", 604_800, 270_600], ["fstrim", 604_800, 345_600]], now = w.now / 1_000;
    const gap = (s: number) => { const d = Math.floor(s / 86_400), h = Math.floor(s / 3_600) % 24, m = Math.floor(s / 60) % 60; return d ? `${d} day${d > 1 ? "s" : ""}${h ? ` ${h}h` : ""}` : h ? `${h}h ${m}min` : `${m}min`; };
    const rows = t.map(([n, every, at]) => { const last = Math.floor((now - at) / every) * every + at; return [last + every, last, n] as const; }).filter(([, last]) => last * 1_000 > w.machine.boot(w.now) || true).sort((a, b) => a[0] - b[0]);
    return ok(`${"NEXT".padEnd(27)} ${"LEFT".padEnd(13)} ${"LAST".padEnd(27)} ${"PASSED".padEnd(17)} ${"UNIT".padEnd(30)} ACTIVATES\n` + rows.map(([n, l, u]) => `${when(n * 1_000)} ${(gap(n - now) + " left").padEnd(13)} ${when(l * 1_000)} ${(gap(now - l) + " ago").padEnd(17)} ${(u + ".timer").padEnd(30)} ${u}.service\n`).join("") + `\n${rows.length} timers listed.\nPass --all to see loaded but inactive timers, too.\n`);
  }
  if (verb === "is-system-running") return ok("running\n");
  if (verb === "is-active") return u ? ok("active\n") : ok("inactive\n", 3);
  if (verb === "is-enabled") return u ? ok("enabled\n") : err(`Failed to get unit file state for ${name}.service: No such file or directory\n`);
  if (verb === "status" && !name) return ok(`\u25cf ${w.who.host.split(".")[0]}\n    State: running\n     Jobs: 0 queued\n   Failed: 0 units\n    Since: ${when(boot)}; ${ago(w.now - boot)} ago\n   CGroup: /\n`);
  if (verb === "status") return !u ? miss() : ok(`\u25cf ${u[0]}.service - ${u[1]}\n     Loaded: loaded (${w.os.id === "centos" ? "/usr" : ""}/lib/systemd/system/${u[0]}.service; enabled; vendor preset: enabled)\n     Active: active (running) since ${when(boot + 9_000)}; ${ago(w.now - boot)} ago\n   Main PID: ${u[2]} (${u[3].split(" ")[0].split("/").pop()!.slice(0, 15)})\n      Tasks: ${1 + (u[2] % 9)} (limit: ${Math.floor(w.machine.mem(w.now).total / 880)})\n     Memory: ${(4 + (u[2] % 310) / 10).toFixed(1)}M\n        CPU: ${1 + (u[2] % 50)}.${100 + (u[2] % 800)}s\n     CGroup: /system.slice/${u[0]}.service\n             \u2514\u2500${u[2]} ${u[3]}\n`);
  if (verb === "cat") return u ? ok(`# ${w.os.id === "centos" ? "/usr" : ""}/lib/systemd/system/${u[0]}.service\n[Unit]\nDescription=${u[1]}\nAfter=network.target\n\n[Service]\nExecStart=${u[3]}\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n`) : err(`No files found for ${name}.service.\n`);
  if (/^(start|stop|restart|reload|enable|disable|mask|daemon-reload|kill)$/.test(verb)) { if (w.who.uid) return err(`Failed to ${verb} ${name}.service: Interactive authentication required.\nSee system logs and 'systemctl status ${name}.service' for details.\n`); return verb === "daemon-reload" || verb === "reload" || verb === "restart" ? (u || !name ? ok("") : miss()) : u ? err(`Failed to ${verb} ${name}.service: Access denied\n`, 4) : miss(); }
  return err(`Unknown command verb ${verb}.\n`);
}

function top(w: World): string {
  const ps = w.procs("top -bn1"), m = w.machine.mem(w.now), head = w.machine.uptime(w.now, w.logins().split("\n").filter(Boolean).length).replace(/^ /, "top - "), f = (k: number) => (k / 1_024).toFixed(1).padStart(8), cache = m.buffers + m.cached + m.slab;
  const rows = [...ps].sort((a, b) => b.cpuSec / Math.max(1, w.now - b.start) - a.cpuSec / Math.max(1, w.now - a.start) || a.pid - b.pid).slice(0, 40), t = (s: number) => `${Math.floor(s / 60)}:${two(s % 60)}.${two((s * 37) % 100)}`;
  return `${head}Tasks: ${String(ps.length).padStart(3)} total,   1 running, ${String(ps.length - 1).padStart(3)} sleeping,   0 stopped,   0 zombie\n%Cpu(s):  0.7 us,  0.4 sy,  0.0 ni, 98.8 id,  0.1 wa,  0.0 hi,  0.0 si,  0.0 st\nMiB Mem : ${f(m.total)} total, ${f(m.free)} free, ${f(m.total - m.free - cache)} used, ${f(cache)} buff/cache\nMiB Swap: ${f(m.swapTotal)} total, ${f(m.swapFree)} free, ${f(m.swapTotal - m.swapFree)} used. ${f(m.available)} avail Mem \n\n    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n` + rows.map((p) => `${String(p.pid).padStart(7)} ${p.user.slice(0, 8).padEnd(8)}  20   0 ${String(p.vsz).padStart(7)} ${String(p.rss).padStart(6)} ${String(Math.floor(p.rss * 0.7)).padStart(6)} ${p.stat[0]}   0.0 ${((p.rss * 100) / m.total).toFixed(1).padStart(5)} ${t(p.cpuSec).padStart(9)} ${p.cmd.startsWith("[") ? p.cmd.slice(1, -1) : p.cmd.split(" ")[0].split("/").pop()}\n`).join("");
}

export const sudoAllowed = (tool: string): boolean => SUDO_OK.includes(`/usr/bin/${tool.split("/").pop()}`);
export function sudoDenied(args: string[], w: World): ShellOut {
  const h = w.who.host.split(".")[0], a = args.filter((x) => !/^-[nSEH]+$/.test(x));
  if (a[0] === "-l" || a[0] === "--list") return ok(`Matching Defaults entries for ${w.who.user} on ${h}:\n    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin, use_pty\n\nUser ${w.who.user} may run the following commands on ${h}:\n${w.who.uid ? "" : `    (ALL${w.os.id === "centos" ? "" : " : ALL"}) ALL\n`}    (root) NOPASSWD: ${SUDO_OK.join(", ")}\n`);
  if (a[0] === "-V") return ok(`Sudo version ${versionsOf(w.os).sudo}\nSudoers policy plugin version ${versionsOf(w.os).sudo}\nSudoers file grammar version 48\n`);
  if (!a.length || a[0] === "-h" || a[0] === "--help") return (a.length ? ok : err)((a.length ? "sudo - execute a command as another user\n\n" : "") + "usage: sudo -h | -K | -k | -V\nusage: sudo -l [-AknS] [-g group] [-h host] [-p prompt] [-U user] [-u user] [command]\nusage: sudo [-AbEHknPS] [-u user] [command]\n");
  const cmd = a[0] === "-i" || a[0] === "-s" ? "/bin/bash" : where(a[0], w) ?? a[0];
  if (!cmd.startsWith("/")) return err(`sudo: ${a[0]}: command not found\n`);
  // A password is asked before the refusal; without a terminal there is nowhere to ask.
  if (!w.pty && w.who.uid) return err(args.some((x) => /^-n/.test(x)) ? "sudo: a password is required\n" : args.some((x) => /^-\w*S/.test(x)) ? `[sudo] password for ${w.who.user}: Sorry, try again.\n[sudo] password for ${w.who.user}: \nsudo: no password was provided\nsudo: 1 incorrect password attempt\n` : /^(20\.04|22\.04|24\.04|12)$/.test(w.os.version) ? "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\n" + (w.os.version === "20.04" ? "" : "sudo: a password is required\n") : "sudo: no tty present and no askpass program specified\n");
  return err(`Sorry, user ${w.who.user} is not allowed to execute '${[cmd, ...a.slice(1)].join(" ")}' as root on ${h}.\n`);
}

// Where a command is installed: this list, a daemon of this host, or a file in the world.
export function where(name: string, w: World): string | null {
  if (name.includes("/")) return w.meta(absPath(name, w.who.cwd))?.type === "file" ? name : null;
  for (const d of ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"]) { const m = w.meta(`${d}/${name}`); if (m && m.type !== "dir" && m.mode & 0o111) return `${d}/${name}`; }
  return null;
}
const BUILTIN = new Set(["[", "[[", ":", ".", "alias", "bg", "cd", "echo", "eval", "exec", "exit", "export", "false", "fg", "hash", "help", "compgen", "complete", "declare", "let", "local", "readonly", "return", "shift", "shopt", "times", "trap", "typeset", "unalias", "break", "continue", "builtin", "command", "dirs", "pushd", "popd", "history", "jobs", "kill", "printf", "pwd", "read", "set", "source", "test", "true", "type", "ulimit", "umask", "unset", "wait", "disown", "suspend", "mapfile", "enable", "caller", "bind", "getopts", "logout"]);
export const PKG: [string, string, string][] = [["adduser", "3.118ubuntu5", "add and remove users and groups"], ["apt", "2.4.12", "commandline package manager"], ["base-files", "12ubuntu4.7", "Debian base system miscellaneous files"], ["bash", "5.1-6ubuntu1.1", "GNU Bourne Again SHell"], ["coreutils", "8.32-4.1ubuntu1.2", "GNU core utilities"], ["cron", "3.0pl1-137ubuntu3", "process scheduling daemon"], ["curl", "7.81.0-1ubuntu1.18", "command line tool for transferring data with URL syntax"], ["git", "1:2.34.1-1ubuntu1.11", "fast, scalable, distributed revision control system"], ["libc6:amd64", "2.35-0ubuntu3.8", "GNU C Library: Shared libraries"], ["net-tools", "1.60+git20181103.0eebece-1ubuntu5", "NET-3 networking toolkit"], ["openssh-server", "1:8.9p1-3ubuntu0.10", "secure shell (SSH) server, for secure access from remote machines"], ["openssl", "3.0.2-0ubuntu1.18", "Secure Sockets Layer toolkit - cryptographic utility"], ["python3", "3.10.6-1~22.04.1", "interactive high-level object-oriented language"], ["rsyslog", "8.2112.0-2ubuntu2.2", "reliable system and kernel logging daemon"], ["sudo", "1.9.9-1ubuntu2.4", "Provide limited super user privileges to specific users"], ["systemd", "249.11-0ubuntu3.12", "system and service manager"], ["wget", "1.21.2-2ubuntu1.1", "retrieves files from the web"]];
// The same packages on the other releases.
const PKG_OF: Record<string, string[]> = {
  "20.04": ["3.118ubuntu2", "2.0.10", "11ubuntu5.8", "5.0-6ubuntu1.2", "8.30-3ubuntu2", "3.0pl1-136ubuntu1", "7.68.0-1ubuntu2.24", "1:2.25.1-1ubuntu3.13", "2.31-0ubuntu9.16", "1.60+git20180626.aebd88e-1ubuntu1", "1:8.2p1-4ubuntu0.11", "1.1.1f-1ubuntu2.23", "3.8.2-0ubuntu2", "8.2001.0-1ubuntu1.3", "1.8.31-1ubuntu1.5", "245.4-4ubuntu3.24", "1.20.3-1ubuntu2.1"],
  "24.04": ["3.137ubuntu1", "2.7.14build2", "13ubuntu10.1", "5.2.21-2ubuntu4", "9.4-3ubuntu6", "3.0pl1-184ubuntu2", "8.5.0-2ubuntu10.4", "1:2.43.0-1ubuntu7.1", "2.39-0ubuntu8.3", "2.10-0.1ubuntu4", "1:9.6p1-3ubuntu13.5", "3.0.13-0ubuntu3.4", "3.12.3-0ubuntu2", "8.2312.0-3ubuntu9", "1.9.15p5-3ubuntu5", "255.4-1ubuntu8.4", "1.21.4-1ubuntu4.1"],
  "12": ["3.134", "2.6.1", "12.4+deb12u7", "5.2.15-2+b7", "9.1-1", "3.0pl1-162", "7.88.1-10+deb12u7", "1:2.39.5-0+deb12u1", "2.36-9+deb12u8", "2.10-0.1", "1:9.2p1-2+deb12u3", "3.0.14-1~deb12u2", "3.11.2-1+b1", "8.2302.0-1", "1.9.13p3-1+deb12u1", "252.30-1~deb12u2", "1.21.3-1+b2"],
  "7": ["3.113", "1.0.1", "7-9.2009", "4.2.46-35.el7", "8.22-24.el7", "1.4.11-24.el7", "7.29.0-59.el7", "1.8.3.1-25.el7", "2.17-326.el7", "2.0-0.25.el7", "7.4p1-23.el7", "1.0.2k-26.el7", "3.6.8-21.el7", "8.24.0-57.el7", "1.8.23-10.el7", "219-78.el7", "1.14-18.el7"],
};
export const packagesOf = (os: { version: string }): [string, string, string][] => PKG.map((p, i) => [p[0], PKG_OF[os.version]?.[i] ?? p[1], p[2]]);
const target = (args: string[]): { host: string; port: number; url: string } | null => {
  const u = args.find((a, i) => !a.startsWith("-") && !/^-(o|H|d|X|A|u|m|T|F|x|e|b|O|t|T|U|P)$|^--(max-time|connect-timeout|data|header|output|user-agent|timeout|tries)$/.test(args[i - 1] ?? "") && /[.:/]|localhost/.test(a));
  const m = u ? /^(?:(\w+):\/\/)?(?:[^@/]*@)?(\[[^\]]+\]|[^:/?#]+)(?::(\d+))?/.exec(u) : null;
  return m ? { host: m[2], port: Number(m[3] ?? (m[1] === "https" ? 443 : m[1] === "ftp" ? 21 : 80)), url: u! } : null;
};
const isIp = (h: string) => /^\d+\.\d+\.\d+\.\d+$/.test(h);
const local = (h: string, w: World) => h === "localhost" || h.startsWith("127.") || h === w.net.ip || h === w.who.host || h === w.who.host.split(".")[0];

// The network: names outside do not resolve and addresses do not answer, as behind an egress filter.
// The text says how long it took, so the answer must take that long.
function netClient(tool: string, args: string[], w: World): ShellOut | null {
  const r = netAnswer(tool, args, w);
  if (!r) return r;
  const t = r.stdout + r.stderr, wait = /after (\d+) (?:ms|milliseconds)/.exec(t), pings = /(\d+) packets transmitted.*time (\d+)ms/s.exec(t);
  const ms = pings ? Number(pings[2]) + (/100% packet loss/.test(t) ? 10_000 : 2) : wait ? Number(wait[1]) : /No route to host/.test(t) ? 3_070 : /resolv|no servers could/.test(t) ? 5_010 : 0;
  return ms > 60 ? { ...r, ms: Math.min(ms, 25_000) } : r;
}
function netAnswer(tool: string, args: string[], w: World): ShellOut | null {
  const v0 = versionsOf(w.os);
  if (tool === "ssh" && args[0] === "-V") return err(v0.ssh + "\n", 0);
  if (args.includes("--version") || args.includes("-V")) return ok(tool === "curl" ? `curl ${v0.curl} (x86_64-pc-linux-gnu) libcurl/${v0.curl} OpenSSL/${v0.openssl.split(" ")[0]} zlib/1.2.11 nghttp2/1.43.0 librtmp/2.3\nProtocols: dict file ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt pop3 pop3s rtmp rtsp scp sftp smb smbs smtp smtps telnet tftp \n` : tool === "wget" ? `GNU Wget ${v0.wget} built on linux-gnu.\n` : `${tool}\n`);
  const quiet = args.some((a) => /^-[a-zA-Z]*s|^--silent$/.test(a)) && !args.some((a) => /^-[a-zA-Z]*S|^--show-error$/.test(a));
  if (tool === "curl" || tool === "wget") {
    const t = target(args);
    if (!t) return tool === "curl" ? err("curl: try 'curl --help' or 'curl --manual' for more information\n", 2) : err("wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n");
    if (/^file:\/\//.test(t.url) && tool === "curl") { const p = t.url.replace(/^file:\/\/(localhost)?/, ""), c = w.denied(p) ? null : w.read(p); return c === null ? err(quiet ? "" : `curl: (37) Couldn't open file ${p}\n`, 37) : ok(c); }
    const up = local(t.host, w) && w.ports().some((p) => p.port === t.port);
    const web = up && w.ports().find((p) => p.port === t.port && /apache|nginx|java|httpd|node/.test(p.name));
    if (web) {
      const page = `<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>403 Forbidden</title>\n</head><body>\n<h1>Forbidden</h1>\n<p>You don't have permission to access this resource.</p>\n</body></html>\n`, head = `HTTP/1.1 403 Forbidden\r\nDate: ${new Date(w.now).toUTCString()}\r\nServer: ${w.http}\r\nContent-Length: ${page.length}\r\nContent-Type: text/html; charset=iso-8859-1\r\n\r\n`, f = args.filter((a) => /^-[a-zA-Z]+$/.test(a)).join("");
      if (tool === "wget") return err(`--${new Date(w.now).toISOString().slice(0, 19).replace("T", " ")}--  ${t.url}\nConnecting to ${t.host}:${t.port}... connected.\nHTTP request sent, awaiting response... 403 Forbidden\n${new Date(w.now).toISOString().slice(0, 19).replace("T", " ")} ERROR 403: Forbidden.\n`, 8);
      const wo = args[args.findIndex((a) => a === "-w" || a === "--write-out") + 1];
      if (/f/.test(f)) return err(quiet ? "" : "curl: (22) The requested URL returned error: 403\n", 22);
      return ok((/I/.test(f) ? head : /i/.test(f) ? head + page : /o/.test(f) ? "" : page) + (args.some((a) => a === "-w" || a === "--write-out") ? wo.replace(/%\{http_code\}|%\{response_code\}/g, "403").replace(/%\{[^}]*\}/g, "").replace(/\\n/g, "\n") : ""));
    }
    if (up) return tool === "curl" ? err(quiet ? "" : `curl: (52) Empty reply from server\n`, 52) : err(`Connecting to ${t.host}:${t.port}... connected.\nHTTP request sent, awaiting response... No data received.\n`, 4);
    const lim = Number(args[args.findIndex((a) => a === "-m" || a === "--max-time" || a === "--connect-timeout") + 1]) || 0;
    if (tool === "curl") return local(t.host, w) ? err(quiet ? "" : `curl: (7) Failed to connect to ${t.host} port ${t.port} after 0 ms: Connection refused\n`, 7) : isIp(t.host) ? err(quiet ? "" : lim ? `curl: (28) Connection timed out after ${lim * 1_000 + 1} milliseconds\n` : `curl: (7) Failed to connect to ${t.host} port ${t.port} after 3066 ms: No route to host\n`, lim ? 28 : 7) : err(quiet ? "" : `curl: (6) Could not resolve host: ${t.host}\n`, 6);
    const head = `--${new Date(w.now).toISOString().slice(0, 19).replace("T", " ")}--  ${/^\w+:\/\//.test(t.url) ? t.url : `http://${t.url}/`}\n`, q = args.some((a) => /^-\w*q/.test(a));
    return err(q ? "" : isIp(t.host) || local(t.host, w) ? `${head}Connecting to ${t.host}:${t.port}... failed: ${local(t.host, w) ? "Connection refused" : "No route to host"}.\n` : `${head}Resolving ${t.host} (${t.host})... failed: Temporary failure in name resolution.\nwget: unable to resolve host address \u2018${t.host}\u2019\n`, 4);
  }
  const names = args.filter((a) => !a.startsWith("-")), h = (names.filter((a) => /[.]|localhost/.test(a)).at(tool === "ping" ? -1 : 0) ?? names[0] ?? "").replace(/^.*@/, "").replace(/:.*$/, "");
  if (tool === "ping") {
    if (!h) return err("ping: usage error: Destination address required\n");
    if (!isIp(h) && !local(h, w)) return err(`ping: ${h}: Temporary failure in name resolution\n`, 2);
    const glued = args.map((a) => /^-\w*c(\d+)$/.exec(a)?.[1]).find(Boolean), n = Math.min(Number(glued ?? args[args.findIndex((a) => /^-\w*c$/.test(a)) + 1]) || 4, 10), rtt = Array.from({ length: n }, (_x, i) => 31 + ((i * 17) % 40)), avg = Math.round(rtt.reduce((a, b) => a + b, 0) / n), ms = (x: number) => (x / 1_000).toFixed(3), near = local(h, w) || h === w.net.gw;
    return ok(`PING ${h} (${h}) 56(84) bytes of data.\n${near ? Array.from({ length: n }, (_x, i) => `64 bytes from ${h}: icmp_seq=${i + 1} ttl=64 time=0.${String(31 + ((i * 17) % 40)).padStart(3, "0")} ms\n`).join("") : ""}\n--- ${h} ping statistics ---\n${n} packets transmitted, ${near ? n : 0} received, ${near ? 0 : 100}% packet loss, time ${(n - 1) * 1_023}ms\n${near ? `rtt min/avg/max/mdev = ${ms(Math.min(...rtt))}/${ms(avg)}/${ms(Math.max(...rtt))}/${ms(Math.round(Math.sqrt(rtt.reduce((a, b) => a + (b - avg) ** 2, 0) / n)))} ms\n` : "\n"}`, near ? 0 : 1);
  }
  if (tool === "dig" || tool === "nslookup" || tool === "host") return ok(tool === "dig" ? `\n; <<>> DiG ${({ "20.04": "9.18.28-0ubuntu0.20.04.1-Ubuntu", "24.04": "9.18.28-0ubuntu0.24.04.1-Ubuntu", "12": "9.18.28-1~deb12u2-Debian", "7": "9.11.4-P2-RedHat-9.11.4-26.P2.el7_9.15" } as Record<string, string>)[w.os.version] ?? "9.18.28-0ubuntu0.22.04.1-Ubuntu"} <<>> ${args.join(" ")}\n;; global options: +cmd\n;; no servers could be reached\n\n` : ";; connection timed out; no servers could be reached\n\n", 9);
  if (!h) return err(tool === "ssh" ? "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface]\n           [-b bind_address] [-c cipher_spec] [-D [bind_address:]port]\n           destination [command [argument ...]]\n" : `usage: ${tool} host port\n`, tool === "ssh" ? 255 : 1);
  const port = tool === "ssh" || tool === "scp" || tool === "sftp" || tool === "rsync" ? Number(args[args.findIndex((a) => a === "-p" || a === "-P") + 1]) || 22 : Number(names.at(-1)) || 23;
  if (tool === "ssh-keyscan") { const t = args.filter((x) => !x.startsWith("-")).at(-1) ?? ""; return local(t, w) ? ok(["rsa", "ecdsa", "ed25519"].map((k) => w.read(`/etc/ssh/ssh_host_${k}_key.pub`)).filter((l) => l !== null).map((l) => `${t} ${l!.split(" ").slice(0, 2).join(" ")}\n`).join("")) : ok("", 1); }
  if (tool === "ssh" || tool === "scp" || tool === "sftp" || tool === "rsync") return err(isIp(h) || local(h, w) ? `ssh: connect to host ${h} port ${port}: ${local(h, w) && port !== 22 ? "Connection refused" : local(h, w) ? "@" : "No route to host"}\n`.replace(/^ssh: connect.*@\n$/, "Host key verification failed.\n") : `ssh: Could not resolve hostname ${h}: Temporary failure in name resolution\n`, 255);
  const open = local(h, w) && w.ports().some((p) => p.port === port), v = args.some((a) => /v/.test(a) && a.startsWith("-"));
  if (tool === "telnet") return { stdout: `Trying ${h}...\n`, stderr: open ? "Connected.\nConnection closed by foreign host.\n" : `telnet: Unable to connect to remote host: ${local(h, w) ? "Connection refused" : "No route to host"}\n`, exit_code: 1 };
  return open ? err(v ? `Connection to ${h} ${port} port [tcp/*] succeeded!\n` : "", 0) : err(v ? `nc: connect to ${h} port ${port} (tcp) failed: ${local(h, w) ? "Connection refused" : "No route to host"}\n` : "");
}

const miss = (tool: string, p: string, verb = "cannot access") => `${tool}: ${verb} '${p}': No such file or directory\n`;
// null: this file has no answer (the emulator or `installed` below decides).
export function hostCmd(tool: string, args: string[], w: World): ShellOut | null {
  const fl = args.filter((a) => /^-./.test(a)).join(""), rest = args.filter((a) => !/^-./.test(a)), at = (p: string) => absPath(p, w.who.cwd);
  const each = (fn: (p: string) => string | null, need = `${tool}: missing operand\nTry '${tool} --help' for more information.\n`): ShellOut => { if (!rest.length) return err(need); const e = rest.map(fn).filter((x) => x !== null).join(""); return { stdout: "", stderr: e, exit_code: e ? 1 : 0 }; };
  if (args[0] === "--help" && !BUILTIN.has(tool) && where(tool, w)) return ok(`Usage: ${tool} [OPTION]...${tool === "ls" ? " [FILE]...\nList information about the FILEs (the current directory by default).\nSort entries alphabetically if none of -cftuvSUX nor --sort is specified." : ""}\n`);
  // A name without a file behind it is not a command here, whatever this table could say about it.
  if (!BUILTIN.has(tool) && tool !== "ll" && !tool.includes("/") && !where(tool, w)) return err(`bash: ${tool}: command not found\n`, 127);
  switch (tool) {
    case "ls": return ls(args, w);
    case "ll": return null;
    case "stat": return stat(args, w);
    case "df": return df(args, w);
    case "ip": return ip(args, w);
    case "ss": case "netstat": return sockets(tool, args, w);
    case "systemctl": return systemctl(args, w);
    case "service": return rest[1] === "status" && rest[0] ? systemctl(["status", rest[0]], w) : rest.length < 2 ? err("Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]\n") : systemctl([rest[1], rest[0]], w);
    case "top": return /b/.test(fl) ? ok(top(w)) : w.tty ? ok(top(w)) : err("top: failed tty get\n");
    case "id": {
      const u = rest[0] ?? w.who.user, i = w.ids(u);
      if (!i) return err(`id: \u2018${u}\u2019: no such user\n`);
      if (fl.includes("G")) return ok(i.groups.map(([n, g]) => (fl.includes("n") ? g : n)).join(" ") + "\n");
      if (fl.includes("u") || fl.includes("g")) return ok(`${fl.includes("n") ? (fl.includes("g") ? i.groups[0][1] : u) : fl.includes("g") ? i.gid : i.uid}\n`);
      return ok(`uid=${i.uid}(${u}) gid=${i.gid}(${i.groups[0][1]}) groups=${i.groups.map(([n, g]) => `${n}(${g})`).join(",")}\n`);
    }
    case "groups": { const u = rest[0] ?? w.who.user, i = w.ids(u); return i ? ok(`${rest[0] ? `${u} : ` : ""}${i.groups.map(([, g]) => g).join(" ")}\n`) : err(`groups: \u2018${u}\u2019: no such user\n`); }
    case "uname": {
      const f = fl.replace(/-/g, "").replace(/^(all)$/, "a") || "s", all = unameA(w.who.host, w.os);
      if (f.includes("a")) return ok(all + "\n");
      if (/[^snrvmpio]/.test(f)) return err(`uname: invalid option -- '${/[^snrvmpio]/.exec(f)![0]}'\nTry 'uname --help' for more information.\n`);
      return ok(([["s", "Linux"], ["n", w.who.host], ["r", w.os.kernel], ["v", w.os.build], ["m", "x86_64"], ["p", "x86_64"], ["i", "x86_64"], ["o", "GNU/Linux"]] as const).filter(([k]) => f.includes(k)).map(([, v]) => v).join(" ") + "\n");
    }
    case "hostname": return rest.length ? err("hostname: you must be root to change the host name\n") : ok(`${fl.includes("I") ? (w.container ? "172.17.0.3 " : w.net.ip + " ") : fl.includes("i") ? w.net.ip : fl.includes("s") ? w.who.host.split(".")[0] : fl.includes("d") ? w.who.host.split(".").slice(1).join(".") : w.who.host}\n`);
    case "whoami": return ok(w.who.user + "\n");
    case "pwd": return ok(w.who.cwd + "\n");
    case "tty": return w.pty ? ok("/dev/pts/4\n") : ok("not a tty\n", 1);
    case "logname": return w.login ? ok(w.who.user + "\n") : err("logname: no login name\n");
    case "last": { const n = Number(/-n?(\d+)/.exec(args.join(" ").replace(/-n /, "-n"))?.[1] ?? 0), pick = rest.filter((x) => !/^\d+$/.test(x)), l = w.last().split("\n"), rows = l.filter((x) => x && !x.startsWith("wtmp")).filter((x) => !pick.length || pick.some((u) => x.startsWith(u + " "))); return ok([...(n ? rows.slice(0, n) : rows), "", l.find((x) => x.startsWith("wtmp")) ?? ""].join("\n") + "\n"); }
    case "lastlog": return ok("Username         Port     From             Latest\n" + (w.read("/etc/passwd") ?? "").split("\n").filter(Boolean).map((l) => l.split(":")[0]).map((u) => { const r = w.last().split("\n").find((x) => x.startsWith(u + " ")); return r ? `${u.padEnd(16)} ${(r.split(/\s+/)[1] ?? "").padEnd(8)} ${(r.split(/\s+/)[2] ?? "").padEnd(16)} ${(() => { const m = /(\w{3}) (\w{3}) +(\d+) (\d\d:\d\d)/.exec(r)!, y = new Date(w.now).getUTCFullYear(), at = Date.parse(`${m[2]} ${m[3]} ${y} ${m[4]} UTC`); return `${m[1]} ${m[2]} ${m[3].padStart(2)} ${m[4]}:07 +0000 ${at > w.now + 86_400_000 ? y - 1 : y}`; })()}\n` : `${u.padEnd(42)}**Never logged in**\n`; }).join(""));
    case "history": return ok(w.history.map((h, i) => `${String(i + 1).padStart(5)}  ${h}\n`).join(""));
    case "which": { const f = rest.map((r) => where(r, w)); return ok(f.filter(Boolean).map((x) => x + "\n").join(""), f.every(Boolean) && rest.length ? 0 : 1); }
    case "whereis": return ok(rest.map((r) => `${r}:${where(r, w) ? ` ${where(r, w)}` : ""}\n`).join(""));
    case "type": case "command": { if (tool === "command" && !/^-[vV]$/.test(args[0] ?? "")) return null; let e = "", o = "", c = 0; for (const r of rest) { const p = BUILTIN.has(r) ? r : where(r, w); if (p) o += tool === "command" ? p + "\n" : BUILTIN.has(r) ? `${r} is a shell builtin\n` : `${r} is ${p}\n`; else { c = 1; if (tool === "type") e += `bash: type: ${r}: not found\n`; } } return { stdout: o, stderr: e, exit_code: c }; }
    case "mount": { if (rest.length) return err("mount: only root can do that\n", 1); return ok((w.read("/proc/mounts") ?? "").split("\n").filter(Boolean).map((l) => { const [d, p, t, o] = l.split(" "); return `${d} on ${p} type ${t} (${o})\n`; }).join("")); }
    case "lsblk": { const s = human(disk(w).total * 1_024 / 0.9687); return ok(`NAME    MAJ:MIN RM   SIZE RO TYPE MOUNTPOINT${/^(20\.04|7)$/.test(w.os.version) ? "" : "S"}\nvda     252:0    0 ${s.padStart(6)}  0 disk \n\u251c\u2500vda1  252:1    0 ${human(disk(w).total * 1_024).padStart(6)}  0 part /\n\u251c\u2500vda14 252:14   0     4M  0 part \n\u2514\u2500vda15 252:15   0   106M  0 part /boot/efi\n`); }
    case "lscpu": { const c = w.read("/proc/cpuinfo") ?? "", g = (k: string) => new RegExp(`^${k}\\s*: (.*)$`, "m").exec(c)?.[1] ?? "", n = w.machine.cpus; return ok(([["Architecture", "x86_64"], ["  CPU op-mode(s)", "32-bit, 64-bit"], ["  Address sizes", g("address sizes")], ["  Byte Order", "Little Endian"], ["CPU(s)", n], ["  On-line CPU(s) list", `0-${n - 1}`], ["Vendor ID", g("vendor_id")], ["  Model name", g("model name")], ["    CPU family", g("cpu family")], ["    Model", g("model")], ["    Thread(s) per core", 1], ["    Core(s) per socket", 1], ["    Socket(s)", n], ["    Stepping", g("stepping")], ["    BogoMIPS", g("bogomips")], ["    Flags", g("flags")], ["Virtualization features", ""], ["  Hypervisor vendor", "KVM"], ["  Virtualization type", "full"]] as [string, string | number][]).filter(([k, v]) => v !== "" || !/^(20\.04|7)$/.test(w.os.version)).map(([k, v]) => `${((/^(20\.04|7)$/.test(w.os.version) ? k.trim() : k) + ":").padEnd(33)}${v}\n`).join("")); }
    case "systemd-detect-virt": return ok(w.container ? "docker\n" : "kvm\n");
    case "dmesg": return w.who.uid ? err("dmesg: read kernel buffer failed: Operation not permitted\n") : ok(w.as("root").read("/var/log/dmesg") ?? "");
    case "journalctl": { if (w.denied("/var/log/auth.log")) return err("No journal files were opened due to insufficient permissions.\n"); const n = Number(/-n ?(\d+)/.exec(args.join(" "))?.[1] ?? (fl.includes("e") || fl.includes("x") ? 1_000 : 1_000)), u = /-u ?(\S+)/.exec(args.join(" "))?.[1]?.replace(/\.service$/, ""); const l = (u && !/^sshd?$/.test(u) ? w.read("/var/log/syslog")!.split("\n").filter((x) => x.toLowerCase().includes(u.toLowerCase())) : (w.read("/var/log/auth.log") ?? "").split("\n")).filter(Boolean); return ok(l.length ? l.slice(-n).join("\n") + "\n" : "-- No entries --\n"); }
    case "crontab": if (fl.includes("e")) return err(`no crontab for ${w.who.user} - using an empty one\nError opening terminal: unknown.\ncrontab: "/usr/bin/sensible-editor" exited with status 1\n`); if (fl.includes("l")) return err(`no crontab for ${w.who.user}\n`); return fl.includes("r") ? err(`no crontab for ${w.who.user}\n`) : rest.length ? err(`You (${w.who.user}) are not allowed to use this program (crontab)\nSee crontab(1) for more information\n`) : null;
    case "hostnamectl": return ok(` Static hostname: ${w.who.host}\n       Icon name: computer-vm\n         Chassis: vm\n      Machine ID: ${w.read("/etc/machine-id")!.trim()}\n         Boot ID: ${createHash("md5").update(String(w.machine.boot(w.now)) + w.net.mac).digest("hex")}\n  Virtualization: kvm\nOperating System: ${w.os.pretty}\n          Kernel: Linux ${w.os.kernel}\n    Architecture: x86-64\n${/^(20\.04|7)$/.test(w.os.version) ? "" : " Hardware Vendor: QEMU\n  Hardware Model: Standard PC _i440FX + PIIX, 1996_\n"}`);
    case "timedatectl": { const t = when(w.now); return ok(`               Local time: ${t}\n           Universal time: ${t}\n                 RTC time: ${t.replace(/ UTC$/, "")}\n                Time zone: Etc/UTC (UTC, +0000)\nSystem clock synchronized: yes\n              NTP service: active\n          RTC in local TZ: no\n`); }
    case "lsb_release": { const r: [string, string, string][] = [["i", "Distributor ID", w.os.id === "debian" ? "Debian" : "Ubuntu"], ["d", "Description", w.os.pretty], ["r", "Release", w.os.version], ["c", "Codename", w.os.codename]], f = fl.replace(/-/g, ""), pick = r.filter(([k]) => f.includes("a") || f.includes(k)); return { stdout: pick.map(([, k, v]) => (f.includes("s") ? v : `${k}:\t${v}`) + "\n").join(""), stderr: "No LSB modules are available.\n", exit_code: 0 }; }
    case "ifconfig": { const d = (w.read("/proc/net/dev") ?? "").split("\n"), n = (i: number) => d[i]?.split(":")[1]?.trim().split(/\s+/) ?? []; const e = n(3), l = n(2); return ok(`eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet ${w.net.ip}  netmask 255.255.255.0  broadcast ${w.net.ip.replace(/\d+$/, "255")}\n        ether ${w.net.mac}  txqueuelen 1000  (Ethernet)\n        RX packets ${e[1]}  bytes ${e[0]} (${(Number(e[0]) / 1e9).toFixed(1)} GB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n        TX packets ${e[9]}  bytes ${e[8]} (${(Number(e[8]) / 1e9).toFixed(1)} GB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n        loop  txqueuelen 1000  (Local Loopback)\n        RX packets ${l[1]}  bytes ${l[0]} (${(Number(l[0]) / 1e6).toFixed(1)} MB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n        TX packets ${l[9]}  bytes ${l[8]} (${(Number(l[8]) / 1e6).toFixed(1)} MB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n`); }
    case "route": return ok(`Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n${(fl.includes("n") ? "0.0.0.0" : "default").padEnd(15)} ${w.net.gw.padEnd(15)} 0.0.0.0         UG    0      0        0 eth0\n${w.net.ip.replace(/\d+$/, "0").padEnd(15)} 0.0.0.0         255.255.255.0   U     0      0        0 eth0\n`);
    case "arp": if (fl.includes("a")) return ok(`${fl.includes("n") ? "?" : "_gateway"} (${w.net.gw}) at ${/(00:1c:\S+)/.exec(w.read("/proc/net/arp") ?? "")?.[1]} [ether] on eth0\n`); return ok(`Address                  HWtype  HWaddress           Flags Mask            Iface\n${w.net.gw.padEnd(24)} ether   ${/(00:1c:\S+)/.exec(w.read("/proc/net/arp") ?? "")?.[1]}   C                     eth0\n`);
    case "curl": case "wget": case "ping": case "dig": case "nslookup": case "host": case "ssh": case "ssh-keyscan": case "scp": case "sftp": case "rsync": case "nc": case "telnet": return netClient(tool, args, w);
    case "getent": { const f = ({ passwd: "/etc/passwd", group: "/etc/group", hosts: "/etc/hosts" } as Record<string, string>)[rest[0] ?? ""]; if (!f) return ok("", 1); const l = (w.read(f) ?? "").split("\n").filter((x) => x && !x.startsWith("#")), hit = rest[1] ? l.filter((x) => (rest[0] === "hosts" ? x.split(/\s+/).includes(rest[1]) : x.split(":")[0] === rest[1] || x.split(":")[2] === rest[1])) : l; return ok(hit.map((x) => x + "\n").join(""), hit.length ? 0 : 2); }
    case "touch": return each((p) => { const a = at(p); if (w.meta(a)) return w.denied(a, "w") ? `touch: cannot touch '${p}': Permission denied\n` : null; const e = w.write(a, ""); return e && `touch: cannot touch '${p}': ${e}\n`; }, "touch: missing file operand\nTry 'touch --help' for more information.\n");
    case "mkdir": return each((p) => { const a = at(p); if (fl.includes("p")) { let e: string | null = null, q = ""; for (const s of a.split("/").filter(Boolean)) { q += "/" + s; if (!w.isDir(q)) e = e ?? w.mkdir(q); } return e && `mkdir: cannot create directory \u2018${p}\u2019: ${e}\n`; } const e = w.mkdir(a); return e && `mkdir: cannot create directory \u2018${p}\u2019: ${e}\n`; });
    case "rmdir": return each((p) => { const e = w.isDir(at(p)) ? w.remove(at(p)) : w.meta(at(p)) ? "Not a directory" : "No such file or directory"; return e && `rmdir: failed to remove '${p}': ${e}\n`; });
    case "rm": {
      const rec = /r|R/.test(fl), force = fl.includes("f");
      if (!rest.length) return force ? ok("") : err("rm: missing operand\nTry 'rm --help' for more information.\n");
      if (rec && rest.some((p) => at(p) === "/") && !args.includes("--no-preserve-root")) return err("rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n");
      let n = 0;
      const del = (p: string, a: string): string => { const m = w.meta(a); if (!m) return force ? "" : `rm: cannot remove '${p}': No such file or directory\n`; if (m.type !== "dir") { const e = w.remove(a); return e ? `rm: cannot remove '${p}': ${e}\n` : ""; } if (!rec) return `rm: cannot remove '${p}': Is a directory\n`; if (n++ > 3_000) return ""; const inner = w.denied(a) ? `rm: cannot remove '${p}': Permission denied\n` : w.list(a).sort().map((c) => del(`${p.replace(/\/$/, "")}/${c}`, `${a === "/" ? "" : a}/${c}`)).join(""); const e = inner ? null : w.remove(a); return inner + (e ? `rm: cannot remove '${p}': ${e}\n` : ""); };
      const e = rest.map((p) => del(p, at(p))).join("");
      return { stdout: "", stderr: e, exit_code: e ? 1 : 0 };
    }
    case "cp": case "mv": {
      if (rest.length < 2) return err(rest.length ? `${tool}: missing destination file operand after '${rest[0]}'\nTry '${tool} --help' for more information.\n` : `${tool}: missing file operand\nTry '${tool} --help' for more information.\n`);
      const dst = rest.at(-1)!, into = w.isDir(at(dst));
      let e = "";
      for (const p of rest.slice(0, -1)) { const a = at(p), m = w.meta(a); if (!m) { e += tool === "cp" ? `cp: cannot stat '${p}': No such file or directory\n` : `mv: cannot stat '${p}': No such file or directory\n`; continue; } if (m.type === "dir") { e += tool === "cp" && !/[rRa]/.test(fl) ? `cp: -r not specified; omitting directory '${p}'\n` : `${tool}: cannot create directory '${dst}': Permission denied\n`; continue; } if (w.denied(a)) { e += `${tool}: cannot open '${p}' for reading: Permission denied\n`; continue; } const to = into ? `${at(dst).replace(/\/$/, "")}/${a.split("/").pop()}` : at(dst), r = w.write(to, w.bytes(a) ?? ""); if (r) { e += `${tool}: cannot create regular file '${into ? `${dst.replace(/\/$/, "")}/${a.split("/").pop()}` : dst}': ${r}\n`; continue; } if (m.mode & 0o111) w.chmod(to, m.mode & 0o777); if (tool === "mv") { const x = w.remove(a); if (x) e += `mv: cannot remove '${p}': ${x}\n`; } }
      return { stdout: "", stderr: e, exit_code: e ? 1 : 0 };
    }
    case "chmod": { const mode = args.find((a) => /^[0-7]{3,4}$|^[ugoa]*[+=-][rwxst]+$/.test(a)), files = args.filter((a) => a !== mode && !/^-[Rvf]+$/.test(a)); if (!mode || !files.length) return err("chmod: missing operand\nTry 'chmod --help' for more information.\n"); let e = ""; for (const p of files) { const m = w.meta(at(p)); let n = m?.mode ?? 0; if (/^\d/.test(mode)) n = parseInt(mode, 8); else { const x = /^([ugoa]*)([+=-])([rwxst]+)$/.exec(mode)!, who = !x[1] || x[1].includes("a") ? "ugo" : x[1]; for (const c of who) { const s = { u: 6, g: 3, o: 0 }[c as "u"]!; let b = 0; for (const k of x[3]) b |= ({ r: 4, w: 2, x: 1 } as Record<string, number>)[k] ?? 0; n = x[2] === "+" ? n | (b << s) : x[2] === "-" ? n & ~(b << s) : (n & ~(7 << s)) | (b << s); } if (x[3].includes("s") && x[2] === "+") n |= 0o4000; } const r = m ? w.chmod(at(p), n) : null; e += !m ? miss("chmod", p) : r ? `chmod: changing permissions of '${p}': ${r}\n` : ""; } return { stdout: "", stderr: e, exit_code: e ? 1 : 0 }; }
    case "chown": case "chgrp": if (w.who.uid === 0 && rest.length > 1) {
      const [u, g = ""] = tool === "chown" ? rest[0].split(/[:.]/) : ["", rest[0]], groups = (w.read("/etc/group") ?? "").split("\n").map((l) => l.split(":"));
      const name = (x: string, l: string[][]) => (/^\d+$/.test(x) ? l.find((y) => y[2] === x)?.[0] ?? x : x ? l.find((y) => y[0] === x)?.[0] ?? null : ""), un = name(u, (w.read("/etc/passwd") ?? "").split("\n").map((l) => l.split(":"))), gn = name(g, groups);
      if (un === null || gn === null) return err(`${tool}: invalid ${un === null ? "user" : "group"}: '${rest[0]}'\n`);
      return each((p) => { if (p === rest[0]) return null; const e = w.chown(at(p), un, gn || (tool === "chown" && rest[0].includes(":") ? un : "")); return e ? (w.meta(at(p)) ? `${tool}: changing ownership of '${p}': ${e}\n` : miss(tool, p)) : null; });
    }
    return each((p) => (p === rest[0] ? null : w.meta(at(p)) ? `${tool}: changing ${tool === "chown" ? "ownership" : "group"} of '${p}': Operation not permitted\n` : miss(tool, p)));
    case "ln": if (rest.length === 2 && !w.isDir(at(fl.includes("s") ? absPath(rest[0], at(rest[1]).replace(/\/[^/]*$/, "") || "/") : rest[0]))) {
      const into = w.isDir(at(rest[1])), to = into ? `${at(rest[1]).replace(/\/$/, "")}/${rest[0].split("/").pop()}` : at(rest[1]), soft = fl.includes("s"), from = soft ? absPath(rest[0], to.replace(/\/[^/]*$/, "") || "/") : at(rest[0]);
      if (!soft && !w.meta(from)) return err(`ln: failed to access '${rest[0]}': No such file or directory\n`);
      if (w.meta(to) && !fl.includes("f")) return err(`ln: failed to create ${soft ? "symbolic" : "hard"} link '${rest[1]}': File exists\n`);
      const e = w.write(to, w.meta(from) && !w.denied(from) ? w.bytes(from) ?? "" : "") ?? (soft ? w.link(to, rest[0]) : null);
      return e ? err(`ln: failed to create ${soft ? "symbolic" : "hard"} link '${rest[1]}': ${e}\n`) : ok("");
    }
    return err(rest.length < 2 ? "ln: missing file operand\nTry 'ln --help' for more information.\n" : `ln: failed to create ${fl.includes("s") ? "symbolic" : "hard"} link '${rest.at(-1)}': ${w.denied(at(".."), "w") ? "Permission denied" : "Operation not permitted"}\n`);
    case "mktemp": { const d = fl.includes("d"), p = `/tmp/tmp.${createHash("sha256").update(`${w.now}|${w.who.user}|${w.list("/tmp").length}`).digest("base64url").replace(/[-_]/g, "x").slice(0, 10)}`; const e = d ? w.mkdir(p) : w.write(p, ""); if (!e) w.chmod(p, d ? 0o700 : 0o600); return e ? err(`mktemp: failed to create file via template '/tmp/tmp.XXXXXXXXXX': ${e}\n`) : ok(p + "\n"); }
    case "file": return ok(rest.map((p) => { const m = w.meta(at(p)); if (!m) return `${p}: cannot open \`${p}' (No such file or directory)\n`; if (m.type === "dir") return `${p}: ${m.mode & 0o1000 ? "sticky, " : ""}directory\n`; if (m.type === "link") return `${p}: symbolic link to ${m.link}\n`; if (m.type === "char") return `${p}: character special (1/3)\n`; if (w.denied(at(p))) return `${p}: regular file, no read permission\n`; const b = w.bytes(at(p))!; return `${p}: ${!b.length ? "empty" : b[0] === 0x7f ? "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, stripped" : b[0] === 0x1f && b[1] === 0x8b ? "gzip compressed data, from Unix" : /^#!/.test(b.subarray(0, 2).toString()) ? `${/python/.test(b.subarray(0, 40).toString()) ? "Python" : "Bourne-Again shell"} script, ASCII text executable` : /^\s*[{[]/.test(b.subarray(0, 20).toString()) ? "JSON data" : !b.length ? "empty" : b.subarray(0, 4_096).includes(0) ? "data" : "ASCII text"}\n`; }).join(""));
    case "readlink": case "realpath": { if (/^\/proc\/self\/exe$/.test(rest[0] ?? "")) return ok(`/usr/bin/${tool}\n`); const p = rest[0]; if (!p) return err(`${tool}: missing operand\n`); const m = w.meta(at(p)); if (tool === "readlink" && !/[fem]/.test(fl)) return m?.link ? ok(m.link + "\n") : ok("", 1); return m || fl.includes("m") ? ok((m?.link ? absPath(m.link, at(p).slice(0, at(p).lastIndexOf("/")) || "/") : at(p).replace(/^\/(bin|sbin|lib)(?=\/|$)/, "/usr/$1")) + "\n") : err(`${tool}: ${p}: No such file or directory\n`); }
    case "basename": return rest[0] ? ok((rest[0].replace(/\/+$/, "").split("/").pop() || "/").replace(rest[1] ? new RegExp(rest[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "$") : /$^/, "") + "\n") : err("basename: missing operand\n");
    case "dirname": return rest[0] ? ok((rest[0].replace(/\/+$/, "").includes("/") ? rest[0].replace(/\/+$/, "").replace(/\/[^/]*$/, "") || "/" : ".") + "\n") : err("dirname: missing operand\n");
    case "seq": { const n = rest.map(Number); if (!n.length || n.some(Number.isNaN)) return err(`seq: invalid floating point argument: '${rest.find((x) => Number.isNaN(Number(x))) ?? ""}'\n`); const [a, s, b] = n.length === 1 ? [1, 1, n[0]] : n.length === 2 ? [n[0], 1, n[1]] : n; const o: number[] = []; for (let x = a; s > 0 ? x <= b : s < 0 && x >= b; x += s) { o.push(x); if (o.length > 20_000) break; } return ok(o.map((x) => x + "\n").join("")); }
    case "expr": { const r = arith(args.map((a) => (a === "\\*" ? "*" : a)).join(" ")); return r === null ? err("expr: syntax error\n", 2) : ok(`${r}\n`, r === 0 ? 1 : 0); }
    case "printf": { if (!args.length) return err("bash: printf: usage: printf [-v var] format [arguments]\n", 2); const a = args.slice(1); let o = "", k = 0; do { o += args[0].replace(/%(-?\d*)([sdxXcbo%])|\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)/g, (_m, pad: string, c: string, esc: string) => { if (esc) return esc[0] === "x" ? String.fromCharCode(parseInt(esc.slice(1), 16)) : /^[0-7]/.test(esc) ? String.fromCharCode(parseInt(esc, 8)) : ({ n: "\n", t: "\t", r: "\r", "\\": "\\" } as Record<string, string>)[esc] ?? "\\" + esc; if (c === "%") return "%"; const v = a[k++] ?? (c === "s" || c === "c" ? "" : "0"), s = c === "x" ? Number(v).toString(16) : c === "X" ? Number(v).toString(16).toUpperCase() : c === "o" ? Number(v).toString(8) : c === "c" ? v[0] ?? "" : c === "d" ? String(Math.trunc(Number(v)) || 0) : v, n = Math.min(Math.abs(Number(pad) || 0), 200); return pad.startsWith("-") ? s.padEnd(n) : s.padStart(n, pad.startsWith("0") ? "0" : " "); }); } while (k > 0 && k < a.length && o.length < 20_000); return ok(o); }
    case "[[": {
      const a = args.slice(0, -1), i = a.findIndex((x) => x === "==" || x === "=" || x === "!=" || x === "=~");
      if (i !== 1) return ok("", testExpr(a, w) ? 0 : 1);
      let re: RegExp | null = null;
      try { re = a[1] === "=~" ? new VisitorRe((a[2] ?? "").slice(0, 200)) : globRe(a[2] ?? ""); } catch { return ok("", 2); }
      return ok("", (re?.test(a[0].slice(0, 2_000)) ?? false) !== (a[1] === "!=") ? 0 : 1);
    }
    case "test": case "[": { const a = tool === "[" ? args.slice(0, -1) : args; return ok("", testExpr(a, w) ? 0 : 1); }
    case "pgrep": case "pidof": { const ps = w.procs(""), re = rest[0] ?? "", hit = ps.slice(0, -1).filter((p) => (fl.includes("f") ? p.cmd : p.cmd.split(" ")[0].split("/").pop()!).includes(re)); return ok(hit.map((p) => `${p.pid}${fl.includes("a") ? ` ${p.cmd}` : fl.includes("l") ? ` ${p.cmd.split(" ")[0].split("/").pop()}` : ""}`).join(tool === "pidof" ? " " : "\n") + (hit.length ? "\n" : ""), hit.length ? 0 : 1); }
    case "kill": case "pkill": case "killall": { if (fl.includes("l")) return ok(" 1) SIGHUP\t 2) SIGINT\t 3) SIGQUIT\t 9) SIGKILL\t15) SIGTERM\n"); if (!rest.length) return err(`${tool}: usage: ${tool} [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n`, 2); const ps = w.procs(""); if (tool === "kill") return each((p) => { const x = ps.find((y) => String(y.pid) === p); return !x ? `bash: kill: (${p}) - No such process\n` : x.user !== w.who.user && w.who.uid ? `bash: kill: (${p}) - Operation not permitted\n` : null; }); const x = ps.find((y) => y.cmd.includes(rest[0])); return !x ? (tool === "killall" ? err(`${rest[0]}: no process found\n`) : ok("", 1)) : err(tool === "killall" ? `${rest[0]}(${x.pid}): Operation not permitted\n${rest[0]}: no process found\n` : `pkill: killing pid ${x.pid} failed: Operation not permitted\n`); }
    case "lsof": return err("", 1);
    case "vmstat": { const m = w.machine.mem(w.now); return ok(`procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n 1  0 ${String(m.swapTotal - m.swapFree).padStart(6)} ${String(m.free).padStart(6)} ${String(m.buffers).padStart(6)} ${String(m.cached + m.slab).padStart(6)}    0    0     3    21   44   98  1  0 99  0  0\n`); }
    case "ulimit": return ok(fl.includes("n") ? "1024\n" : fl.includes("a") ? "core file size          (blocks, -c) 0\nfile size               (blocks, -f) unlimited\nopen files                      (-n) 1024\nstack size              (kbytes, -s) 8192\nmax user processes              (-u) 15391\n" : "unlimited\n");
    case "umask": return ok("0002\n");
    case "locale": return ok("LANG=C.UTF-8\nLANGUAGE=\nLC_CTYPE=\"C.UTF-8\"\nLC_ALL=\n");
    case "getcap": { const caps: [string, string][] = w.container ? [] : w.os.id === "centos" ? [["/usr/bin/ping", "cap_net_admin,cap_net_raw+p"]] : [["/usr/bin/ping", "cap_net_raw=ep"], ["/usr/bin/mtr-packet", "cap_net_raw=ep"]]; return ok(caps.filter(([p]) => w.meta(p) && rest.some((r) => r === "/" || p === r || p.startsWith(r.replace(/\/$/, "") + "/"))).map(([p, c]) => `${p}${w.os.version === "20.04" || w.os.id === "centos" ? " = " + c.replace("=ep", "+ep").replace(/^cap/, "cap") : " " + c}\n`).join("")); }
    case "lsattr": return ok((rest.length ? rest : ["."]).flatMap((p) => (w.isDir(at(p)) && !fl.includes("d") ? w.list(at(p)).filter((n) => !n.startsWith(".")).sort().map((n) => `${p.replace(/\/$/, "")}/${n}`) : w.meta(at(p)) ? [p] : [])).map((p) => `--------------e------- ${p}\n`).join(""));
    case "chattr": return each((p) => (/^[+=]/.test(p) ? null : w.meta(at(p)) ? `chattr: Operation not permitted while setting flags on ${p}\n` : `chattr: No such file or directory while trying to stat ${p}\n`));
    case "resolvectl": case "systemd-resolve": return rest[0] === "query" || (tool === "systemd-resolve" && rest.length) ? err(`${rest.at(-1)}: resolve call failed: All attempts to contact name servers or networks failed\n`) : ok(`Global\n       Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\nresolv.conf mode: stub\n\nLink 2 (eth0)\n    Current Scopes: DNS\n         Protocols: +DefaultRoute +LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\nCurrent DNS Server: ${w.net.gw}\n       DNS Servers: ${w.net.gw}\n        DNS Domain: ${/search (\S+)/.exec(w.read("/etc/resolv.conf") ?? "")?.[1] ?? "~."}\n`);
    case "getenforce": return w.os.id === "centos" ? ok("Disabled\n") : null;
    case "lsmod": return ok("Module                  Size  Used by\ntls                   114688  0\nnls_iso8859_1          16384  1\njoydev                 32768  0\ninput_leds             16384  0\nserio_raw              20480  0\nsch_fq_codel           20480  3\nip_tables              32768  0\nx_tables               53248  1 ip_tables\nautofs4                49152  2\nvirtio_net             61440  0\nnet_failover           20480  1 virtio_net\nfailover               16384  1 net_failover\n");
    case "sysctl": { const k = rest[0] ?? "", v = k ? w.read("/proc/sys/" + k.replace(/\./g, "/")) : null; return v !== null ? ok(fl.includes("n") ? v : `${k} = ${v}`) : err(`sysctl: cannot stat /proc/sys/${k.replace(/\./g, "/")}: No such file or directory\n`, 255); }
    case "iptables": if (!w.who.uid && (/^-\w*[LS]/.test(fl) || fl.includes("list"))) return ok(/S/.test(fl) ? "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n" : ["INPUT", "FORWARD", "OUTPUT"].map((c) => `Chain ${c} (policy ACCEPT${fl.includes("v") ? " 0 packets, 0 bytes" : ""})\n${fl.includes("v") ? " pkts bytes target     prot opt in     out     source               destination         " : "target     prot opt source               destination         "}\n`).join("\n"));
    // falls through
    case "ufw": if (tool === "ufw" && !w.who.uid && (!rest[0] || rest[0] === "status")) return rest[0] ? ok("Status: inactive\n") : err("ERROR: not enough args\n");
    // falls through
    case "fdisk": case "useradd": case "userdel": case "usermod": case "visudo": case "reboot": case "shutdown": case "modprobe": case "groupadd": return w.who.uid ? err(({ iptables: "iptables v1.8.7 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)\n", ufw: "ERROR: You need to be root to run this script\n", fdisk: "fdisk: cannot open /dev/vda: Permission denied\n", visudo: "visudo: /etc/sudoers: Permission denied\n", reboot: "Failed to set wall message, ignoring: Interactive authentication required.\nFailed to reboot system via logind: Interactive authentication required.\n", shutdown: "Failed to set wall message, ignoring: Interactive authentication required.\nFailed to power off system via logind: Interactive authentication required.\n", modprobe: `modprobe: ERROR: could not insert '${rest[0] ?? ""}': Operation not permitted\n` } as Record<string, string>)[tool] ?? `${tool}: Permission denied.\n${tool}: cannot lock /etc/passwd; try again later.\n`) : err(`${tool}: Operation not permitted\n`);
    case "yum": return yum(args, w.who.uid === 0);
    case "rpm": return rpm(args, w.who.uid === 0, w.meta("/etc/machine-id")?.mtime ?? w.now);
    case "apt": case "apt-get": case "dpkg": {
      if (/version|^-v/.test(fl)) return ok(tool === "dpkg" ? "Debian 'dpkg' package management program version 1.21.1 (amd64).\nThis is free software; see the GNU General Public License version 2 or\nlater for copying conditions. There is NO warranty.\n" : `apt ${packagesOf(w.os)[1][1]} (amd64)\n`);
      if (tool === "dpkg" && /l|-list/.test(fl)) { const p = packagesOf(w.os).filter((x) => !rest[0] || x[0].includes(rest[0].replace(/\*/g, ""))); return p.length ? ok(`Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n||/ Name                 Version                              Architecture Description\n+++-====================-====================================-============-=================================\n` + p.map((x) => `ii  ${x[0].padEnd(20)} ${x[1].padEnd(36)} amd64        ${x[2]}\n`).join("")) : err(`dpkg-query: no packages found matching ${rest[0]}\n`); }
      if (tool === "apt" && rest[0] === "list") return { stdout: "Listing...\n" + packagesOf(w.os).map((x) => `${x[0].replace(/:.*/, "")}/${w.os.codename}-updates,now ${x[1]} amd64 [installed]\n`).join(""), stderr: "\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n", exit_code: 0 };
      if (/^(install|update|upgrade|remove|purge|dist-upgrade|-i|-r)$/.test(rest[0] ?? "") || tool === "dpkg") return w.who.uid ? (tool === "dpkg" ? err("dpkg: error: requested operation requires superuser privilege\n", 2) : rest[0] === "update" ? { stdout: "Reading package lists... Done\n", stderr: "E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\nE: Unable to lock directory /var/lib/apt/lists/\n", exit_code: 100 } : err("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n", 100)) : err("E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?\n", 100);
      return err(`${tool} ${packagesOf(w.os)[1][1]} (amd64)\nUsage: ${tool} [options] command\n`);
    }
    case "git": { if (fl.includes("version")) return ok(`git version ${versionsOf(w.os).git}\n`); if (rest[0] === "clone") { const t = target(rest.slice(1)); return err(`Cloning into '${(rest[1] ?? "").split("/").pop()?.replace(/\.git$/, "")}'...\nfatal: unable to access '${rest[1]}': Could not resolve host: ${t?.host ?? rest[1]}\n`, 128); } return rest[0] === "config" ? ok("", 1) : err("fatal: not a git repository (or any of the parent directories): .git\n", 128); }
    case "python3": case "perl": case "python3.8": case "python3.10": case "python3.12": case "python3.11": case "strace": case "tcpdump": {
      // shellline.ts answers python and perl; what it cannot follow ends like a process the kernel stops.
      if (!/^(strace|tcpdump)$/.test(tool) && args.some((x) => /^(-V|-v|--version)$/.test(x))) return ok(tool.startsWith("perl") ? `\nThis is perl ${versionsOf(w.os).perl} built for x86_64-linux-gnu-thread-multi\n\nCopyright 1987-2022, Larry Wall\n\nPerl may be copied only under the terms of either the Artistic License or the\nGNU General Public License, which may be found in the Perl 5 source kit.\n` : `Python ${versionsOf(w.os).python}\n`);
      if (!/^(strace|tcpdump)$/.test(tool)) return err("Killed\n", 137);
      if (w.who.uid === 0) return err(tool === "strace" ? "strace: test_ptrace_get_syscall_info: PTRACE_TRACEME: Operation not permitted\nstrace: ptrace(PTRACE_TRACEME, ...): Operation not permitted\n" : "tcpdump: eth0: You don't have permission to capture on that device\n(socket: Operation not permitted)\n");
      // Interpreters are installed but reserved for administrators: a refusal repeats, an invented result would not.
      return err(`bash: /usr/bin/${tool}: Permission denied\n`, 126);
    }
    case "openssl": return rest[0] === "version" ? ok(`OpenSSL ${versionsOf(w.os).openssl}\n`) : rest[0] === "rand" && rest[1] ? ok(createHash("sha512").update(`${w.now}${Math.random()}`).digest("hex").slice(0, Number(rest[1]) * 2 || 0) + "\n") : null;
    case "ssh-keygen": case "passwd": return err(tool === "passwd" ? (rest[0] && w.who.uid ? `passwd: You may not view or modify password information for ${rest[0]}.\n` : `Changing password for ${w.who.user}.\nCurrent password: passwd: Authentication token manipulation error\npasswd: password unchanged\n`) : "Too many arguments.\n", tool === "passwd" ? 10 : 1);
    case "su": return err(w.pty ? "Password: su: Authentication failure\n" : "su: must be run from a terminal\n");
    case "screen": case "tmux": return /V|version/.test(fl) ? ok(tool === "tmux" ? `tmux ${versionsOf(w.os).tmux}\n` : "Screen version 4.09.00 (GNU) 30-Jan-22\n") : err(tool === "tmux" ? "open terminal failed: not a terminal\n" : "Must be connected to a terminal.\n");
    case "vi": case "vim": case "nano": return err(tool === "nano" ? "Error opening terminal: unknown.\n" : "Vim: Warning: Output is not to a terminal\nVim: Error reading input, exiting...\nVim: Finished.\n");
    case "man": return err(rest.length ? `No manual entry for ${rest[0]}\n` : "What manual page do you want?\nFor example, try 'man man'.\n", rest.length ? 16 : 1);
    case "clear": return ok("\x1b[H\x1b[2J\x1b[3J");
    case "hash": case "compgen": case "complete": case "times": case "return": case "break": case "continue": case "popd": case "dirs": case "help": case "sync": case "set": case "alias": case "shopt": case "wait": case "jobs": case "trap": case "nohup": case "disown": case "bg": case "fg": case "unalias": case "setenforce": case "logger": return ok(tool === "alias" && w.pty ? "alias grep='grep --color=auto'\nalias ll='ls -alF'\nalias ls='ls --color=auto'\n" : "");
    case "umount": return err(`umount: ${rest[0] ?? ""}: must be superuser to unmount.\n`, 32);
    case "dd": return err("dd: failed to open '/dev/vda': Permission denied\n");
    case "loginctl": return ok("SESSION  UID USER    SEAT TTY\n" + w.logins().split("\n").filter(Boolean).map((l, i) => { const [u, t] = l.split(/\s+/); return `${String(408 + i).padStart(7)} ${String(w.ids(u)?.uid ?? 1_001).padStart(4)} ${u.padEnd(8)}     ${t}\n`; }).join("") + `\n${w.logins().split("\n").filter(Boolean).length} sessions listed.\n`);
    case "pstree": { const ps = w.procs("pstree"), kids = (p: number) => ps.filter((x) => x.ppid === p && !x.cmd.startsWith("[")).sort((a, b) => (nm(a) < nm(b) ? -1 : 1)), nm = (x: (typeof ps)[number]) => (x.pid === 1 ? "systemd" : x.cmd.split(" ")[0].split("/").pop()!.replace(/^[-@]|:$/g, "")).slice(0, 15), go = (p: (typeof ps)[number], pre: string): string => { const k = kids(p.pid), n = nm(p) + (fl.includes("p") ? `(${p.pid})` : ""); if (!k.length) return n + "\n"; const pad = pre + " ".repeat(n.length); return n + k.map((c, i) => (i ? pad + (i === k.length - 1 ? " `-" : " |-") : k.length > 1 ? "-+-" : "---") + go(c, pad + (k.length > 1 && i < k.length - 1 ? " | " : "   "))).join(""); }; return ok(go(ps.find((x) => x.pid === 1)!, "")); }
    case "tar": return tar(args, w);
    case "gzip": case "gunzip": return null;
    case "ldd": return rest[0] ? (w.meta(at(rest[0])) ? ok("\tlinux-vdso.so.1 (0x00007ffd3a5d6000)\n\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f2c1a000000)\n\t/lib64/ld-linux-x86-64.so.2 (0x00007f2c1a2c3000)\n") : err(`ldd: ./${rest[0]}: No such file or directory\n`)) : err("ldd: missing file arguments\nTry `ldd --help' for more information.\n");
    case "lspci": return ok("00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)\n00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]\n00:01.1 IDE interface: Intel Corporation 82371SB PIIX3 IDE [Natoma/Triton II]\n00:01.3 Bridge: Intel Corporation 82371AB/EB/MB PIIX4 ACPI (rev 03)\n00:02.0 VGA compatible controller: Device 1234:1111 (rev 02)\n00:03.0 Ethernet controller: Red Hat, Inc. Virtio network device\n00:04.0 SCSI storage controller: Red Hat, Inc. Virtio block device\n");
    case "lsusb": return ok("Bus 001 Device 002: ID 0627:0001 Adomax Technology Co., Ltd QEMU USB Tablet\nBus 001 Device 001: ID 1d6b:0001 Linux Foundation 1.1 root hub\n");
    case "ionice": return ok("none: prio 0\n"); case "mesg": return ok(w.pty ? "is y\n" : "", w.pty ? 0 : 2); case "ipcs": return ok("\n------ Message Queues --------\nkey        msqid      owner      perms      used-bytes   messages    \n\n------ Shared Memory Segments --------\nkey        shmid      owner      perms      bytes      nattch     status      \n\n------ Semaphore Arrays --------\nkey        semid      owner      perms      nsems     \n\n");
    case "nsenter": case "unshare": case "chroot": case "mknod": case "setcap": case "fallocate": return err(tool === "unshare" ? "unshare: unshare failed: Operation not permitted\n" : tool === "nsenter" ? "nsenter: cannot open /proc/1/ns/ipc: Permission denied\n" : `${tool}: ${rest.at(-1) ?? ""}: Operation not permitted\n`);
    case "blkid": return ok(""); case "ssh-add": return err("Could not open a connection to your authentication agent.\n", 2); case "gpg": return err("gpg: directory '" + homeOf(w) + "/.gnupg' created\n", 0); case "wall": return ok(""); case "look": return ok("", 1);
    case "getcap": return ok("");
    case "pkexec": return err("==== AUTHENTICATING FOR org.freedesktop.policykit.exec ===\nAuthentication is needed to run a program as the super user\npolkit-agent-helper-1: error response to PolicyKit daemon: GDBus.Error:org.freedesktop.PolicyKit1.Error.Failed: No session for cookie\n==== AUTHENTICATION FAILED ===\nError executing command as another user: Not authorized\n\nThis incident has been reported.\n", 127);
  }
  return null;
}

// Searches of the disk. Slow on a real machine, so they may be answered by the model when one is allowed;
// this is the answer without it.
export function lateCmd(tool: string, args: string[], w: World): ShellOut | null {
  if (tool === "find") return find(args, w);
  if (tool === "grep" || tool === "egrep") return grepR(args, w);
  if (tool === "du") return du(args, w);
  return null;
}
// The last word: "not found" only for what is not installed.
export function unanswered(tool: string, args: string[], w: World): ShellOut {
  const p = where(tool, w);
  if (tool.includes("/")) { const at = absPath(tool, w.who.cwd), m = w.meta(at); if (!m) return err(`bash: ${tool}: No such file or directory\n`, 127); if (m.type === "dir") return err(`bash: ${tool}: Is a directory\n`, 126); const mine = m.user === w.who.user ? m.mode & 0o100 : m.mode & 0o001; return !mine ? err(`bash: ${tool}: Permission denied\n`, 126) : /^\/usr\/s?bin\//.test(at.replace(/^\/(s?bin)/, "/usr/$1")) ? err("") : err(`bash: ${tool}: cannot execute: required file not found\n`, 127); }
  if (!p && !BUILTIN.has(tool)) return err(`bash: ${tool}: command not found\n`, 127);
  if (args.some((a) => a === "--help" || a === "-h" || a === "--usage")) return ok(`Usage: ${tool} [OPTION]...\n`);
  return args.length ? err(`${tool}: ${args.filter((a) => !a.startsWith("-")).at(-1) ?? args[0]}: Operation not permitted\n`) : err(`Usage: ${tool} [OPTION]...\nTry '${tool} --help' for more information.\n`);
}

// Integer arithmetic for $(( )), expr and let. null: not arithmetic.
export function arith(src: string, vars: Record<string, string> = {}): number | null {
  src = src.replace(/\b0[xX][0-9a-fA-F]{1,15}\b/g, (h) => String(Number(h)));
  const t = src.slice(0, 300).replace(/\$?\b([A-Za-z_]\w*)\b/g, (_m, n: string) => String(Math.trunc(Number(vars[n])) || 0)).match(/\d+|\*\*|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%()<>&|^!~]/g);
  if (!t || t.join("") !== src.slice(0, 300).replace(/\$?\b([A-Za-z_]\w*)\b/g, (_m, n: string) => String(Math.trunc(Number(vars[n])) || 0)).replace(/\s+/g, "")) return null;
  let i = 0, bad = false;
  const LEVEL: Record<string, number> = { "||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7, "<=": 7, ">=": 7, "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10, "**": 12 };
  const atom = (): bigint => { const x = t[i++]; if (x === "(") { const v = expr(1); if (t[i++] !== ")") bad = true; return v; } if (x === "-") return -atom(); if (x === "+") return atom(); if (x === "!") return atom() ? 0n : 1n; if (x === "~") return ~atom(); if (x === undefined || !/^\d/.test(x)) { bad = true; return 0n; } return /^0\d/.test(x) && /^[0-7]+$/.test(x) ? BigInt("0o" + x.slice(1)) : BigInt(x); };
  const expr = (min: number): bigint => { let a = atom(); while (!bad && i < t.length && (LEVEL[t[i]] ?? 0) >= min) { const op = t[i++], b = expr(LEVEL[op] + (op === "**" ? 0 : 1)); if ((op === "/" || op === "%") && b === 0n) { bad = true; break; } if ((op === "**" || op === "<<") && (b > 64n || b < 0n)) { bad = true; break; } a = BigInt.asIntN(64, op === "+" ? a + b : op === "-" ? a - b : op === "*" ? a * b : op === "/" ? a / b : op === "%" ? a % b : op === "**" ? a ** b : op === "<<" ? a << b : op === ">>" ? a >> (b & 63n) : op === "&" ? a & b : op === "|" ? a | b : op === "^" ? a ^ b : BigInt(op === "==" ? a === b : op === "!=" ? a !== b : op === "<" ? a < b : op === ">" ? a > b : op === "<=" ? a <= b : op === ">=" ? a >= b : op === "&&" ? Boolean(a && b) : Boolean(a || b))); } return a; };
  const v = expr(1);
  return bad || i !== t.length ? null : Number(v);
}
function testExpr(a: string[], w: World): boolean {
  if (a[0] === "!") return !testExpr(a.slice(1), w);
  for (const [op, f] of [["-o", (x: boolean, y: boolean) => x || y], ["-a", (x: boolean, y: boolean) => x && y]] as const) { const i = a.indexOf(op, 1); if (i > 0) return f(testExpr(a.slice(0, i), w), testExpr(a.slice(i + 1), w)); }
  if (a.length === 2) { const m = w.meta(absPath(a[1], w.who.cwd)), dir = w.isDir(absPath(a[1], w.who.cwd)); switch (a[0]) { case "-e": case "-a": return m !== null; case "-f": return m !== null && !dir && m.type !== "char"; case "-d": return dir; case "-r": return m !== null && !w.denied(absPath(a[1], w.who.cwd)); case "-w": return m !== null && !w.denied(absPath(a[1], w.who.cwd), "w"); case "-x": return m !== null && Boolean(m.mode & 0o111); case "-s": return m !== null && m.size > 0; case "-L": case "-h": return m?.type === "link"; case "-c": return m?.type === "char"; case "-u": return m !== null && Boolean(m.mode & 0o4000); case "-n": return a[1] !== ""; case "-z": return a[1] === ""; } }
  if (a.length === 3) { const [x, op, y] = a, n = Number(x), m = Number(y); switch (op) { case "=": case "==": return x === y; case "!=": return x !== y; case "-eq": return n === m; case "-ne": return n !== m; case "-lt": return n < m; case "-le": return n <= m; case "-gt": return n > m; case "-ge": return n >= m; } }
  return a.length === 1 && a[0] !== "";
}
