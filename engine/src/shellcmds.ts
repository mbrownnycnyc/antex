// Shell builtins and text filters answered from the world, without a model: echo, date, uptime, env, cat with
// several files or globs, head, tail, grep, wc, sort, uniq, cut, pipes between them and output redirection.
// These are what every attacker types first; "echo: command not found" ends the deception at once.
// Nothing is executed. A command this file does not know returns null and takes the usual path (emulator.ts).
import type { Identity } from "./latency.ts";
import { Machine, psOutput, SHELL_PID, wOutput, type Extra, type Proc } from "./machine.ts";
import type { StateStore } from "./state.ts";

export type ShellOut = { stdout: string; stderr: string; exit_code: number };
export type World = {
  who: Identity;
  now: number;
  read(path: string): string | null; // null: no such file
  isDir(path: string): boolean;
  list(dir: string): string[]; // names in a directory
  machine: Machine;
  procs(cmd: string): Proc[];
  logins(): string; // what `who` prints
};

// One attacker's view of one host: its files and processes from the state store, its hardware from machine.ts.
export function worldOf(st: StateStore, sid: string, who: Identity, secret: string, now: number): World {
  const machine = new Machine(secret, who.host, who.kernel);
  const extra = (): Extra[] => st.list(sid, "process").filter((f) => /^\d+$/.test(f.key)).map((f) => { const v = f.value as { user?: string; binary: string; args?: string }; return { pid: Number(f.key), user: v.user ?? "root", cmd: v.binary + (v.args ? " " + v.args : "") }; });
  const procs = (cmd: string) => machine.ps(now, extra(), { user: who.user, cmd });
  return {
    who, now, machine, procs,
    read: (p) => {
      if (p.startsWith("/proc/")) return machine.proc(p, now, () => procs("cat " + p));
      const f = st.get(sid, "file", p);
      if (!f || f.value === null) return null;
      const c = (f.value as { content?: unknown }).content;
      return typeof c === "string" ? c : "";
    },
    isDir: (p) => p === "/" || Boolean(st.get(sid, "dir", p)) || machine.procList(p, () => procs("ls")) !== null,
    list: (p) => machine.procList(p, () => procs("ls")) ?? st.children(sid, p).map((f) => f.key.split("/").pop() ?? ""),
    logins: () => { const f = st.get(sid, "banner", "cmd:who"); return typeof f?.value === "string" ? f.value : ""; },
  };
}

const MAX = 262_144;
const ok = (stdout: string, code = 0): ShellOut => ({ stdout: stdout.slice(0, MAX), stderr: "", exit_code: code });
const home = (w: Identity) => (w.user === "root" ? "/root" : `/home/${w.user}`);

// Splits at top-level `|` (not `||`; quotes and backslashes respected).
export function splitPipeline(line: string): string[] {
  const out: string[] = [];
  let cur = "", quote = "";
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "\\" && quote !== "'") { cur += ch + (line[++i] ?? ""); continue; }
    if (quote) { cur += ch; if (ch === quote) quote = ""; continue; }
    if (ch === "'" || ch === '"') { quote = ch; cur += ch; continue; }
    if (ch === "|" && line[i + 1] !== "|" && line[i - 1] !== "|") { out.push(cur.trim()); cur = ""; if (line[i + 1] === "&") i++; continue; }
    cur += ch;
  }
  out.push(cur.trim());
  return out;
}

export type Redirect = { cmd: string; file?: string; append: boolean; dropErr: boolean; mergeErr: boolean };
// Output redirection at the end of a command. Input redirection and here-documents are not handled.
export function takeRedirect(cmd: string): Redirect {
  const r: Redirect = { cmd, append: false, dropErr: false, mergeErr: false };
  for (;;) {
    const m = /^(.*?)\s*(2>&1|&>|2>>?|1?>>?)\s*([^\s"'|<>&;]*)$/s.exec(r.cmd);
    if (!m || (m[1].split(/(?<!\\)"/).length % 2 === 0) || (m[1].split("'").length % 2 === 0)) return r;
    if (m[2] === "2>&1") { if (m[3]) return r; r.mergeErr = true; }
    else if (!m[3]) return r;
    else if (m[2].startsWith("2")) r.dropErr = true;
    else { r.file = m[3]; r.append = m[2].endsWith(">>"); if (m[2] === "&>") r.mergeErr = true; }
    r.cmd = m[1];
  }
}

type Word = { text: string; glob: boolean };
function words(line: string, w: World): Word[] | null {
  const vars: Record<string, string> = { USER: w.who.user, LOGNAME: w.who.user, HOME: home(w.who), PWD: w.who.cwd, HOSTNAME: w.who.host, SHELL: "/bin/bash", UID: String(w.who.uid), "?": "0", $: String(SHELL_PID) };
  const out: Word[] = [];
  let cur = "", quote = "", has = false, glob = false;
  const push = () => { if (has) out.push({ text: cur, glob }); cur = ""; has = glob = false; };
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote !== "'" && ch === "\\") { const n = line[++i] ?? ""; cur += quote === '"' && !/["\\$`]/.test(n) ? "\\" + n : n; has = true; continue; }
    if (quote !== "'" && (ch === "`" || (ch === "$" && line[i + 1] === "("))) return null; // command substitution
    if (quote !== "'" && ch === "$") {
      const m = /^\$(?:\{(\w+|\?)\}|(\w+|[?$]))/.exec(line.slice(i));
      if (m) { const v = vars[m[1] ?? m[2]] ?? ""; cur += v; if (v) has = true; i += m[0].length - 1; continue; }
    }
    if (quote) { if (ch === quote) quote = ""; else cur += ch; continue; }
    if (ch === "'" || ch === '"') { quote = ch; has = true; continue; }
    if (/\s/.test(ch)) { push(); continue; }
    if (ch === "<" || ch === ">" || ch === "&" || ch === "(") return null;
    if (ch === "*" || ch === "?") glob = true;
    if (ch === "~" && !has && /^~(\/|\s|$)/.test(line.slice(i))) { cur += home(w.who); has = true; continue; }
    cur += ch; has = true;
  }
  if (quote) return null;
  push();
  return out;
}

const abs = (p: string, w: World): string => {
  const parts: string[] = [];
  for (const s of (p.startsWith("/") ? p : `${w.who.cwd}/${p}`).split("/")) { if (!s || s === ".") continue; if (s === "..") parts.pop(); else parts.push(s); }
  return "/" + parts.join("/");
};

function expand(word: Word, w: World): string[] {
  if (!word.glob) return [word.text];
  let found: string[] = [word.text.startsWith("/") ? "/" : ""];
  for (const seg of word.text.split("/").filter(Boolean)) {
    const re = /[*?]/.test(seg) ? new RegExp("^" + seg.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*+/g, ".*").replace(/\?/g, ".") + "$") : null;
    found = found.flatMap((b) => {
      const at = b === "" ? "" : b.endsWith("/") ? b : b + "/";
      if (!re) return [at + seg];
      return w.list(abs(at || ".", w)).filter((n) => re.test(n) && (!n.startsWith(".") || seg.startsWith("."))).sort().map((n) => at + n);
    }).slice(0, 500);
  }
  return found.length ? found : [word.text];
}

const linesOf = (s: string): string[] => { const l = s.split("\n"); if (l.at(-1) === "") l.pop(); return l; };
const join = (l: string[]): string => l.map((x) => x + "\n").join("");
const count = (flags: string[], dflt: number): number => { for (const f of flags) { const m = /^-n?(\d+)$/.exec(f); if (m) return Number(m[1]); } return dflt; };

function toRegex(src: string, q: { fixed: boolean; ext: boolean; icase: boolean; word: boolean }): RegExp | null {
  if (src.length > 200) return null;
  let p = src;
  if (q.fixed) p = p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  else if (!q.ext) p = p.replace(/\\?[+?(){}|]/g, (m) => (m.length === 2 ? m[1] : "\\" + m)); // basic syntax: \| means |
  p = p.replace(/\[\[:(\w+):\]\]/g, (_m, c: string) => ({ digit: "[0-9]", alpha: "[A-Za-z]", alnum: "[A-Za-z0-9]", space: "\\s", upper: "[A-Z]", lower: "[a-z]" })[c] ?? "[^\\s\\S]");
  // The pattern comes from an attacker. A repeated group or many repetitions could keep the engine busy.
  if (/\)[*+?{]/.test(p) || (p.match(/[*+]|\{\d*,/g) ?? []).length > 2) return null;
  try { return new RegExp(q.word ? `\\b(?:${p})\\b` : p, q.icase ? "i" : ""); } catch { return null; }
}

// One command. `input` is what the previous stage of a pipe printed (undefined: a terminal).
export function runLocal(line: string, w: World, input?: string): ShellOut | null {
  const ws = words(line.replace(/^\s*sudo\s+(?=(cat|head|tail|grep|wc)\b)/, ""), w);
  if (!ws?.length) return null;
  const tool = ws[0].text, args = ws.slice(1).flatMap((x) => expand(x, w));
  const flags: string[] = [], rest: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if ((tool === "head" || tool === "tail") && a === "-n") flags.push("-n" + (args[++i] ?? "").replace(/^-/, ""));
    else if (tool === "cut" && /^-[dfc]$/.test(a)) flags.push(a + (args[++i] ?? ""));
    else if (tool === "sort" && /^-[kt]$/.test(a)) flags.push(a + (args[++i] ?? ""));
    else if (tool === "grep" && a === "-e") rest.unshift(args[++i] ?? "");
    else if (a.startsWith("-") && a !== "-") flags.push(a);
    else rest.push(a);
  }
  const has = (c: string) => flags.some((f) => /^-[A-Za-z]+$/.test(f) && f.includes(c));
  const date = new Date(w.now);

  switch (tool) {
    case "true": case ":": return ok("");
    case "false": return ok("", 1);
    case "echo": {
      let a = args, nl = "\n", esc = false;
      while (a.length && /^-[neE]+$/.test(a[0])) { if (a[0].includes("n")) nl = ""; if (a[0].includes("e")) esc = true; a = a.slice(1); }
      const s = a.join(" ");
      return ok((esc ? s.replace(/\\([ntr\\])/g, (_m, c: string) => ({ n: "\n", t: "\t", r: "\r", "\\": "\\" })[c]!) : s) + nl);
    }
    case "date": {
      if (rest.length && !rest.every((r) => r.startsWith("+"))) return null;
      const two = (n: number) => String(n).padStart(2, "0"), iso = date.toISOString();
      if (rest[0]) return ok(rest[0].slice(1).replace(/%([YmdHMSsFTjZ])/g, (_m, c: string) => ({ Y: iso.slice(0, 4), m: iso.slice(5, 7), d: iso.slice(8, 10), H: iso.slice(11, 13), M: iso.slice(14, 16), S: iso.slice(17, 19), s: String(Math.floor(w.now / 1000)), F: iso.slice(0, 10), T: iso.slice(11, 19), j: String(Math.floor((w.now - Date.UTC(date.getUTCFullYear(), 0, 0)) / 86_400_000)).padStart(3, "0"), Z: "UTC" })[c]!) + "\n");
      const [wd, mo] = [date.toUTCString().slice(0, 3), date.toUTCString().slice(8, 11)], h = date.getUTCHours();
      return ok(`${wd} ${mo} ${String(date.getUTCDate()).padStart(2)} ${two(h % 12 || 12)}:${iso.slice(14, 19)} ${h < 12 ? "AM" : "PM"} UTC ${iso.slice(0, 4)}\n`);
    }
    case "uptime":
      if (has("s")) return ok(new Date(w.machine.boot(w.now)).toISOString().slice(0, 19).replace("T", " ") + "\n");
      return args.length && !has("p") ? null : ok(has("p") ? w.machine.uptimePretty(w.now) : w.machine.uptime(w.now, linesOf(w.logins()).length));
    case "w": return args.length ? null : ok(wOutput(w.machine.uptime(w.now, linesOf(w.logins()).length), w.logins()));
    case "who": return flags.length === 1 && has("b") ? ok(`         system boot  ${new Date(w.machine.boot(w.now)).toISOString().slice(0, 16).replace("T", " ")}\n`) : null;
    case "free": {
      const u = flags.map((f) => ({ "-h": "h", "--human": "h", "-b": "b", "-k": "k", "-m": "m", "-g": "g" } as const)[f]);
      return rest.length || u.length > 1 || (u.length && !u[0]) ? null : ok(w.machine.free(w.now, u[0] ?? "k"));
    }
    case "ps": { const s = psOutput(args, w.procs(line.trim()), w.machine.mem(w.now), w.now, w.who.user); return s === null ? null : ok(s); }
    case "ls": {
      const p = abs(rest[0] ?? ".", w);
      if (!/^\/proc(\/|$)/.test(p) || flags.length || rest.length > 1) return null;
      if (w.isDir(p)) return ok(join(w.list(p).sort()));
      return w.read(p) === null ? { stdout: "", stderr: `ls: cannot access '${rest[0]}': No such file or directory\n`, exit_code: 2 } : ok((rest[0] ?? p) + "\n");
    }
    case "nproc": return ok(`${w.machine.cpus}\n`);
    case "arch": return ok("x86_64\n");
    case "groups": return ok(w.who.user + "\n");
    case "env": case "printenv": {
      const e: Record<string, string> = { SHELL: "/bin/bash", PWD: w.who.cwd, LOGNAME: w.who.user, HOME: home(w.who), LANG: "C.UTF-8", TERM: "xterm-256color", USER: w.who.user, SHLVL: "1", PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" };
      if (tool === "printenv" && rest.length) return ok(rest.filter((k) => e[k]).map((k) => e[k] + "\n").join(""), rest.every((k) => e[k]) ? 0 : 1);
      return rest.length ? null : ok(Object.entries(e).map(([k, v]) => `${k}=${v}\n`).join(""));
    }
  }

  // Everything below reads files or the pipe.
  if (!/^(cat|head|tail|grep|wc|sort|uniq|cut)$/.test(tool)) return null;
  if (tool === "tail" && has("f")) return null;
  let pattern: RegExp | null = null;
  if (tool === "grep") {
    if (has("r") || has("R")) return null; // a search of the disk: the emulator's business (slow, may use the model)
    const src = rest.shift();
    if (src === undefined) return { stdout: "", stderr: "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", exit_code: 2 };
    pattern = toRegex(src, { fixed: has("F"), ext: has("E") || has("P"), icase: has("i"), word: has("w") });
    if (!pattern) return null;
  }
  const inputs: { name: string; text: string }[] = [];
  let stderr = "", code = 0;
  if (!rest.length) { if (input === undefined) return null; inputs.push({ name: "", text: input }); }
  for (const p of rest) {
    if (p === "-" && input !== undefined) { inputs.push({ name: "-", text: input }); continue; }
    const at = abs(p, w), text = w.read(at);
    if (text !== null) { inputs.push({ name: p, text }); continue; }
    code = tool === "grep" ? 2 : 1;
    if (w.isDir(at)) { stderr += tool === "head" || tool === "tail" ? `${tool}: error reading '${p}': Is a directory\n` : `${tool}: ${p}: Is a directory\n`; continue; }
    stderr += tool === "head" || tool === "tail" ? `${tool}: cannot open '${p}' for reading: No such file or directory\n` : tool === "sort" ? `sort: cannot read: ${p}: No such file or directory\n` : `${tool}: ${p}: No such file or directory\n`;
  }
  const done = (stdout: string, c = code): ShellOut => ({ stdout: stdout.slice(0, MAX), stderr, exit_code: c });
  const all = () => linesOf(inputs.map((i) => i.text).join(""));
  switch (tool) {
    case "cat": return done(has("n") ? all().map((l, i) => `${String(i + 1).padStart(6)}\t${l}\n`).join("") : inputs.map((i) => i.text).join(""));
    case "head": case "tail": {
      const n = count(flags, 10);
      return done(inputs.map((i, k) => (inputs.length > 1 ? `${k ? "\n" : ""}==> ${i.name || "standard input"} <==\n` : "") + join(tool === "head" ? linesOf(i.text).slice(0, n) : n ? linesOf(i.text).slice(-n) : [])).join(""));
    }
    case "wc": {
      const row = (t: string, name: string) => { const v = [t.split("\n").length - 1, t.split(/\s+/).filter(Boolean).length, Buffer.byteLength(t)]; const pick = [has("l"), has("w"), has("c")]; const use = pick.some(Boolean) ? v.filter((_x, i) => pick[i]) : v; return `${use.length === 1 ? use[0] : use.map((x) => String(x).padStart(7)).join(" ")}${name ? " " + name : ""}\n`; };
      return done(inputs.map((i) => row(i.text, i.name)).join("") + (inputs.length > 1 ? row(inputs.map((i) => i.text).join(""), "total") : ""));
    }
    case "grep": {
      let hits = 0;
      const stop = Date.now() + 100, slow = (pattern!.source.match(/[*+{]/g) ?? []).length > 1;
      const match = (l: string) => Date.now() < stop && pattern!.test(l.slice(0, slow ? 300 : 2_000));
      const text = inputs.map((i) => {
        const pre = inputs.length > 1 && !has("h") ? `${i.name}:` : "";
        const found = linesOf(i.text).map((l, n) => ({ l, n })).filter(({ l }) => match(l) !== has("v"));
        hits += found.length;
        if (has("q")) return "";
        if (has("c")) return `${pre}${found.length}\n`;
        if (has("l")) return found.length ? i.name + "\n" : "";
        return found.map(({ l, n }) => `${pre}${has("n") ? `${n + 1}:` : ""}${has("o") ? pattern!.exec(l)?.[0] ?? "" : l}\n`).join("");
      }).join("");
      return done(text, code || (hits ? 0 : 1));
    }
    case "sort": {
      const key = flags.map((f) => /^-k(\d+)/.exec(f)?.[1]).find(Boolean), sep = flags.map((f) => /^-t(.)/.exec(f)?.[1]).find(Boolean);
      const val = (l: string) => (key ? (sep ? l.split(sep) : l.trim().split(/\s+/))[Number(key) - 1] ?? "" : l);
      let l = all().sort((a, b) => (has("n") ? (parseFloat(val(a)) || 0) - (parseFloat(val(b)) || 0) : 0) || (val(a) < val(b) ? -1 : val(a) > val(b) ? 1 : 0));
      if (has("r")) l.reverse();
      if (has("u")) l = l.filter((x, i) => x !== l[i - 1]);
      return done(join(l));
    }
    case "uniq": {
      const groups: [string, number][] = [];
      for (const l of all()) { const g = groups.at(-1); if (g && g[0] === l) g[1]++; else groups.push([l, 1]); }
      return done(join(groups.filter(([, n]) => !has("d") || n > 1).map(([l, n]) => (has("c") ? `${String(n).padStart(7)} ${l}` : l))));
    }
    case "cut": {
      const f = flags.map((x) => /^-f([\d,-]+)$/.exec(x)?.[1]).find(Boolean), d = flags.map((x) => /^-d(.)/.exec(x)?.[1]).find(Boolean) ?? "\t";
      if (!f) return null;
      const want = (n: number) => f.split(",").some((r) => { const [a, b] = r.split("-"); return r.includes("-") ? n >= Number(a || 1) && n <= Number(b || Infinity) : n === Number(a); });
      return done(join(all().map((l) => (l.includes(d) ? l.split(d).filter((_x, i) => want(i + 1)).join(d) : l))));
    }
  }
  return null;
}

export const isFilter = (cmd: string): boolean => /^(cat|head|tail|grep|wc|sort|uniq|cut)\b/.test(cmd) && !/^grep\s+(-\w*[rR])/.test(cmd);
