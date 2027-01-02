// Shell builtins and text filters answered from the world, without a model: echo, date, uptime, env, cat with
// several files or globs, head, tail, grep, wc, sort, uniq, cut, pipes between them and output redirection.
// These are what every attacker types first; "echo: command not found" ends the deception at once.
// Nothing is executed. A command this file does not know returns null and takes the usual path (emulator.ts).
import { createHash } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";
import { absPath, arith, homeOf, hostCmd, lateCmd, sudoAllowed, sudoDenied, unanswered } from "./hostcmds.ts";
import { psOutput, SHELL_PID, wOutput } from "./machine.ts";
import { worldOf, type World } from "./world.ts";

export { worldOf, type World };
// `ms`: how long the real command would take, when that is longer than an instant.
export type ShellOut = { stdout: string; stderr: string; exit_code: number; ms?: number };

const MAX = 1_310_720; // above the largest file a decoy has (1 MiB)
const TEXT = /^(cat|less|more|head|tail|grep|egrep|fgrep|wc|sort|uniq|cut|tac|rev|nl|strings|column|md5sum|sha1sum|sha256sum|sha512sum|base64|xxd|hexdump|od|zcat|gunzip|gzip|tr|sed|awk)$/;
const ok = (stdout: string, code = 0): ShellOut => ({ stdout: stdout.slice(0, MAX), stderr: "", exit_code: code });

// Splits at top-level `|` (not `||`; quotes, backslashes and $( ) respected).
export function splitPipeline(line: string): string[] {
  const out: string[] = [];
  let cur = "", quote = "", depth = 0;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "\\" && quote !== "'") { cur += ch + (line[++i] ?? ""); continue; }
    if (quote) { cur += ch; if (ch === quote) quote = ""; continue; }
    if (ch === "'" || ch === '"' || ch === "`") { quote = ch; cur += ch; continue; }
    if (ch === "(") depth++;
    if (ch === ")") depth = Math.max(0, depth - 1);
    if (!depth && ch === "|" && line[i + 1] !== "|" && line[i - 1] !== "|") { out.push(cur.trim()); cur = ""; if (line[i + 1] === "&") i++; continue; }
    cur += ch;
  }
  out.push(cur.trim());
  return out;
}

export type Redirect = { cmd: string; file?: string; append: boolean; dropErr: boolean; mergeErr: boolean; toErr?: boolean; errFile?: string; errAppend?: boolean };
// Output redirection, anywhere in one command (`> f cmd`, `cmd > f 2>&1 arg`), quotes respected.
export function takeRedirect(cmd: string): Redirect {
  const r: Redirect = { cmd, append: false, dropErr: false, mergeErr: false };
  let quote = "", out = "", depth = 0;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (ch === "\\" && quote !== "'") { out += ch + (cmd[++i] ?? ""); continue; }
    if (quote) { out += ch; if (ch === quote) quote = ""; continue; }
    if (ch === "'" || ch === '"' || ch === "`") { quote = ch; out += ch; continue; }
    if (ch === "(") depth++;
    if (ch === ")") depth--;
    const m = depth > 0 || (/^(?:for|while|until|if|case)\b/.test(cmd) && !/\b(?:done|fi|esac)[^\w].*$/s.test(out + " ") ) ? null : /^(?:(2>&1|1>&2|>&2)|(&>>?|2>>?|1?>>?)\s*((?:"[^"]*"|'[^']*'|\\.|[^\s"'|<>&;()])+))/.exec(cmd.slice(i));
    if (!m || (/^[12]/.test(m[0]) && i > 0 && !/\s/.test(cmd[i - 1]))) { out += ch; continue; }
    if (m[1] === "2>&1") r.mergeErr = true;
    else if (m[1]) r.toErr = true;
    else if (m[2].startsWith("2")) { if (m[3] === "/dev/null") r.dropErr = true; else { r.errFile = m[3]; r.errAppend = m[2] === "2>>"; } }
    else { r.file = m[3]; r.append = m[2].endsWith(">>"); if (m[2].startsWith("&")) r.mergeErr = true; }
    i += m[0].length - 1;
  }
  r.cmd = out.trim();
  return r;
}

const PATHS = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin";
const unescape = (s: string) => s.replace(/\\(x[0-9a-fA-F]{1,2}|0?[0-7]{1,3}|[ntreabfv\\'"])/g, (_m, c: string) => (c[0] === "x" ? String.fromCharCode(parseInt(c.slice(1), 16)) : /^[0-7]/.test(c) ? String.fromCharCode(parseInt(c, 8)) : ({ n: "\n", t: "\t", r: "\r", e: "\x1b", a: "\x07", b: "\b", f: "\f", v: "\v" } as Record<string, string>)[c] ?? c));
// ${name}, ${#name}, ${name:-x}, ${name#x}, ${name%x}, ${name/a/b}, ${name:1:2}, ${name^^}. null: something else.
function param(e: string, vars: Record<string, string>): string | null {
  const m = /^(#?)([A-Za-z_]\w*|[\d?$#@*!-])([\s\S]*)$/.exec(e);
  if (!m) return null;
  const v = vars[m[2]] ?? "", op = m[3];
  if (m[1] && m[2]) return String(v.length);
  if (!op) return v;
  const d = /^(:?)([-+=?])([\s\S]*)$/.exec(op), sub = (t: string) => t.replace(/^(["'])([\s\S]*)\1$/, "$2").replace(/\$\{?(\w+)\}?/g, (_x, n: string) => vars[n] ?? "");
  if (d) { const unset = d[1] ? v === "" : vars[m[2]] === undefined; return d[2] === "+" ? (unset ? "" : sub(d[3])) : unset ? sub(d[3]) : v; }
  const s = /^:\s*(-?\d+)(?::(\d+))?$/.exec(op);
  if (s) { const from = Number(s[1]) < 0 ? Math.max(0, v.length + Number(s[1])) : Number(s[1]); return v.slice(from, s[2] === undefined ? undefined : from + Number(s[2])); }
  const g = (p: string) => p.slice(0, 100).replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*+/g, "[^]*").replace(/\?/g, "[^]");
  const c = /^(##?|%%?)([\s\S]*)$/.exec(op);
  if (c) { const re = new RegExp(c[1][0] === "#" ? `^${g(sub(c[2]))}$` : `^${g(sub(c[2]))}$`), n = v.length, order = Array.from({ length: n + 1 }, (_x, i) => (c[1].length === 1 ? i : n - i)); for (const k of order) { const part = c[1][0] === "#" ? v.slice(0, k) : v.slice(n - k); if (re.test(part)) return c[1][0] === "#" ? v.slice(k) : v.slice(0, n - k); } return v; }
  const r = /^\/(\/?)((?:[^/\\]|\\.)*)(?:\/([\s\S]*))?$/.exec(op);
  if (r) return v.slice(0, 4_000).replace(new RegExp(g(sub(r[2])).replace(/\[\^\]\*/g, "[^]*?"), r[1] ? "g" : ""), () => sub(r[3] ?? ""));
  return op === "^^" ? v.toUpperCase() : op === ",," ? v.toLowerCase() : op === "^" ? v.slice(0, 1).toUpperCase() + v.slice(1) : null;
}
type Word = { text: string; glob: boolean };
function words(line: string, w: World): Word[] | null {
  const vars: Record<string, string> = { USER: w.who.user, LOGNAME: w.who.user, HOME: homeOf(w), PWD: w.who.cwd, HOSTNAME: w.who.host, SHELL: "/bin/bash", UID: String(w.who.uid), EUID: String(w.who.uid), "?": "0", "0": w.pty ? "-bash" : "bash", "#": "0", "@": "", "*": "", "-": w.pty ? "himBHs" : "hBc", SHLVL: "1", TERM: w.pty ? "xterm-256color" : "", LANG: "C.UTF-8", SECONDS: "41", BASH: "/bin/bash", BASH_VERSION: ({ "20.04": "5.0.17(1)-release", "24.04": "5.2.21(1)-release", "12": "5.2.15(1)-release", "7": "4.2.46(2)-release" } as Record<string, string>)[w.os.version] ?? "5.1.16(1)-release", PPID: String(SHELL_PID - 1), RANDOM: String(Math.floor(Math.random() * 32_768)), HOSTTYPE: "x86_64", OSTYPE: "linux-gnu", PATH: PATHS, ...w.vars, $: String(SHELL_PID) };
  const out: Word[] = [];
  let cur = "", quote = "", has = false, glob = false;
  const push = () => { if (has) out.push({ text: cur, glob }); cur = ""; has = glob = false; };
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote !== "'" && ch === "\\") { const n = line[++i] ?? ""; cur += quote === '"' && !/["\\$`]/.test(n) ? "\\" + n : n; has = true; continue; }
    if (quote !== "'" && line.startsWith("$((", i)) {
      const e = line.indexOf("))", i + 3), v = e < 0 ? null : arith(line.slice(i + 3, e), vars);
      if (v === null) return null;
      cur += v; has = true; i = e + 1; continue;
    }
    if (quote !== "'" && (ch === "`" || (ch === "$" && line[i + 1] === "("))) return null; // command substitution
    if (quote === '"' && line.startsWith("$@", i) && line[i + 2] === '"' && line[i - 1] === '"') { const n = Number(vars["#"]) || 0; for (let k = 1; k <= n; k++) { if (k > 1) push(); cur += vars[k] ?? ""; has = true; } if (!n && !cur) has = false; i += 2; quote = ""; continue; }
    if (quote !== "'" && ch === "$") {
      const sq = /^\$\[([^\]]*)\]/.exec(line.slice(i)), sum = sq ? arith(sq[1], vars) : null;
      if (sq && sum !== null) { cur += sum; has = true; i += sq[0].length - 1; continue; }
      if (line[i + 1] === "'" && !quote) { const e = /^\$'((?:[^'\\]|\\.)*)'/.exec(line.slice(i)); if (e) { cur += unescape(e[1]); has = true; i += e[0].length - 1; continue; } }
      const m = /^\$(?:\{([^}]*)\}|([A-Za-z_]\w*|[\d?$#@*!-]))/.exec(line.slice(i));
      if (m) {
        const v = m[1] !== undefined ? param(m[1], vars) : vars[m[2]] ?? "";
        if (v === null) return null;
        i += m[0].length - 1;
        // Unquoted, a value with blanks becomes several words.
        if (!quote && /\s/.test(v)) { const f = v.split(/\s+/); f.forEach((x, n) => { if (n) push(); cur += x; if (x) has = true; }); continue; }
        cur += v; if (v) has = true;
        continue;
      }
    }
    if (quote) { if (ch === quote) quote = ""; else cur += ch; continue; }
    if (ch === "'" || ch === '"') { quote = ch; has = true; continue; }
    if (/\s/.test(ch)) { push(); continue; }
    if (ch === "<" || ch === ">" || ch === "&" || ch === "(") return null;
    if (ch === "*" || ch === "?") glob = true;
    if (ch === "~" && !has && /^~(\/|\s|$)/.test(line.slice(i))) { cur += homeOf(w); has = true; continue; }
    cur += ch; has = true;
  }
  if (quote) return null;
  push();
  return out;
}

const abs = (p: string, w: World): string => absPath(p, w.who.cwd);
// The words of a command after expansion; null: syntax this file does not handle.
export const wordsOf = (line: string, w: World): string[] | null => words(line, w)?.flatMap((x) => expand(x, w)) ?? null;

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
  const ws = words(line, w);
  if (!ws?.length) return null;
  if (ws[0].text === "sudo") {
    const plain = line.replace(/^\s*sudo\s+(-[nSEH]+\s+)*(-u\s*\S+\s+)?/, ""), name = plain.split(/\s+/)[0] ?? "";
    if (!/^-/.test(name) && name && (w.who.uid === 0 || sudoAllowed(name))) return runLocal(plain, w.as("root"), input) ?? runLate(plain, w.as("root"));
    return sudoDenied(ws.slice(1).map((x) => x.text), w);
  }
  const tool = ws[0].text.replace(/^\/(?:usr\/)?s?bin\/(?=[\w.-]+$)/, ""), args = ws.slice(1).flatMap((x) => expand(x, w));
  const flags: string[] = [], rest: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if ((tool === "head" || tool === "tail") && a === "-n") flags.push("-n" + (args[++i] ?? "").replace(/^-/, ""));
    else if (tool === "cut" && /^--(delimiter|fields|characters|bytes)=/.test(a)) flags.push({ d: "-d", f: "-f", c: "-c", b: "-b" }[a[2]] + a.slice(a.indexOf("=") + 1));
    else if (tool === "od" && /^-[tANj]$/.test(a)) flags.push(a + (args[++i] ?? ""));
    else if (tool === "cut" && /^-[dfcb]$/.test(a)) flags.push(a + (args[++i] ?? ""));
    else if ((tool === "head" || tool === "tail") && a === "-c") flags.push("-c" + (args[++i] ?? ""));
    else if (tool === "tr" || tool === "sed" || tool === "awk") rest.push(a);
    else if (tool === "grep" && /^-[ABCm]$/.test(a)) flags.push(a + (args[++i] ?? ""));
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
      return ok((esc ? s.replace(/\\(x[0-9a-fA-F]{1,2}|0[0-7]{1,3}|[ntreabfv\\])/g, (_m, c: string) => (c[0] === "x" ? String.fromCharCode(parseInt(c.slice(1), 16)) : c[0] === "0" ? String.fromCharCode(parseInt(c, 8)) : ({ n: "\n", t: "\t", r: "\r", e: "\x1b", a: "\x07", b: "\b", f: "\f", v: "\v", "\\": "\\" } as Record<string, string>)[c])) : s) + nl);
    }
    case "date": {
      let at = date;
      const di = args.findIndex((x) => /^(-d|--date)$/.test(x) || /^(--date=|-d.)/.test(x)), ds = di < 0 ? null : /^(-d|--date)$/.test(args[di]) ? args[di + 1] ?? "" : args[di].replace(/^(--date=|-d)/, "");
      if (args.some((x) => /^(-s|--set)/.test(x))) return { stdout: "", stderr: "date: cannot set date: Operation not permitted\n", exit_code: 1 };
      if (ds !== null) {
        const rel = /^(?:(now|today|yesterday|tomorrow)\s*)?(?:([-+]?\s*\d+)\s*(second|sec|minute|min|hour|day|week|month|year)s?(\s+ago)?)?$/i.exec(ds.trim()), unit: Record<string, number> = { second: 1, sec: 1, minute: 60, min: 60, hour: 3_600, day: 86_400, week: 604_800, month: 2_629_800, year: 31_557_600 };
        const t = /^@\d+$/.test(ds) ? Number(ds.slice(1)) * 1_000 : rel ? w.now + (rel[1] === "yesterday" ? -86_400_000 : rel[1] === "tomorrow" ? 86_400_000 : 0) + (rel[2] ? Number(rel[2].replace(/\s/g, "")) * unit[rel[3].toLowerCase()] * 1_000 * (rel[4] ? -1 : 1) : 0) : Date.parse(/[zZ]|[+-]\d\d:?\d\d$|GMT|UTC/.test(ds) ? ds : `${ds} UTC`);
        if (Number.isNaN(t)) return { stdout: "", stderr: `date: invalid date \u2018${ds}\u2019\n`, exit_code: 1 };
        at = new Date(t);
      }
      const two = (n: number) => String(n).padStart(2, "0"), iso = at.toISOString(), h = at.getUTCHours(), day = Math.floor((at.getTime() - Date.UTC(at.getUTCFullYear(), 0, 1)) / 86_400_000) + 1, long = at.toLocaleString("en-US", { weekday: "long", timeZone: "UTC" }), month = at.toLocaleString("en-US", { month: "long", timeZone: "UTC" });
      const fmt = args.find((x) => x.startsWith("+")), iso8 = args.find((x) => /^(-I|--iso-8601)/.test(x));
      if (fmt) return ok(fmt.slice(1).replace(/%([a-zA-Z%])/g, (x, c: string) => ({ Y: iso.slice(0, 4), y: iso.slice(2, 4), m: iso.slice(5, 7), d: iso.slice(8, 10), e: String(at.getUTCDate()).padStart(2), H: iso.slice(11, 13), I: two(h % 12 || 12), M: iso.slice(14, 16), S: iso.slice(17, 19), s: String(Math.floor(at.getTime() / 1000)), N: String(Math.floor(Math.random() * 1e9)).padStart(9, "0"), F: iso.slice(0, 10), T: iso.slice(11, 19), R: iso.slice(11, 16), D: `${iso.slice(5, 7)}/${iso.slice(8, 10)}/${iso.slice(2, 4)}`, j: String(day).padStart(3, "0"), Z: "UTC", z: "+0000", a: long.slice(0, 3), A: long, b: month.slice(0, 3), B: month, u: String(at.getUTCDay() || 7), w: String(at.getUTCDay()), p: h < 12 ? "AM" : "PM", n: "\n", t: "\t", "%": "%" } as Record<string, string>)[c] ?? x) + "\n");
      if (iso8) return ok(/s/.test(iso8) ? iso.slice(0, 19) + "+00:00\n" : iso.slice(0, 10) + "\n");
      if (args.includes("-R")) return ok(at.toUTCString().replace("GMT", "+0000") + "\n");
      return ok(`${long.slice(0, 3)} ${month.slice(0, 3)} ${String(at.getUTCDate()).padStart(2)} ${iso.slice(11, 19)} UTC ${iso.slice(0, 4)}\n`);
    }
    case "uptime":
      if (has("s")) return ok(new Date(w.machine.boot(w.now)).toISOString().slice(0, 19).replace("T", " ") + "\n");
      return args.length && !has("p") ? null : ok(has("p") ? w.machine.uptimePretty(w.now) : w.machine.uptime(w.now, linesOf(w.logins()).length));
    case "w": return args.length ? null : ok(wOutput(w.machine.uptime(w.now, linesOf(w.logins()).length), w.logins()));
    case "who": return flags.length === 1 && has("b") ? ok(`         system boot  ${new Date(w.machine.boot(w.now)).toISOString().slice(0, 16).replace("T", " ")}\n`) : ok(args.join(" ") === "am i" && !w.login ? "" : args.join(" ") === "am i" ? linesOf(w.logins()).slice(-1).join("") + "\n" : w.logins());
    case "users": return ok(linesOf(w.logins()).map((l) => l.split(" ")[0]).join(" ") + "\n");
    case "free": {
      const u = flags.map((f) => ({ "-h": "h", "--human": "h", "-b": "b", "-k": "k", "-m": "m", "-g": "g" } as const)[f]);
      return rest.length || u.length > 1 || (u.length && !u[0]) ? null : ok(w.machine.free(w.now, u[0] ?? "k"));
    }
    case "ps": { const s = psOutput(args, w.procs(line.trim()), w.machine.mem(w.now), w.now, w.who.user); return s === null ? null : ok(s); }
    case "nproc": return ok(`${w.machine.cpus}\n`);
    case "arch": return ok("x86_64\n");
    case "env": case "printenv": {
      const ssh: Record<string, string> = w.login ? { SSH_CONNECTION: `${w.login.ip} ${w.login.port} ${w.net.ip} 22`, SSH_CLIENT: `${w.login.ip} ${w.login.port} 22`, ...(w.pty ? { SSH_TTY: "/dev/pts/4" } : {}) } : {};
      const e: Record<string, string> = w.container ? { HOSTNAME: w.who.host, SHLVL: "1", HOME: "/root", PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", PWD: w.who.cwd, ...Object.fromEntries(Object.entries(w.vars).filter(([k]) => (w.vars["%exp"] ?? "").includes(` ${k} `))) } : { SHELL: "/bin/bash", PWD: w.who.cwd, LOGNAME: w.who.user, HOME: homeOf(w), LANG: "C.UTF-8", ...(w.pty ? { TERM: "xterm-256color" } : {}), USER: w.who.user, SHLVL: "1", PATH: PATHS, ...ssh, ...Object.fromEntries(Object.entries(w.vars).filter(([k]) => (w.vars["%exp"] ?? "").includes(` ${k} `))), _: "/usr/bin/env" };
      if (tool === "printenv" && rest.length) return ok(rest.filter((k) => e[k]).map((k) => e[k] + "\n").join(""), rest.every((k) => e[k]) ? 0 : 1);
      return rest.length ? null : ok(Object.entries(e).map(([k, v]) => `${k}=${v}\n`).join(""));
    }
  }

  if (tool === "set" && !args.length) return ok(Object.entries({ BASH: "/bin/bash", BASH_VERSION: wordsOf("$BASH_VERSION", w)?.[0] ?? "", HOME: homeOf(w), HOSTNAME: w.who.host, HOSTTYPE: "x86_64", IFS: "$' \\t\\n'", LOGNAME: w.who.user, OSTYPE: "linux-gnu", PATH: PATHS, PWD: w.who.cwd, SHELL: "/bin/bash", UID: String(w.who.uid), USER: w.who.user, ...Object.fromEntries(Object.entries(w.vars).filter(([k]) => /^[A-Za-z_]/.test(k))) }).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${k}=${/^[\w./:,$'\\ -]*$/.test(v) ? v : `'${v}'`}\n`).join(""));
  // Everything below reads files or the pipe.
  if (!TEXT.test(tool)) return hostCmd(tool, args, w);
  if (args[0] === "--help" || args[0] === "--version") return args[0] === "--version" ? ok(`${tool} (GNU coreutils) ${({ "20.04": "8.30", "24.04": "9.4", "12": "9.1", "7": "8.22" } as Record<string, string>)[w.os.version] ?? "8.32"}\n`) : ok(`Usage: ${tool} [OPTION]... [FILE]...\n`);
  if (tool === "tail" && (has("f") || has("F"))) return runLocal(line.replace(/\s-[fF]\b|\s--follow\b/, ""), w, input);
  if (tool === "grep" && input === undefined && rest.length === 1 && !has("r") && !has("R")) return { stdout: "", stderr: "", exit_code: 1 };
  let script: string[] = [];
  if (tool === "tr") { if (rest.some((x) => x.startsWith("-"))) script = rest.splice(0); else script = rest.splice(0); }
  if (tool === "sed" || tool === "awk") {
    const t = rest.splice(0);
    for (let i = 0; i < t.length; i++) {
      if (/^-[nErisz]+$|^--posix$/.test(t[i])) { flags.push(t[i]); continue; }
      if (t[i] === "-F") { flags.push("-F" + (t[++i] ?? "")); continue; }
      if (t[i].startsWith("-F")) { flags.push(t[i]); continue; }
      if (t[i] === "-e" || t[i] === "-v") { if (t[i] === "-e") script.push(t[++i] ?? ""); else i++; continue; }
      if (!script.length) script.push(t[i]); else rest.push(t[i]);
    }
    if (!script.length) return { stdout: "", stderr: tool === "sed" ? "Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n" : "usage: awk [-F fs][-v var=value][prog | -f progfile][file ...]\n", exit_code: 1 };
  }
  let pattern: RegExp | null = null;
  if (tool === "grep" || tool === "egrep" || tool === "fgrep") {
    if (has("r") || has("R")) return null; // a search of the disk: the emulator's business (slow, may use the model)
    const src = rest.shift();
    if (src === undefined) return { stdout: "", stderr: "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", exit_code: 2 };
    pattern = toRegex(src, { fixed: has("F") || tool === "fgrep", ext: has("E") || has("P") || tool === "egrep", icase: has("i"), word: has("w") });
    if (!pattern) return null;
  }
  const inputs: { name: string; text: string }[] = [];
  let stderr = "", code = 0;
  if (!rest.length) { inputs.push({ name: "", text: input ?? "" }); } // no terminal to wait for: an empty stdin
  for (const p of rest) {
    if (p === "-" && input !== undefined) { inputs.push({ name: "-", text: input }); continue; }
    const at = abs(p, w), dir = w.isDir(at), shut = !dir && w.denied(at), text = dir || shut ? null : /^(md5sum|sha\d+sum|base64|zcat|gunzip|gzip|xxd|hexdump|od|strings|cksum)$/.test(tool) ? w.bytes(at)?.toString("latin1") ?? null : w.read(at);
    if (shut) { code = tool === "grep" ? 2 : 1; stderr += tool === "head" || tool === "tail" ? `${tool}: cannot open '${p}' for reading: Permission denied\n` : `${tool}: ${p}: Permission denied\n`; continue; }
    if (text !== null) { inputs.push({ name: p, text }); continue; }
    code = tool === "grep" ? 2 : 1;
    if (dir) { stderr += tool === "head" || tool === "tail" ? `${tool}: error reading '${p}': Is a directory\n` : `${tool}: ${p}: Is a directory\n`; continue; }
    stderr += tool === "head" || tool === "tail" ? `${tool}: cannot open '${p}' for reading: No such file or directory\n` : tool === "sort" ? `sort: cannot read: ${p}: No such file or directory\n` : `${tool}: ${p}: No such file or directory\n`;
  }
  // Files for these tools were read byte for byte; a pipe carries text unless it holds binary data.
  const raw8 = (i: { name: string; text: string }): "latin1" | "utf8" => ((i.name && i.name !== "-") || i.text.includes("\0") || i.text.startsWith("\x1f\x8b") ? "latin1" : "utf8");
  const done = (stdout: string, c = code): ShellOut => ({ stdout: stdout.slice(0, MAX), stderr, exit_code: c });
  const all = () => linesOf(inputs.map((i) => i.text).join(""));
  switch (tool) {
    case "cat": return done(has("n") ? all().map((l, i) => `${String(i + 1).padStart(6)}\t${l}\n`).join("") : inputs.map((i) => i.text).join(""));
    case "less": case "more": return done(inputs.map((i) => i.text).join(""));
    case "tac": return done(join(all().reverse()));
    case "rev": return done(join(all().map((l) => [...l].reverse().join(""))));
    case "nl": { let n = 0; return done(join(all().map((l) => (l ? `${String(++n).padStart(6)}\t${l}` : "       ")))); }
    case "strings": return done(join(inputs.flatMap((i) => i.text.match(/[\x20-\x7e]{4,}/g) ?? [])));
    case "column": { const r = all().map((l) => l.trim().split(/\s+/)), wide = r.reduce<number[]>((m, x) => { x.forEach((c, i) => { m[i] = Math.max(m[i] ?? 0, c.length); }); return m; }, []); return done(has("t") ? join(r.map((x) => x.map((c, i) => (i === x.length - 1 ? c : c.padEnd(wide[i]))).join("  "))) : join(all())); }
    case "md5sum": case "sha1sum": case "sha256sum": case "sha512sum": return done(inputs.map((i) => `${createHash(tool.replace("sum", "")).update(Buffer.from(i.text, raw8(i))).digest("hex")}  ${i.name || "-"}\n`).join(""));
    case "base64": { const raw = inputs.map((i) => i.text).join(""); if (has("d") || flags.includes("--decode")) { const b = Buffer.from(raw, "base64"), t = b.toString("utf8"); return done(Buffer.from(t, "utf8").equals(b) && !t.includes("\0") ? t : b.toString("latin1")); } const b = Buffer.from(raw, inputs[0] ? raw8(inputs[0]) : "utf8").toString("base64"); return done(flags.includes("-w0") || (has("w") && rest[0] === "0") ? b : (b.match(/.{1,76}/g) ?? []).map((l) => l + "\n").join("")); }
    case "xxd": case "hexdump": case "od": {
      const b = Buffer.from(inputs.map((i) => i.text).join(""), inputs[0] ? raw8(inputs[0]) : "utf8").subarray(0, 65_536);
      if (tool === "xxd" && has("p")) return done((b.toString("hex").match(/.{1,60}/g) ?? []).map((l) => l + "\n").join(""));
      if (tool === "od" && flags.length) { // -c characters, -x words, -t x1/x1z/c, -A n/x/d without or with other offsets
        const all = flags.join(" "), chars = /-\w*c|-t ?c/.test(all), one = /-t ?x1|-tx1/.test(all), base = /-A ?n|-An/.test(all) ? 0 : /-A ?x|-Ax/.test(all) ? 16 : /-A ?d|-Ad/.test(all) ? 10 : 8, head = (n: number) => (base ? n.toString(base).padStart(base === 16 ? 6 : 7, "0") : "");
        const esc: Record<number, string> = { 0: "\\0", 7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r" };
        let t = "";
        for (let i = 0; i < b.length; i += 16) { const r = [...b.subarray(i, i + 16)]; t += head(i) + (chars ? r.map((x) => (esc[x] ?? (x >= 32 && x < 127 ? String.fromCharCode(x) : x.toString(8).padStart(3, "0"))).padStart(4)).join("") : one ? r.map((x) => " " + x.toString(16).padStart(2, "0")).join("") : Array.from({ length: Math.ceil(r.length / 2) }, (_x, k) => " " + ((r[2 * k + 1] ?? 0) * 256 + r[2 * k]).toString(/x/.test(all) ? 16 : 8).padStart(/x/.test(all) ? 4 : 6, "0")).join("")) + "\n"; }
        return done(t + (base ? head(b.length) + "\n" : ""));
      }
      let o = "";
      for (let i = 0; i < b.length; i += 16) { const r = b.subarray(i, i + 16), h = [...r].map((x) => x.toString(16).padStart(2, "0")), t = [...r].map((x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : ".")).join(""); o += tool === "xxd" ? `${i.toString(16).padStart(8, "0")}: ${(h.join("").match(/.{1,4}/g) ?? []).join(" ").padEnd(39)}  ${t}\n` : tool === "hexdump" && has("C") ? `${i.toString(16).padStart(8, "0")}  ${h.slice(0, 8).join(" ").padEnd(23)}  ${h.slice(8).join(" ").padEnd(23)}  |${t}|\n` : `${i.toString(tool === "od" ? 8 : 16).padStart(7, "0")} ${Array.from({ length: Math.ceil(r.length / 2) }, (_x, k) => ((r[2 * k + 1] ?? 0) * 256 + r[2 * k]).toString(tool === "od" ? 8 : 16).padStart(tool === "od" ? 6 : 4, "0")).join(" ")}\n`; }
      return done(o + (tool === "xxd" ? "" : `${b.length.toString(tool === "od" ? 8 : 16).padStart(tool === "hexdump" && has("C") ? 8 : 7, "0")}\n`));
    }
    case "zcat": case "gunzip": case "gzip": {
      if (has("t") || has("l")) { let o = has("l") ? "         compressed        uncompressed  ratio uncompressed_name\n" : ""; for (const i of inputs) try { const raw = Buffer.from(i.text, "latin1"), n = gunzipSync(raw, { maxOutputLength: 4_194_304 }).length; if (has("l")) o += `${String(raw.length).padStart(19)} ${String(n).padStart(19)} ${((1 - (raw.length - 18) / Math.max(1, n)) * 100).toFixed(1).padStart(5)}% ${i.name.replace(/\.gz$/, "")}\n`; } catch { stderr += `\ngzip: ${i.name || "stdin"}: not in gzip format\n`; code = 1; } return done(o); }
      if (tool === "gzip" && !has("d")) return input !== undefined && !rest.length ? done(gzipSync(input).toString("latin1")) : has("c") ? done(gzipSync(Buffer.from(inputs[0]?.text ?? "", "latin1")).toString("latin1")) : pack(rest, w, true);
      if (tool !== "zcat" && !has("c") && rest.length) return pack(rest, w, false);
      let o = "";
      for (const i of inputs) try { o += gunzipSync(Buffer.from(i.text, "latin1"), { maxOutputLength: 1_048_576 }).toString("utf8"); } catch { stderr += `\ngzip: ${i.name || "stdin"}: not in gzip format\n`; code = 1; }
      return done(o);
    }
    case "tr": return translate(script, inputs.map((i) => i.text).join(""), done);
    case "sed": return sed(script.join("\n"), all(), flags, done);
    case "awk": return awk(script[0], all(), flags.map((f) => /^-F(.*)$/s.exec(f)?.[1]).find((f) => f !== undefined), inputs[0]?.name ?? "", done);
    case "head": case "tail": {
      const c = flags.map((f) => /^-c\+?(\d+)$/.exec(f)?.[1]).find(Boolean);
      if (c) return done(inputs.map((i) => (tool === "head" ? i.text.slice(0, Number(c)) : i.text.slice(-Number(c)))).join(""));
      const n = count(flags, 10);
      return done(inputs.map((i, k) => (inputs.length > 1 ? `${k ? "\n" : ""}==> ${i.name || "standard input"} <==\n` : "") + join(tool === "head" ? linesOf(i.text).slice(0, n) : n ? linesOf(i.text).slice(-n) : [])).join(""));
    }
    case "wc": {
      const row = (t: string, name: string) => { const v = [t.split("\n").length - 1, t.split(/\s+/).filter(Boolean).length, /[\0-\x06]/.test(t) && !/[\u0100-\uffff]/.test(t) ? t.length : Buffer.byteLength(t)]; /* binary text holds one byte a character */ const pick = [has("l"), has("w"), has("c")]; const use = pick.some(Boolean) ? v.filter((_x, i) => pick[i]) : v; return `${use.length === 1 ? use[0] : use.map((x) => String(x).padStart(7)).join(" ")}${name ? " " + name : ""}\n`; };
      return done(inputs.map((i) => row(i.text, i.name)).join("") + (inputs.length > 1 ? row(inputs.map((i) => i.text).join(""), "total") : ""));
    }
    case "grep": case "egrep": case "fgrep": {
      let hits = 0;
      const stop = Date.now() + 100, slow = (pattern!.source.match(/[*+{]/g) ?? []).length > 1;
      const match = (l: string) => Date.now() < stop && pattern!.test(l.slice(0, slow ? 300 : 2_000));
      const ctxOf = (k: string) => Number(flags.map((f) => new RegExp(`^-[${k}](\\d+)$`).exec(f)?.[1]).find(Boolean) ?? 0), before = ctxOf("BC"), after = ctxOf("AC"), most = ctxOf("m") || Infinity;
      const text = inputs.map((i) => {
        const pre = inputs.length > 1 && !has("h") ? `${i.name}:` : "";
        const rows = linesOf(i.text), found = rows.map((l, n) => ({ l, n })).filter(({ l }) => match(l) !== has("v")).slice(0, most);
        hits += found.length;
        if (has("q")) return "";
        if (has("c")) return `${pre}${found.length}\n`;
        if (has("l")) return found.length ? i.name + "\n" : "";
        if (before || after) {
          const keep = new Set(found.flatMap(({ n }) => Array.from({ length: Math.min(before, 500) + Math.min(after, 500) + 1 }, (_x, k) => n - before + k)).filter((n) => n >= 0 && n < rows.length)), hit = new Set(found.map((x) => x.n));
          let prev = -1;
          return [...keep].sort((a, b) => a - b).map((n) => { const gap = prev >= 0 && n !== prev + 1 ? "--\n" : ""; prev = n; const c = hit.has(n) ? ":" : "-"; return `${gap}${pre ? pre.slice(0, -1) + c : ""}${has("n") ? `${n + 1}${c}` : ""}${rows[n]}\n`; }).join("");
        }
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
      const c = flags.map((x) => /^-[cb]([\d,-]+)$/.exec(x)?.[1]).find(Boolean), not = flags.includes("--complement");
      if (!f && !c) return { stdout: "", stderr: "cut: you must specify a list of bytes, characters, or fields\nTry 'cut --help' for more information.\n", exit_code: 1 };
      const want = (n: number) => (f ?? c)!.split(",").some((r) => { const [a, b] = r.split("-"); return r.includes("-") ? n >= Number(a || 1) && n <= Number(b || Infinity) : n === Number(a); }) !== not;
      if (c) return done(join(all().map((l) => [...l].filter((_x, i) => want(i + 1)).join(""))));
      return done(join(all().filter((l) => !has("s") || l.includes(d)).map((l) => (l.includes(d) ? l.split(d).filter((_x, i) => want(i + 1)).join(d) : l))));
    }
  }
  return null;
}

export const isFilter = (cmd: string): boolean => TEXT.test(cmd.trim().split(/\s+/)[0] ?? "") && !/^grep\s+(-\w*[rR])/.test(cmd);

// What a command prints when neither runLocal nor the model answered.
export function runLate(line: string, w: World): ShellOut {
  const ws = wordsOf(line, w);
  if (!ws?.length) return { stdout: "", stderr: line.trim() ? "bash: syntax error near unexpected token `newline'\n" : "", exit_code: line.trim() ? 2 : 0 };
  const tool = ws[0].replace(/^\/(?:usr\/)?s?bin\/(?=[\w.-]+$)/, "");
  return lateCmd(tool, ws.slice(1), w) ?? unanswered(ws[0], ws.slice(1), w);
}

function pack(files: string[], w: World, zip: boolean): ShellOut {
  let e = "";
  for (const p of files) {
    const at = absPath(p, w.who.cwd), to = zip ? at + ".gz" : at.replace(/\.t?gz$/, ""), b = w.denied(at) ? null : w.bytes(at);
    if (!w.meta(at)) { e += `gzip: ${p}: No such file or directory\n`; continue; }
    if (w.isDir(at)) { e += `gzip: ${p} is a directory -- ignored\n`; continue; }
    if (!b) { e += `gzip: ${p}: Permission denied\n`; continue; }
    let d: Buffer;
    try { d = zip ? gzipSync(b) : gunzipSync(b, { maxOutputLength: 1_048_576 }); } catch { e += `\ngzip: ${p}: not in gzip format\n`; continue; }
    const x = w.write(to, zip || d.includes(0) ? d : d.toString("utf8")) ?? w.remove(at);
    if (x) e += `gzip: ${zip ? p + ".gz" : p.replace(/\.gz$/, "")}: ${x}\n`;
  }
  return { stdout: "", stderr: e, exit_code: e ? 1 : 0 };
}
type Done = (stdout: string, code?: number) => ShellOut;
function translate(a: string[], text: string, done: Done): ShellOut | null {
  const fl = a.filter((x) => /^-[dsc]+$/.test(x)).join(""), set = a.filter((x) => !/^-[dsc]+$/.test(x)).map((x) => {
    const s = x.replace(/\[:(\w+):\]/g, (_m, c: string) => ({ lower: "a-z", upper: "A-Z", digit: "0-9", space: " \t\n\r", alnum: "A-Za-z0-9", alpha: "A-Za-z", punct: "!-/:-@" } as Record<string, string>)[c] ?? "").replace(/\\([0-7]{1,3}|[ntr\\])/g, (_m, c: string) => (/^[0-7]/.test(c) ? String.fromCharCode(parseInt(c, 8)) : ({ n: "\n", t: "\t", r: "\r", "\\": "\\" } as Record<string, string>)[c]));
    let o = "";
    for (let i = 0; i < s.length; i++) { if (s[i + 1] === "-" && s[i + 2] && s[i + 2] >= s[i]) { for (let c = s.charCodeAt(i); c <= s.charCodeAt(i + 2); c++) o += String.fromCharCode(c); i += 2; } else o += s[i]; }
    return o;
  });
  if (!set.length) return { stdout: "", stderr: "tr: missing operand\nTry 'tr --help' for more information.\n", exit_code: 1 };
  const inv = fl.includes("c"), hit = (c: string) => set[0].includes(c) !== inv;
  let o = "", prev = "";
  for (const c of text) {
    if (fl.includes("d") && hit(c)) continue;
    const to = !fl.includes("d") && set[1] && hit(c) ? set[1][Math.min(inv ? set[1].length - 1 : set[0].indexOf(c), set[1].length - 1)] : c;
    if (fl.includes("s") && to === prev && (set[1] ?? set[0]).includes(to)) continue;
    o += to; prev = to;
  }
  return done(o);
}
function sed(script: string, lines: string[], flags: string[], done: Done): ShellOut | null {
  const quiet = flags.some((f) => /^-\w*n/.test(f)), ext = flags.some((f) => /^-\w*[Er]/.test(f));
  type Cmd = { from?: number | RegExp; to?: number | RegExp; not: boolean; op: string; re?: RegExp; sub?: string; print?: boolean };
  const cmds: Cmd[] = [], rx = (s: string, i = false) => toRegex(s, { fixed: false, ext, icase: i, word: false });
  const addr = "(?:(\\d+|\\$)|/((?:[^/\\\\]|\\\\.)*)/)";
  for (const part of script.split(/\n|;(?=\s*(?:\d|\$|\/|s[^\w\s]|[pdq]\b))/).map((x) => x.trim()).filter(Boolean)) {
    const m = new RegExp(`^(?:${addr}(?:,${addr})?)?\\s*(!)?\\s*(.*)$`, "s").exec(part)!;
    const at = (n?: string, r?: string) => (n ? (n === "$" ? lines.length : Number(n)) : r !== undefined ? rx(r) ?? undefined : undefined);
    const c: Cmd = { from: at(m[1], m[2]), to: at(m[3], m[4]), not: Boolean(m[5]), op: m[6][0] };
    if (c.op === "s") {
      const d = m[6][1], b = m[6].slice(2).split(new RegExp(`(?<!\\\\)${d.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));
      if (b.length < 3) return { stdout: "", stderr: `sed: -e expression #1, char ${part.length}: unterminated \`s' command\n`, exit_code: 1 };
      const r = rx(b[0].replaceAll("\\" + d, d), b[2].includes("i") || b[2].includes("I"));
      if (!r) return null;
      c.re = new RegExp(r.source, r.flags + (b[2].includes("g") ? "g" : "")); c.print = b[2].includes("p");
      c.sub = b[1].replaceAll("\\" + d, d).replace(/\$/g, "$$$$").replace(/(?<!\\)&/g, "$$&").replace(/\\&/g, "&").replace(/\\(\d)/g, "$$$1").replace(/\\n/g, "\n");
    } else if (!/^[pdq]$/.test(m[6])) return null;
    cmds.push(c);
  }
  const open = new Map<Cmd, boolean>(), out: string[] = [];
  const hit = (x: number | RegExp | undefined, l: string, n: number) => (typeof x === "number" ? n === x : x ? x.test(l) : false);
  for (const [i, raw] of lines.entries()) {
    let l = raw, gone = false, quit = false;
    for (const c of cmds) {
      let on = c.from === undefined;
      if (c.from !== undefined && c.to === undefined) on = hit(c.from, l, i + 1);
      else if (c.to !== undefined) { const was = open.get(c); on = Boolean(was) || hit(c.from, l, i + 1); if (on) open.set(c, typeof c.to === "number" ? i + 1 < c.to : !(was && hit(c.to, l, i + 1))); }
      if (on === c.not) continue;
      if (c.op === "d") { gone = true; break; }
      if (c.op === "p") out.push(l);
      if (c.op === "q") quit = true;
      if (c.op === "s" && c.re!.test(l)) { c.re!.lastIndex = 0; l = l.slice(0, 4_000).replace(c.re!, c.sub!); if (c.print) out.push(l); }
      if (c.re) c.re.lastIndex = 0;
    }
    if (!gone && !quiet) out.push(l);
    if (quit) break;
  }
  return done(join(out));
}
// awk '{print $1, $3}', /re/ and comparisons before it, NR, NF, END with a count or sum: what one-liners use.
function awk(prog: string, lines: string[], fs: string | undefined, file: string, done: Done): ShellOut | null {
  const rules = [...prog.matchAll(/\s*([^{}]*?)\s*(?:\{([^{}]*)\}|$)/g)].filter((m) => m[0].trim()).map((m) => ({ when: m[1].trim(), act: m[2] }));
  const vars: Record<string, string | number> = { NR: 0, NF: 0, FS: fs ?? " ", OFS: " ", ORS: "\n", FILENAME: file };
  let f: string[] = [], line = "", o = "", bad = false;
  const split = (l: string) => { const s = String(vars.FS); return s === " " ? l.trim().split(/\s+/).filter(Boolean) : s.length === 1 && !/[|^$.*+?\\]/.test(s) ? l.split(s) : l.split(toRegex(s === "|" ? "\\|" : s, { fixed: s.length === 1, ext: true, icase: false, word: false }) ?? s); };
  const num = (v: string | number) => (typeof v === "number" ? v : parseFloat(v) || 0), show = (v: string | number) => (typeof v === "number" && !Number.isInteger(v) ? String(Number(v.toPrecision(6))) : String(v));
  const value = (e0: string): string | number => {
    const e = e0.trim();
    const cmp = /^(.+?)\s*(==|!=|>=|<=|>|<|!~|~)\s*(.+)$/s.exec(e);
    if (cmp && !/^"[^"]*$/.test(cmp[1])) { if (cmp[2].endsWith("~")) { const r = toRegex(cmp[3].replace(/^[/"]|[/"]$/g, ""), { fixed: false, ext: true, icase: false, word: false }); return Number((r?.test(String(value(cmp[1]))) ?? false) === (cmp[2] === "~")); } const a = value(cmp[1]), b = value(cmp[3]), n = /^-?[\d.]+$/.test(String(a)) && /^-?[\d.]+$/.test(String(b)), x = n ? num(a) : String(a), y = n ? num(b) : String(b); return Number(cmp[2] === "==" ? x === y : cmp[2] === "!=" ? x !== y : cmp[2] === ">" ? x > y : cmp[2] === "<" ? x < y : cmp[2] === ">=" ? x >= y : x <= y); }
    const t = e.match(/"(?:[^"\\]|\\.)*"|\$\(?[\w-]+\)?|[A-Za-z_]\w*(?:\([^()]*\))?|[\d.]+|[-+*/%]/g) ?? [];
    if (t.join("").replace(/\s/g, "") !== e.replace(/\s+/g, "") ) { bad = true; return ""; }
    const one = (x: string): string | number => {
      if (x.startsWith('"')) return x.slice(1, -1).replace(/\\([nt"\\])/g, (_m, c: string) => ({ n: "\n", t: "\t" } as Record<string, string>)[c] ?? c);
      if (x.startsWith("$")) { const k = x.slice(1).replace(/[()]/g, ""), i = k === "NF" ? f.length : /^NF-\d+$/.test(k) ? f.length - Number(k.slice(3)) : /^\d+$/.test(k) ? Number(k) : num(vars[k] ?? 0); return i === 0 ? line : f[i - 1] ?? ""; }
      const fn = /^(\w+)\((.*)\)$/.exec(x);
      if (fn) { const a = fn[2] ? fn[2].split(",").map(value) : [line]; return fn[1] === "length" ? String(a[0]).length : fn[1] === "toupper" ? String(a[0]).toUpperCase() : fn[1] === "tolower" ? String(a[0]).toLowerCase() : fn[1] === "int" ? Math.trunc(num(a[0])) : fn[1] === "substr" ? String(a[0]).substr(num(a[1]) - 1, a[2] === undefined ? undefined : num(a[2])) : (bad = true, ""); }
      return /^[\d.]+$/.test(x) ? Number(x) : vars[x] ?? "";
    };
    const mul: (string | number)[] = [];
    for (let i = 0; i < t.length; i++) { if (/^[*/%]$/.test(t[i]) && mul.length && i + 1 < t.length) { const a = num(mul.pop()!), b = num(one(t[++i])); mul.push(t[i - 1] === "*" ? a * b : t[i - 1] === "/" ? a / b : a % b); } else if (/^[-+]$/.test(t[i])) mul.push(t[i] === "+" ? "\0+" : "\0-"); else mul.push(one(t[i])); }
    const parts: (string | number)[] = [];
    for (let i = 0; i < mul.length; i++) { if (mul[i] === "\0+" || mul[i] === "\0-") { const a = num(parts.pop() ?? 0), b = num(mul[++i] ?? 0); parts.push(mul[i - 1] === "\0+" ? a + b : a - b); } else parts.push(mul[i]); }
    return parts.length === 1 ? parts[0] : parts.map(show).join("");
  };
  const act = (body: string | undefined) => {
    if (body === undefined) { o += line + vars.ORS; return; }
    for (const st of body.split(/;(?=(?:[^"]*"[^"]*")*[^"]*$)/).map((x) => x.trim()).filter(Boolean)) {
      const p = /^print\b\s*(.*)$/s.exec(st), pf = /^printf\s*\(?(.*?)\)?$/s.exec(st), inc = /^(\w+)\+\+$/.exec(st), add = /^(\w+)\s*([-+]?=)\s*(.+)$/s.exec(st), commas = (s: string) => s.split(/,(?=(?:[^"]*"[^"]*")*[^"]*$)(?![^(]*\))/);
      if (pf && !p) { const a = commas(pf[1]).map(value); let k = 1; o += String(a[0]).replace(/%(-?\d*)(?:\.(\d+))?([sdf%])/g, (_m, w: string, d: string, c: string) => { if (c === "%") return "%"; const v = a[k++] ?? "", s = c === "d" ? String(Math.trunc(num(v))) : c === "f" ? num(v).toFixed(d ? Math.min(9, Number(d)) : 6) : show(v), n = Math.min(200, Math.abs(Number(w) || 0)); return w.startsWith("-") ? s.padEnd(n) : s.padStart(n); }); }
      else if (p) o += (p[1] ? commas(p[1]).map((x) => show(value(x))).join(String(vars.OFS)) : line) + vars.ORS;
      else if (inc) vars[inc[1]] = num(vars[inc[1]] ?? 0) + 1;
      else if (add) { const v = value(add[3]); vars[add[1]] = add[2] === "=" ? v : num(vars[add[1]] ?? 0) + (add[2] === "+=" ? num(v) : -num(v)); }
      else if (st !== "next" && st !== "exit") bad = true;
    }
  };
  for (const r of rules) if (r.when === "BEGIN") act(r.act ?? "");
  for (const l of lines) {
    line = l; f = split(l); vars.NR = num(vars.NR) + 1; vars.NF = f.length;
    for (const r of rules) {
      if (r.when === "BEGIN" || r.when === "END") continue;
      const on = !r.when || r.when.split(/\s*&&\s*/).every((c) => c.split(/\s*\|\|\s*/).some((x) => { const not = x.startsWith("!"), re = /^!?\/(.*)\/$/s.exec(x); const v = re ? Boolean(toRegex(re[1], { fixed: false, ext: true, icase: false, word: false })?.test(l.slice(0, 2_000))) : Boolean(Number(value(x)) || (value(x) !== "" && Number.isNaN(Number(value(x))))); return re && not ? !v : v; }));
      if (on) act(r.act);
      if (bad || o.length > MAX) break;
    }
    if (bad || o.length > MAX) break;
  }
  for (const r of rules) if (r.when === "END") act(r.act ?? "");
  return bad ? null : done(o);
}
