// Runs one line the way bash does: lists, pipes, redirection, here-documents, variables, $( ), $(( )), braces,
// loops, conditions and functions of one-liners. Each simple command goes back to the caller (session.ts,
// server.ts), which answers it from the world or the model. Everything is bounded: nesting, rounds, commands
// and output. Nothing is executed on the host.
import { VisitorRe } from "./visitorre.ts";
import { absPath, homeOf, sudoAllowed } from "./hostcmds.ts";
import { isFilter, runLocal, takeRedirect, wordsOf, type ShellOut } from "./shellcmds.ts";
import { change, CHANGES } from "./rootcmds.ts";
import type { KvReply } from "./redisworld.ts";
import { perl, python } from "./snippets.ts";
import { versionsOf } from "./host.ts";
import type { World } from "./world.ts";

export type LineOut = ShellOut & { cwd: string };
export type Env = {
  vars: Record<string, string>; // names starting with % are this file's own: %exp lists the exported names
  run(cmd: string, cwd: string, tty: boolean, vars: Record<string, string>): Promise<ShellOut>;
  world(cwd: string, tty: boolean, vars: Record<string, string>): World; // vars: a script or `env X=1 cmd` has its own
  piped?(cmd: string, code: number): void; // a later stage of a pipe ran
  sleep?(ms: number): Promise<void>;
  docs?: string[]; // here-document bodies, referred to by number
  kv?(args: string[]): Promise<KvReply>; // the Redis of this host, for redis-cli
  missing?(cmd: string): string | null; // the message when a container's image does not have this command
  left?: { n: number }; // commands this line may still run
};
const MAX = 1_310_720, ROUNDS = 200, COMMANDS = 1_500;
const OPEN = new Set(["for", "while", "until", "if", "case"]), CLOSE = new Set(["done", "fi", "esac"]), MID = new Set(["do", "then", "else", "elif", "!", "time"]);

// Reserved words where a command may start, with their nesting depth, and the separators at depth 0.
type Mark = { word: string; at: number; depth: number };
function scan(src: string): Mark[] {
  const out: Mark[] = [];
  let quote = "", paren = 0, depth = 0, start = true;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === "\\" && quote !== "'") { i++; start = false; continue; }
    if (quote) { if (ch === quote) quote = ""; continue; }
    if (ch === "'" || ch === '"' || ch === "`") { quote = ch; start = false; continue; }
    if (ch === "(") { paren++; start = true; continue; }
    if (ch === ")") { paren = Math.max(0, paren - 1); start = false; continue; }
    if (ch === "#" && (i === 0 || /[\s;]/.test(src[i - 1]))) { const from = i; while (i < src.length && src[i] !== "\n") i++; if (!paren) out.push({ word: "#", at: from, depth }); i--; continue; }
    if (ch === ";" || ch === "\n" || ch === "|" || ch === "&") {
      const two = src.slice(i, i + 2), redir = ch === "&" && (src[i + 1] === ">" || src[i - 1] === ">" || src[i - 1] === "<");
      if (redir) continue;
      const op = two === "&&" || two === "||" || two === ";;" ? two : ch;
      if (!paren) out.push({ word: op === "\n" ? ";" : op, at: i, depth });
      i += op.length - 1; start = true;
      continue;
    }
    if (/\s/.test(ch)) continue;
    const w = /^[^\s;|&()<>"'`\\$]+/.exec(src.slice(i, i + 64))?.[0] ?? ch;
    if (start && !paren && /^(\s|;|$|[|&)<>])/.test(src.slice(i + w.length, i + w.length + 1) || " ")) {
      if (OPEN.has(w)) { out.push({ word: w, at: i, depth }); depth++; start = w !== "for" && w !== "case"; i += w.length - 1; continue; }
      if (CLOSE.has(w) && depth) { depth--; out.push({ word: w, at: i, depth }); start = false; i += w.length - 1; continue; }
      if (MID.has(w) || w === "{") { if (depth) out.push({ word: w, at: i, depth: depth - 1 }); i += w.length - 1; continue; }
    }
    start = start && /^[A-Za-z_]\w*=/.test(w);
    i += w.length - 1;
  }
  return out;
}

// Top-level command list split: [{cmd, next}] where next is the operator after it.
export function splitCommandList(line: string): { cmd: string; next: string }[] {
  const out: { cmd: string; next: string }[] = [];
  let from = 0;
  const push = (to: number, next: string) => { const c = line.slice(from, to).trim(); if (c) out.push({ cmd: c, next }); };
  for (const m of scan(line)) {
    if (m.word === "#") { push(m.at, ";"); const e = line.indexOf("\n", m.at); from = e < 0 ? line.length : e + 1; continue; }
    if (m.depth || m.at < from || ![";", "&", "&&", "||", ";;"].includes(m.word)) continue;
    push(m.at, m.word === ";;" ? ";" : m.word);
    from = m.at + m.word.length;
  }
  push(line.length, ";");
  return out;
}

// What an interactive bash answers with "> ": an open quote, loop, here-document, or a trailing \ or |.
export function unfinished(src: string): boolean {
  let quote = "";
  for (let i = 0; i < src.length; i++) { const c = src[i]; if (c === "\\" && quote !== "'") { i++; continue; } if (quote) { if (c === quote) quote = ""; } else if (c === "'" || c === '"') quote = c; else if (c === "#" && (i === 0 || /\s/.test(src[i - 1]))) { while (i < src.length && src[i] !== "\n") i++; } }
  if (quote || /(^|[^\\])\\$/.test(src) || /(\||&&)\s*$/.test(src)) return true;
  const doc = /<<-?\s*(['"]?)([A-Za-z_]\w*)\1/.exec(src.replace(/<<</g, "   "));
  if (doc) return !src.split("\n").slice(1).some((l) => l.trim() === doc[2]);
  let d = 0;
  for (const m of scan(src)) { if (OPEN.has(m.word)) d++; else if (CLOSE.has(m.word)) d--; }
  return d > 0;
}

// Here-documents and here-strings leave the line before it is split: their text must not be read as commands.
function takeDocs(src: string, docs: string[]): string {
  const lines = src.split("\n"), out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    let l = lines[i];
    const open = [...l.matchAll(/(?<!<)<<(-?)\s*(['"]?)([A-Za-z_]\w*)\2(?!<)/g)];
    for (const m of open) {
      const body: string[] = [];
      while (++i < lines.length && (m[1] ? lines[i].trim() : lines[i]) !== m[3]) body.push(m[1] ? lines[i].replace(/^\t+/, "") : lines[i]);
      docs.push((m[2] ? "q" : "x") + body.map((b) => b + "\n").join(""));
      l = l.replace(m[0], `<\x01${docs.length - 1}`);
    }
    out.push(l);
  }
  return out.join("\n");
}
// The text an unquoted here-document or here-string becomes.
// In a here-document a quote is an ordinary character, also after a backslash, which then stays.
const quoteDoc = (l: string): string => l.replace(/\\\\|\\?"/g, (m) => (m === "\\\\" ? m : m === '"' ? '\\"' : '\\\\\\"'));
const expandText = (t: string, w: World): string => t.split("\n").map((l) => wordsOf(`"${quoteDoc(l)}"`, w)?.[0] ?? "").join("\n");

async function substitute(cmd: string, go: (inner: string) => Promise<LineOut>): Promise<string> {
  let out = "", dq = false;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (ch === "\\") { out += ch + (cmd[++i] ?? ""); continue; }
    if (ch === "'" && !dq) { const e = cmd.indexOf("'", i + 1); if (e < 0) return out + cmd.slice(i); out += cmd.slice(i, e + 1); i = e; continue; }
    if (ch === '"') { dq = !dq; out += ch; continue; }
    let inner: string | null = null;
    if (ch === "`") { const e = cmd.indexOf("`", i + 1); if (e < 0) return out + cmd.slice(i); inner = cmd.slice(i + 1, e); i = e; }
    else if ((ch === "$" || (ch === "<" && !dq)) && cmd[i + 1] === "(") {
      let d = 0, j = i + 1, q = "";
      for (; j < cmd.length; j++) { const c = cmd[j]; if (q) { if (c === q) q = ""; continue; } if (c === "'" || c === '"') q = c; else if (c === "(") d++; else if (c === ")" && --d === 0) break; }
      if (d) return out + cmd.slice(i);
      if (cmd[i + 2] === "(" && cmd[j - 1] === ")") { out += cmd.slice(i, j + 1); i = j; continue; } // $(( )): words()
      if (ch === "<") { out += "/dev/fd/63"; i = j; continue; }
      inner = cmd.slice(i + 2, j); i = j;
    }
    if (inner === null) { out += ch; continue; }
    const file = /^\s*<\s*(\S+)\s*$/.exec(inner);
    const t = (await go(file ? `cat ${file[1]}` : inner)).stdout.replace(/\n+$/, "");
    out += dq ? t.replace(/["\\$`]/g, "\\$&") : t.replace(/[^\w\s./:,@%+=-]/g, "\\$&").replace(/\n/g, " ");
  }
  return out;
}

// {a,b} and {1..5}, outside quotes.
function braces(cmd: string): string {
  if (!/\{[^{}\s]*(,|\.\.)[^{}\s]*\}/.test(cmd)) return cmd;
  const parts = cmd.match(/(?:'[^']*'|"(?:[^"\\]|\\.)*"|\\.|[^\s'"\\])+|\s+/g) ?? [];
  const one = (w: string): string[] => {
    const m = /^((?:'[^']*'|"[^"]*"|[^'"{]|\$\{[^}]*\})*?)(?<!\$)\{([^{}\s'"]*)\}(.*)$/s.exec(w);
    if (!m) return [w];
    const r = /^(-?\d+|[a-zA-Z])\.\.(-?\d+|[a-zA-Z])(?:\.\.(\d+))?$/.exec(m[2]);
    let l: string[];
    if (r) { const num = /\d/.test(r[1]), a = num ? Number(r[1]) : r[1].charCodeAt(0), b = num ? Number(r[2]) : r[2].charCodeAt(0), s = Math.max(1, Number(r[3] ?? 1)), pad = num && /^-?0\d/.test(r[1]) ? r[1].length : 0; l = Array.from({ length: Math.min(1_000, Math.floor(Math.abs(b - a) / s) + 1) }, (_x, i) => { const v = a + (b >= a ? i : -i) * s; return num ? String(v).padStart(pad, "0") : String.fromCharCode(v); }); }
    else if (m[2].includes(",")) l = m[2].split(",");
    else return [w];
    return l.flatMap((x) => one(m[1] + x + m[3])).slice(0, 1_000);
  };
  return parts.map((p) => (/^\s/.test(p) ? p : one(p).join(" "))).join("");
}

const add = (acc: LineOut, r: LineOut) => { acc.stdout = (acc.stdout + r.stdout).slice(0, MAX); acc.stderr = (acc.stderr + r.stderr).slice(0, MAX); acc.exit_code = r.exit_code; acc.cwd = r.cwd; };

// for / while / until / if / case, from its first word to its last. `stdin` feeds `read`.
async function compound(src: string, env: Env, cwd: string, tty: boolean, depth: number, stdin?: string): Promise<LineOut> {
  const marks = scan(src).filter((m) => m.depth === 0 && !["#", ";", "&", "|", "&&", "||"].includes(m.word)), kind = marks[0].word, acc: LineOut = { stdout: "", stderr: "", exit_code: 0, cwd };
  const go = (c: string) => runLine(c, env, acc.cwd, tty, depth + 1);
  const cut = (i: number) => src.slice(marks[i].at + marks[i].word.length, marks[i + 1]?.at ?? src.length).trim().replace(/;$/, "");
  const at = (w: string) => marks.findIndex((m) => m.word === w);
  const bad = (near: string): LineOut => ({ ...acc, stderr: `bash: syntax error near unexpected token \`${near}'\n`, exit_code: 2 });
  if (kind === "if") {
    for (let i = 0; i < marks.length; i++) {
      const w = marks[i].word;
      if (w === "if" || w === "elif") { const t = await go(cut(i)); add(acc, t); if (marks[i + 1]?.word !== "then") return bad("fi"); if (t.exit_code === 0) { acc.exit_code = 0; add(acc, await go(cut(i + 1))); return acc; } acc.exit_code = 0; i++; }
      else if (w === "else") add(acc, await go(cut(i)));
    }
    return acc;
  }
  if (kind === "case") {
    const m = /^case\s+(\S+)\s+in\s*([\s\S]*?)\s*esac$/.exec(src), w = env.world(cwd, false, env.vars), v = m ? wordsOf(await substitute(m[1], go), w)?.[0] ?? "" : "";
    for (const arm of (m?.[2] ?? "").split(";;")) { const a = /^\(?([^)]*)\)([\s\S]*)$/.exec(arm.trimStart()); if (a && a[1].split("|").some((p) => new VisitorRe("^" + p.trim().slice(0, 100).replace(/^["']|["']$/g, "").replace(/[.+^${}()\\]/g, "\\$&").replace(/\*+/g, ".*").replace(/\?/g, ".") + "$").test(v))) return go(a[2]); }
    return acc;
  }
  const d = at("do");
  if (d < 0) return bad("done");
  const body = cut(d), head = src.slice(marks[0].at + kind.length, marks[d].at).trim().replace(/;$/, "").trim();
  if (kind === "for") {
    const m = /^(\w+)(?:\s+in\s+([\s\S]*?))?\s*;?$/.exec(head), c = /^\(\(([^;]*);([^;]*);([^)]*)\)\)$/.exec(head);
    if (c) {
      const set = (e: string) => { const x = /^\s*(\w+)\s*(=|\+\+|--|\+=)\s*(\d*)\s*$/.exec(e); if (x) env.vars[x[1]] = String(x[2] === "=" ? Number(x[3]) : (Number(env.vars[x[1]]) || 0) + (x[2] === "++" ? 1 : x[2] === "--" ? -1 : Number(x[3]))); };
      set(c[1]);
      for (let i = 0; i < ROUNDS; i++) { if ((wordsOf(`$((${c[2]}))`, env.world(cwd, false, env.vars)) ?? ["0"])[0] === "0") break; add(acc, await go(body)); set(c[3]); }
      return acc;
    }
    if (!m) return bad(head.split(/\s/)[0] ?? "");
    const list = m[2] === undefined ? [] : wordsOf(braces(await substitute(m[2], go)), env.world(cwd, false, env.vars)) ?? [];
    for (const v of list.slice(0, 1_000)) { env.vars[m[1]] = v; add(acc, await go(body)); if (acc.stdout.length >= MAX || (env.left?.n ?? 1) <= 0) break; }
    return acc;
  }
  const read = /^(?:IFS=(\S*)\s+)?read\s+((?:-r\s+)?)([\w\s]+)$/.exec(head);
  if (read) {
    const names = read[3].trim().split(/\s+/), ifs = (read[1] ?? "").replace(/['"]/g, "");
    for (const l of (stdin ?? "").split("\n").slice(0, -1).slice(0, 1_000)) {
      const f = read[1] !== undefined && !ifs ? [l] : l.trim().split(ifs || /\s+/);
      names.forEach((n, i) => { env.vars[n] = i === names.length - 1 ? f.slice(i).join(ifs || " ") : f[i] ?? ""; });
      add(acc, await go(body));
      if (acc.stdout.length >= MAX || (env.left?.n ?? 1) <= 0) break;
    }
    return acc;
  }
  for (let i = 0; i < ROUNDS; i++) { const t = await go(head); if ((t.exit_code === 0) !== (kind === "while")) break; add(acc, t); add(acc, await go(body)); if ((env.left?.n ?? 1) <= 0) break; }
  return acc;
}

export async function runLine(line: string, env: Env, cwd: string, tty: boolean, depth = 0, stdin?: string): Promise<LineOut> {
  env.docs ??= [];
  if (!depth) env.left = { n: COMMANDS };
  const out: LineOut = { stdout: "", stderr: "", exit_code: 0, cwd };
  if (depth > 12) return out;
  const parts = splitCommandList(takeDocs(line.replace(/\\\n/g, ""), env.docs).trim()).slice(0, 500);
  for (const [i, p] of parts.entries()) {
    const op = i === 0 ? ";" : parts[i - 1].next;
    if ((op === "&&" && out.exit_code !== 0) || (op === "||" && out.exit_code === 0)) continue;
    if (--env.left!.n < 0) break;
    const bg = p.next === "&", r = await pipeline(p.cmd, bg ? { ...env, sleep: undefined } : env, out.cwd, tty && !bg, depth, stdin);
    if (bg) { env.vars["!"] = String(21_460 + Math.floor(Math.random() * 400)); if (tty) out.stdout += `[1] ${env.vars["!"]}\n`; add(out, { ...r, exit_code: 0, cwd: out.cwd }); } else add(out, r);
    env.vars["?"] = String(out.exit_code);
    if (/^exit\b/.test(p.cmd)) { out.exit_code = Number(/^exit\s+(\d+)/.exec(p.cmd)?.[1] ?? 0); break; }
  }
  return out;
}

async function pipeline(raw: string, env: Env, cwd: string, tty: boolean, depth: number, stdin?: string): Promise<LineOut> {
  const not = /^!\s+/.exec(raw);
  if (not) { const r = await pipeline(raw.slice(not[0].length), env, cwd, tty, depth, stdin); return { ...r, exit_code: r.exit_code ? 0 : 1 }; }
  const marks = scan(raw).filter((m) => m.depth === 0 && m.word === "|"), stages: string[] = [];
  let from = 0;
  for (const m of marks) { stages.push(raw.slice(from, m.at)); from = m.at + 1; }
  stages.push(raw.slice(from));
  let r: LineOut = { stdout: stdin ?? "", stderr: "", exit_code: 0, cwd }, errs = "";
  for (const [i, s0] of stages.slice(0, 20).entries()) {
    const both = i > 0 && s0.startsWith("&"); // a |& b
    if (both) { r.stdout += r.stderr; errs = errs.slice(0, errs.length - r.stderr.length); }
    const last = i === stages.length - 1, e = takeRedirect((both ? s0.slice(1) : s0).trim());
    const s = await stage(e.cmd, env, cwd, tty && last && !e.file && i === 0, depth, i > 0 || stdin !== undefined ? r.stdout : undefined, i > 0);
    let o = s.stdout, x = s.stderr;
    if (e.toErr) { x += o; o = ""; }
    if (e.mergeErr) { o += x; x = ""; } else if (e.dropErr) x = "";
    if (e.errFile) { const bad = save(e.errFile, x, e.errAppend === true); x = bad ?? ""; }
    if (e.file) { const bad = save(e.file, o, e.append); o = ""; if (bad !== null) { x += bad; s.exit_code = 1; } }
    if (i > 0) env.piped?.(s0.trim(), s.exit_code);
    errs += x;
    r = { stdout: o, stderr: x, exit_code: s.exit_code, cwd: stages.length === 1 ? s.cwd : cwd };
  }
  return { ...r, stderr: errs };

  function save(name: string, text: string, append: boolean): string | null {
    const w = env.world(cwd, false, env.vars), shown = (wordsOf(name, w) ?? [name])[0] ?? name, file = absPath(shown, cwd);
    if (file === "/dev/null") return null;
    const sock = socket(file, w, shown);
    if (sock !== undefined) return sock;
    // A pipe carries bytes as latin1 when they are not text: gzip, base64 -d, cat of a binary.
    const all = (append && !w.denied(file) ? w.read(file) ?? "" : "") + text, raw = (all.includes("\0") || all.startsWith("\x1f\x8b")) && !/[^\0-\xff]/.test(all);
    const bad = w.write(file, raw ? Buffer.from(all, "latin1") : all);
    return bad ? `bash: ${shown}: ${bad}\n` : null;
  }
}

// `< file`, `<< doc` (already taken out by takeDocs) and `<<< word` of one command.
// bash's own sockets: undefined when this is no such path, null when the connection works.
function socket(file: string, w: World, shown = file): string | null | undefined {
  const m = /^\/dev\/(?:tcp|udp)\/([^/]+)\/(\d+)$/.exec(file);
  if (!m) return undefined;
  const own = /^(127\.|localhost$|0\.0\.0\.0$)/.test(m[1]) || m[1] === w.net.ip, why = !own ? (/^[\d.]+$/.test(m[1]) ? "No route to host" : "") : w.ports().some((p) => p.port === Number(m[2])) ? null : "Connection refused";
  return why === null ? null : why ? `bash: connect: ${why}\nbash: ${shown}: ${why}\n` : `bash: ${m[1]}: Temporary failure in name resolution\nbash: ${shown}: Invalid argument\n`;
}
function takeInput(cmd: string, env: Env, w: World): { cmd: string; input?: string; error?: string } {
  let quote = "";
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (c === "\\" && quote !== "'") { i++; continue; }
    if (quote) { if (c === quote) quote = ""; continue; }
    if (c === "'" || c === '"') { quote = c; continue; }
    if (cmd.startsWith("((", i)) { const e = cmd.indexOf("))", i); if (e > 0) { i = e + 1; continue; } }
    if (c !== "<" || cmd[i + 1] === "(" || cmd[i + 1] === "&") continue;
    const str = cmd.startsWith("<<<", i), m = /^\s*((?:"(?:[^"\\]|\\.)*"|'[^']*'|\\.|[^\s"'\\<>|;&])+)/.exec(cmd.slice(i + (str ? 3 : 1)));
    if (!m) return { cmd, error: "bash: syntax error near unexpected token `newline'\n" };
    const rest = cmd.slice(0, i).replace(/\b0$/, "") + " " + cmd.slice(i + (str ? 3 : 1) + m[0].length), next = takeInput(rest, env, w);
    if (next.input !== undefined || next.error) return next;
    const doc = /^\x01(\d+)$/.exec(m[1]), word = (wordsOf(m[1], w) ?? [m[1]])[0] ?? "";
    if (doc) { const d = env.docs?.[Number(doc[1])] ?? "x"; return { cmd: next.cmd, input: d[0] === "q" ? d.slice(1) : expandText(d.slice(1), w) }; }
    if (str) return { cmd: next.cmd, input: word + "\n" };
    const sock = socket(word, w);
    if (sock !== undefined) return sock ? { cmd: next.cmd, error: sock } : { cmd: next.cmd, input: "" };
    const at = absPath(word, w.who.cwd), text = w.isDir(at) || w.denied(at) ? null : w.read(at);
    return text === null ? { cmd: next.cmd, error: `bash: ${word}: ${w.isDir(at) ? "Is a directory" : w.meta(at) ? "Permission denied" : "No such file or directory"}\n` } : { cmd: next.cmd, input: text };
  }
  return { cmd };
}

async function stage(raw0: string, env: Env, cwd: string, tty: boolean, depth: number, stdin0: string | undefined, piped: boolean): Promise<LineOut> {
  const ran = (o: Partial<LineOut>): LineOut => ({ stdout: "", stderr: "", exit_code: 0, cwd, ...o });
  const sub = (c: string) => runLine(c, env, cwd, false, depth + 1);
  if (!raw0.trim()) return ran({});
  const w = env.world(cwd, tty, env.vars), marks = scan(raw0), close = marks.filter((m) => m.depth === 0 && CLOSE.has(m.word)).at(-1);
  if (marks[0] && marks[0].depth === 0 && marks[0].at === 0 && OPEN.has(marks[0].word) && close) {
    const end = close.at + close.word.length, io = takeInput(raw0.slice(end), env, w);
    return io.error ? ran({ stderr: io.error, exit_code: 1 }) : compound(raw0.slice(0, end), env, cwd, tty, depth, io.input ?? stdin0);
  }
  const group = /^(\((?!\()|\{\s)([\s\S]*)[)}]$/.exec(raw0);
  if (group) { let n = group[2].length; while (n && /[;\s]/.test(group[2][n - 1])) n--; group[2] = group[2].slice(0, n).trimStart(); }
  if (group) { const sh = raw0[0] === "(", r = await runLine(group[2], sh ? { ...env, vars: { ...env.vars } } : env, cwd, tty, depth + 1, stdin0); return sh ? { ...r, cwd } : r; }
  const io = takeInput(raw0, env, w), raw = io.cmd.trim(), stdin = io.input ?? stdin0;
  if (io.error) return ran({ stderr: io.error, exit_code: 1 });
  if (!raw) return ran({});
  const cmd = braces(await substitute(raw, sub)), ws = wordsOf(cmd, w);
  if (ws?.length) {
    const tool = ws[0].replace(/^\/(?:usr\/)?s?bin\/(?=[\w.-]+$)/, ""), q = (x: string) => `'${x.replace(/'/g, "'\\''")}'`;
    if (tool !== ws[0] && !w.meta(ws[0])) { env.piped?.(cmd, 127); return ran({ stderr: `bash: ${ws[0]}: No such file or directory\n`, exit_code: 127 }); }
    const sets = (l: string[], exported = false) => { for (const x of l) { const m = /^([A-Za-z_]\w*)(?:=([\s\S]*))?$/.exec(x); if (!m) continue; if (m[2] !== undefined && Object.keys(env.vars).length < 200) env.vars[m[1]] = m[2].slice(0, 8_192); if (exported) env.vars["%exp"] = `${env.vars["%exp"] ?? " "}${m[1]} `; } };
    if (/^[A-Za-z_]\w*=/.test(tool)) {
      if (ws.every((x) => /^[A-Za-z_]\w*=/.test(x)) || /^\w+=("[^"]*"|'[^']*')$/.test(cmd)) { sets(ws); return ran({}); }
      const n = ws.findIndex((x) => !/^[A-Za-z_]\w*=/.test(x)), own = { ...env.vars };
      const inner = { ...env, vars: own };
      for (const x of ws.slice(0, n)) { const i = x.indexOf("="); own[x.slice(0, i)] = x.slice(i + 1); own["%exp"] = `${own["%exp"] ?? " "}${x.slice(0, i)} `; }
      return stage(ws.slice(n).map(q).join(" "), inner, cwd, tty, depth + 1, stdin, piped);
    }
    if (tool === "export" || tool === "declare" || tool === "typeset" || tool === "local" || tool === "readonly") { if (ws.length === 1 || ws[1] === "-p") { const r = await env.run("env", cwd, tty, env.vars); return ran({ stdout: r.stdout.split("\n").filter(Boolean).filter((l) => !l.startsWith("_=")).sort().map((l) => `declare -x ${l.replace(/=(.*)$/, '="$1"')}\n`).join("") }); } sets(ws.slice(1), tool === "export"); return ran({}); }
    if (tool === "unset") { for (const x of ws.slice(1)) delete env.vars[x]; return ran({}); }
    if (tool === "let") { const m = /^(\w+)=(.*)$/.exec(ws[1] ?? ""); if (m) env.vars[m[1]] = wordsOf(`$((${m[2]}))`, w)?.[0] ?? "0"; return ran({}); }
    if (tool === "shift") { const n = Number(env.vars["#"] ?? 0); for (let i = 1; i <= n; i++) env.vars[i] = env.vars[i + 1] ?? ""; env.vars["#"] = String(Math.max(0, n - 1)); return ran({}); }
    if (tool === "read") { if (stdin === undefined) return ran({ exit_code: 1 }); const l = stdin.split("\n")[0], n = ws.slice(1).filter((x) => !x.startsWith("-")), f = l.trim().split(/\s+/); n.forEach((x, i) => { env.vars[x] = i === n.length - 1 ? f.slice(i).join(" ") : f[i] ?? ""; }); return ran({}); }
    if (tool === "sleep") { const s = Number(/^([\d.]+)[sm]?$/.exec(ws[1] ?? "")?.[1]) * (ws[1]?.endsWith("m") ? 60 : 1); if (Number.isNaN(s)) return ran({ stderr: ws[1] ? `sleep: invalid time interval \u2018${ws[1]}\u2019\nTry 'sleep --help' for more information.\n` : "sleep: missing operand\nTry 'sleep --help' for more information.\n", exit_code: 1 }); await env.sleep?.(Math.min(25, s) * 1_000); return ran({}); }
    if (tool === "time") { const t = Date.now(), r = await runLine(cmd.replace(/^\s*time\s+(-p\s+)?/, ""), env, cwd, tty, depth + 1, stdin), s = ((Date.now() - t) / 1_000).toFixed(3); return { ...r, stderr: `${r.stderr}\nreal\t0m${s}s\nuser\t0m0.002s\nsys\t0m0.001s\n` }; }
    if (tool === "exit" || tool === "logout") return ran({ exit_code: Number(ws[1]) || 0 });
    if (/^(nohup|nice|ionice|timeout|eval|exec|stdbuf|builtin|watch|env|command|setsid|unbuffer)$/.test(tool) && ws.length > 1 && !(tool === "command" && /^-[vV]/.test(ws[1]))) {
      let k = 1;
      const own = { ...env.vars };
      while (k < ws.length && (ws[k].startsWith("-") || (tool === "timeout" && /^[\d.]+[smh]?$/.test(ws[k])) || (/^(nice|ionice|watch)$/.test(tool) && /^-?\d+$/.test(ws[k])) || (tool === "env" && /^\w+=/.test(ws[k])))) { const m = tool === "env" ? /^(\w+)=([\s\S]*)$/.exec(ws[k]) : null; if (m) { own[m[1]] = m[2]; own["%exp"] = `${own["%exp"] ?? " "}${m[1]} `; } k++; }
      if (k < ws.length) return runLine(tool === "eval" ? ws.slice(1).join(" ") : ws.slice(k).map(q).join(" "), tool === "env" ? { ...env, vars: own } : env, cwd, tty, depth + 1, stdin);
    }
    const none = env.missing?.(ws[0]);
    if (none) return ran({ stderr: none, exit_code: 127 });
    if (/^(?:ba|da|z|k)?sh$/.test(tool) || (tool === "sudo" && /^(ba|da)?sh$/.test(ws[1] ?? "") && w.who.uid === 0)) {
      const a = tool === "sudo" ? ws.slice(1) : ws, c = a.findIndex((x, i) => i > 0 && /^-\w*c$/.test(x));
      if (c > 0) return inner(a[c + 1] ?? "", a[c + 2] ?? "bash", a.slice(c + 3));
      const f = a.slice(1).findIndex((x) => !x.startsWith("-"));
      if (a.includes("--version")) return ran({ stdout: `GNU bash, version ${w.os.version === "20.04" ? "5.0.17(1)" : w.os.version === "24.04" ? "5.2.21(1)" : w.os.version === "7" ? "4.2.46(2)" : w.os.version === "12" ? "5.2.15(1)" : "5.1.16(1)"}-release (x86_64-pc-linux-gnu)\n` });
      if (f >= 0) return script(a[f + 1], true, a.slice(f + 2));
      return stdin !== undefined ? inner(stdin, "bash", []) : ran({});
    }
    if ((tool === "." || tool === "source") && ws[1]) return script(ws[1], true, ws.slice(2), true);
    if (ws[0].includes("/") && !/^\/(usr\/)?s?bin\//.test(ws[0])) { const at = absPath(ws[0], cwd), m = w.meta(at); if (m?.type === "file" && !w.denied(at) && !(w.read(at) ?? "").startsWith("\x7fELF")) return script(ws[0], false, ws.slice(1)); }
    if (CHANGES.test(tool)) { const r = await change(tool, ws.slice(1), w, tty, stdin, env.kv); if (r) { env.piped?.(cmd, r.exit_code); return ran(r); } }
    if (/^(python3?(\.\d+)?|perl(5\.\S+)?)$/.test(tool) && !w.container && w.meta(`/usr/bin/${tool}`) && !ws.some((x) => /^(-V|-v|--version|--help|-h)$/.test(x))) {
      const pl = tool.startsWith("perl"), flag = ws.findIndex((x, i) => i > 0 && (pl ? /^-\w*[eE]$/ : /^-\w*c$/).test(x)), named = ws.slice(1).find((x) => !x.startsWith("-"));
      let src = flag > 0 ? ws[flag + 1] ?? "" : stdin ?? "";
      if (flag < 0 && named) { const at = absPath(named, cwd), t = w.denied(at) ? null : w.read(at); if (t === null) return ran({ stderr: pl ? `Can't open perl script "${named}": No such file or directory\n` : `python3: can't open file '${at}': [Errno 2] No such file or directory\n`, exit_code: 2 }); src = t; }
      if (flag < 0 && ws.includes("-m")) return ran({ stderr: `/usr/bin/python3: No module named ${ws[ws.indexOf("-m") + 1] ?? ""}\n`, exit_code: 1 });
      env.piped?.(cmd, 0);
      const r = pl ? await perl(src, sub) : await python(src, flag > 0 ? ["-c", ...ws.slice(flag + 2)] : [named ?? ""], w, sub, versionsOf(w.os).python);
      if (r) return ran(r);
      await env.sleep?.(2_500);
      return ran({ stderr: "Killed\n", exit_code: 137 });
    }
    if (tool === "xargs") {
      const a = ws.slice(1), c: string[] = [];
      let from = stdin, per = 5_000, mark = "", sep: string | RegExp = /\s+/, k = 0;
      for (; k < a.length && a[k].startsWith("-"); k++) { const v = (n: number) => (a[k].length > n ? a[k].slice(n) : a[++k] ?? ""); if (/^-[nL]/.test(a[k])) per = Number(v(2)) || 1; else if (/^-I/.test(a[k])) mark = v(2) || "{}"; else if (/^-P/.test(a[k])) v(2); else if (/^-a/.test(a[k])) { const f = v(2), t = w.denied(absPath(f, cwd)) ? null : w.read(absPath(f, cwd)); if (t === null) return ran({ stderr: `xargs: Cannot open input file \u2018${f}\u2019: ${w.meta(absPath(f, cwd)) ? "Permission denied" : "No such file or directory"}\n`, exit_code: 1 }); from = t; } else if (/^-d/.test(a[k])) sep = v(2).replace(/^\\n$/, "\n"); else if (a[k].includes("0")) sep = "\0"; }
      c.push(...a.slice(k));
      const items = (from ?? "").split(mark && sep instanceof RegExp ? "\n" : sep).map((x) => (sep === "\0" ? x : x.trim())).filter(Boolean).slice(0, 1_000), acc = ran({});
      if (!items.length) return acc;
      const base = c.length ? c : ["echo"];
      for (let i = 0; i < items.length && (env.left?.n ?? 1) > 0; i += mark ? 1 : per) { const l = mark ? base.map((x) => x.split(mark).join(items[i])) : [...base, ...items.slice(i, i + per)]; add(acc, await runLine(l.map(q).join(" "), env, cwd, false, depth + 1)); }
      return { ...acc, exit_code: acc.exit_code ? 123 : 0 };
    }
    if (tool === "tee") { const a = ws.slice(1), from = stdin ?? ""; let bad = ""; for (const p of a.filter((x) => !x.startsWith("-"))) { const at = absPath(p, cwd), x = at === "/dev/null" ? null : w.write(at, (a.includes("-a") ? w.read(at) ?? "" : "") + from); if (x) bad += `tee: ${p}: ${x}\n`; } return ran({ stdout: from, stderr: bad, exit_code: bad ? 1 : 0 }); }
    if (tool === "find" && ws.some((x) => /^-(exec|execdir|ok|delete)$/.test(x))) {
      const i = ws.findIndex((x) => /^-(exec|execdir|ok|delete)$/.test(x)), del = ws[i] === "-delete", e = del ? i : ws.findIndex((x, n) => n > i && (x === ";" || x === "+"));
      if (e < 0) return ran({ stderr: "find: missing argument to `-exec'\n", exit_code: 1 });
      const found = await stage([...ws.slice(0, i), ...ws.slice(e + 1)].map(q).join(" "), env, cwd, false, depth + 1, undefined, false), list = found.stdout.split("\n").filter(Boolean).slice(0, 500), c = ws.slice(i + 1, e), acc = ran({ stderr: found.stderr });
      if (del) { for (const p of list.reverse()) { const x = w.remove(absPath(p, cwd)); if (x) { acc.stderr += `find: cannot delete \u2018${p}\u2019: ${x}\n`; acc.exit_code = 1; } } return acc; }
      if (ws[e] === "+") { if (list.length) add(acc, await runLine([...c.filter((x) => x !== "{}"), ...list].map(q).join(" "), env, cwd, false, depth + 1)); }
      else for (const p of list) { if ((env.left?.n ?? 1) <= 0) break; add(acc, await runLine(c.map((x) => q(x.split("{}").join(p))).join(" "), env, cwd, false, depth + 1)); }
      return { ...acc, exit_code: found.exit_code };
    }
    if (tool === "cd" || tool === "pushd") {
      const home = homeOf(w), to = ws[1] === "-" ? env.vars.OLDPWD ?? cwd : !ws[1] ? home : absPath(ws[1], cwd);
      await env.run(cmd, cwd, tty, env.vars); // recorded like any command; the answer is this one
      if (ws.length > 2) return ran({ stderr: "bash: cd: too many arguments\n", exit_code: 1 });
      if (!w.isDir(to)) return ran({ stderr: `bash: cd: ${ws[1] ?? to}: ${w.meta(to) ? "Not a directory" : "No such file or directory"}\n`, exit_code: 1 });
      if (w.denied(to)) return ran({ stderr: `bash: cd: ${ws[1] ?? to}: Permission denied\n`, exit_code: 1 });
      env.vars.OLDPWD = cwd;
      return ran({ stdout: ws[1] === "-" ? to + "\n" : "", cwd: to });
    }
    if (tool === "sudo" && ws.length > 1 && /^(bash|sh|su)$/.test(ws[1]) && !sudoAllowed(ws[1])) return { ...(await env.run(cmd, cwd, tty, env.vars)), cwd };
  }
  if (stdin !== undefined && isFilter(cmd)) {
    // A filter these files do not imitate prints nothing: passing the text through unfiltered would be a lie.
    const f = runLocal(cmd, w, stdin) ?? { stdout: "", stderr: `${cmd.trim().split(/\s+/)[0]}: write error\n`, exit_code: 2 };
    if (!piped) env.piped?.(cmd, f.exit_code);
    return ran({ stdout: f.stdout, stderr: f.stderr, exit_code: f.exit_code });
  }
  return { ...(await env.run(cmd, cwd, tty, env.vars)), cwd };

  async function inner(text: string, name: string, args: string[], same = false): Promise<LineOut> {
    const vars = same ? env.vars : { ...env.vars };
    if (!same) { for (const k of Object.keys(vars)) if (/^\d+$/.test(k)) delete vars[k]; vars["0"] = name; }
    if (args.length || !same) { args.slice(0, 50).forEach((a, i) => { vars[i + 1] = a; }); vars["#"] = String(args.length); vars["@"] = vars["*"] = args.join(" "); }
    const r = await runLine(text.slice(0, 32_768), { ...env, vars, docs: [] }, cwd, false, depth + 1, name === "bash" && text === stdin ? undefined : stdin);
    return same ? r : { ...r, cwd };
  }
  async function script(f: string, byShell: boolean, args: string[], same = false): Promise<LineOut> {
    const at = absPath(f, cwd), m = w.meta(at);
    if (!m) return ran({ stderr: `bash: ${f}: No such file or directory\n`, exit_code: 127 });
    if (w.isDir(at)) return ran({ stderr: `bash: ${f}: Is a directory\n`, exit_code: 126 });
    if (w.denied(at) || (!byShell && !(m.mode & (m.user === w.who.user ? 0o100 : 0o001)))) return ran({ stderr: `bash: ${f}: Permission denied\n`, exit_code: 126 });
    const b = w.read(at) ?? "", by = /^#!\s*(\S+)(?:\s+(\S+))?/.exec(b), prog = by ? (/\/env$/.test(by[1]) ? by[2] ?? "" : by[1]).split("/").pop()! : "bash";
    if (b.includes("\0") || b.startsWith("\x7fELF")) return ran({ stderr: `${f}: ${f}: cannot execute binary file\n`, exit_code: 126 });
    if (!byShell && !/^(ba|da)?sh$/.test(prog)) return { ...(await env.run(`${prog} ${f}`, cwd, false, env.vars)), cwd };
    return inner(b, f, args, same);
  }
}
