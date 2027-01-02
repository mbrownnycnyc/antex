// A small SELECT engine for the database decoys (sqlworld.ts): expressions, WHERE, joins, grouping, ordering,
// unions and sub-selects over the generated tables and the system catalogs. An agent checks a database with
// `SELECT 7*191` or `WHERE id = 7`; an answer that ignores the question gives the decoy away. What this file does
// not know ends in the error a busy server gives (a timeout), never in made-up rows.
import { VisitorRe } from "./visitorre.ts";
import { createHash } from "node:crypto";

export type Dialect = "postgres" | "mysql" | "mssql";
export type Rec = Record<string, unknown>;
export type Source = { cols: [string, string][]; rows: Rec[] | (() => Promise<Rec[] | null>); count?: number; at?: (i: number) => Rec; lenient?: boolean };
export type Grid = { columns: string[]; types: string[]; cells: unknown[][] };
export class SqlError extends Error { code: string; constructor(code: string, message: string) { super(message); this.code = code; } }
export class Slow extends Error {} // would run into the statement timeout
export type Scope = { dialect: Dialect; table(schema: string, name: string): Source | null; call(name: string, args: unknown[]): { v: unknown; t: string } | null; sysvar(name: string): unknown; missing(kind: "table" | "column" | "function", name: string): SqlError; syntax(near: string): SqlError; wait(ms: number): void };

type Tok = { k: "num" | "str" | "id" | "qid" | "op" | "end"; v: string; at: number };
function lex(q: string, d: Dialect): Tok[] {
  const out: Tok[] = [];
  const re = /\s+|--[^\n]*|\/\*[\s\S]*?\*\/|#[^\n]*|(0x[0-9a-fA-F]+|(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][-+]?\d+)?)|[NnEe]?'((?:[^'\\]|''|\\[\s\S])*)'|"((?:[^"]|"")*)"|`([^`]*)`|\[([^\]]*)\]|(@{0,2}[A-Za-z_][\w$#]*)|(::|<>|!=|<=|>=|\|\||&&|!~~\*|!~\*|!~|~\*|~|->>|->|[-+*/%(),.;=<>&|^!])/y;
  while (re.lastIndex < q.length) {
    const at = re.lastIndex, m = re.exec(q);
    if (!m) throw new SqlError("", q.slice(at, at + 1));
    if (m[1] !== undefined) out.push({ k: "num", v: m[1], at });
    else if (m[2] !== undefined) out.push({ k: "str", v: m[2].replace(/''/g, "'").replace(/\\([\s\S])/g, d === "mysql" ? "$1" : "\\$1"), at });
    else if (m[3] !== undefined) out.push({ k: d === "mysql" ? "str" : "qid", v: m[3], at });
    else if (m[4] !== undefined || m[5] !== undefined) out.push({ k: "qid", v: m[4] ?? m[5], at });
    else if (m[6] !== undefined) out.push({ k: "id", v: m[6], at });
    else if (m[7] !== undefined) out.push({ k: "op", v: m[7], at });
  }
  out.push({ k: "end", v: "", at: q.length });
  return out;
}

type Ex =
  | { t: "lit"; v: unknown; ty: string } | { t: "col"; q: string; n: string } | { t: "star"; q: string } | { t: "var"; n: string } | { t: "fn"; n: string; a: Ex[]; distinct?: boolean; star?: boolean } | { t: "un"; op: string; e: Ex }
  | { t: "bin"; op: string; a: Ex; b: Ex } | { t: "in"; e: Ex; l: Ex[]; sub?: Sel; not: boolean } | { t: "sub"; s: Sel; exists?: boolean; arr?: boolean } | { t: "cast"; e: Ex; to: string } | { t: "case"; on?: Ex; w: [Ex, Ex][]; e?: Ex } | { t: "is"; e: Ex; what: string; not: boolean } | { t: "btw"; e: Ex; lo: Ex; hi: Ex; not: boolean };
type From = { schema: string; name: string; alias: string; sub?: Sel; on?: Ex; left: boolean; series?: [number, number, number] };
export type Sel = { distinct: boolean; items: { e: Ex; as?: string; text: string }[]; from: From[]; where?: Ex; group: Ex[]; having?: Ex; order: { e: Ex; desc: boolean }[]; limit?: number; offset: number; union?: { s: Sel; all: boolean } };
const AGG = new Set(["count", "sum", "min", "max", "avg", "string_agg", "group_concat", "array_agg", "json_agg", "bool_or", "bool_and"]);
const STOP = new Set(["from", "where", "group", "order", "limit", "offset", "union", "having", "fetch", "on", "join", "inner", "left", "right", "full", "cross", "as", "and", "or", "not", "then", "else", "end", "when", "asc", "desc", "nulls", "for", "into", "using", "collate", "intersect", "except", "natural", "with", "in", "is", "like", "ilike", "between", "option"]);

export function parseSelect(q: string, scope: Scope): Sel {
  let toks: Tok[];
  try { toks = lex(q, scope.dialect); } catch (e) { throw e instanceof SqlError ? scope.syntax(e.message) : e; }
  let i = 0;
  const cur = () => toks[i], low = (n = 0) => (toks[i + n]?.k === "id" ? toks[i + n].v.toLowerCase() : ""), isOp = (v: string, n = 0) => toks[i + n]?.k === "op" && toks[i + n].v === v;
  const fail = (): never => { throw scope.syntax(cur().k === "end" ? "" : cur().v); };
  const op = (v: string) => (isOp(v) ? (i++, true) : false), kw = (v: string) => (low() === v ? (i++, true) : false);
  const need = (v: string) => { if (!op(v) && !kw(v)) fail(); };
  const name = (): string => { const t = cur(); if (t.k === "qid" || t.k === "id") { i++; return t.v; } return fail(); };
  const BIN: Record<string, number> = { or: 1, and: 2, "&&": 2, "=": 4, "<>": 4, "!=": 4, "<": 4, ">": 4, "<=": 4, ">=": 4, "~": 5, "!~": 5, "~*": 5, "!~*": 5, "||": 6, "->": 6, "->>": 6, "+": 7, "-": 7, "*": 8, "/": 8, "%": 8, "&": 6, "|": 6, "^": 9 };
  const expr = (min = 0): Ex => {
    let a = unary();
    for (;;) {
      if (kw("collate")) { name(); while (op(".")) name(); continue; }
      if (op("::")) { a = { t: "cast", e: a, to: type() }; continue; }
      const not = low() === "not" && ["in", "like", "ilike", "between", "similar"].includes(low(1)) && min <= 4 ? (i++, true) : false;
      if (min <= 4 && kw("in")) { need("("); if (low() === "select") { const s = select(); need(")"); a = { t: "in", e: a, l: [], sub: s, not }; } else { const l = [expr()]; while (op(",")) l.push(expr()); need(")"); a = { t: "in", e: a, l, not }; } continue; }
      if (min <= 4 && (low() === "like" || low() === "ilike" || low() === "similar")) { const o = low(); i++; if (o === "similar") need("to"); const b = expr(5); if (kw("escape")) expr(5); a = { t: "bin", op: o === "ilike" || scope.dialect !== "postgres" ? "ilike" : "like", a, b }; if (not) a = { t: "un", op: "not", e: a }; continue; }
      if (min <= 4 && kw("between")) { const lo = expr(5); need("and"); a = { t: "btw", e: a, lo, hi: expr(5), not }; continue; }
      if (min <= 4 && kw("is")) { const n = kw("not"); if (kw("distinct")) { need("from"); a = { t: "bin", op: n ? "=" : "<>", a, b: expr(5) }; continue; } const w = low(); if (!["null", "true", "false", "unknown"].includes(w)) fail(); i++; a = { t: "is", e: a, what: w, not: n }; continue; }
      if (low() === "operator" && isOp("(", 1)) { i += 2; while (!isOp("~") && !isOp("=") && !isOp("!~")) { if (cur().k === "end") fail(); i++; } const o = cur().v; i++; need(")"); a = { t: "bin", op: o, a, b: expr(6) }; continue; }
      const o = cur().k === "op" ? cur().v : low(), p = cur().k === "qid" ? 0 : BIN[o] ?? 0;
      if (!p || p < min || (min > 0 && p === min && false)) return a;
      i++;
      if (["any", "all", "some"].includes(low()) && isOp("(", 1)) { i++; need("("); const e = expr(); need(")"); a = { t: "fn", n: `${o}any`, a: [a, e] }; continue; }
      a = { t: "bin", op: o === "&&" ? "and" : o === "||" && scope.dialect === "mysql" ? "or" : o, a, b: expr(p + 1) };
    }
  };
  const type = (): string => { let t = name().toLowerCase(); while (op(".")) t = name().toLowerCase(); if (["double", "character", "timestamp", "time"].includes(t)) while (["precision", "varying", "with", "without", "time", "zone"].includes(low())) { t += " " + low(); i++; } if (op("(")) { while (!op(")")) { if (cur().k === "end") fail(); i++; } } while (isOp("[") || cur().v === "[]") i++; if (cur().k === "qid" && cur().v === "") i++; return t; };
  const unary = (): Ex => {
    if (kw("not")) return { t: "un", op: "not", e: expr(3) };
    if (op("!")) return { t: "un", op: "not", e: unary() };
    if (op("-")) return { t: "un", op: "-", e: expr(9) };
    if (op("+")) return expr(9);
    if (op("(")) { if (low() === "select" || low() === "with") { const s = select(); need(")"); return { t: "sub", s }; } const e = expr(); if (isOp(",")) throw new Slow(); need(")"); return e; }
    const t = cur();
    if (t.k === "num") { i++; if (scope.dialect === "mysql" && t.v.startsWith("0x")) return { t: "lit", v: Buffer.from(t.v.slice(2), "hex").toString("latin1"), ty: "text" }; return { t: "lit", v: t.v.startsWith("0x") ? parseInt(t.v, 16) : Number(t.v), ty: /[.eE]/.test(t.v) && !t.v.startsWith("0x") ? "numeric" : Number(t.v) > 2_147_483_647 ? "int8" : "int4" }; }
    if (t.k === "str") { i++; return { t: "lit", v: t.v, ty: "text" }; }
    if (op("*")) return { t: "star", q: "" };
    if (t.k !== "id" && t.k !== "qid") return fail();
    const l = t.k === "id" ? t.v.toLowerCase() : "";
    if (l.startsWith("@")) { i++; while (op(".")) { const n = name(); if (isOp("(")) fail(); toks[i - 1].v = n; } return { t: "var", n: toks[i - 1].v.replace(/^@+/, "").toLowerCase() }; }
    if (l === "null") { i++; return { t: "lit", v: null, ty: "text" }; }
    if (l === "true" || l === "false") { i++; return { t: "lit", v: l === "true", ty: "bool" }; }
    if (l === "exists" && isOp("(", 1)) { i += 2; const s = select(); need(")"); return { t: "sub", s, exists: true }; }
    if (l === "array" && isOp("(", 1)) { i += 2; const s = select(); need(")"); return { t: "sub", s, arr: true }; }
    if (l === "array" && toks[i + 1]?.k === "qid") { i += 2; return { t: "lit", v: `{${toks[i - 1].v.replace(/'/g, "")}}`, ty: "text" }; }
    if (l === "case") {
      i++;
      const on = low() === "when" ? undefined : expr(), w: [Ex, Ex][] = [];
      while (kw("when")) { const c = expr(); need("then"); w.push([c, expr()]); }
      const e = kw("else") ? expr() : undefined;
      need("end");
      return { t: "case", on, w, e };
    }
    if ((l === "cast" || l === "try_cast" || l === "convert") && isOp("(", 1)) { i += 2; if (l === "convert") { const save = i; try { const to = type(); need(","); const e = expr(); while (op(",")) expr(); need(")"); return { t: "cast", e, to }; } catch { i = save; } } const e = expr(); if (!kw("as") && !op(",") && !kw("using")) fail(); const to = type(); need(")"); return { t: "cast", e, to }; }
    if ((l === "interval" || l === "date" || l === "timestamp") && toks[i + 1]?.k === "str") { i += 2; return { t: "lit", v: toks[i - 1].v, ty: l }; }
    if (STOP.has(l)) return fail();
    i++;
    const path = [t.v];
    while (op(".")) { if (op("*")) return { t: "star", q: path.at(-1)! }; path.push(name()); }
    if (op("(")) {
      const n = path.at(-1)!.toLowerCase(), a: Ex[] = [];
      let star = false;
      const distinct = kw("distinct");
      if (n === "extract" || n === "position" || n === "trim") { const from = i; try { const f = expr(5); if (kw("from") || kw("in")) { const b = expr(); need(")"); return { t: "fn", n, a: [f.t === "col" ? { t: "lit", v: f.n, ty: "text" } : f, b] }; } } catch { /* the plain form */ } i = from; }
      if (isOp("*") && isOp(")", 1)) { i++; star = true; } else if (!isOp(")")) { a.push(expr()); while (op(",") || kw("from") || kw("for") || kw("separator")) a.push(expr()); }
      if (kw("order")) { need("by"); expr(); kw("desc"); kw("asc"); }
      need(")");
      if (low() === "over") throw new Slow();
      if (kw("filter")) throw new Slow();
      return { t: "fn", n, a, distinct, star };
    }
    if (path.length === 1 && t.k === "id" && /^(current_user|session_user|user|system_user|current_date|current_timestamp|localtimestamp|current_time|current_catalog|current_schema|current_role)$/.test(l) && (scope.dialect !== "mysql" || l !== "user")) return { t: "fn", n: l, a: [] };
    return { t: "col", q: path.length > 1 ? path.at(-2)! : "", n: path.at(-1)! };
  };
  const ctes = new Map<string, Sel>();
  const source = (left: boolean): From => {
    let sub: Sel | undefined, schema = "", n = "", series: From["series"];
    if (op("(")) { sub = select(); need(")"); n = "subquery"; }
    else { n = name(); while (op(".")) { schema = schema ? `${schema}.${n}` : n; n = isOp(".") ? "dbo" : name(); } if (isOp("(") && n.toLowerCase() === "generate_series") { i++; const a = num() ?? 1; need(","); const b = num() ?? 1, by = op(",") ? num() ?? 1 : 1; need(")"); series = [a, b, by]; } else if (!schema && ctes.has(n.toLowerCase())) sub = ctes.get(n.toLowerCase()); else if (isOp("(")) { if (/^(unnest|pg_ls_dir|string_split|openrowset|json_each)/i.test(n)) throw new Slow(); fail(); } }
    let alias = n;
    if (kw("as")) { alias = name(); } else if (cur().k === "qid" || (cur().k === "id" && !STOP.has(low()))) alias = name();
    if (sub && op("(")) while (!op(")")) { if (cur().k === "end") fail(); i++; }
    if (low() === "with" && isOp("(", 1)) { i += 2; while (!op(")")) { if (cur().k === "end") fail(); i++; } } // WITH (NOLOCK)
    return { schema, name: n, alias, sub, left, series };
  };
  const num = (): number | undefined => { const e = expr(); if (e.t === "lit" && e.v === null) return undefined; if (e.t === "lit" && typeof e.v === "number") return e.v; if (e.t === "col" && e.n.toLowerCase() === "all") return undefined; return fail(); };
  const select = (): Sel => {
    if (kw("with")) { if (kw("recursive")) throw new Slow(); do { const n = name(); let cols: string[] | null = null; if (op("(")) { cols = [name()]; while (op(",")) cols.push(name()); need(")"); } need("as"); kw("not"); kw("materialized"); need("("); const c = select(); need(")"); cols?.forEach((x, k) => { if (c.items[k]) c.items[k].as = x; }); ctes.set(n.toLowerCase(), c); } while (op(",")); }
    if (op("(")) { const s = select(); need(")"); return s; }
    need("select");
    const s: Sel = { distinct: false, items: [], from: [], group: [], order: [], offset: 0 };
    if (kw("distinct")) { s.distinct = true; if (low() === "on") throw new Slow(); } else kw("all");
    if (scope.dialect === "mssql" && kw("top")) { const p = op("("); if (cur().k !== "num") fail(); s.limit = Number(toks[i++].v); if (p) need(")"); if (kw("percent")) throw new Slow(); }
    do {
      const from = cur().at, e = expr(), to = cur().at;
      let as: string | undefined;
      if (kw("as")) { const t = cur(); if (t.k === "str") { i++; as = t.v; } else as = name(); } else if (cur().k === "qid" || (cur().k === "id" && !STOP.has(low()))) as = name(); else if (cur().k === "str" && scope.dialect !== "postgres") as = toks[i++].v;
      s.items.push({ e, as, text: q.slice(from, to).trim() });
    } while (op(","));
    if (low() === "into") throw new Slow();
    if (kw("from")) {
      s.from.push(source(false));
      for (;;) {
        if (op(",")) { s.from.push(source(false)); continue; }
        if (kw("cross")) { need("join"); s.from.push(source(false)); continue; }
        if (low() === "right" || low() === "full" || low() === "natural") throw new Slow();
        const left = kw("left"); if (left) kw("outer"); else kw("inner");
        if (!kw("join")) { if (left) fail(); break; }
        if (low() === "lateral") throw new Slow();
        const f = source(left);
        if (kw("using")) { need("("); const c = name(); need(")"); f.on = { t: "bin", op: "=", a: { t: "col", q: s.from.at(-1)!.alias, n: c }, b: { t: "col", q: f.alias, n: c } }; } else { need("on"); f.on = expr(); }
        s.from.push(f);
      }
    }
    if (kw("where")) s.where = expr();
    if (kw("group")) { need("by"); do s.group.push(expr()); while (op(",")); }
    if (kw("having")) s.having = expr();
    if (kw("union")) { const all = kw("all"); kw("distinct"); s.union = { s: select(), all }; s.order = s.union.s.order; s.union.s.order = []; if (s.union.s.limit !== undefined) { s.limit = s.union.s.limit; s.union.s.limit = undefined; } return s; }
    if (low() === "intersect" || low() === "except") throw new Slow();
    if (kw("order")) { need("by"); do { const e = expr(), desc = kw("desc"); if (!desc) kw("asc"); if (kw("nulls")) i++; s.order.push({ e, desc }); } while (op(",")); }
    for (;;) {
      if (kw("limit")) { const a = num(); if (op(",")) { s.offset = a ?? 0; s.limit = num(); } else s.limit = a; }
      else if (kw("offset")) { s.offset = num() ?? 0; if (!kw("rows")) kw("row"); }
      else if (kw("fetch")) { if (!kw("first")) need("next"); s.limit = low() === "row" || low() === "rows" ? 1 : num(); if (!kw("rows")) kw("row"); need("only"); }
      else if (kw("for")) { if (low() === "xml" || low() === "json") throw new Slow(); while (cur().k === "id") i++; }
      else break;
    }
    return s;
  };
  const s = select();
  op(";");
  if (cur().k !== "end") fail();
  return s;
}

const isNum = (v: unknown) => typeof v === "number" || (typeof v === "string" && /^\s*-?\d+(\.\d+)?\s*$/.test(v));
const cmp = (a: unknown, b: unknown): number => { if ((typeof a === "number" || typeof b === "number") && isNum(a) && isNum(b)) return Number(a) - Number(b); if (typeof a === "boolean" || typeof b === "boolean") { const x = truth(a), y = truth(b); return Number(x) - Number(y); } const x = stamp(a), y = stamp(b); return x < y ? -1 : x > y ? 1 : 0; };
const stamp = (v: unknown) => String(v).replace(/^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(?:\.\d+)?(?:Z|\+00(?::00)?)?$/, "$1 $2");
const truth = (v: unknown): boolean => (typeof v === "string" ? /^(t|true|y|yes|on|1)$/i.test(v) || (isNum(v) && Number(v) !== 0) : Boolean(v));
const likeRe = (p: string, i: boolean) => new VisitorRe("^" + p.slice(0, 200).replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/%+/g, "[^]*").replace(/_/g, "[^]") + "$", i ? "i" : "");
const hasAgg = (e: Ex): boolean => (e.t === "fn" ? AGG.has(e.n) || e.a.some(hasAgg) : e.t === "bin" ? hasAgg(e.a) || hasAgg(e.b) : e.t === "un" || e.t === "cast" || e.t === "is" || e.t === "btw" ? hasAgg(e.e) : e.t === "in" ? hasAgg(e.e) : e.t === "case" ? e.w.some(([a, b]) => hasAgg(a) || hasAgg(b)) || Boolean(e.e && hasAgg(e.e)) : false);
const tick = () => new Promise<void>((r) => setImmediate(r));

type Row = Record<string, Rec>; // alias -> record
export async function runSelect(s: Sel, scope: Scope, depth = 0): Promise<Grid> {
  if (depth > 5) throw new Slow();
  const d = scope.dialect, srcs: { alias: string; src: Source; f: From }[] = [];
  for (const f of s.from) {
    let src: Source | null;
    if (f.series) { const [a, b, by] = f.series, n = by ? Math.floor((b - a) / by) + 1 : 0; if (n > 20_000) throw new Slow(); src = { cols: [[f.alias === f.name ? "generate_series" : f.alias, "int4"]], rows: Array.from({ length: Math.max(0, n) }, (_x, k) => ({ [f.alias === f.name ? "generate_series" : f.alias]: a + k * by })) }; }
    else if (f.sub) { const g = await runSelect(f.sub, scope, depth + 1); src = { cols: g.columns.map((c, i) => [c, g.types[i]]), rows: g.cells.map((r) => Object.fromEntries(r.map((v, i) => [g.columns[i], v]))) }; }
    else src = scope.table(f.schema.toLowerCase(), f.name.toLowerCase());
    if (!src) throw scope.missing("table", f.name);
    srcs.push({ alias: f.alias.toLowerCase(), src, f });
  }
  const find = (q: string, n: string): { alias: string; col: string; ty: string } | null => {
    for (const x of srcs) { if (q && x.alias !== q.toLowerCase() && x.f.name.toLowerCase() !== q.toLowerCase()) continue; const c = x.src.cols.find(([k]) => k.toLowerCase() === n.toLowerCase()); if (c) return { alias: x.alias, col: c[0], ty: c[1] }; }
    return null;
  };
  const resolved = new Map<Ex, { alias: string; col: string } | null>();
  const col = (e: Extract<Ex, { t: "col" }>) => {
    let r = resolved.get(e);
    if (r === undefined) { const f = find(e.q, e.n); if (!f && !srcs.some((x) => x.src.lenient && (!e.q || x.alias === e.q.toLowerCase()))) throw scope.missing("column", e.q ? `${e.q}.${e.n}` : e.n); r = f; resolved.set(e, r); }
    return r;
  };
  // Sub-selects are answered once; one that refers to the outer row has an unknown column and times out.
  const subs = new Map<Sel, unknown[]>();
  const prepare = async (e: Ex | undefined): Promise<void> => {
    if (!e) return;
    if (e.t === "sub" || (e.t === "in" && e.sub)) { const q = e.t === "sub" ? e.s : e.sub!; if (e.t === "sub" && e.exists) q.limit ??= 1; let g: Grid; try { g = await runSelect(q, scope, depth + 1); } catch (x) { if (x instanceof SqlError && srcs.some((y) => y.src.lenient)) { subs.set(q, []); return; } throw x instanceof SqlError && srcs.length ? new Slow() : x; } subs.set(q, e.t === "sub" && e.exists ? [g.cells.length > 0] : g.cells.map((r) => r[0])); }
    const kids: (Ex | undefined)[] = e.t === "fn" ? e.a : e.t === "bin" ? [e.a, e.b] : e.t === "un" || e.t === "cast" || e.t === "is" ? [e.e] : e.t === "btw" ? [e.e, e.lo, e.hi] : e.t === "in" ? [e.e, ...e.l] : e.t === "case" ? [e.on, e.e, ...e.w.flat()] : [];
    for (const k of kids) await prepare(k);
  };
  for (const e of [...s.items.map((x) => x.e), s.where, s.having, ...s.group, ...s.order.map((o) => o.e), ...s.from.map((f) => f.on)]) await prepare(e);

  const ev = (e: Ex, r: Row, g?: Row[]): unknown => {
    switch (e.t) {
      case "lit": return e.v;
      case "var": { const v = scope.sysvar(e.n); return v === undefined ? null : v; }
      case "star": return null;
      case "col": { const c = col(e); return c ? r[c.alias]?.[c.col] ?? null : null; }
      case "un": { const v = ev(e.e, r, g); return v === null ? null : e.op === "not" ? !truth(v) : -Number(v); }
      case "is": { const v = ev(e.e, r, g); return (e.what === "null" || e.what === "unknown" ? v === null : v !== null && truth(v) === (e.what === "true")) !== e.not; }
      case "btw": { const v = ev(e.e, r, g), lo = ev(e.lo, r, g), hi = ev(e.hi, r, g); return v === null || lo === null || hi === null ? null : (cmp(v, lo) >= 0 && cmp(v, hi) <= 0) !== e.not; }
      case "in": { const v = ev(e.e, r, g); return v === null ? null : (e.sub ? subs.get(e.sub) ?? [] : e.l.map((x) => ev(x, r, g))).some((x) => x !== null && cmp(v, x) === 0) !== e.not; }
      case "sub": return e.arr ? `{${(subs.get(e.s) ?? []).join(",")}}` : e.exists ? subs.get(e.s)?.[0] ?? false : subs.get(e.s)?.[0] ?? null;
      case "case": { const on = e.on ? ev(e.on, r, g) : undefined; for (const [w, t] of e.w) { const v = ev(w, r, g); if (e.on ? v !== null && on !== null && cmp(on, v) === 0 : v !== null && truth(v)) return ev(t, r, g); } return e.e ? ev(e.e, r, g) : null; }
      case "cast": { const v = ev(e.e, r, g); if (v === null) return null; if (/^(u?int|integer|bigint|smallint|tinyint|signed|unsigned|serial|oid)/.test(e.to)) { if (!isNum(v) && typeof v !== "boolean") { if (d === "mysql") return parseInt(String(v), 10) || 0; throw d === "postgres" ? new SqlError("22P02", `invalid input syntax for type integer: "${String(v).slice(0, 60)}"`) : new SqlError("245", `Conversion failed when converting the varchar value '${String(v).slice(0, 60)}' to data type int.`); } return Math.round(Number(v)); } if (/^(numeric|decimal|float|double|real)/.test(e.to)) return Number(v); if (/^bool/.test(e.to)) return truth(v); if (e.to === "date") return String(v).slice(0, 10); return v; }
      case "bin": {
        const a = ev(e.a, r, g);
        if (e.op === "and") { if (a !== null && !truth(a)) return false; const b = ev(e.b, r, g); return b !== null && !truth(b) ? false : a === null || b === null ? null : true; }
        if (e.op === "or") { if (a !== null && truth(a)) return true; const b = ev(e.b, r, g); return b !== null && truth(b) ? true : a === null || b === null ? null : false; }
        const b = ev(e.b, r, g);
        if (a === null || b === null) return null;
        switch (e.op) {
          case "=": return d === "postgres" ? cmp(a, b) === 0 : cmp(typeof a === "string" ? a.toLowerCase() : a, typeof b === "string" ? b.toLowerCase() : b) === 0;
          case "<>": case "!=": return cmp(a, b) !== 0; case "<": return cmp(a, b) < 0; case ">": return cmp(a, b) > 0; case "<=": return cmp(a, b) <= 0; case ">=": return cmp(a, b) >= 0;
          case "like": return likeRe(String(b), false).test(String(a)); case "ilike": return likeRe(String(b), true).test(String(a));
          case "~": case "!~": case "~*": case "!~*": { if (String(b).length > 200) throw new Slow(); try { return new VisitorRe(String(b), e.op.endsWith("*") ? "i" : "").test(String(a).slice(0, 2_000)) !== e.op.startsWith("!"); } catch { throw new Slow(); } }
          case "||": return String(a) + String(b);
          case "+": if (d === "mssql" && (!isNum(a) || !isNum(b))) return String(a) + String(b);
        }
        if (!isNum(a) || !isNum(b)) { if (d === "mysql") { const x = parseFloat(String(a)) || 0, y = parseFloat(String(b)) || 0; return e.op === "+" ? x + y : e.op === "-" ? x - y : e.op === "*" ? x * y : e.op === "/" ? (y ? x / y : null) : null; } throw new Slow(); }
        const x = Number(a), y = Number(b), ints = Number.isInteger(x) && Number.isInteger(y) && (e.op !== "/" || (/^int/.test(ty(e.a)) && /^int/.test(ty(e.b))));
        switch (e.op) {
          case "+": case "-": case "*": { const v = e.op === "+" ? x + y : e.op === "-" ? x - y : x * y; if (d !== "mysql" && ints && Math.abs(v) > 2_147_483_647 && Math.abs(x) <= 2_147_483_647 && Math.abs(y) <= 2_147_483_647) throw d === "postgres" ? new SqlError("22003", "integer out of range") : new SqlError("8115", "Arithmetic overflow error converting expression to data type int."); return ints ? v : Number(v.toFixed(6)); }
          case "/": case "%": if (!y) { if (d === "mysql") return null; throw d === "postgres" ? new SqlError("22012", "division by zero") : new SqlError("8134", "Divide by zero error encountered."); } return e.op === "%" ? x % y : ints && d !== "mysql" ? Math.trunc(x / y) : Number((x / y).toFixed(d === "mysql" ? 4 : 16));
          case "^": return d === "postgres" ? x ** y : x ^ y; case "&": return x & y; case "|": return x | y;
        }
        throw new Slow();
      }
      case "fn": {
        if (AGG.has(e.n)) {
          if (!g) throw new Slow();
          let vs = e.star ? [] : g.map((x) => ev(e.a[0], x)).filter((v) => v !== null);
          if (e.distinct) vs = [...new Map(vs.map((v) => [String(v), v])).values()];
          switch (e.n) {
            case "count": return e.star ? g.length : vs.length;
            case "sum": case "avg": { if (!vs.length) return null; const t = vs.reduce<number>((a, v) => a + Math.round(Number(v) * 100), 0) / 100; return e.n === "sum" ? t : Number((t / vs.length).toFixed(d === "postgres" ? 16 : 6)); }
            case "min": return vs.length ? vs.reduce((a, v) => (cmp(v, a) < 0 ? v : a)) : null; case "max": return vs.length ? vs.reduce((a, v) => (cmp(v, a) > 0 ? v : a)) : null;
            case "string_agg": case "group_concat": return vs.length ? vs.map(String).join(e.a[1] ? String(ev(e.a[1], g[0] ?? {})) : ",").slice(0, d === "mysql" ? 1_024 : 200_000) : null;
            case "array_agg": return `{${vs.map(String).join(",")}}`; case "json_agg": return JSON.stringify(vs); case "bool_or": return vs.some(truth); default: return vs.every(truth);
          }
        }
        if (e.n === "coalesce" || e.n === "ifnull" || e.n === "isnull") { for (const x of e.a) { const v = ev(x, r, g); if (v !== null) return v; } return null; }
        if (e.n === "if" || e.n === "iif") { const c = ev(e.a[0], r, g); return ev(e.a[c !== null && truth(c) ? 1 : 2], r, g); }
        const a = e.a.map((x) => ev(x, r, g));
        if (e.n.endsWith("any")) return String(a[1] ?? "").replace(/^\{|\}$/g, "").split(",").some((x) => cmp(a[0], x) === 0);
        const k = pure(e.n, a, d) ?? scope.call(e.n, a);
        if (!k) { if (srcs.some((x) => x.src.lenient)) return null; throw scope.missing("function", e.n); }
        return k.v;
      }
    }
  };
  const ty = (e: Ex): string => {
    switch (e.t) {
      case "lit": return e.ty; case "col": return find(e.q, e.n)?.ty ?? "text"; case "is": case "btw": case "in": return "bool"; case "un": return e.op === "not" ? "bool" : ty(e.e);
      case "cast": return /^(int|integer|int4|serial)$/.test(e.to) ? "int4" : /^(bigint|int8)$/.test(e.to) ? "int8" : /^(numeric|decimal)/.test(e.to) ? "numeric" : /^bool/.test(e.to) ? "bool" : /^(float|double|real)/.test(e.to) ? "float8" : /^timestamp/.test(e.to) ? "timestamptz" : "text";
      case "bin": return /^(and|or|=|<>|!=|<|>|<=|>=|like|ilike|!?~\*?)$/.test(e.op) ? "bool" : e.op === "||" ? "text" : e.op === "/" && (d === "mysql" || !/^int/.test(ty(e.a)) || !/^int/.test(ty(e.b))) ? "ratio" : [ty(e.a), ty(e.b)].some((x) => x === "numeric" || x === "money") ? (/^[-+]$/.test(e.op) ? "money" : "numeric") : [ty(e.a), ty(e.b)].includes("text") && d === "mssql" ? "text" : [ty(e.a), ty(e.b)].includes("int8") ? "int8" : "int4";
      case "case": return ty(e.w[0][1]); case "sub": return e.exists ? "bool" : e.arr ? "text" : e.s.items[0].e.t === "fn" && /^(count|sum)$/.test(e.s.items[0].e.n) ? "int8" : "text";
      case "fn": return e.n === "count" ? "int8" : e.n === "sum" ? (ty(e.a[0]) === "int4" ? "int8" : ty(e.a[0])) : e.n === "avg" ? "ratio" : e.n === "min" || e.n === "max" || e.n === "coalesce" ? ty(e.a[0]) : /^(length|char_length|octet_length|len|ascii|strpos|position|instr|datalength|pg_backend_pid|inet_server_port)$/.test(e.n) ? "int4" : (pure(e.n, e.a.map(() => "1"), d) ?? scope.call(e.n, []))?.t ?? "text";
      default: return "text";
    }
  };

  const lone = srcs.length === 1 && !s.union ? srcs[0].src : null, agg = s.group.length > 0 || s.items.some((x) => hasAgg(x.e)) || Boolean(s.having);
  const mk = (r: Rec): Row => ({ [srcs[0].alias]: r });
  let rows: Row[] | null = null, skip = s.offset;
  // Short cuts, so that the common questions never generate a whole table.
  if (!srcs.length) rows = s.where && !truth(ev(s.where, {})) ? [] : [{}];
  else if (lone?.count !== undefined && lone.at) {
    if (agg && !s.where && !s.group.length && s.items.every((x) => x.e.t === "fn" && x.e.n === "count" && (x.e.star || (x.e.a[0]?.t === "lit")))) return { columns: s.items.map((x) => x.as ?? headOf(x, d)), types: s.items.map(() => "int8"), cells: [s.items.map(() => lone.count)] };
    if (!agg && !s.distinct && (!s.order.length || (s.order.length === 1 && s.order[0].e.t === "col" && s.order[0].e.n.toLowerCase() === "id")) && !s.where && s.limit !== undefined && s.limit <= 2_000) {
      const n = lone.count, back = Boolean(s.order[0]?.desc), k = Math.max(0, Math.min(s.limit, n - s.offset));
      rows = Array.from({ length: k }, (_x, i) => mk(lone.at!(back ? n - 1 - s.offset - i : s.offset + i))); skip = 0;
    } else {
      const ids = idsIn(s.where);
      if (ids) rows = [...new Set(ids)].filter((i) => Number.isInteger(i) && i >= 1 && i <= lone.count!).sort((a, b) => a - b).map((i) => mk(lone.at!(i - 1)));
    }
  }
  if (!rows) {
    const load = async (x: Source): Promise<Rec[]> => { const r = typeof x.rows === "function" ? await x.rows() : x.rows; if (!r) throw new Slow(); return r; };
    rows = (await load(srcs[0].src)).map(mk);
    for (const x of srcs.slice(1)) {
      const right = await load(x.src), out: Row[] = [], on = x.f.on;
      const eq = on?.t === "bin" && on.op === "=" && on.a.t === "col" && on.b.t === "col" ? [on.a, on.b] as const : null, ca = eq && col(eq[0]), cb = eq && col(eq[1]), mine = ca?.alias === x.alias ? ca : cb?.alias === x.alias ? cb : null, other = mine === ca ? cb : ca;
      const index = mine && other ? new Map<string, Rec[]>() : null;
      if (index) for (const r of right) { const k = String(r[mine!.col]); const l = index.get(k); if (l) l.push(r); else index.set(k, [r]); }
      else if (rows.length * right.length > 400_000) throw new Slow();
      let n = 0;
      for (const l of rows) {
        if (++n % 5_000 === 0) await tick();
        const c = index ? index.get(String(l[other!.alias]?.[other!.col])) ?? [] : right;
        let hit = false;
        for (const r of c) { const j = { ...l, [x.alias]: r }; const v = on && !index ? ev(on, j) : true; if (v !== null && truth(v)) { hit = true; out.push(j); } }
        if (!hit && x.f.left) out.push({ ...l, [x.alias]: {} });
        if (out.length > 200_000) throw new Slow();
      }
      rows = out;
    }
  }
  if (s.where && srcs.length) { const keep: Row[] = []; let n = 0; if (!rows.length) checkCols(s.where); for (const r of rows) { if (++n % 5_000 === 0) await tick(); const v = ev(s.where, r); if (v !== null && truth(v)) keep.push(r); } rows = keep; }

  // Columns.
  const items: { e: Ex; name: string; ty: string }[] = [];
  for (const it of s.items) {
    if (it.e.t === "star") { const q = it.e.q.toLowerCase(), of = srcs.filter((x) => !q || x.alias === q || x.f.name.toLowerCase() === q); if (!of.length) throw scope.syntax("*"); for (const x of of) for (const [c, t] of x.src.cols) items.push({ e: { t: "col", q: x.alias, n: c }, name: c, ty: t }); }
    else items.push({ e: it.e, name: it.as ?? headOf(it, d), ty: ty(it.e) });
  }
  for (const it of items) checkCols(it.e);
  const named = (e: Ex): Ex => (e.t === "lit" && typeof e.v === "number" ? items[e.v - 1]?.e ?? e : e.t === "col" && !e.q ? items.find((x) => x.name.toLowerCase() === e.n.toLowerCase())?.e ?? e : e);
  const alias = (e: Ex): Ex => (e.t === "bin" ? { ...e, a: alias(e.a), b: alias(e.b) } : e.t === "col" && !find(e.q, e.n) ? named(e) : e), having = s.having && (d === "mysql" ? alias(s.having) : s.having);
  let groups: [Row, Row[] | undefined][];
  if (agg) {
    const by = s.group.map(named), m = new Map<string, Row[]>();
    if (!by.length) m.set("", rows);
    else { let n = 0; for (const r of rows) { if (++n % 5_000 === 0) await tick(); const k = JSON.stringify(by.map((e) => ev(e, r))); const l = m.get(k); if (l) l.push(r); else m.set(k, [r]); } }
    groups = [...m.values()].map((g): [Row, Row[]] => [g[0] ?? {}, g]).filter(([r, g]) => { if (!s.having) return true; const v = ev(having!, r, g); return v !== null && truth(v); });
  } else groups = rows.map((r) => [r, undefined]);
  const sortBy = (l: [unknown[], unknown[]][]) => l.sort((a, b) => { for (let i = 0; i < s.order.length; i++) { const x = a[0][i], y = b[0][i], c = x === null ? (y === null ? 0 : 1) : y === null ? -1 : cmp(x, y); if (c) return s.order[i].desc ? -c : c; } return 0; });
  const order = s.union ? [] : s.order.map((o) => named(o.e));
  let cells: unknown[][];
  if (order.length) { const keyed: [unknown[], [Row, Row[] | undefined]][] = groups.map((x) => [order.map((e) => ev(e, x[0], x[1])), x]); sortBy(keyed as unknown as [unknown[], unknown[]][]); groups = keyed.map(([, x]) => x); }
  if (!s.distinct && !s.union) groups = groups.slice(skip, s.limit === undefined ? undefined : skip + s.limit);
  if (groups.length > 20_000) throw new Slow();
  cells = groups.map(([r, g]) => items.map((it) => ev(it.e, r, g)));
  if (s.union) {
    const u = await runSelect(s.union.s, scope, depth + 1);
    if (u.columns.length !== items.length) throw d === "postgres" ? new SqlError("42601", "each UNION query must have the same number of columns") : d === "mysql" ? new SqlError("1222", "The used SELECT statements have a different number of columns") : new SqlError("205", "All queries combined using a UNION, INTERSECT or EXCEPT operator must have an equal number of expressions in their target lists.");
    cells = cells.concat(u.cells);
    if (s.order.length) { const at = s.order.map((o) => (o.e.t === "lit" ? Number(o.e.v) - 1 : items.findIndex((x) => o.e.t === "col" && x.name.toLowerCase() === o.e.n.toLowerCase()))); const l = cells.map((c): [unknown[], unknown[]] => [at.map((i) => c[i] ?? null), c]); sortBy(l); cells = l.map(([, c]) => c); }
  }
  if (s.distinct || (s.union && !s.union.all)) cells = [...new Map(cells.map((c) => [JSON.stringify(c), c])).values()];
  if (s.distinct || s.union) cells = cells.slice(s.offset, s.limit === undefined ? undefined : s.offset + s.limit);
  return { columns: items.map((x) => x.name), types: items.map((x) => x.ty), cells };

  function checkCols(e: Ex | undefined): void { // an empty table still knows its columns
    if (!e) return;
    if (e.t === "col") col(e); else if (e.t === "bin") { checkCols(e.a); checkCols(e.b); } else if (e.t === "un" || e.t === "cast" || e.t === "is" || e.t === "btw" || e.t === "in") checkCols(e.e); else if (e.t === "fn") e.a.forEach(checkCols);
  }
}
// id = 7, id IN (1,2), with anything ANDed to it.
function idsIn(e: Ex | undefined): number[] | null {
  if (!e) return null;
  const id = (x: Ex) => x.t === "col" && x.n.toLowerCase() === "id", n = (x: Ex) => (x.t === "lit" && isNum(x.v) ? Number(x.v) : null);
  if (e.t === "bin" && e.op === "and") return idsIn(e.a) ?? idsIn(e.b);
  if (e.t === "bin" && e.op === "=") { const v = id(e.a) ? n(e.b) : id(e.b) ? n(e.a) : null; return v === null ? null : [v]; }
  if (e.t === "in" && !e.not && !e.sub && id(e.e)) { const l = e.l.map(n); return l.includes(null) ? null : (l as number[]); }
  if (e.t === "btw" && !e.not && id(e.e)) { const a = n(e.lo), b = n(e.hi); return a !== null && b !== null && b - a < 2_000 ? Array.from({ length: Math.max(0, b - a + 1) }, (_x, i) => a + i) : null; }
  return null;
}
function headOf(it: { e: Ex; text: string }, d: Dialect): string {
  const e = it.e;
  if (e.t === "col") return e.n;
  if (d === "mysql") return it.text;
  if (d === "mssql") return "";
  return e.t === "fn" ? (e.n === "current_user" || e.n === "user" || !e.n.endsWith("any") ? (e.n === "user" ? "user" : e.n) : "?column?") : e.t === "case" ? "case" : e.t === "cast" ? (e.e.t === "col" || e.e.t === "fn" ? headOf({ e: e.e, text: "" }, d) : e.to.replace(/^integer$|^int$/, "int4").replace(/^varchar.*|^character varying$/, "varchar")) : e.t === "lit" && e.ty === "bool" ? "bool" : e.t === "sub" && e.exists ? "exists" : e.t === "sub" && e.arr ? "array" : e.t === "sub" ? headOf(e.s.items[0], d) : "?column?";
}
const SAFE_RE = (p: string) => p.slice(0, 200);
// Functions that depend on their arguments only.
function pure(n: string, a: unknown[], d: Dialect): { v: unknown; t: string } | null {
  const s = (i: number) => String(a[i] ?? ""), nul = a.length > 0 && a[0] === null, text = (v: unknown) => ({ v: nul ? null : v, t: "text" }), int = (v: unknown) => ({ v: nul ? null : v, t: "int4" }), num = (v: number) => ({ v: nul ? null : v, t: "numeric" }), h = (alg: string) => createHash(alg).update(s(0)).digest("hex");
  switch (n) {
    case "md5": return d === "mssql" ? null : text(h("md5"));
    case "sha1": case "sha": return d === "mysql" ? text(h("sha1")) : null; case "sha2": return d === "mysql" ? text(h(`sha${Number(a[1]) || 256}`)) : null;
    case "sha256": case "sha512": return d === "postgres" ? text("\\x" + h(n)) : null;
    case "hashbytes": return d === "mssql" ? text("0x" + createHash(s(0).toLowerCase().replace(/^sha2_/, "sha")).update(s(1)).digest("hex").toUpperCase()) : null;
    case "upper": case "ucase": return text(s(0).toUpperCase()); case "lower": case "lcase": return text(s(0).toLowerCase());
    case "length": return d === "mssql" ? null : int(d === "mysql" ? Buffer.byteLength(s(0)) : s(0).length); case "len": return d === "mssql" ? int(s(0).trimEnd().length) : null; case "char_length": case "character_length": return int(s(0).length); case "octet_length": case "datalength": return int(Buffer.byteLength(s(0)));
    case "concat": return d === "mysql" && a.includes(null) ? { v: null, t: "text" } : { v: a.map((x) => (x === null ? "" : String(x))).join(""), t: "text" };
    case "concat_ws": return text(a.slice(1).filter((x) => x !== null).map(String).join(s(0)));
    case "substring": case "substr": case "mid": { const f = Number(a[1]), l = a[2] === undefined ? undefined : Number(a[2]); return text(f < 0 && d === "mysql" ? s(0).slice(f).slice(0, l) : s(0).slice(Math.max(0, f - 1), l === undefined ? undefined : Math.max(0, f - 1 + l))); }
    case "left": return text(s(0).slice(0, Number(a[1]))); case "right": return text(Number(a[1]) ? s(0).slice(-Number(a[1])) : "");
    case "trim": case "btrim": return text((a.length > 1 ? s(1) : s(0)).trim()); case "ltrim": return text(s(0).trimStart()); case "rtrim": return text(s(0).trimEnd());
    case "replace": return text(s(0).split(s(1)).join(s(2))); case "reverse": return text([...s(0)].reverse().join("")); case "repeat": case "replicate": return text(s(0).repeat(Math.min(Math.max(0, Number(a[1]) || 0), Math.floor(100_000 / Math.max(1, s(0).length)))));
    case "ascii": return int(s(0).charCodeAt(0) || 0); case "chr": return d === "postgres" ? text(String.fromCharCode(Number(a[0]))) : null; case "char": return d === "postgres" ? null : { v: String.fromCharCode(...a.map(Number)), t: "text" };
    case "hex": return d === "mysql" ? text(typeof a[0] === "number" ? a[0].toString(16).toUpperCase() : Buffer.from(s(0)).toString("hex").toUpperCase()) : null; case "unhex": return d === "mysql" ? text(Buffer.from(s(0), "hex").toString("latin1")) : null; case "to_hex": return d === "postgres" ? text(Number(a[0]).toString(16)) : null;
    case "encode": return d === "postgres" ? text(s(1) === "hex" || s(1) === "base64" ? Buffer.from(s(0)).toString(s(1) as "hex") : s(0)) : null; case "decode": return d === "postgres" ? text("\\x" + Buffer.from(s(0), s(1) === "hex" ? "hex" : "base64").toString("hex")) : null; case "to_base64": return d === "mysql" ? text(Buffer.from(s(0)).toString("base64")) : null; case "from_base64": return d === "mysql" ? text(Buffer.from(s(0), "base64").toString("latin1")) : null;
    case "abs": return num(Math.abs(Number(a[0]))); case "ceil": case "ceiling": return num(Math.ceil(Number(a[0]))); case "floor": return num(Math.floor(Number(a[0]))); case "round": return num(Number(Number(a[0]).toFixed(Math.min(20, Number(a[1] ?? 0))))); case "sqrt": return num(Math.sqrt(Number(a[0]))); case "power": case "pow": return num(Number(a[0]) ** Number(a[1])); case "mod": return Number(a[1]) ? int(Number(a[0]) % Number(a[1])) : null; case "sign": return int(Math.sign(Number(a[0])));
    case "nullif": return { v: a[0] !== null && a[1] !== null && cmp(a[0], a[1]) === 0 ? null : a[0], t: "text" };
    case "greatest": return { v: a.filter((x) => x !== null).reduce((x, y) => (cmp(y, x) > 0 ? y : x), a[0]), t: "text" }; case "least": return { v: a.filter((x) => x !== null).reduce((x, y) => (cmp(y, x) < 0 ? y : x), a[0]), t: "text" };
    case "strpos": return int(s(0).indexOf(s(1)) + 1); case "instr": return int(s(0).toLowerCase().indexOf(s(1).toLowerCase()) + 1); case "position": case "charindex": case "locate": return int(s(1).indexOf(s(0)) + 1);
    case "quote_ident": return text(/^[a-z_][a-z0-9_]*$/.test(s(0)) ? s(0) : `"${s(0)}"`); case "quote_literal": case "quote": return text(`'${s(0).replace(/'/g, "''")}'`); case "initcap": return text(s(0).toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase())); case "split_part": return text(s(0).split(s(1))[Number(a[2]) - 1] ?? "");
    case "array_to_string": return text(s(0).replace(/^\{|\}$/g, "").split(",").join(s(1))); case "date": return text(s(0).slice(0, 10)); case "year": return int(Number(s(0).slice(0, 4))); case "month": return int(Number(s(0).slice(5, 7))); case "day": return int(Number(s(0).slice(8, 10)));
    case "extract": case "date_part": { const t = new Date(s(1)), p = SAFE_RE(s(0)).toLowerCase(); const v = ({ year: t.getUTCFullYear(), month: t.getUTCMonth() + 1, day: t.getUTCDate(), hour: t.getUTCHours(), minute: t.getUTCMinutes(), second: t.getUTCSeconds(), epoch: t.getTime() / 1_000, dow: t.getUTCDay() } as Record<string, number>)[p]; return v === undefined || Number.isNaN(v) ? null : num(v); }
    case "date_trunc": { const p = s(0).toLowerCase(), v = s(1).replace("T", " "), n2 = ({ year: 4, month: 7, day: 10, hour: 13, minute: 16, second: 19 } as Record<string, number>)[p]; return n2 ? { v: (v.slice(0, n2) + "0000-01-01 00:00:00".slice(n2)) + "+00", t: "timestamptz" } : null; }
  }
  return null;
}
