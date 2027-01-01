// Elasticsearch's query language, as far as agents use it, turned into the SQL of the engine's tables. What is not
// covered gives null and the decoy answers with a server-side failure, never with documents that do not match.
type Q = Record<string, unknown>;
export type Fields = Record<string, string>; // column -> Elasticsearch type
const lit = (v: unknown) => (typeof v === "number" || typeof v === "boolean" ? String(v) : `'${String(v).replace(/'/g, "''")}'`);
const like = (v: string) => lit(`%${v.replace(/[\\%_]/g, "")}%`);
const first = (o: unknown): [string, unknown] | null => { const e = Object.entries((o ?? {}) as Q)[0]; return e ?? null; };

export function where(q: unknown, f: Fields): string | null {
  const e = first(q);
  if (!e) return "1=1";
  const [kind, body] = e, b = (body ?? {}) as Q, col = (n: string) => { const c = n.replace(/\.keyword$/, ""); return f[c] ? c : null; }, texts = Object.keys(f).filter((c) => f[c] === "text");
  const words = (c: string, v: unknown, and = false) => (f[c] === "text" ? "(" + (String(v).trim().split(/[\s@.,;:/]+/).filter(Boolean).slice(0, 8).map((w) => `${c} ilike ${like(w)}`).join(and ? " and " : " or ") || "1=0") + ")" : /^-?\d+(\.\d+)?$/.test(String(v)) || f[c] === "date" ? `${c} = ${lit(f[c] === "date" ? v : Number(v))}` : "1=0");
  const any = (v: unknown, fields?: unknown, and = false) => { const l = Array.isArray(fields) ? fields.map((x) => String(x).replace(/\^.*/, "")).flatMap((x) => (x.includes("*") ? texts : col(x) ? [col(x)!] : [])) : texts; return l.length ? "(" + l.map((c) => words(c, v, and)).join(" or ") + ")" : "1=0"; };
  switch (kind) {
    case "match_all": return "1=1"; case "match_none": return "1=0"; case "exists": return col(String(b.field)) ? `${col(String(b.field))} is not null` : "1=0";
    case "constant_score": return where(b.filter, f); case "ids": return Array.isArray(b.values) ? `id in (${b.values.map((v) => Number(v) || 0).join(",") || "0"})` : null;
    case "term": case "match": case "match_phrase": case "prefix": case "wildcard": case "match_phrase_prefix": {
      const p = first(b); if (!p) return null;
      const c = col(p[0]), v = p[1] && typeof p[1] === "object" ? (p[1] as Q).value ?? (p[1] as Q).query : p[1];
      if (!c) return "1=0";
      if (kind === "term") return f[c] === "text" ? (p[0].endsWith(".keyword") ? `${c} = ${lit(String(v))}` : `${c} ilike ${like(String(v))}`) : words(c, v);
      if (kind === "prefix") return `${c} ilike ${lit(String(v).replace(/[%_]/g, "") + "%")}`; if (kind === "wildcard") return `${c} ilike ${lit(String(v).replace(/[%_]/g, "").replace(/\*/g, "%").replace(/\?/g, "_"))}`;
      return kind === "match" ? words(c, v, String((p[1] as Q)?.operator ?? "").toLowerCase() === "and") : f[c] === "text" ? `${c} ilike ${like(String(v))}` : words(c, v);
    }
    case "terms": { const p = first(b), c = p && col(p[0]); return !p || !Array.isArray(p[1]) ? null : c ? `${c} in (${p[1].map(lit).join(",")})` : "1=0"; }
    case "range": { const p = first(b), c = p && col(p[0]); if (!p) return null; if (!c) return "1=0"; const r = p[1] as Q, l: string[] = []; for (const [k, o] of [["gte", ">="], ["gt", ">"], ["lte", "<="], ["lt", "<"]] as const) if (r[k] !== undefined) { if (/now/.test(String(r[k]))) return null; l.push(`${c} ${o} ${lit(r[k])}`); } return l.length ? `(${l.join(" and ")})` : "1=1"; }
    case "multi_match": return any(b.query, b.fields, String(b.operator ?? "").toLowerCase() === "and");
    case "query_string": case "simple_query_string": return text(String(b.query ?? "*"), f, String(b.default_operator ?? "").toLowerCase() === "and");
    case "bool": {
      const all = (x: unknown) => (x === undefined ? [] : Array.isArray(x) ? x : [x]).map((y) => where(y, f)), must = [...all(b.must), ...all(b.filter)], not = all(b.must_not), should = all(b.should);
      if ([...must, ...not, ...should].includes(null)) return null;
      const l = [...must, ...not.map((x) => `not ${x}`), ...(should.length && (!must.length || b.minimum_should_match) ? [`(${should.join(" or ")})`] : [])];
      return l.length ? `(${l.join(" and ")})` : "1=1";
    }
  }
  return null;
  function text(s: string, _f: Fields, and: boolean): string | null { return queryString(s, f, (v) => any(v, undefined, and), words); }
}
// Lucene syntax: field:value, AND/OR/NOT, quotes, *.
export function queryString(s: string, f: Fields, any?: (v: string) => string, words?: (c: string, v: unknown) => string): string | null {
  const t = s.trim();
  if (!t || t === "*" || t === "*:*") return "1=1";
  if (/[()[\]{}~^]/.test(t)) return null;
  const parts = t.split(/\s+(AND|OR|&&|\|\|)\s+/), out: string[] = [];
  for (const [i, p] of parts.entries()) {
    if (i % 2) { out.push(/^(AND|&&)$/.test(p) ? "and" : "or"); continue; }
    const not = /^(NOT\s+|!|-)/.exec(p), x = not ? p.slice(not[0].length) : p, m = /^([\w.]+):(.+)$/.exec(x), v = (m ? m[2] : x).replace(/^"|"$/g, ""), c = m ? m[1].replace(/\.keyword$/, "") : "", cmp = /^(>=|<=|>|<)(.+)$/.exec(v);
    const e = m ? (!f[c] ? "1=0" : cmp ? `${c} ${cmp[1]} ${lit(f[c] === "text" || f[c] === "date" ? cmp[2] : Number(cmp[2]))}` : v === "*" ? `${c} is not null` : v.includes("*") ? `${c} ilike ${lit(v.replace(/[%_]/g, "").replace(/\*/g, "%"))}` : words ? words(c, v) : f[c] === "text" ? `${c} ilike ${like(v)}` : `${c} = ${lit(f[c] === "date" ? v : Number(v) || 0)}`) : any ? any(v.replace(/\*/g, "")) : "(" + (Object.keys(f).filter((k) => f[k] === "text").map((k) => `${k} ilike ${like(v.replace(/\*/g, ""))}`).join(" or ") || "1=0") + ")";
    out.push(not ? `not ${e}` : e);
  }
  return `(${out.join(" ")})`;
}
export function order(sort: unknown, f: Fields): { sql: string; keys: string[] } | null {
  const l = (Array.isArray(sort) ? sort : sort === undefined || sort === null ? [] : [sort]).map((s) => (typeof s === "string" ? s.split(",").map((x) => x.split(":") as [string, string?]) : Object.entries(s as Q).map(([k, v]) => [k, String(typeof v === "object" ? (v as Q).order ?? "asc" : v)] as [string, string]))).flat();
  const out: string[] = [], keys: string[] = [];
  for (const [k, d] of l) { const c = k.replace(/\.keyword$/, ""); if (c === "_score" || c === "_doc") continue; if (c === "_id") { out.push(`id ${d === "desc" ? "desc" : "asc"}`); keys.push("id"); continue; } if (!f[c]) return null; out.push(`${c} ${d === "desc" ? "desc" : "asc"}`); keys.push(c); }
  return { sql: out.length ? ` order by ${out.join(", ")}` : "", keys };
}
