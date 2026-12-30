// Minimal GraphQL subset for the decoy API (TECHNIQUES L7). Enough for introspection and nested
// selections: `{ users(first: 5, after: "...") { id email orders { id total } } }`. Relations
// are derived from fk fields, so nested results agree with /api/v1/<table> on every visit.
import { decodeCursor, encodeCursor } from "./pagination.ts";
import type { Hydrator, Rec } from "./hydrate.ts";

type Sel = { name: string; args: Record<string, string | number>; sel: Sel[] };
const TOKEN = /\s*(?:([A-Za-z_][A-Za-z0-9_]*)|("(?:[^"\\]|\\.)*")|(-?\d+)|([{}():,]))/y;

export function parse(q: string): Sel[] {
  const toks: string[] = [];
  TOKEN.lastIndex = 0;
  const src = q.replace(/#[^\n]*/g, "").trim();
  while (TOKEN.lastIndex < src.length) {
    const m = TOKEN.exec(src);
    if (!m) throw new Error(`syntax error at ${TOKEN.lastIndex}`);
    toks.push(m[0].trim());
  }
  let i = 0;
  if (toks[i] === "query") { i++; if (toks[i] !== "{") i++; }
  const expect = (t: string) => { if (toks[i++] !== t) throw new Error(`expected ${t}`); };
  const set = (depth: number): Sel[] => {
    if (depth > 5) throw new Error("query too deep");
    expect("{");
    const out: Sel[] = [];
    while (toks[i] !== "}") {
      const name = toks[i++];
      if (!name || !/^[A-Za-z_]/.test(name)) throw new Error("expected field");
      const args: Record<string, string | number> = {};
      if (toks[i] === "(") {
        i++;
        while (toks[i] !== ")") {
          const k = toks[i++]; expect(":");
          const v = toks[i++];
          if (v === undefined) throw new Error("expected value");
          args[k] = v.startsWith('"') ? JSON.parse(v) : Number(v);
          if (toks[i] === ",") i++;
        }
        i++;
      }
      out.push({ name, args, sel: toks[i] === "{" ? set(depth + 1) : [] });
      if (toks[i] === ",") i++;
      if (i >= toks.length) throw new Error("unexpected end");
    }
    i++;
    return out;
  };
  return set(0);
}

export function introspect(h: Hydrator): unknown {
  return {
    __schema: {
      queryType: { name: "Query" },
      types: h.template.tables.map((t) => ({
        name: t.name,
        kind: "OBJECT",
        fields: Object.entries(t.fields).map(([n, f]) => ({ name: n, type: f.kind === "id" || f.kind === "fk" || f.kind === "int" ? "Int" : f.kind === "money" ? "Float" : "String" })),
      })),
    },
  };
}

function project(h: Hydrator, table: string, rec: Rec, sel: Sel[]): Rec {
  if (!sel.length) return rec;
  const out: Rec = {};
  for (const s of sel) {
    if (s.name in rec && !s.sel.length) { out[s.name] = rec[s.name]; continue; }
    // parent: field "user" for fk "user_id"
    const spec = h.table(table);
    const fk = Object.entries(spec.fields).find(([n, f]) => f.kind === "fk" && n.replace(/_id$/, "") === s.name);
    if (fk && fk[1].kind === "fk") {
      const pid = rec[fk[0]] as number;
      out[s.name] = project(h, fk[1].table, h.record(fk[1].table, pid - 1), s.sel);
      continue;
    }
    // children: field "orders" on users when orders has an fk to users
    const child = h.template.tables.find((t) => t.name === s.name);
    const back = child && Object.entries(child.fields).find(([, f]) => f.kind === "fk" && f.table === table);
    if (child && back) {
      const first = Math.min(Number(s.args.first ?? 10), 50);
      out[s.name] = h.children(child.name, back[0], rec.id as number).slice(0, first).map((i) => project(h, child.name, h.record(child.name, i), s.sel));
      continue;
    }
    out[s.name] = null;
  }
  return out;
}

export function execute(h: Hydrator, key: string, query: string, maxChars: number): { data?: unknown; errors?: { message: string }[]; extensions?: unknown } {
  let root: Sel[];
  try { root = parse(query); } catch (e) { return { errors: [{ message: (e as Error).message }] }; }
  const data: Rec = {};
  const ext: Rec = {};
  for (const f of root) {
    if (f.name === "__schema") { Object.assign(data, introspect(h)); continue; }
    if (!h.template.tables.some((t) => t.name === f.name)) return { errors: [{ message: `Cannot query field "${f.name}" on type "Query".` }] };
    const c = typeof f.args.after === "string" ? decodeCursor(key, f.args.after) : null;
    const start = c && c.t === f.name ? c.o : 0;
    if (typeof f.args.id === "number") { data[f.name] = [project(h, f.name, h.record(f.name, f.args.id - 1), f.sel)]; continue; }
    const first = Math.max(1, Math.min(Number(f.args.first ?? 20), 50));
    let rows = Array.from({ length: first }, (_, i) => project(h, f.name, h.record(f.name, start + i), f.sel));
    while (rows.length > 1 && JSON.stringify(rows).length > maxChars) rows = rows.slice(0, Math.ceil(rows.length / 2));
    data[f.name] = rows;
    ext[`${f.name}_next`] = encodeCursor(key, { t: f.name, o: start + rows.length, p: 1 });
  }
  return { data, extensions: { cursors: ext } };
}
