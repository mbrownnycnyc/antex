// Minimal YAML subset parser for the deception policy (no dependencies).
// Supports: block maps, block sequences ("- "), flow maps/sequences ({a: 1}, [a, b]), comments,
// single/double quoted strings, numbers, true/false/null. No anchors, tags or multi-line scalars:
// the policy is signed, so an unsupported construct is an error rather than a guess.

type Line = { indent: number; text: string; no: number };

function stripComment(s: string): string {
  let q: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { if (c === q && s[i - 1] !== "\\") q = null; continue; }
    if (c === '"' || c === "'") q = c;
    else if (c === "#" && (i === 0 || /\s/.test(s[i - 1]))) return s.slice(0, i);
  }
  return s;
}

export function scalar(raw: string): unknown {
  const s = raw.trim();
  if (s === "" || s === "~" || s === "null") return null;
  if (s === "true") return true;
  if (s === "false") return false;
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  if (s.startsWith('"') && s.endsWith('"')) return JSON.parse(s);
  if (s.startsWith("'") && s.endsWith("'")) return s.slice(1, -1).replace(/''/g, "'");
  if (s.startsWith("{") || s.startsWith("[")) return flow(s);
  return s;
}

// Flow collections: a tiny recursive-descent parser that accepts bare words.
function flow(src: string): unknown {
  let i = 0;
  const ws = () => { while (i < src.length && /\s/.test(src[i])) i++; };
  const token = (stops: string): string => {
    ws();
    if (src[i] === '"' || src[i] === "'") {
      const q = src[i++];
      let out = q;
      for (; i < src.length; i++) {
        if (q === "'" && src[i] === "'" && src[i + 1] === "'") { out += "''"; i++; continue; }
        if (src[i] === q && (q === "'" || src[i - 1] !== "\\")) break;
        out += src[i];
      }
      i++;
      return out + q;
    }
    let out = "";
    while (i < src.length && !stops.includes(src[i])) out += src[i++];
    return out.trim();
  };
  const value = (stops: string): unknown => {
    ws();
    if (src[i] === "{") return map();
    if (src[i] === "[") return seq();
    return scalar(token(stops));
  };
  const map = (): Record<string, unknown> => {
    const o: Record<string, unknown> = {};
    i++;
    for (;;) {
      ws();
      if (src[i] === "}") { i++; return o; }
      const k = String(scalar(token(":}")));
      if (src[i] !== ":") throw new Error(`flow map: expected ':' in ${src}`);
      i++;
      o[k] = value(",}");
      ws();
      if (src[i] === ",") i++;
    }
  };
  const seq = (): unknown[] => {
    const a: unknown[] = [];
    i++;
    for (;;) {
      ws();
      if (src[i] === "]") { i++; return a; }
      a.push(value(",]"));
      ws();
      if (src[i] === ",") i++;
    }
  };
  const v = value("");
  ws();
  if (i < src.length) throw new Error(`trailing characters in flow value: ${src}`);
  return v;
}

function splitKey(text: string): [string, string] | null {
  const m = /^("[^"]*"|'[^']*'|[^:{}\[\]]+?)\s*:(\s+|$)(.*)$/.exec(text);
  return m ? [String(scalar(m[1])), m[3]] : null;
}

// Emit a value in the subset parseYaml reads back exactly (parseYaml(toYaml(v)) deep-equals v for
// JSON-like values): block maps down to `blockDepth`, flow below that, block lists of flow items,
// every string double-quoted (JSON escapes), undefined members dropped.
const BARE_KEY = /^[A-Za-z_][A-Za-z0-9_-]*$/;
const yKey = (k: string) => (BARE_KEY.test(k) ? k : JSON.stringify(k));
const isScalar = (v: unknown) => v === null || typeof v !== "object";
function yScalar(v: unknown): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "number") return Number.isFinite(v) ? String(v) : "null";
  if (typeof v === "boolean") return String(v);
  return JSON.stringify(String(v));
}
function yFlow(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(yFlow).join(", ")}]`;
  if (v && typeof v === "object") {
    const parts = Object.entries(v as Record<string, unknown>).filter(([, x]) => x !== undefined).map(([k, x]) => `${yKey(k)}: ${yFlow(x)}`);
    return parts.length ? `{ ${parts.join(", ")} }` : "{}";
  }
  return yScalar(v);
}
export function toYaml(v: Record<string, unknown>, o: { header?: string; blockDepth?: number } = {}): string {
  const maxDepth = o.blockDepth ?? 2;
  const out: string[] = o.header ? o.header.split("\n").map((l) => `# ${l}`.trimEnd()) : [];
  const emit = (obj: Record<string, unknown>, depth: number) => {
    const pad = "  ".repeat(depth);
    for (const [k, x] of Object.entries(obj)) {
      if (x === undefined) continue;
      if (depth === 0 && out.length && !out[out.length - 1].startsWith("#") && !isScalar(x)) out.push("");
      if (isScalar(x)) out.push(`${pad}${yKey(k)}: ${yScalar(x)}`);
      else if (Array.isArray(x)) {
        if (!x.length || x.every(isScalar)) out.push(`${pad}${yKey(k)}: ${yFlow(x)}`);
        else { out.push(`${pad}${yKey(k)}:`); for (const item of x) out.push(`${pad}  - ${yFlow(item)}`); }
      } else if (depth + 1 < maxDepth && Object.keys(x as object).length) {
        out.push(`${pad}${yKey(k)}:`);
        emit(x as Record<string, unknown>, depth + 1);
      } else out.push(`${pad}${yKey(k)}: ${yFlow(x)}`);
    }
  };
  emit(v, 0);
  return out.join("\n") + "\n";
}

export function parseYaml(src: string): unknown {
  const lines: Line[] = [];
  src.split(/\r?\n/).forEach((l, no) => {
    if (/\t/.test(l.match(/^\s*/)![0])) throw new Error(`line ${no + 1}: tabs are not allowed`);
    const t = stripComment(l).trimEnd();
    if (t.trim()) lines.push({ indent: t.length - t.trimStart().length, text: t.trim(), no: no + 1 });
  });
  let p = 0;
  const block = (indent: number): unknown => {
    if (p >= lines.length) return null;
    if (lines[p].text.startsWith("- ") || lines[p].text === "-") {
      const arr: unknown[] = [];
      while (p < lines.length && lines[p].indent === indent && (lines[p].text.startsWith("- ") || lines[p].text === "-")) {
        const ln = lines[p];
        const rest = ln.text.slice(1).trim();
        p++;
        if (!rest) { arr.push(p < lines.length && lines[p].indent > indent ? block(lines[p].indent) : null); continue; }
        const kv = splitKey(rest);
        if (kv && !rest.startsWith("{")) {
          // "- key: value" starts an inline map at indent + 2
          const inner = indent + 2;
          const o: Record<string, unknown> = {};
          o[kv[0]] = kv[1] ? scalar(kv[1]) : p < lines.length && lines[p].indent > inner ? block(lines[p].indent) : null;
          if (p < lines.length && lines[p].indent === inner) Object.assign(o, block(inner) as object);
          arr.push(o);
        } else arr.push(scalar(rest));
      }
      return arr;
    }
    const o: Record<string, unknown> = {};
    while (p < lines.length && lines[p].indent === indent) {
      const ln = lines[p];
      const kv = splitKey(ln.text);
      if (!kv) throw new Error(`line ${ln.no}: expected "key: value", got "${ln.text}"`);
      p++;
      if (kv[1]) o[kv[0]] = scalar(kv[1]);
      else if (p < lines.length && lines[p].indent > indent) o[kv[0]] = block(lines[p].indent);
      else if (p < lines.length && lines[p].indent === indent && lines[p].text.startsWith("- ")) o[kv[0]] = block(indent);
      else o[kv[0]] = null;
    }
    if (p < lines.length && lines[p].indent > indent) throw new Error(`line ${lines[p].no}: unexpected indentation`);
    return o;
  };
  const out = block(lines[0]?.indent ?? 0);
  if (p < lines.length) throw new Error(`line ${lines[p].no}: could not parse`);
  return out;
}
