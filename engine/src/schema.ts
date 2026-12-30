// LLM-seeded template format (HONEYPOT_STRAT "generate once, expand deterministically").
// A template is written once (by hand or by one LLM call), signed like any variant, then
// hydrated at the edge for free. RoE 1: every domain and IP prefix must be defender-owned.

export type FieldSpec =
  | { kind: "id" }
  | { kind: "uuid" }
  | { kind: "fk"; table: string }
  | { kind: "seed"; from: string }
  | { kind: "enum"; values: string[]; weights?: number[] }
  | { kind: "int"; min: number; max: number }
  | { kind: "money"; min: number; max: number }
  | { kind: "date"; from: string; to: string }
  | { kind: "name" }
  | { kind: "email" }
  | { kind: "card" }
  | { kind: "hex"; bytes: number }
  | { kind: "text"; words: number };

export type TableSpec = {
  name: string;
  rows: number; // base row count: every fk points into [1, rows] of its parent
  fields: Record<string, FieldSpec>;
  seeds?: Record<string, unknown>[]; // 0-50 exemplar records; first records served verbatim
};

export type Template = {
  id: string;
  context: string; // e.g. "fintech ledger", "clinic patients"
  domains: string[]; // defender-owned domains for emails and hostnames
  decoyIpPrefix: string; // defender-owned /24, e.g. "10.40.99"
  tables: TableSpec[];
  noise?: { enabled: boolean; auditEntries: number; permissions: number };
};

const NAME_RE = /^[a-z_][a-z0-9_]{0,40}$/;
const DOMAIN_RE = /^(?=.{3,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const PREFIX_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function isDefenderHost(host: string, domains: readonly string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  return domains.some((d) => h === d || h.endsWith("." + d));
}

export function validateTemplate(t: Template): string[] {
  const errs: string[] = [];
  if (!t.id) errs.push("id is required");
  if (!t.domains?.length) errs.push("domains: at least one defender-owned domain is required (RoE 1)");
  for (const d of t.domains ?? []) if (!DOMAIN_RE.test(d)) errs.push(`domains: invalid domain ${d}`);
  const m = PREFIX_RE.exec(t.decoyIpPrefix ?? "");
  if (!m || m.slice(1).some((o) => Number(o) > 255)) errs.push("decoyIpPrefix must be a /24 prefix like 10.40.99");
  const names = new Set<string>();
  for (const tb of t.tables ?? []) {
    if (!NAME_RE.test(tb.name)) errs.push(`table name ${tb.name} is invalid`);
    if (names.has(tb.name)) errs.push(`table ${tb.name} is duplicated`);
    names.add(tb.name);
    if (!(tb.rows >= 1 && tb.rows <= 10_000_000)) errs.push(`${tb.name}.rows must be 1..10000000`);
    if ((tb.seeds?.length ?? 0) > 50) errs.push(`${tb.name}.seeds: at most 50 seed records`);
    for (const [fname, f] of Object.entries(tb.fields)) {
      if (!NAME_RE.test(fname)) errs.push(`${tb.name}.${fname}: invalid field name`);
      if (f.kind === "enum" && !f.values.length) errs.push(`${tb.name}.${fname}: enum needs values`);
      if (f.kind === "seed" && !tb.seeds?.some((s) => s[f.from] !== undefined))
        errs.push(`${tb.name}.${fname}: no seed record has field ${f.from}`);
    }
  }
  for (const tb of t.tables ?? [])
    for (const [fname, f] of Object.entries(tb.fields))
      if (f.kind === "fk" && (!names.has(f.table) || f.table === tb.name))
        errs.push(`${tb.name}.${fname}: fk to unknown or same table ${f.table}`);
  return errs;
}

export function tableOf(t: Template, name: string): TableSpec | undefined {
  return t.tables.find((x) => x.name === name);
}
