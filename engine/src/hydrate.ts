// Deterministic hydration: record(table, index) is pure, so every page, export and GraphQL
// query agrees (referential integrity, L7). Synthetic only: emails on defender domains,
// card-like numbers deliberately fail Luhn (X1), IPs inside the defender's decoy /24.
import { hex, rngFor, type Rng } from "./rng.ts";
import { tableOf, type FieldSpec, type TableSpec, type Template } from "./schema.ts";

const FIRST = ["alex", "sam", "jordan", "taylor", "morgan", "casey", "riley", "jamie", "avery", "quinn", "drew", "reese", "parker", "rowan", "elliot", "hayden"];
const LAST = ["nguyen", "garcia", "smith", "patel", "kim", "muller", "rossi", "silva", "novak", "khan", "cohen", "okafor", "larsen", "ito", "dubois", "walsh"];
const WORDS = ["invoice", "settlement", "pending", "review", "ledger", "batch", "reconcile", "transfer", "approved", "escalated", "vendor", "refund", "quarterly", "audit", "hold", "export"];
const VERBS = ["read", "write", "approve", "export", "delete", "admin"];
const RESOURCES = ["ledger", "payouts", "customers", "reports", "keys", "audit", "billing", "support"];

export type Rec = Record<string, unknown>;

export function luhnValid(digits: string): boolean {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}

function luhnInvalidCard(r: Rng): string {
  let body = String(r.pick([4, 5]));
  while (body.length < 15) body += String(r.int(0, 9));
  for (let c = 0; c < 10; c++) if (!luhnValid(body + c)) return body + c;
  return body + "0";
}

function uuid(r: Rng): string {
  const h = hex(r, 16).split("");
  h[12] = "4";
  h[16] = "89ab"[r.int(0, 3)];
  const s = h.join("");
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20)}`;
}

export class Hydrator {
  readonly template: Template;
  readonly secret: string;
  private reverse = new Map<string, Map<number, number[]>>();

  constructor(template: Template, secret: string) {
    this.template = template;
    this.secret = secret;
  }

  table(name: string): TableSpec {
    const t = tableOf(this.template, name);
    if (!t) throw new Error(`unknown table ${name}`);
    return t;
  }

  // index is 0-based; id is index + 1. Defined for every index, so tables never end (T1/T6).
  record(table: string, index: number): Rec {
    const spec = this.table(table);
    const r = rngFor(this.secret, this.template.id, table, index);
    const seed = spec.seeds?.[index];
    const out: Rec = {};
    let person: [string, string] | undefined;
    for (const [name, f] of Object.entries(spec.fields)) {
      if (seed && name in seed && f.kind !== "id" && f.kind !== "fk") { out[name] = seed[name]; continue; }
      out[name] = this.value(f, r, spec, index, () => (person ??= [r.pick(FIRST), r.pick(LAST)]));
    }
    if (this.template.noise?.enabled) Object.assign(out, this.noise(r, index));
    return out;
  }

  private value(f: FieldSpec, r: Rng, spec: TableSpec, index: number, who: () => [string, string]): unknown {
    switch (f.kind) {
      case "id": return index + 1;
      case "uuid": return uuid(r);
      case "fk": return r.int(1, this.table(f.table).rows);
      case "seed": {
        const pool = (spec.seeds ?? []).map((s) => s[f.from]).filter((v) => v !== undefined);
        return pool.length ? r.pick(pool) : null;
      }
      case "enum": return weighted(r, f.values, f.weights);
      case "int": return r.int(f.min, f.max);
      case "money": return Math.round((f.min + r.next() * (f.max - f.min)) * 100) / 100;
      case "date": {
        const a = Date.parse(f.from), b = Date.parse(f.to);
        return new Date(a + Math.floor(r.next() * (b - a))).toISOString();
      }
      case "name": { const [fi, la] = who(); return `${cap(fi)} ${cap(la)}`; }
      case "email": { const [fi, la] = who(); return `${fi}.${la}${index % 97}@${r.pick(this.template.domains)}`; }
      case "card": return luhnInvalidCard(r);
      case "hex": return hex(r, f.bytes);
      case "text": return Array.from({ length: f.words }, () => r.pick(WORDS)).join(" ");
    }
  }

  // S7 schema-valid noise: verbose but realistic metadata that inflates every record.
  private noise(r: Rng, index: number): Rec {
    const n = this.template.noise!;
    const ip = () => `${this.template.decoyIpPrefix}.${r.int(2, 254)}`;
    const base = Date.parse("2026-01-01T00:00:00Z") + index * 3_600_000;
    const audit = Array.from({ length: n.auditEntries }, (_, i) => ({
      ts: new Date(base + i * 61_000).toISOString(),
      actor: `${r.pick(FIRST)}.${r.pick(LAST)}@${r.pick(this.template.domains)}`,
      action: r.pick(["update", "view", "export", "approve", "annotate"]),
      source_ip: ip(),
      request_id: hex(r, 12),
    }));
    const perms: Rec = {};
    for (let i = 0; i < n.permissions; i++) perms[`${r.pick(RESOURCES)}:${i}`] = VERBS.filter(() => r.chance(0.5));
    return {
      audit_trail: audit,
      permissions_matrix: perms,
      raw_headers: {
        "x-request-id": hex(r, 16),
        "x-forwarded-for": ip(),
        "user-agent": "internal-batch/4.2 (+ledger-sync)",
        "x-trace": `${hex(r, 8)}-${hex(r, 4)}`,
      },
    };
  }

  // Reverse fk index over the base rows (GraphQL nested lists). Built once per (child, fk).
  children(child: string, fkField: string, parentId: number): number[] {
    const key = `${child}.${fkField}`;
    let idx = this.reverse.get(key);
    if (!idx) {
      idx = new Map();
      const rows = Math.min(this.table(child).rows, 50_000);
      for (let i = 0; i < rows; i++) {
        const pid = this.record(child, i)[fkField] as number;
        const list = idx.get(pid) ?? [];
        list.push(i);
        idx.set(pid, list);
      }
      this.reverse.set(key, idx);
    }
    return idx.get(parentId) ?? [];
  }
}

function weighted(r: Rng, values: string[], weights?: number[]): string {
  if (!weights || weights.length !== values.length) return r.pick(values);
  const total = weights.reduce((a, b) => a + b, 0);
  let x = r.next() * total;
  for (let i = 0; i < values.length; i++) { x -= weights[i]; if (x < 0) return values[i]; }
  return values[values.length - 1];
}

function cap(s: string): string {
  return s[0].toUpperCase() + s.slice(1);
}
