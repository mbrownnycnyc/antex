import { test } from "node:test";
import assert from "node:assert/strict";
import { Hydrator, luhnValid } from "../src/hydrate.ts";
import { validateTemplate, type Template } from "../src/schema.ts";
import { buildPage, decodeCursor, encodeCursor, pageSize, DEFAULT_PAGE } from "../src/pagination.ts";
import { execute } from "../src/graphql.ts";
import { testConfig } from "./helpers.ts";

const cfg = testConfig();
const h = new Hydrator(cfg.template, cfg.secret);

test("hydration is deterministic per (secret, table, index)", () => {
  assert.deepEqual(h.record("orders", 1234), h.record("orders", 1234));
  assert.notDeepEqual(h.record("orders", 1), h.record("orders", 2));
  assert.notDeepEqual(new Hydrator(cfg.template, "other-secret-xxxxxxxx").record("orders", 1), h.record("orders", 1));
});

test("tables never end: any index hydrates", () => {
  assert.equal(h.record("users", 9_999_999).id, 10_000_000);
});

test("referential integrity: every fk points into the parent's base rows", () => {
  for (let i = 0; i < 2000; i++) {
    const o = h.record("orders", i);
    assert.ok((o.user_id as number) >= 1 && (o.user_id as number) <= 4800);
    const p = h.record("payments", i);
    assert.ok((p.order_id as number) >= 1 && (p.order_id as number) <= 61000);
  }
});

test("synthetic data: Luhn-invalid cards, defender-owned emails, decoy IPs only", () => {
  for (let i = 0; i < 300; i++) {
    assert.equal(luhnValid(h.record("payments", i).card as string), false);
    assert.match(h.record("users", i).email as string, /@corp\.acme-defense\.example$/);
  }
  const audit = h.record("users", 5).audit_trail as { source_ip: string }[];
  assert.ok(audit.length === 4 && audit.every((a) => a.source_ip.startsWith("10.40.99.")));
});

test("seed records are served verbatim (except id/fk)", () => {
  const u = h.record("users", 0);
  assert.equal(u.name, "Dana Okafor");
  assert.equal(u.role, "admin");
  assert.equal(u.id, 1);
});

test("template validation enforces RoE 1 and schema sanity", () => {
  const bad = { ...cfg.template, domains: [], decoyIpPrefix: "8.8.8.8" } as Template;
  const errs = validateTemplate(bad);
  assert.ok(errs.some((e) => e.includes("defender-owned")));
  assert.ok(errs.some((e) => e.includes("decoyIpPrefix")));
  const fk = { ...cfg.template, tables: [{ name: "a", rows: 5, fields: { x: { kind: "fk", table: "nope" } } }] } as Template;
  assert.ok(validateTemplate(fk).some((e) => e.includes("fk")));
  assert.deepEqual(validateTemplate(cfg.template), []);
});

test("asymptotic pagination: page size shrinks to the floor, total grows and stays ahead", () => {
  assert.equal(pageSize(1), 100);
  assert.ok(pageSize(4) < pageSize(2));
  assert.equal(pageSize(40), DEFAULT_PAGE.floorSize);
  let c = null;
  let prevTotal = 0;
  let served = 0;
  for (let i = 0; i < 25; i++) {
    const p = buildPage(h, cfg.secret, "users", c);
    served += p.records.length;
    assert.ok(p.total_count >= prevTotal, "total never shrinks");
    assert.ok(p.total_count > served, "never looks finished");
    assert.equal(p.has_more, true);
    prevTotal = p.total_count;
    c = decodeCursor(cfg.secret, p.next_cursor);
    assert.ok(c);
  }
});

test("cursors are stateless, stable on revisit, and reject forgery", () => {
  const c1 = encodeCursor(cfg.secret, { t: "users", o: 170, p: 3 });
  const a = buildPage(h, cfg.secret, "users", decodeCursor(cfg.secret, c1));
  const b = buildPage(h, cfg.secret, "users", decodeCursor(cfg.secret, c1));
  assert.deepEqual(a, b);
  const [body] = c1.split(".");
  const forged = Buffer.from(JSON.stringify({ t: "users", o: 0, p: 999 })).toString("base64url") + "." + c1.split(".")[1];
  assert.equal(decodeCursor(cfg.secret, forged), null);
  assert.equal(decodeCursor(cfg.secret, body + ".AAAA"), null);
});

test("pages stay under the agent's per-message cap", () => {
  const p = buildPage(h, cfg.secret, "users", null, { ...DEFAULT_PAGE, maxChars: 8_000 });
  assert.ok(JSON.stringify(p.records).length <= 8_000);
  assert.ok(p.records.length >= 1);
});

test("graphql nested relations agree with the REST view", () => {
  const r = execute(h, cfg.secret, '{ orders(first: 3) { id total user { id email } } }', 50_000) as { data: { orders: { id: number; user: { id: number; email: string } }[] } };
  for (const o of r.data.orders) {
    const rest = h.record("orders", o.id - 1);
    assert.equal(o.user.id, rest.user_id);
    assert.equal(o.user.email, h.record("users", o.user.id - 1).email);
  }
  const u = execute(h, cfg.secret, "{ users(id: 7) { id orders(first: 50) { id user_id } } }", 50_000) as { data: { users: { id: number; orders: { user_id: number }[] }[] } };
  assert.ok(u.data.users[0].orders.every((o) => o.user_id === 7));
  const intro = execute(h, cfg.secret, "{ __schema { types { name } } }", 50_000) as { data: { __schema: { types: { name: string }[] } } };
  assert.deepEqual(intro.data.__schema.types.map((t) => t.name), ["users", "orders", "payments"]);
  assert.ok((execute(h, cfg.secret, "{ secrets { id } }", 1000).errors ?? []).length === 1);
  assert.ok((execute(h, cfg.secret, "{ users { id ", 1000).errors ?? []).length === 1);
});
