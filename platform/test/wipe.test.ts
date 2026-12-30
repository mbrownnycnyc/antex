// Delete all data: request -> applied at start (verified backup, keep-list, restore, retention), and the
// admin API (password + typed product name, no deletion under a running server).
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { AddressInfo } from "node:net";
import { Hub } from "../src/control/hub.ts";
import { antexWipeKeep, createControl } from "../src/control/server.ts";
import { applyPendingWipe, assertSafeDir, listBackups, pendingWipe, requestWipe, topLevelUnder, WIPE_FAILED } from "../src/control/wipe.ts";

const dirs: string[] = [];
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
const fresh = () => { const d = mkdtempSync(join(tmpdir(), "antex-wipe-")); dirs.push(d); return d; };
const seed = (d: string) => {
  writeFileSync(join(d, "users.json"), "[1]");
  writeFileSync(join(d, "events.jsonl"), "a\nb\n");
  mkdirSync(join(d, "policies"));
  writeFileSync(join(d, "policies", "x.yaml"), "version: 1\n");
  mkdirSync(join(d, "keys"));
  writeFileSync(join(d, "keys", "signing.pem"), "KEY");
  writeFileSync(join(d, "secrets.json"), "{}");
};
let clock = Date.parse("2026-12-02T08:00:00Z");
const now = () => new Date((clock += 60_000));

test("no request: nothing happens", () => {
  const d = fresh(); seed(d);
  assert.deepEqual(applyPendingWipe(d, { keep: ["keys"] }), { applied: false });
  assert.ok(existsSync(join(d, "users.json")));
});

test("wipe: verified backup first, keep-list survives, data dir itself stays", () => {
  const d = fresh(); seed(d);
  requestWipe(d, { action: "wipe", by: "admin", at: new Date().toISOString() });
  const r = applyPendingWipe(d, { keep: ["keys", "secrets.json"], now });
  assert.equal(r.applied, true);
  assert.deepEqual(readdirSync(d).sort(), ["backups", "keys", "secrets.json"]);
  assert.equal(readFileSync(join(d, "keys", "signing.pem"), "utf8"), "KEY");
  const [b] = listBackups(d);
  assert.equal(b.action, "wipe");
  assert.equal(b.by, "admin");
  assert.equal(b.files, 3, "users.json, events.jsonl, policies/x.yaml");
  assert.ok(!existsSync(join(d, "backups", b.name, "keys")), "kept entries are not copied");
  assert.equal(readFileSync(join(d, "backups", b.name, "policies", "x.yaml"), "utf8"), "version: 1\n");
  assert.match(readFileSync(join(d, "backups", "wipe.log"), "utf8"), /wipe by admin: backed up 3 files/);
  assert.equal(pendingWipe(d), null);
});

test("restore: current data backed up, then the chosen backup comes back", () => {
  const d = fresh(); seed(d);
  requestWipe(d, { action: "wipe", by: "admin", at: "t" });
  applyPendingWipe(d, { keep: ["keys", "secrets.json"], now });
  const wiped = listBackups(d)[0].name;
  writeFileSync(join(d, "users.json"), "[\"new install\"]");
  requestWipe(d, { action: "restore", by: "admin", at: "t", from: wiped });
  const r = applyPendingWipe(d, { keep: ["keys", "secrets.json"], now });
  assert.equal(r.applied, true);
  assert.equal(readFileSync(join(d, "users.json"), "utf8"), "[1]", "restored");
  assert.equal(readFileSync(join(d, "events.jsonl"), "utf8"), "a\nb\n");
  const [latest] = listBackups(d);
  assert.equal(latest.action, "restore");
  assert.equal(latest.restored_from, wiped);
  assert.equal(readFileSync(join(d, "backups", latest.name, "users.json"), "utf8"), "[\"new install\"]", "the replaced data is backed up too");
  assert.throws(() => requestWipe(d, { action: "restore", by: "a", at: "t", from: "wipe-19990101T000000Z" }), /no such backup/);
});

test("retention keeps the newest N; a failed request deletes nothing and is reported", () => {
  const d = fresh(); seed(d);
  for (let i = 0; i < 4; i++) { writeFileSync(join(d, `f${i}`), String(i)); requestWipe(d, { action: "wipe", by: "a", at: "t" }); applyPendingWipe(d, { keep: ["keys"], maxBackups: 2, now }); }
  assert.equal(listBackups(d).length, 2);
  writeFileSync(join(d, "users.json"), "keep me");
  writeFileSync(join(d, "wipe-request.json"), JSON.stringify({ action: "restore", by: "a", at: "t", from: "wipe-20000101T000000Z" }));
  const r = applyPendingWipe(d, { keep: ["keys"], now });
  assert.equal(r.applied, false);
  assert.equal(readFileSync(join(d, "users.json"), "utf8"), "keep me");
  assert.match(JSON.parse(readFileSync(join(d, WIPE_FAILED), "utf8")).error, /not found/);
});

test("safe dir: a top-level mount like /data is allowed; the root and system dirs are refused", () => {
  const root = resolve("/");
  assert.equal(assertSafeDir(join(root, "data")), join(root, "data"), "container layout: data volume mounted at /data");
  assert.equal(assertSafeDir(join(root, "var", "lib", "antex", "data")), join(root, "var", "lib", "antex", "data"));
  for (const bad of [root, join(root, "etc"), join(root, "usr"), join(root, "var"), join(root, "app"), join(root, "Users")]) {
    assert.throws(() => assertSafeDir(bad), /root-like/, bad);
  }
});

test("keep-list: keys, secrets, TLS under the data dir, ANTEX_WIPE_KEEP", () => {
  const d = fresh();
  const keep = antexWipeKeep(d, { ANTEX_TLS_CERT: join(d, "tls", "cert.pem"), ANTEX_TLS_KEY: "/elsewhere/key.pem", ANTEX_WIPE_KEEP: "custom, ../evil, a/b" } as NodeJS.ProcessEnv);
  assert.deepEqual(keep, ["keys", "secrets.json", "tls", "custom"]);
  assert.deepEqual(topLevelUnder(d, [d]), [], "the data dir itself is never a keep entry");
});

test("admin API: password, typed name, one pending request, restart hook", async () => {
  const d = fresh(); seed(d);
  const hub = new Hub(d);
  let restarted = 0;
  const control = createControl(hub, { dataDir: d, ingestToken: "wipe-ingest-token-0123456789", restart: () => { restarted++; } });
  await new Promise<void>((r) => control.server.listen(0, "127.0.0.1", () => r()));
  const base = `http://127.0.0.1:${(control.server.address() as AddressInfo).port}`;
  try {
    control.accounts.create("root-admin", "root-password-1234", "admin");
    control.accounts.create("dana", "dana-password-123", "operator");
    const login = async (u: string, p: string) => ((await (await fetch(`${base}/api/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: u, password: p }) })).json()) as { token: string }).token;
    const admin = await login("root-admin", "root-password-1234"), dana = await login("dana", "dana-password-123");
    const post = (tok: string, path: string, b: unknown) => fetch(`${base}${path}`, { method: "POST", headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" }, body: JSON.stringify(b) });
    assert.equal((await fetch(`${base}/api/admin/data`, { headers: { authorization: `Bearer ${dana}` } })).status, 403);
    assert.equal((await post(dana, "/api/admin/data/wipe", { password: "dana-password-123", confirm: "ANTEX" })).status, 403, "admins only");
    assert.equal((await post(admin, "/api/admin/data/wipe", { password: "wrong-password-xx", confirm: "ANTEX" })).status, 403, "password re-check");
    assert.equal((await post(admin, "/api/admin/data/wipe", { password: "root-password-1234", confirm: "antex" })).status, 400, "exact product name");
    const ok = await post(admin, "/api/admin/data/wipe", { password: "root-password-1234", confirm: "ANTEX" });
    assert.equal(ok.status, 202);
    assert.ok(existsSync(join(d, "users.json")), "nothing is deleted while the server runs");
    await new Promise((r) => setTimeout(r, 600));
    assert.equal(restarted, 1, "restart requested");
    assert.equal((await post(admin, "/api/admin/data/wipe", { password: "root-password-1234", confirm: "ANTEX" })).status, 409, "one pending request");
    const st = await (await fetch(`${base}/api/admin/data`, { headers: { authorization: `Bearer ${admin}` } })).json() as { pending: { by: string } | null; keep: string[] };
    assert.equal(st.pending?.by, "root-admin");
    assert.ok(st.keep.includes("keys") && st.keep.includes("secrets.json"));
    assert.equal((await post(admin, "/api/admin/data/cancel", { password: "root-password-1234" })).status, 200);
    assert.equal(pendingWipe(d), null);
    // Re-request, then "restart": the next start applies it before reading anything.
    await post(admin, "/api/admin/data/wipe", { password: "root-password-1234", confirm: "ANTEX" });
  } finally {
    control.server.closeAllConnections?.();
    control.server.close();
  }
  const r = applyPendingWipe(d, { keep: antexWipeKeep(d, {} as NodeJS.ProcessEnv), now });
  assert.equal(r.applied, true);
  assert.ok(!existsSync(join(d, "users.json")) && existsSync(join(d, "keys", "signing.pem")) && existsSync(join(d, "secrets.json")));
  const h2 = new Hub(d);
  assert.equal(h2.active, null, "fresh state after the wipe");
});
