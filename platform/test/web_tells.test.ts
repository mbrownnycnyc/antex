// The web decoys answer the question that was asked, with this host's own name, kernel and dates.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { startLab, type Lab } from "./support/lab.ts";

let lab: Lab;
before(async () => { lab = await startLab(["elasticsearch", "docker", "jenkins", "tomcat"], { engage: true }); });
after(async () => { await lab.close(); });
const get = (k: string, p: string, body?: unknown, method = body === undefined ? "GET" : "POST") => fetch(`http://127.0.0.1:${lab.ports[k]}${p}`, { method, redirect: "manual", headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
const json = async (r: Promise<Response>) => (await (await r).json()) as Record<string, any>;

test("elasticsearch evaluates queries, sorts and aggregations, and refuses writes", async () => {
  const r = await json(get("elasticsearch", "/users/_search", { size: 5, query: { range: { id: { gte: 10, lt: 12 } } } }));
  assert.deepEqual([r.hits.total.value, r.hits.hits.map((h: any) => h._source.id)], [2, [10, 11]]);
  const n = (await json(get("elasticsearch", "/users/_count"))).count;
  const a = await json(get("elasticsearch", "/users/_search", { size: 0, aggs: { r: { terms: { field: "role.keyword" } }, m: { max: { field: "id" } } } }));
  assert.equal(a.aggregations.r.buckets.reduce((x: number, b: any) => x + b.doc_count, 0), n);
  assert.equal(a.aggregations.m.value, n);
  assert.equal((await json(get("elasticsearch", "/users/_search", { size: 1, sort: [{ id: "desc" }] }))).hits.hits[0]._source.id, n);
  assert.equal((await json(get("elasticsearch", "/users/_search?q=nosuchfield:1"))).hits.total.value, 0);
  const w = await get("elasticsearch", "/users/_doc/1", { a: 1 }, "PUT");
  assert.equal(w.status, 403);
  assert.match(await w.text(), /cluster_block_exception/);
});

test("docker shows the host's facts, keeps production running and reports a pull that cannot work", async () => {
  const info = await json(get("docker", "/info")), es = await json(get("elasticsearch", "/_nodes"));
  const os = (Object.values(es.nodes) as any[])[0].os;
  assert.deepEqual([info.KernelVersion, info.OperatingSystem, info.NCPU], [os.version, os.pretty_name, os.available_processors]);
  assert.equal((await get("docker", "/containers/ledger-db/stop", {})).status, 500);
  const c = (await json(get("docker", "/containers/json"))) as any;
  assert.ok(c.some((x: any) => x.Names[0] === "/ledger-db" && x.State === "running"));
  assert.equal((await get("docker", "/containers/create", { Image: "nosuch" })).status, 404);
  assert.equal((await json(get("docker", "/networks"))).length, 3);
});

test("jenkins: nightly jobs ran last night, each with its own history; an app tomcat lists exists", async () => {
  const auth = { authorization: `Basic ${Buffer.from("admin:admin").toString("base64")}` }, j = async (p: string) => (await (await fetch(`http://127.0.0.1:${lab.ports.jenkins}${p}`, { headers: auth })).json()) as Record<string, any>;
  const a = await j("/job/nightly-db-backup/lastBuild/api/json"), b = await j("/job/rotate-backup-keys/lastBuild/api/json");
  assert.ok(Date.now() - a.timestamp < 26 * 3_600_000 && a.timestamp < Date.now());
  assert.notEqual(a.number, b.number);
  assert.equal((await get("tomcat", "/ledger-api/")).status, 401);
});
