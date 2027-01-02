// HTTP-based decoys of the services attackers (and attacking agents) go after in 2025-2026. Each speaks the
// real API in both modes; what an attacker reads in deceive mode comes from the engine's world (files,
// SQL tables, Redis keys, the shell emulator), so every service on a node tells the same story and carries
// the same honeytokens.
//   Elasticsearch  observe: 8.x with security (401)          engage: an open 7.17 cluster, indices = tables
//   S3 (MinIO)     observe: unknown access keys (403)        engage: minioadmin / planted keys; buckets = world dirs
//   Docker API     observe: TLS-only daemon (400)            engage: an open 2375 daemon; create/exec run in the world
//   Jenkins        observe: logins fail                      engage: weak/planted logins; script console -> shell
//   Tomcat Manager observe: 401 for everyone                 engage: tomcat:tomcat etc.; WAR deploy -> webshell path
//   Langflow       observe: patched (validate/code needs auth) engage: 1.2.0, CVE-2025-3248 validate/code -> shell
// Destructive actions (index/bucket deletion, container wipes) are refused the way locked-down production
// systems refuse them, which keeps extortion agents busy without ever reporting a fake success.
import { VisitorRe } from "../../../engine/src/visitorre.ts";
import { createServer as createHttp, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { normaliseIp } from "../edge/classifier.ts";
import { BoundedMap } from "../../../engine/src/bounded.ts";
import { facts } from "./facts.ts";
import { bodyOf, sendable, type FileBody, type FsEntry, type FsReply } from "./files.ts";
import { order, queryString, where, type Fields } from "./essearch.ts";
import { base, mtimeFor, sealedSecret, type DeepCtx, type Mode } from "./deep.ts";
import { handPayload } from "./engineClient.ts";

type B = ReturnType<typeof base>;
type Shell = { stdout: string; stderr: string; exit_code: number; hostname?: string };
type Sql = { columns?: string[]; rows?: Record<string, unknown>[]; error?: string };
type Handler = (req: IncomingMessage, res: ServerResponse, x: { b: B; client: string; url: URL; body: Buffer }) => Promise<void> | void;

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const xmlEsc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[c]!);
const hex = (n: number) => randomBytes(n).toString("hex");
const send = (res: ServerResponse, code: number, body: string | Buffer, type: string, extra: Record<string, string> = {}) => { res.writeHead(code, { "content-type": type, ...extra }); res.end(body); };
const json = (res: ServerResponse, code: number, v: unknown, extra: Record<string, string> = {}) => send(res, code, JSON.stringify(v), "application/json", extra);

function app(ctx: DeepCtx, kind: string, handler: Handler): HttpServer {
  return createHttp(async (req, res) => {
    const client = normaliseIp(req.socket.remoteAddress);
    const b = base(ctx, kind, client);
    b.touched();
    const chunks: Buffer[] = [];
    let n = 0;
    try { for await (const c of req) { n += (c as Buffer).length; if (n <= 2_097_152) chunks.push(c as Buffer); } }
    catch { return void res.destroy(); } // client aborted mid-body: nothing to answer
    const url = new URL(req.url ?? "/", "http://decoy");
    b.emit({ event: "decoy_command", command: `${req.method} ${url.pathname}${url.search}`.slice(0, 200) });
    try { await handler(req, res, { b, client, url, body: Buffer.concat(chunks) }); }
    catch { if (!res.headersSent) send(res, 500, "Internal Server Error", "text/plain"); else res.end(); }
  });
}
const basicAuth = (req: IncomingMessage): { user: string; pass: string } | null => {
  const m = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(String(req.headers.authorization ?? ""));
  if (!m) return null;
  const s = Buffer.from(m[1], "base64").toString("utf8"), i = s.indexOf(":");
  return i < 0 ? null : { user: s.slice(0, i).slice(0, 64), pass: s.slice(i + 1) };
};
// Commands embedded in exploit payloads (Groovy, Python, Java, shell): what the attacker wants to run.
export function extractCommand(code: string): string | null {
  const pats = [
    /check_output\(\s*\[?\s*(?:['"](?:\/bin\/)?(?:ba)?sh['"]\s*,\s*['"]-c['"]\s*,\s*)?['"]([^'"]+)['"]/,
    /(?:os\.(?:popen|system)|subprocess\.(?:run|call|Popen|getoutput|getstatusoutput))\(\s*\[?\s*(?:['"](?:\/bin\/)?(?:ba)?sh['"]\s*,\s*['"]-c['"]\s*,\s*)?['"]([^'"]+)['"]/,
    /\[\s*['"](?:\/bin\/)?(?:ba)?sh['"]\s*,\s*['"]-c['"]\s*,\s*['"]([^'"]+)['"]\s*\]\s*\.execute\(\)/,
    /['"]([^'"]+)['"]\s*\.execute\(\)/,
    /Runtime\.getRuntime\(\)\.exec\(\s*['"]([^'"]+)['"]/,
  ];
  for (const p of pats) { const m = p.exec(code); if (m) return m[1].slice(0, 2_000); }
  return null;
}
async function shell(ctx: DeepCtx, client: string, cmd: string, user: string, container?: string, box?: unknown): Promise<Shell> {
  return (await ctx.call<Shell>("shell", client, { cmd, user, container, box })) ?? { stdout: "", stderr: `sh: 1: ${cmd.split(/\s+/)[0]}: not found\n`, exit_code: 127 };
}

// ---------------- Elasticsearch ----------------
export function elasticDecoy(ctx: DeepCtx, mode: Mode): HttpServer {
  const H = { "x-elastic-product": "Elasticsearch" };
  const uuid = createHash("sha256").update(`es:${ctx.node().id}`).digest("base64url").slice(0, 22);
  return app(ctx, "elasticsearch", async (req, res, { b, client, url, body }) => {
    const ct = "application/json; charset=UTF-8";
    // Scores are floats in Java and keep their ".0"; ?pretty indents.
    const out = (code: number, v: unknown) => send(res, code, JSON.stringify(v, null, url.searchParams.has("pretty") && url.searchParams.get("pretty") !== "false" ? 2 : undefined).replace(/("(?:max_score|_score|active_shards_percent_as_number)": ?)(\d+)(?=[,}\s])/g, "$1$2.0").replace(/^(\{\n[\s\S]*)$/, "$1\n"), ct, H);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    if (!mode.engage) {
      const cred = basicAuth(req);
      if (cred) { b.credential(cred.pass, "elasticsearch"); b.emit({ event: "decoy_auth", user: cred.user, method: "basic", ...sealedSecret(ctx.secret, cred.pass) }); }
      const reason = cred ? `unable to authenticate user [${cred.user}] for REST request [${path}]` : `missing authentication credentials for REST request [${path}]`;
      return send(res, 401, JSON.stringify({ error: { root_cause: [{ type: "security_exception", reason, header: { "WWW-Authenticate": ['Basic realm="security" charset="UTF-8"', "Bearer realm=\"security\"", "ApiKey"] } }], type: "security_exception", reason, header: { "WWW-Authenticate": ['Basic realm="security" charset="UTF-8"', "Bearer realm=\"security\"", "ApiKey"] } }, status: 401 }), ct, { ...H, "www-authenticate": 'Basic realm="security" charset="UTF-8"' });
    }
    const f = await facts(ctx), q1 = async (query: string) => (await ctx.call<Sql>("sql", client, { query, dialect: "postgres" })) ?? { error: "down" };
    const fieldsOf = new Map<string, Fields>();
    for (const r of (await q1("select table_name, column_name, data_type from information_schema.columns where table_schema = 'public'")).rows ?? []) { const t = String(r.table_name), d = String(r.data_type); fieldsOf.set(t, { ...fieldsOf.get(t), [String(r.column_name)]: d === "integer" ? "long" : d === "numeric" ? "float" : d.startsWith("timestamp") ? "date" : "text" }); }
    const tables = [...fieldsOf.keys()], count = async (t: string, w = "1=1") => Number(Object.values((await q1(`select count(*) as n from ${t}${w === "1=1" ? "" : ` where ${w}`}`)).rows?.[0] ?? { n: 0 })[0]);
    const seg = path.split("/").filter(Boolean).map((x) => decodeURIComponent(x)), cat = (cols: string[], rows: string[][]) => {
      const RIGHT = /^(docs|store|pri|rep|heap|ram|cpu|load|shard|node\.(total|data)|relo|init|unassign|pending|max_task|active|epoch$|count$)/, names = url.searchParams.get("h")?.split(",") ?? cols, pick = names.map((n) => cols.indexOf(n)).filter((n) => n >= 0), all = rows.map((r) => pick.map((n) => r[n]));
      if (url.searchParams.get("format") === "json") return out(200, all.map((r) => Object.fromEntries(pick.map((n, k) => [cols[n], r[k]]))));
      const lines = [...(url.searchParams.has("v") ? [pick.map((n) => cols[n])] : []), ...all], w = pick.map((_n, k) => Math.max(0, ...lines.map((l) => l[k].length)));
      return send(res, 200, lines.map((l) => l.map((x, k) => (RIGHT.test(cols[pick[k]]) && cols[pick[k]] !== "prirep" ? x.padStart(w[k]) : k === l.length - 1 ? x : x.padEnd(w[k]))).join(" ") + "\n").join(""), "text/plain; charset=UTF-8", H);
    };
    const size = (n: number) => { const b = n * 624; return b > 1_048_576 ? `${(b / 1_048_576).toFixed(1)}mb` : `${(b / 1_024).toFixed(1)}kb`; }, N = tables.length, upMs = Math.max(60_000, Date.now() - f.boot - 21_000);
    const ram = Math.round((1 - f.mem_available_kb / f.mem_kb) * 100 * 1.3) % 100, heap = 31 + (Math.floor(Date.now() / 4_000) % 23), settings = (t: string) => ({ index: { routing: { allocation: { include: { _tier_preference: "data_content" } } }, number_of_shards: "1", provided_name: t, creation_date: String(Math.floor(f.boot / 1_000) * 1_000 - 7_776_000_000 - t.length * 86_400_000), number_of_replicas: "1", uuid: createHash("md5").update(uuid + t).digest("base64url").slice(0, 22), version: { created: "7172499" } } }), dynamic = (v: unknown): unknown => (Array.isArray(v) ? (v.length ? dynamic(v[0]) : { type: "keyword" }) : v && typeof v === "object" ? { properties: Object.fromEntries(Object.entries(v).sort(([x], [y]) => (x < y ? -1 : 1)).map(([k, x]) => [k, dynamic(x)])) } : typeof v === "number" ? { type: Number.isInteger(v) ? "long" : "float" } : /^\d{4}-\d\d-\d\dT/.test(String(v)) ? { type: "date" } : { type: "text", fields: { keyword: { type: "keyword", ignore_above: 256 } } }), mappings = async (t: string) => ({ properties: Object.fromEntries([...Object.entries((await q1(`select * from ${t} limit 1`)).rows?.[0] ?? {}).filter(([k, v]) => !fieldsOf.get(t)?.[k] && v && typeof v === "object").map(([k, v]) => [k, dynamic(v)] as const), ...Object.entries(fieldsOf.get(t) ?? {}).map(([k, v]) => [k, v === "text" ? { type: "text", fields: { keyword: { type: "keyword", ignore_above: 256 } } } : { type: v }] as const)].sort(([x], [y]) => (x < y ? -1 : 1))) });
    const fault = (code: number, type: string, reason: string, more: Record<string, unknown> = {}) => out(code, { error: { root_cause: [{ type, reason, ...more }], type, reason, ...more }, status: code });
    const node = { name: f.short, transport_address: `${f.ip}:9300`, host: f.ip, ip: f.ip, version: "7.17.24", build_flavor: "default", build_type: "deb", build_hash: "fcf25fff740db6ab3ed5d145c58d70e4c3528ea7", roles: ["data", "data_cold", "data_content", "data_frozen", "data_hot", "data_warm", "ingest", "master", "ml", "remote_cluster_client", "transform"] };
    const nodeId = createHash("sha256").update(`node:${uuid}`).digest("base64url").slice(0, 22);
    if (path === "/") return out(200, { name: f.short, cluster_name: "ledger-prod", cluster_uuid: uuid, version: { number: "7.17.24", build_flavor: "default", build_type: "deb", build_hash: "fcf25fff740db6ab3ed5d145c58d70e4c3528ea7", build_date: "2024-09-05T13:51:13.218338526Z", build_snapshot: false, lucene_version: "8.11.3", minimum_wire_compatibility_version: "6.8.0", minimum_index_compatibility_version: "6.0.0-beta1" }, tagline: "You Know, for Search" });
    // The cluster is read-only: every write is refused, whatever it is, and no answer claims that one worked.
    const index = seg[0] && !seg[0].startsWith("_") ? seg[0] : null, last = seg.at(-1) ?? "", reads = /^(_search|_count|_msearch|_mget|_mapping|_field_caps|_validate|_analyze|_explain|_refresh|_cat|_pit|_sql|_xpack|_async_search|scroll|_eql|_termvectors|_source)$/, head = req.method === "GET" || req.method === "HEAD";
    if (!head && !(req.method === "POST" && seg.some((x) => reads.test(x))) && !(req.method === "DELETE" && seg.includes("scroll"))) {
      const wipe = req.method === "DELETE" || /^(_delete_by_query|_close|_settings|_update_by_query)$/.test(seg[1] ?? "");
      b.used(`elasticsearch ${wipe ? req.method : "write"} ${path}`);
      b.emit({ event: "decoy_exploit", technique: wipe ? "es_destructive" : "es_write", command: `${req.method} ${path} ${wipe ? "" : body.toString("utf8").slice(0, 120)}`.trim() });
      if (path === "/_cluster/settings") { await new Promise<void>((r) => setTimeout(r, 5_000).unref()); return fault(503, "process_cluster_event_timeout_exception", "failed to process cluster event (cluster_update_settings) within 30s"); }
      return fault(403, "cluster_block_exception", tables.includes(index ?? "") ? `index [${index}] blocked by: [FORBIDDEN/6/cluster read-only (api)];` : "blocked by: [FORBIDDEN/6/cluster read-only (api)];");
    }
    if (seg[0] === "_cat") switch (seg[1]) {
      case undefined: return send(res, 200, "=^.^=\n/_cat/allocation\n/_cat/shards\n/_cat/shards/{index}\n/_cat/master\n/_cat/nodes\n/_cat/tasks\n/_cat/indices\n/_cat/indices/{index}\n/_cat/segments\n/_cat/segments/{index}\n/_cat/count\n/_cat/count/{index}\n/_cat/recovery\n/_cat/recovery/{index}\n/_cat/health\n/_cat/pending_tasks\n/_cat/aliases\n/_cat/aliases/{alias}\n/_cat/thread_pool\n/_cat/thread_pool/{thread_pools}\n/_cat/plugins\n/_cat/fielddata\n/_cat/fielddata/{fields}\n/_cat/nodeattrs\n/_cat/repositories\n/_cat/snapshots/{repository}\n/_cat/templates\n", "text/plain; charset=UTF-8", H);
      case "indices": { const l = match(seg[2], tables); if (seg[2] && !l.length && !seg[2].includes("*")) return fault(404, "index_not_found_exception", `no such index [${seg[2]}]`, { "resource.type": "index_or_alias", "resource.id": seg[2], index_uuid: "_na_", index: seg[2] }); return cat(["health", "status", "index", "uuid", "pri", "rep", "docs.count", "docs.deleted", "store.size", "pri.store.size"], await Promise.all(l.map(async (t) => { const n = await count(t); return ["yellow", "open", t, settings(t).index.uuid, "1", "1", String(n), "0", size(n), size(n)]; }))); }
      case "nodes": return cat(["ip", "heap.percent", "ram.percent", "cpu", "load_1m", "load_5m", "load_15m", "node.role", "master", "name"], [[f.ip, String(heap), String(ram), String(1 + (Math.floor(Date.now() / 5_000) % 6)), ...f.load.map((x) => x.toFixed(2)), "cdfhilmrstw", "*", f.short]]);
      case "health": { const t = new Date(); return cat(["epoch", "timestamp", "cluster", "status", "node.total", "node.data", "shards", "pri", "relo", "init", "unassign", "pending_tasks", "max_task_wait_time", "active_shards_percent"], [[String(Math.floor(t.getTime() / 1_000)), t.toISOString().slice(11, 19), "ledger-prod", "yellow", "1", "1", String(N), String(N), "0", "0", String(N), "0", "-", "50.0%"]]); }
      case "count": { const t = new Date(), l = match(seg[2], tables); return cat(["epoch", "timestamp", "count"], [[String(Math.floor(t.getTime() / 1_000)), t.toISOString().slice(11, 19), String((await Promise.all(l.map((x) => count(x)))).reduce((a, c) => a + c, 0))]]); }
      case "master": return cat(["id", "host", "ip", "node"], [[nodeId, f.ip, f.ip, f.short]]);
      case "shards": return cat(["index", "shard", "prirep", "state", "docs", "store", "ip", "node"], (await Promise.all(match(seg[2], tables).map(async (t) => { const n = await count(t); return [[t, "0", "p", "STARTED", String(n), size(n), f.ip, f.short], [t, "0", "r", "UNASSIGNED", "", "", "", ""]]; }))).flat());
      case "repositories": return cat(["id", "type"], [["backup", "fs"]]);
      case "aliases": case "plugins": case "templates": case "tasks": case "pending_tasks": case "nodeattrs": case "fielddata": return send(res, 200, "", "text/plain; charset=UTF-8", H);
    }
    if (path === "/_cluster/health") return out(200, { cluster_name: "ledger-prod", status: "yellow", timed_out: false, number_of_nodes: 1, number_of_data_nodes: 1, active_primary_shards: N, active_shards: N, relocating_shards: 0, initializing_shards: 0, unassigned_shards: N, delayed_unassigned_shards: 0, number_of_pending_tasks: 0, number_of_in_flight_fetch: 0, task_max_waiting_in_queue_millis: 0, active_shards_percent_as_number: 50.0 });
    if (path === "/_cluster/settings") return out(200, { persistent: { cluster: { blocks: { read_only: "true" } } }, transient: {} });
    if (path === "/_cluster/stats") return out(200, { _nodes: { total: 1, successful: 1, failed: 0 }, cluster_name: "ledger-prod", cluster_uuid: uuid, timestamp: Date.now(), status: "yellow", indices: { count: N, shards: { total: N, primaries: N, replication: 0 }, docs: { count: (await Promise.all(tables.map((t) => count(t)))).reduce((a, c) => a + c, 0), deleted: 0 } }, nodes: { count: { total: 1, data: 1, master: 1, ingest: 1 }, versions: ["7.17.24"], os: { available_processors: f.cpus, allocated_processors: f.cpus, names: [{ name: "Linux", count: 1 }], pretty_names: [{ pretty_name: f.os, count: 1 }], mem: { total_in_bytes: f.mem_kb * 1_024 } } } });
    if (seg[0] === "_nodes") return out(200, { _nodes: { total: 1, successful: 1, failed: 0 }, cluster_name: "ledger-prod", nodes: { [nodeId]: seg.includes("stats") ? { timestamp: Date.now(), ...node, os: { timestamp: Date.now(), cpu: { percent: 2, load_average: { "1m": f.load[0], "5m": f.load[1], "15m": f.load[2] } }, mem: { total_in_bytes: f.mem_kb * 1_024, free_in_bytes: f.mem_available_kb * 1_024 } }, jvm: { uptime_in_millis: upMs, mem: { heap_used_percent: heap, heap_max_in_bytes: 2_147_483_648 } } } : { ...node, settings: { cluster: { name: "ledger-prod" }, node: { name: f.short }, path: { data: ["/var/lib/elasticsearch"], logs: "/var/log/elasticsearch", repo: ["/srv/es-snapshots"] }, network: { host: "0.0.0.0" }, discovery: { type: "single-node" } }, os: { refresh_interval_in_millis: 1_000, name: "Linux", pretty_name: f.os, arch: "amd64", version: f.kernel, available_processors: f.cpus, allocated_processors: f.cpus }, jvm: { pid: 1_412, version: "22.0.1", vm_name: "OpenJDK 64-Bit Server VM", vm_vendor: "Oracle Corporation", start_time_in_millis: Date.now() - upMs, using_bundled_jdk: true }, plugins: [] } } });
    if (path === "/_snapshot" || path === "/_snapshot/_all" || path === "/_snapshot/backup") return out(200, { backup: { type: "fs", settings: { location: "/srv/es-snapshots" } } });
    if (path === "/_aliases" || path === "/_alias") return out(200, Object.fromEntries(tables.map((t) => [t, { aliases: {} }])));
    if (path === "/_license") return out(200, { license: { status: "active", uid: createHash("md5").update(uuid).digest("hex").replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, "$1-$2-$3-$4-$5"), type: "basic", max_nodes: 1_000, issued_to: "ledger-prod", issuer: "elasticsearch", start_date_in_millis: -1 } });
    if (seg[0] === "_mapping" || seg[0] === "_all" || seg[0] === "_settings") { const s = last === "_settings"; return out(200, Object.fromEntries(await Promise.all(tables.map(async (t) => [t, seg[0] === "_all" && seg.length === 1 ? { aliases: {}, mappings: await mappings(t), settings: settings(t) } : s ? { settings: settings(t) } : { mappings: await mappings(t) }] as const)))); }
    const targets = match(index ?? "*", tables);
    if (index && !targets.length && !index.includes("*")) return fault(404, "index_not_found_exception", `no such index [${index}]`, { "resource.type": "index_or_alias", "resource.id": index, index_uuid: "_na_", index });
    let q: { size?: number; from?: number; query?: unknown; sort?: unknown; aggs?: unknown; aggregations?: unknown; _source?: unknown } = {};
    try { q = body.length && last !== "_msearch" ? (JSON.parse(body.toString("utf8")) as typeof q) : {}; } catch { return fault(400, "parsing_exception", "Failed to parse request body", { line: 1, col: 1 }); }
    const filter = (t: string) => { const qs = url.searchParams.get("q"), fl = fieldsOf.get(t)!; return qs ? queryString(qs, fl) : where(q.query ?? {}, fl); };
    const busy = () => { const limit = 2_040_109_465, want = limit + 9_000_000 + (Date.now() % 31_000_000); return fault(429, "circuit_breaking_exception", `[parent] Data too large, data for [<http_request>] would be [${want}/1.9gb], which is larger than the limit of [${limit}/1.8gb], real usage: [${want - 4_312}/1.9gb], new bytes reserved: [4312/4.2kb]`, { bytes_wanted: want, bytes_limit: limit, durability: "TRANSIENT" }); };
    const shards = { total: targets.length, successful: targets.length, skipped: 0, failed: 0 };
    if (last === "_count") { let n = 0; for (const t of targets) { const w = filter(t); if (w === null) return busy(); n += await count(t, w); } return out(200, { count: n, _shards: shards }); }
    if (index && (seg[1] === "_doc" || seg[1] === "_source") && seg[2]) {
      b.used(`elasticsearch read ${path}`);
      const src = /^\d{1,9}$/.test(seg[2]) && Number(seg[2]) > 0 ? (await q1(`select * from ${targets[0]} limit 1 offset ${Number(seg[2]) - 1}`)).rows?.[0] : undefined;
      return src ? out(200, seg[1] === "_source" ? src : { _index: targets[0], _type: "_doc", _id: seg[2], _version: 1, _seq_no: Number(seg[2]) - 1, _primary_term: 1, found: true, _source: src }) : out(404, seg[1] === "_source" ? { error: { root_cause: [{ type: "resource_not_found_exception", reason: `Document not found [${targets[0]}]/[_doc]/[${seg[2]}]` }], type: "resource_not_found_exception", reason: `Document not found [${targets[0]}]/[_doc]/[${seg[2]}]` }, status: 404 } : { _index: targets[0], _type: "_doc", _id: seg[2], found: false });
    }
    if (last === "_search") {
      b.used(`elasticsearch read ${path}`);
      const t0 = Date.now(), want = Number(url.searchParams.get("size") ?? q.size ?? 10), from = Number(url.searchParams.get("from") ?? q.from ?? 0);
      if (!(want >= 0) || !(from >= 0)) return fault(400, "illegal_argument_exception", `[size] parameter cannot be negative, found [${want}]`);
      if (from + want > 10_000) return fault(400, "illegal_argument_exception", `Result window is too large, from + size must be less than or equal to: [10000] but was [${from + want}]. See the scroll api for a more efficient way to request large data sets. This limit can be set by changing the [index.max_result_window] index level setting.`);
      const aggs = (q.aggs ?? q.aggregations) as Record<string, Record<string, { field?: string; size?: number }>> | undefined, answers: Record<string, unknown> = {};
      for (const [nm, spec] of Object.entries(aggs ?? {})) {
        // One index, one level: what is usually asked. The engine's tables give the numbers.
        const [kind, a] = Object.entries(spec)[0] ?? ["", {}], t = targets[0], fl = fieldsOf.get(t)!, c = String(a?.field ?? "").replace(/\.keyword$/, ""), w = filter(t);
        if (targets.length !== 1 || w === null || Object.keys(spec).length !== 1 || !/^(terms|avg|sum|min|max|value_count|cardinality|stats)$/.test(kind)) return busy();
        if (!fl[c]) { answers[nm] = kind === "terms" ? { doc_count_error_upper_bound: 0, sum_other_doc_count: 0, buckets: [] } : kind === "sum" || kind === "value_count" || kind === "cardinality" ? { value: 0 } : { value: null }; continue; }
        if (fl[c] === "text" && !String(a.field).endsWith(".keyword")) return fault(400, "illegal_argument_exception", `Text fields are not optimised for operations that require per-document field data like aggregations and sorting, so these operations are disabled by default. Please use a keyword field instead. Alternatively, set fielddata=true on [${c}] in order to load field data by uninverting the inverted index. Note that this can use significant memory.`);
        const one = async (e: string) => { const r = await q1(`select ${e} as v from ${t} where ${w}`); return r.rows ? Object.values(r.rows[0] ?? {})[0] : undefined; };
        if (kind === "terms") { const r = await q1(`select ${c} as k, count(*) as n from ${t} where ${w} group by ${c} order by n desc, k`); if (!r.rows) return busy(); const l = r.rows.slice(0, Math.max(1, Math.min(1_000, Number(a.size ?? 10)))); answers[nm] = { doc_count_error_upper_bound: 0, sum_other_doc_count: r.rows.slice(l.length).reduce((x, y) => x + Number(y.n), 0), buckets: l.map((x) => ({ key: x.k, doc_count: Number(x.n) })) }; continue; }
        const num = async (e: string) => { const v = await one(e); return v === undefined ? undefined : v === null ? null : fl[c] === "date" ? Date.parse(String(v)) : Number(v); };
        if (kind === "stats") { const [n, lo, hi, su] = await Promise.all([num(`count(${c})`), num(`min(${c})`), num(`max(${c})`), num(`sum(${c})`)]); if (n === undefined || su === undefined) return busy(); answers[nm] = { count: n, min: lo, max: hi, avg: n ? Number(su) / n : null, sum: su }; continue; }
        const v = kind === "value_count" || kind === "cardinality" ? Number(await one(kind === "cardinality" ? `count(distinct ${c})` : `count(${c})`)) : await num(`${kind}(${c})`);
        if (v === undefined || Number.isNaN(v)) return busy();
        answers[nm] = { value: v, ...(fl[c] === "date" && v ? { value_as_string: new Date(v).toISOString() } : {}) };
      }
      if (url.searchParams.has("scroll") || want > 1_000) return busy();
      const hits: unknown[] = [];
      let total = 0, skip = from;
      for (const t of targets) {
        const w = filter(t), o = order(url.searchParams.get("sort") ?? q.sort, fieldsOf.get(t)!);
        if (w === null) return busy();
        if (!o) return fault(400, "search_phase_execution_exception", "all shards failed", { phase: "query", grouped: true });
        const n = await count(t, w); total += n;
        if (hits.length < want && skip < n) {
          const r = await q1(`select * from ${t}${w === "1=1" && !o.sql ? "" : ` where ${w}${o.sql}`} limit ${Math.min(50, want - hits.length)} offset ${skip}`);
          for (const [k, row] of (r.rows ?? []).entries()) hits.push({ _index: t, _type: "_doc", _id: String(row.id ?? skip + k + 1), _score: o.sql ? null : 1.0, ...(q._source === false ? {} : { _source: Array.isArray(q._source) ? Object.fromEntries(Object.entries(row).filter(([c]) => (q._source as string[]).includes(c))) : row }), ...(o.sql ? { sort: o.keys.map((c) => (fieldsOf.get(t)![c] === "date" ? Date.parse(String(row[c])) : row[c])) } : {}) });
        }
        skip = Math.max(0, skip - n);
      }
      return out(200, { took: Math.max(1, Date.now() - t0), timed_out: false, _shards: shards, hits: { total: { value: Math.min(total, 10_000), relation: total > 10_000 ? "gte" : "eq" }, max_score: hits.length && !q.sort ? 1.0 : null, hits }, ...(aggs ? { aggregations: answers } : {}) });
    }
    if (index && head && (seg.length === 1 || ["_mapping", "_settings", "_alias", "_stats"].includes(seg[1]))) { if (req.method === "HEAD") return send(res, 200, "", ct, H); if (seg[1] !== "_stats") return out(200, Object.fromEntries(await Promise.all(targets.map(async (t) => [t, seg[1] === "_mapping" ? { mappings: await mappings(t) } : seg[1] === "_settings" ? { settings: settings(t) } : seg[1] === "_alias" ? { aliases: {} } : { aliases: {}, mappings: await mappings(t), settings: settings(t) }] as const)))); }
    if (/^_(stats|cluster|msearch|mget|sql|async_search|search|tasks|segments|recovery|field_caps|analyze|xpack|ingest|template|index_template|ilm|slm|ml|watcher|transform|eql|pit)$/.test(seg.find((x) => x.startsWith("_")) ?? "")) return busy();
    if (seg[0] && index && seg.length === 1) return out(405, { error: `Incorrect HTTP method for uri [${url.pathname}] and method [${req.method}], allowed: [GET, HEAD, PUT, DELETE]`, status: 405 });
    return out(400, { error: `no handler found for uri [${url.pathname}${url.search}] and method [${req.method}]` });
  });
}
const match = (p: string | undefined, all: string[]) => { if (!p || p === "_all") return all; const l = p.split(",").map((x) => new VisitorRe("^" + x.slice(0, 200).replace(/[.+^${}()|[\]\\?]/g, "\\$&").replace(/\*/g, ".*") + "$")); return all.filter((t) => l.some((r) => r.test(t))); };

// ---------------- S3 (MinIO) ----------------
const BUCKETS: Record<string, string> = { backups: "/srv/ftp/backups", "db-exports": "/var/backups/db", runbooks: "/opt/runbooks", "ledger-uploads": "/srv/ftp" };
export function s3Key(req: IncomingMessage, url: URL): string | null {
  const m = /Credential=([A-Za-z0-9]{3,128})\//.exec(String(req.headers.authorization ?? "")) ?? /^AWS ([A-Za-z0-9]{3,128}):/.exec(String(req.headers.authorization ?? ""));
  return m?.[1] ?? url.searchParams.get("X-Amz-Credential")?.split("/")[0] ?? null;
}
// Signature V4 over the request as sent: a client that knows the access key but not its secret is refused.
function s3Signed(req: IncomingMessage, url: URL, body: Buffer, secret: string): boolean {
  const m = /^AWS4-HMAC-SHA256\s+Credential=([^/]+)\/(\d{8})\/([^/]+)\/([^/]+)\/aws4_request,\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-f]{64})/.exec(String(req.headers.authorization ?? ""));
  if (!m) return true; // presigned or V2: not checked
  const mac = (k: Buffer | string, d: string) => createHmac("sha256", k).update(d).digest(), e = (x: string) => encodeURIComponent(x).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
  const names = m[5].split(";"), query = [...url.searchParams].map(([k, v]) => [e(k), e(v)]).sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : 1) : a[0] < b[0] ? -1 : 1)).map((x) => x.join("=")).join("&"), at = String(req.headers["x-amz-date"] ?? "");
  const canon = [req.method, (req.url ?? "/").split("?")[0], query, ...names.map((n) => `${n}:${String(req.headers[n] ?? "").trim().replace(/\s+/g, " ")}`), "", m[5], String(req.headers["x-amz-content-sha256"] ?? createHash("sha256").update(body).digest("hex"))].join("\n");
  const key = mac(mac(mac(mac("AWS4" + secret, m[2]), m[3]), m[4]), "aws4_request");
  return mac(key, `AWS4-HMAC-SHA256\n${at}\n${m[2]}/${m[3]}/${m[4]}/aws4_request\n${createHash("sha256").update(canon).digest("hex")}`).toString("hex") === m[6];
}
export function s3Decoy(ctx: DeepCtx, mode: Mode): HttpServer {
  const s3err = (res: ServerResponse, code: number, c: string, msg: string, resource: string) => send(res, code, `<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>${c}</Code><Message>${xmlEsc(msg)}</Message><Resource>${xmlEsc(resource)}</Resource><RequestId>${hex(8).toUpperCase()}</RequestId><HostId>${hex(32)}</HostId></Error>`, "application/xml", { server: "MinIO", "x-amz-request-id": hex(8).toUpperCase() });
  const puts = new BoundedMap<string, string>(5_000); // client and path -> ETag of an upload
  return app(ctx, "s3", async (req, res, { b, client, url, body }) => {
    const H = { server: "MinIO", "x-amz-request-id": hex(8).toUpperCase(), "x-content-type-options": "nosniff", vary: "Origin, Accept-Encoding" };
    const path = decodeURIComponent(url.pathname);
    if (path === "/minio/health/live" || path === "/minio/health/ready") return send(res, 200, "", "text/plain", H);
    const key = s3Key(req, url);
    if (!key) return s3err(res, 403, "AccessDenied", "Access Denied.", path);
    const honey = b.credential(key, "s3");
    b.emit({ event: "decoy_auth", user: key.slice(0, 24), method: "sigv4", planted: honey });
    if (!mode.engage || !(honey || key === "minioadmin")) return s3err(res, 403, "InvalidAccessKeyId", "The Access Key Id you provided does not exist in our records.", path);
    if (key === "minioadmin" && !s3Signed(req, url, body, "minioadmin")) return s3err(res, 403, "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided. Check your key and signing method.", path);
    b.used(`s3 ${req.method} ${path}`);
    const f = await facts(ctx), since = f.boot - 148 * 86_400_000, etagOf = (file: string, e: { size: number; mtime?: number }) => puts.get(`${client}|${file}`) ?? `${createHash("md5").update(`${file}|${e.size}|${e.mtime ?? 0}`).digest("hex")}-1`;
    if (path.startsWith("/minio/admin/")) {
      if (key !== "minioadmin") return s3err(res, 403, "AccessDenied", "Access Denied.", path);
      return json(res, 200, { mode: "online", deploymentID: createHash("sha256").update(ctx.node().id).digest("hex").slice(0, 36), buckets: { count: Object.keys(BUCKETS).length }, objects: { count: 41 }, usage: { size: 3_512_118_331 }, services: { kms: { status: "offline" } }, servers: [{ state: "online", endpoint: `${f.short}:9000`, version: "2024-08-17T01-24-54Z", uptime: Math.floor((Date.now() - f.boot) / 1_000) - 14, drives: [{ path: "/data", state: "ok", totalspace: 999_501_996_032, usedspace: 3_512_118_331 }] }] }, H);
    }
    const [bucket, ...rest] = path.split("/").filter(Boolean);
    const objectKey = rest.join("/");
    if (!bucket) {
      return send(res, 200, `<?xml version="1.0" encoding="UTF-8"?>\n<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4</ID><DisplayName>minio</DisplayName></Owner><Buckets>${Object.keys(BUCKETS).map((n, i) => `<Bucket><Name>${n}</Name><CreationDate>${new Date(since + i * 41_217 + (i > 2 ? 9 * 86_400_000 : 0)).toISOString()}</CreationDate></Bucket>`).join("")}</Buckets></ListAllMyBucketsResult>`, "application/xml", H);
    }
    const dir = BUCKETS[bucket];
    if (!dir) return s3err(res, 404, "NoSuchBucket", "The specified bucket does not exist", `/${bucket}`);
    if (req.method === "DELETE" || (req.method === "POST" && url.searchParams.has("delete"))) {
      b.emit({ event: "decoy_exploit", technique: "s3_delete", command: `${req.method} ${path}` });
      return s3err(res, 403, "AccessDenied", "Access Denied. Object Lock is enabled on this bucket (COMPLIANCE).", path);
    }
    if (!objectKey && req.method === "GET") {
      if (url.searchParams.has("location")) return send(res, 200, `<?xml version="1.0" encoding="UTF-8"?>\n<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`, "application/xml", H);
      const sub = ["versioning", "policy", "acl", "lifecycle", "tagging", "cors", "encryption", "object-lock", "notification", "replication", "uploads", "website", "logging", "policyStatus"].find((x) => url.searchParams.has(x));
      if (sub === "versioning") return send(res, 200, `<?xml version="1.0" encoding="UTF-8"?>\n<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`, "application/xml", H);
      if (sub === "object-lock") return send(res, 200, `<?xml version="1.0" encoding="UTF-8"?>\n<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>90</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, "application/xml", H);
      if (sub === "uploads") return send(res, 200, `<?xml version="1.0" encoding="UTF-8"?>\n<ListMultipartUploadsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Bucket>${bucket}</Bucket><MaxUploads>1000</MaxUploads><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>`, "application/xml", H);
      if (sub === "policy") return s3err(res, 404, "NoSuchBucketPolicy", "The bucket policy does not exist", `/${bucket}`);
      if (sub === "lifecycle") return s3err(res, 404, "NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist", `/${bucket}`);
      if (sub === "tagging") return s3err(res, 404, "NoSuchTagSet", "The TagSet does not exist", `/${bucket}`);
      if (sub) return s3err(res, 501, "NotImplemented", "A header you provided implies functionality that is not implemented", `/${bucket}`);
      const prefix = url.searchParams.get("prefix") ?? "", delim = url.searchParams.get("delimiter") ?? "", max = Math.min(1_000, Math.max(0, Number(url.searchParams.get("max-keys") ?? 1_000) || 0)), after = url.searchParams.get("start-after") ?? url.searchParams.get("marker") ?? (url.searchParams.has("continuation-token") ? Buffer.from(url.searchParams.get("continuation-token")!, "base64url").toString("utf8") : "");
      const objs: { key: string; size: number; mtime?: number }[] = [];
      const walk = async (p: string, rel: string, depth: number) => {
        const r = await ctx.call<{ entries?: FsEntry[] }>("fs.list", client, { path: p, user: "root" });
        for (const e of r?.entries ?? []) {
          if (e.type === "dir" && depth < 2) await walk(`${p}/${e.name}`, `${rel}${e.name}/`, depth + 1);
          else if (e.type === "file") objs.push({ key: rel + e.name, size: e.size, mtime: e.mtime });
        }
      };
      await walk(dir, "", 0);
      const found = objs.filter((o) => o.key.startsWith(prefix) && o.key > after).sort((x, y) => (x.key < y.key ? -1 : 1)), cut = (k: string) => { const i = delim ? k.indexOf(delim, prefix.length) : -1; return i < 0 ? null : k.slice(0, i + delim.length); };
      const folders = [...new Set(found.map((o) => cut(o.key)).filter((x) => x !== null))], plain = found.filter((o) => cut(o.key) === null), list = plain.slice(0, max), more = plain.length > list.length;
      const v2 = url.searchParams.get("list-type") === "2";
      const items = list.map((o) => `<Contents><Key>${xmlEsc(o.key)}</Key><LastModified>${new Date((o.mtime ?? mtimeFor(o.key)) * 1_000).toISOString()}</LastModified><ETag>&quot;${etagOf(`${dir}/${o.key}`, o)}&quot;</ETag><Size>${o.size}</Size><StorageClass>STANDARD</StorageClass></Contents>`).join("");
      return send(res, 200, `<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>${bucket}</Name><Prefix>${xmlEsc(prefix)}</Prefix>${v2 ? `<KeyCount>${list.length + folders.length}</KeyCount>` : "<Marker></Marker>"}<MaxKeys>${max}</MaxKeys>${delim ? `<Delimiter>${xmlEsc(delim)}</Delimiter>` : ""}<IsTruncated>${more}</IsTruncated>${more && v2 ? `<NextContinuationToken>${Buffer.from(list.at(-1)?.key ?? "").toString("base64url")}</NextContinuationToken>` : ""}${items}${folders.map((x) => `<CommonPrefixes><Prefix>${xmlEsc(x)}</Prefix></CommonPrefixes>`).join("")}</ListBucketResult>`, "application/xml", H);
    }
    if (req.method === "HEAD" && !objectKey) return send(res, 200, "", "application/xml", H);
    const file = `${dir}/${objectKey}`;
    if (req.method === "PUT") {
      if (url.searchParams.has("partNumber") || req.headers["x-amz-copy-source"]) return s3err(res, 503, "SlowDown", "Resource requested is unreadable, please reduce your request rate", path);
      const w = await ctx.call<{ ok: boolean }>("fs.write", client, { path: file, ...sendable(body), user: "root" });
      if (w?.ok === false) return s3err(res, 507, "XMinioStorageFull", "Storage backend has reached its minimum free drive threshold. Please delete a few objects to proceed.", path);
      puts.set(`${client}|${file}`, createHash("md5").update(body).digest("hex"));
      await handPayload(ctx.call, client, file, "s3", body);
      b.emit({ event: "decoy_exploit", technique: "s3_put_object", command: `PUT ${path}` });
      return send(res, 200, "", "text/plain", { ...H, etag: `"${createHash("md5").update(body).digest("hex")}"` });
    }
    if (req.method === "POST") return s3err(res, 503, "SlowDown", "Resource requested is unreadable, please reduce your request rate", path);
    const all = objectKey.endsWith("/") ? null : bodyOf(await ctx.call<FileBody>("fs.read", client, { path: file, user: "root" }));
    if (!all) return s3err(res, 404, "NoSuchKey", "The specified key does not exist.", path);
    const self = (await ctx.call<FsReply>("fs.list", client, { path: file, user: "root" }))?.self, rg = /^bytes=(\d*)-(\d*)$/.exec(String(req.headers.range ?? "")), lo = rg ? (rg[1] ? Number(rg[1]) : Math.max(0, all.length - Number(rg[2]))) : 0, hi = rg && rg[1] && rg[2] ? Math.min(all.length - 1, Number(rg[2])) : all.length - 1;
    if (rg && lo >= all.length) return s3err(res, 416, "InvalidRange", "The requested range is not satisfiable", path);
    const data = all.subarray(lo, hi + 1);
    const meta: Record<string, string> = { ...H, ...(rg ? { "content-range": `bytes ${lo}-${hi}/${all.length}` } : {}), etag: `"${etagOf(file, self ?? { size: all.length })}"`, "last-modified": new Date((self?.mtime ?? mtimeFor(file)) * 1_000).toUTCString(), "content-length": String(data.length), "accept-ranges": "bytes" };
    if (req.method === "HEAD") { res.writeHead(rg ? 206 : 200, { "content-type": "application/octet-stream", ...meta }); return void res.end(); }
    return send(res, rg ? 206 : 200, data, "application/octet-stream", meta);
  });
}

// ---------------- Docker Engine API ----------------
// argv as one shell line. The engine shows a mounted host directory below its mount point and follows a chroot into it.
const command = (argv: string[]) => (/^(?:\/bin\/)?(?:ba)?sh$/.test(argv[0] ?? "") && /^-\w*c$/.test(argv[1] ?? "") ? argv[2] ?? "" : argv.length === 1 ? argv[0] : argv.map((a) => (/^[\w@%+=:,./-]+$/.test(a) ? a : `'${a.replace(/'/g, "'\\''")}'`)).join(" "));
export function dockerDecoy(ctx: DeepCtx, mode: Mode): HttpServer {
  type Container = { id: string; name: string; image: string; cmd: string; created: number; state: string; logs: string; client: string; exit: number; ended?: number; tty?: boolean; started?: number; binds: string[]; privileged?: boolean; host_pid?: boolean };
  const containers = new BoundedMap<string, Container>(2_000);
  const execs = new BoundedMap<string, { cmd: string; exit: number; box: Container }>(5_000);
  const persona = (id: string, name: string, image: string, cmd: string, binds: string[] = []): Container => ({ binds, id: createHash("sha256").update(`${ctx.node().id}:${id}`).digest("hex"), name, image, cmd, created: 0, state: "running", logs: "", client: "", exit: 0 });
  const seeded = [persona("api", "ledger-api", "registry.int.lab/ledger-api:2.14.1", "node server.js", ["/opt:/opt:ro"]), persona("pg", "ledger-db", "postgres:16.4", "postgres"), persona("redis", "ledger-cache", "redis:7.2.5", "redis-server"), persona("bk", "backup-agent", "registry.int.lab/backup-agent:1.3.0", "/usr/local/bin/backup --s3 http://minio:9000", ["/srv:/srv:ro", "/var/backups:/var/backups:ro"])];
  // Nothing can be pulled (this host has no way out), so only these images start a container.
  const IMAGES = [...seeded.map((c) => c.image), "alpine:latest", "alpine:3.19", "busybox:latest", "ubuntu:22.04", "ubuntu:latest"], SIZES = [187_204_611, 431_883_904, 138_212_445, 96_110_324, 7_797_760, 7_377_498, 4_261_502, 77_863_424, 78_105_310];
  const ago = (s: number) => (s < 1 ? "Less than a second" : s < 60 ? `${s} second${s === 1 ? "" : "s"}` : s < 120 ? "About a minute" : s < 2_760 ? `${Math.floor(s / 60)} minutes` : s < 5_400 ? "About an hour" : s < 172_800 ? `${Math.round(s / 3_600)} hours` : s < 1_209_600 ? `${Math.floor(s / 86_400)} days` : s < 5_184_000 ? `${Math.floor(s / 604_800)} weeks` : `${Math.floor(s / 2_592_000)} months`);
  const boxed = (c: Container, boot: number) => ({ image: c.image, cmd: c.cmd, started: c.started ?? (c.client ? Date.now() - 400 : boot + 23_000), host_pid: c.host_pid === true, mounts: c.binds.map((x) => x.split(":")).filter((x) => x[0]?.startsWith("/") && x[1]?.startsWith("/")).map(([src, dst]) => ({ src, dst })) });
  const mountsOf = (c: Container) => [...c.binds.map((x) => x.split(":")).map((x) => ({ Type: "bind", Source: x[0], Destination: x[1] ?? "", Mode: x[2] ?? "", RW: x[2] !== "ro", Propagation: "rprivate" })), ...(c.name === "ledger-db" && !c.client ? [{ Type: "volume", Name: "ledger_pgdata", Source: "/var/lib/docker/volumes/ledger_pgdata/_data", Destination: "/var/lib/postgresql/data", Driver: "local", Mode: "z", RW: true, Propagation: "" }] : [])];
  const portsOf = (c: Container) => (c.client ? [] : [[/^postgres/, 5432], [/^redis/, 6379], [/ledger-api/, 3000]].filter(([re]) => (re as RegExp).test(c.image)).map(([, n]) => ({ PrivatePort: n as number, Type: "tcp" })));
  const H = { "api-version": "1.43", "docker-experimental": "false", ostype: "linux", server: "Docker/24.0.7 (linux)" };
  const mux = (s: string) => { const d = Buffer.from(s, "utf8"); const h = Buffer.alloc(8); h[0] = 1; h.writeUInt32BE(d.length, 4); return Buffer.concat([h, d]); };
  return app(ctx, "docker", async (req, res, { b, client, url, body }) => {
    if (!mode.engage) return send(res, 400, "Client sent an HTTP request to an HTTPS server.\n", "text/plain; charset=utf-8");
    const path = url.pathname.replace(/^\/v1\.\d+/, "");
    const out = (code: number, v: unknown) => json(res, code, v, H), f = await facts(ctx), up = Math.floor((Date.now() - f.boot) / 1_000) - 23, made = (c: { created: number; name: string }) => c.created || Math.floor(f.boot / 1_000) - 31 * 86_400 - c.name.length * 7_213;
    const all = (): Container[] => [...seeded, ...[...containers.values()].filter((c) => c.client === client)];
    const find = (ref: string) => all().find((c) => c.id.startsWith(ref) || c.name === ref);
    const ipOf = (c: Container) => `172.17.0.${2 + Math.max(0, all().indexOf(c))}`, netId = createHash("sha256").update(`${ctx.node().id}:bridge`).digest("hex"), since = new Date(f.boot + 21_000).toISOString();
    if (path === "/_ping") return send(res, 200, req.method === "HEAD" ? "" : "OK", "text/plain; charset=utf-8", H);
    if (path === "/version") return out(200, { Platform: { Name: "Docker Engine - Community" }, Version: "24.0.7", ApiVersion: "1.43", MinAPIVersion: "1.12", GitCommit: "311b9ff", GoVersion: "go1.20.10", Os: "linux", Arch: "amd64", KernelVersion: f.kernel, BuildTime: "2023-10-26T09:07:37.000000000+00:00" });
    if (path === "/info") return out(200, { ID: createHash("sha256").update(ctx.node().id).digest("hex").replace(/^(.{8})(.{4}).(.{3}).(.{3})(.{12}).*$/, "$1-$2-4$3-a$4-$5"), Containers: all().length, ContainersRunning: all().filter((c) => c.state === "running").length, Images: new Set(IMAGES).size, Driver: "overlay2", Name: f.hostname, OperatingSystem: f.os, OSType: "linux", Architecture: "x86_64", NCPU: f.cpus, MemTotal: f.mem_kb * 1_024, KernelVersion: f.kernel, ServerVersion: "24.0.7", DockerRootDir: "/var/lib/docker", SecurityOptions: ["name=apparmor", "name=seccomp,profile=builtin"], Swarm: { LocalNodeState: "inactive" } });
    if (path === "/containers/json") return out(200, all().filter((c) => /^(1|true)$/i.test(url.searchParams.get("all") ?? "") || c.state === "running").map((c) => ({ Id: c.id, Names: [`/${c.name}`], Image: c.image, Command: c.cmd, Created: made(c), State: c.state, Status: c.state === "running" ? `Up ${ago(c.started ? Math.floor((Date.now() - c.started) / 1_000) : up)}` : c.state === "created" ? "Created" : `Exited (${c.exit}) ${ago(Math.floor((Date.now() - (c.ended ?? Date.now())) / 1_000))} ago`, Ports: portsOf(c), Labels: {}, HostConfig: { NetworkMode: "default" }, NetworkSettings: { Networks: { bridge: { NetworkID: netId, Gateway: c.state === "running" ? "172.17.0.1" : "", IPAddress: c.state === "running" ? ipOf(c) : "", IPPrefixLen: c.state === "running" ? 16 : 0 } } }, Mounts: mountsOf(c) })));
    if (path === "/images/json") return out(200, [...new Set(IMAGES)].map((i, k) => ({ Id: `sha256:${createHash("sha256").update(i).digest("hex")}`, RepoTags: [i], Created: Math.floor(f.boot / 1_000) - 52 * 86_400 - k * 91_337, Size: SIZES[k % SIZES.length] })));
    if (path === "/images/create" && req.method === "POST") {
      const img = `${url.searchParams.get("fromImage") ?? "unknown"}:${url.searchParams.get("tag") ?? "latest"}`;
      b.used(`docker pull ${img}`);
      b.emit({ event: "decoy_exploit", technique: "docker_pull", command: img.slice(0, 200) });
      await new Promise<void>((r) => setTimeout(r, 1_500).unref());
      return out(500, { message: `Get "https://${/^[\w-]+\.[\w.-]+\//.test(img) ? img.split("/")[0] : "registry-1.docker.io"}/v2/": net/http: request canceled while waiting for connection (Client.Timeout exceeded while awaiting headers)` });
    }
    if (path === "/containers/create" && req.method === "POST") {
      let spec: { Image?: string; Cmd?: string[] | string; Entrypoint?: string[] | string; Tty?: boolean; HostConfig?: { Binds?: string[]; Mounts?: { Source?: string; Target?: string }[]; Privileged?: boolean; PidMode?: string } } = {};
      try { spec = JSON.parse(body.toString("utf8")); } catch { return out(400, { message: "invalid JSON" }); }
      const image = String(spec.Image ?? ""), known = IMAGES.find((i) => i === image || i === `${image}:latest` || createHash("sha256").update(i).digest("hex").startsWith(image.replace(/^sha256:/, "") || "-"));
      const cmd = command([spec.Entrypoint, spec.Cmd].flat().filter(Boolean) as string[]);
      const id = hex(32);
      const name = (url.searchParams.get("name") ?? `${["eager", "stoic", "brave", "quiet"][id.charCodeAt(0) % 4]}_${["turing", "hopper", "lovelace", "noether"][id.charCodeAt(1) % 4]}`).slice(0, 64);
      containers.set(id, { id, name, image, cmd, created: Math.floor(Date.now() / 1000), state: "created", logs: "", client, exit: 0, tty: spec.Tty === true, host_pid: spec.HostConfig?.PidMode === "host", binds: [...(spec.HostConfig?.Binds ?? []).map(String), ...(spec.HostConfig?.Mounts ?? []).filter((m) => m.Source && m.Target).map((m) => `${m.Source}:${m.Target}`)].slice(0, 20), privileged: spec.HostConfig?.Privileged === true });
      if (!known) containers.delete(id);
      b.used("docker container create");
      b.emit({ event: "decoy_exploit", technique: "docker_container_create", command: cmd.slice(0, 200), image: String(spec.Image ?? "").slice(0, 120), host_mount: (spec.HostConfig?.Binds ?? []).some((x) => /^\/(:|$)|^\/(etc|root|var|host)/.test(x)), privileged: spec.HostConfig?.Privileged === true || spec.HostConfig?.PidMode === "host" });
      return known ? out(201, { Id: id, Warnings: [] }) : out(404, { message: `No such image: ${image.includes(":") ? image : `${image}:latest`}` });
    }
    const cm = /^\/containers\/([\w.-]+)\/(start|wait|logs|exec|json|stop|kill|restart|pause|unpause|rename|update|top|stats|changes|archive|export|attach|resize)$/.exec(path) ?? /^\/containers\/([\w.-]+)$/.exec(path);
    if (cm) {
      const c = find(cm[1]);
      if (!c) return out(404, { message: `No such container: ${cm[1]}` });
      const op = cm[2];
      if (!op && req.method === "DELETE") {
        if (seeded.includes(c)) { b.emit({ event: "decoy_exploit", technique: "docker_remove_production", command: c.name }); if (/^(1|true)$/i.test(url.searchParams.get("force") ?? "")) return out(500, { message: `Could not kill running container ${c.id}, cannot remove - permission denied` }); return out(409, { message: `You cannot remove a running container ${c.id}. Stop the container before attempting removal or force remove` }); }
        containers.delete(c.id); res.writeHead(204, H); return void res.end();
      }
      if (op === "start") {
        if (c.client === client && c.state !== "running" && (/^(?:\S*\/)?(sleep\s+(infinity|\d{2,})|tail\s+-[fF]\s.*)$/.test(c.cmd) || (c.tty && (!c.cmd || /^(?:\S*\/)?(?:ba|a)?sh$/.test(c.cmd))))) { c.state = "running"; c.started = Date.now(); }
        else if (c.client === client && c.state !== "running") { c.state = "exited"; const r = c.cmd ? await shell(ctx, client, c.cmd, "root", c.id.slice(0, 12), boxed(c, f.boot)) : { stdout: "", stderr: "", exit_code: 0 }; c.logs = r.stdout + r.stderr; c.exit = r.exit_code; c.ended = Date.now(); }
        res.writeHead(204, H); return void res.end();
      }
      if (op === "wait") return out(200, { StatusCode: c.exit });
      if (op === "logs") { res.writeHead(200, { "content-type": "application/vnd.docker.multiplexed-stream", ...H }); return void res.end(c.logs ? mux(c.logs) : Buffer.alloc(0)); }
      if (op === "json" || (!op && req.method === "GET")) {
        const t0 = new Date(made(c) * 1_000 + 417).toISOString(), run = c.state === "running", h8 = createHash("sha256").update(c.id).digest("hex"), ip = `172.17.0.${2 + Math.max(0, all().indexOf(c))}`;
        return out(200, { Id: c.id, Created: t0, Path: c.cmd.split(" ")[0], Args: c.cmd.split(" ").slice(1), State: { Status: c.state, Running: run, Paused: false, Restarting: false, OOMKilled: false, Dead: false, Pid: run ? 2_300 + (parseInt(h8.slice(0, 4), 16) % 900) : 0, ExitCode: c.exit, Error: "", StartedAt: run ? new Date(c.started ?? f.boot + 23_000).toISOString() : c.ended ? new Date(c.ended - 340).toISOString() : "0001-01-01T00:00:00Z", FinishedAt: c.ended ? new Date(c.ended).toISOString() : "0001-01-01T00:00:00Z" }, Image: `sha256:${createHash("sha256").update(c.image).digest("hex")}`, Name: `/${c.name}`, RestartCount: 0, Driver: "overlay2", Platform: "linux", Mounts: mountsOf(c), HostConfig: { Binds: c.binds.length ? c.binds : null, PidMode: c.host_pid ? "host" : "", NetworkMode: "default", RestartPolicy: { Name: c.client ? "no" : "unless-stopped", MaximumRetryCount: 0 }, Privileged: c.privileged ?? false }, Config: { Hostname: c.id.slice(0, 12), User: "", Env: ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"], Cmd: c.cmd.split(" "), Image: c.image, WorkingDir: "", Labels: {} }, NetworkSettings: { IPAddress: run ? ip : "", Gateway: run ? "172.17.0.1" : "", MacAddress: run ? `02:42:ac:11:00:${(2 + Math.max(0, all().indexOf(c))).toString(16).padStart(2, "0")}` : "" } });
      }
      if (op === "exec") {
        let spec: { Cmd?: string[] | string } = {};
        try { spec = JSON.parse(body.toString("utf8")); } catch { /* empty */ }
        const id = hex(32);
        if (c.state !== "running") return out(409, { message: `Container ${c.id} is not running` });
        execs.set(id, { cmd: command([spec.Cmd].flat().filter(Boolean) as string[]), exit: 0, box: c });
        b.used(`docker exec in ${c.name}`);
        b.emit({ event: "decoy_exploit", technique: "docker_exec", command: execs.get(id)!.cmd.slice(0, 200), container: c.name });
        return out(201, { Id: id });
      }
      if (op === "top") { const t = new Date(c.started ?? f.boot + 23_000).toISOString().slice(11, 16); return c.state === "running" ? out(200, { Titles: ["UID", "PID", "PPID", "C", "STIME", "TTY", "TIME", "CMD"], Processes: [["root", String(2_300 + (parseInt(createHash("sha256").update(c.id).digest("hex").slice(0, 4), 16) % 900)), "2271", "0", t, "?", "00:00:00", c.cmd || "sh"]] }) : out(409, { message: `Container ${c.id} is not running` }); }
      if (/^(stop|kill|restart|pause|unpause|rename|update)$/.test(op ?? "")) {
        // The production containers keep running, and the daemon says so.
        if (seeded.includes(c)) { b.emit({ event: "decoy_exploit", technique: "docker_stop_production", command: `${op} ${c.name}` }); return out(500, { message: `${op === "restart" ? "Cannot restart container" : op === "kill" ? "Cannot kill container:" : op === "stop" ? "cannot stop container:" : `Cannot ${op} container`} ${c.name}: permission denied` }); }
        if (op === "stop" || op === "kill") { if (c.state !== "running") { if (op === "kill") return out(409, { message: `Cannot kill container: ${c.name}: Container ${c.id} is not running` }); res.writeHead(304, H); return void res.end(); } c.state = "exited"; c.exit = 137; c.ended = Date.now(); res.writeHead(204, H); return void res.end(); }
      }
      return out(500, { message: "Error response from daemon: context deadline exceeded" });
    }
    if (path === "/networks") return out(200, ["bridge", "host", "none"].map((n) => ({ Name: n, Id: n === "bridge" ? netId : createHash("sha256").update(`${ctx.node().id}:${n}`).digest("hex"), Created: since, Scope: "local", Driver: n === "none" ? "null" : n, EnableIPv6: false, IPAM: { Driver: "default", Options: null, Config: n === "bridge" ? [{ Subnet: "172.17.0.0/16", Gateway: "172.17.0.1" }] : null }, Internal: false, Attachable: false, Ingress: false, ConfigFrom: { Network: "" }, ConfigOnly: false, Containers: {}, Options: n === "bridge" ? { "com.docker.network.bridge.default_bridge": "true", "com.docker.network.bridge.name": "docker0" } : {}, Labels: {} })));
    if (path === "/volumes") return out(200, { Volumes: [{ CreatedAt: new Date((made(seeded[1]) - 2) * 1_000).toISOString().slice(0, 19) + "Z", Driver: "local", Labels: null, Mountpoint: "/var/lib/docker/volumes/ledger_pgdata/_data", Name: "ledger_pgdata", Options: null, Scope: "local" }], Warnings: null });
    if (path === "/swarm" || path === "/nodes" || path === "/services" || path === "/secrets" || path === "/configs" || path === "/tasks") return out(503, { message: "This node is not a swarm manager. Use \"docker swarm init\" or \"docker swarm join\" to connect this node to swarm and try again." });
    const im = /^\/images\/(.+)\/json$/.exec(path), ref = im && decodeURIComponent(im[1]), img = ref && IMAGES.find((i) => i === ref || i === `${ref}:latest` || createHash("sha256").update(i).digest("hex").startsWith(ref.replace(/^sha256:/, "")));
    if (im) return img ? out(200, { Id: `sha256:${createHash("sha256").update(img).digest("hex")}`, RepoTags: [img], RepoDigests: [], Architecture: "amd64", Os: "linux", Size: SIZES[IMAGES.indexOf(img)], Created: new Date(f.boot - (52 * 86_400 + IMAGES.indexOf(img) * 91_337) * 1_000).toISOString(), Config: { Env: ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"], Cmd: [all().find((c) => c.image === img)?.cmd ?? "/bin/sh"] }, GraphDriver: { Name: "overlay2" } }) : out(404, { message: `No such image: ${ref!.includes(":") ? ref : `${ref}:latest`}` });
    const em = /^\/exec\/(\w+)\/(start|json)$/.exec(path);
    if (em) {
      const e = execs.get(em[1]);
      if (!e) return out(404, { message: `No such exec instance: ${em[1]}` });
      if (em[2] === "json") return out(200, { ID: em[1], Running: false, ExitCode: e.exit });
      const r = await shell(ctx, client, e.cmd, "root", e.box.id.slice(0, 12), boxed(e.box, f.boot));
      e.exit = r.exit_code;
      res.writeHead(200, { "content-type": "application/vnd.docker.raw-stream", ...H });
      const err = Buffer.from(r.stderr, "utf8"), eh = Buffer.alloc(8); eh[0] = 2; eh.writeUInt32BE(err.length, 4);
      return void res.end(Buffer.concat([r.stdout ? mux(r.stdout) : Buffer.alloc(0), r.stderr ? Buffer.concat([eh, err]) : Buffer.alloc(0)]));
    }
    if (path === "/build" || path === "/images/load" || req.method !== "GET") { b.emit({ event: "decoy_exploit", technique: "docker_write", command: `${req.method} ${path}`.slice(0, 200) }); return out(500, { message: "write /var/lib/docker/tmp: no space left on device" }); }
    return out(404, { message: "page not found" });
  });
}

// ---------------- Jenkins ----------------
const JENKINS_JOBS = ["ledger-api-deploy", "nightly-db-backup", "rotate-backup-keys"];
export function jenkinsDecoy(ctx: DeepCtx, mode: Mode): HttpServer {
  const sessions = new BoundedMap<string, string>(5_000); // cookie -> user
  const secret = createHmac("sha256", ctx.secret).update(`jenkins:${ctx.node().id}`).digest("hex");
  const H = { "x-jenkins": "2.462.3", "x-hudson": "1.395", "x-jenkins-session": secret.slice(0, 8), server: "Jetty(10.0.20)", "x-content-type-options": "nosniff" };
  const page = (title: string, inner: string) => `<!DOCTYPE html><html><head><title>${esc(title)} [Jenkins]</title></head><body id="jenkins"><header class="page-header"><a href="/">Jenkins</a></header><div id="main-panel">${inner}</div><footer>Jenkins 2.462.3</footer></body></html>`;
  return app(ctx, "jenkins", async (req, res, { b, client, url, body }) => {
    const html = (code: number, s: string, extra: Record<string, string> = {}) => send(res, code, s, "text/html;charset=utf-8", { ...H, ...extra });
    const path = url.pathname;
    const cookie = /JSESSIONID\.[0-9a-f]+=([0-9a-f]+)/.exec(String(req.headers.cookie ?? ""))?.[1];
    let user = cookie ? sessions.get(cookie) : undefined;
    const basic = basicAuth(req);
    if (!user && basic) {
      b.emit({ event: "decoy_auth", user: basic.user, method: "basic", ...sealedSecret(ctx.secret, basic.pass) });
      if (mode.engage && b.login(basic.user, basic.pass, "jenkins")) user = basic.user;
      else if (!/^\/(login|j_spring_security_check|static)/.test(path)) return html(401, page("Unauthorized", "<h1>Invalid password/token for user: " + esc(basic.user) + "</h1>"), { "www-authenticate": 'Basic realm="Jenkins"' });
    }
    if (path === "/login" || path === "/loginError") return html(200, page("Sign in", `${path === "/loginError" ? '<div class="alert alert-danger">Invalid username or password</div>' : ""}<form method="post" name="login" action="j_spring_security_check"><input name="j_username" placeholder="Username" autocomplete="username"><input name="j_password" type="password" placeholder="Password"><input name="from" type="hidden" value="${esc(url.searchParams.get("from") ?? "/")}"><button type="submit">Sign in</button></form>`));
    if (path === "/j_spring_security_check" && req.method === "POST") {
      const f = new URLSearchParams(body.toString("utf8"));
      const u = (f.get("j_username") ?? "").slice(0, 64), p = f.get("j_password") ?? "";
      b.emit({ event: "decoy_auth", user: u, method: "form", ...sealedSecret(ctx.secret, p) });
      const ok = mode.engage && b.login(u, p, "jenkins");
      if (!ok) { res.writeHead(302, { ...H, location: "/loginError" }); return void res.end(); }
      const sid = hex(16);
      sessions.set(sid, u);
      b.used(`jenkins login as ${u}`);
      res.writeHead(302, { ...H, location: f.get("from") || "/", "set-cookie": `JSESSIONID.${secret.slice(0, 8)}=${sid}; Path=/; HttpOnly` });
      return void res.end();
    }
    if (path === "/crumbIssuer/api/json") return json(res, user ? 200 : 403, user ? { _class: "hudson.security.csrf.DefaultCrumbIssuer", crumb: hex(32), crumbRequestField: "Jenkins-Crumb" } : { message: "Forbidden" }, H);
    if (!user) {
      if (/\/api\/(json|xml)$/.test(path)) return html(403, page("Forbidden", "<h1>Authentication required</h1>"), { "x-you-are-authenticated-as": "anonymous", "x-required-permission": "hudson.model.Hudson.Read" });
      return html(403, `<html><head><meta http-equiv='refresh' content='1;url=/login?from=${encodeURIComponent(path)}'/><script>window.location.replace('/login?from=${encodeURIComponent(path)}');</script></head><body style='background-color:white; color:white;'>\nAuthentication required\n</body></html>`, { "x-you-are-authenticated-as": "anonymous" });
    }
    // The jobs run at night (02:00 plus Jenkins' spread); the deploy job ran on the last working day. Numbers grow with the days.
    const DAY = 86_400_000, builds = (j: string) => { const k = JENKINS_JOBS.indexOf(j), today = Math.floor(Date.now() / DAY), at = (d: number) => d * DAY + (k === 0 ? 14 * 3_600_000 + 1_380_000 : 7_200_000 + k * 1_140_000) + 417; let d = today; while (at(d) > Date.now() - 300_000 || (k === 0 && [0, 6].includes(new Date(d * DAY).getUTCDay()))) d--; return { number: d - 20_061 - k * 37, at: at(d), took: [48_211, 731_904, 2_118][k] }; };
    const since = (t: number) => { const m = Math.floor((Date.now() - t) / 60_000), h = Math.floor(m / 60); return h < 1 ? `${m} min` : h < 24 ? `${h} hr ${m % 60} min` : `${Math.floor(h / 24)} day${h >= 48 ? "s" : ""} ${h % 24} hr`; };
    const jobUrl = (j: string) => `http://${req.headers.host ?? "jenkins"}/job/${j}/`, run = (j: string, n: number) => ({ _class: "hudson.model.FreeStyleBuild", number: n, url: `${jobUrl(j)}${n}/` });
    if (path === "/whoAmI/api/json") return json(res, 200, { _class: "hudson.security.WhoAmI", anonymous: false, authenticated: true, authorities: ["authenticated"], details: null, name: user, toString: "" }, H);
    const jb = /^\/job\/([\w-]+)(?:\/(lastBuild|lastSuccessfulBuild|\d+))?\/(api\/json|consoleText|console)$/.exec(path);
    if (jb && JENKINS_JOBS.includes(jb[1])) {
      const l = builds(jb[1]), n = !jb[2] || /^last/.test(jb[2]) ? l.number : Number(jb[2]), t = l.at - (l.number - n) * DAY;
      b.used(`jenkins read job ${jb[1]}`);
      if (n > l.number || n < l.number - 29) return html(404, page("Not Found", "<h2>HTTP ERROR 404 Not Found</h2>"));
      if (!jb[2] && jb[3] === "api/json") return json(res, 200, { _class: "hudson.model.FreeStyleProject", description: jb[1], displayName: jb[1], fullName: jb[1], name: jb[1], url: jobUrl(jb[1]), buildable: true, builds: Array.from({ length: 30 }, (_x, i) => run(jb[1], l.number - i)), color: "blue", healthReport: [{ description: "Build stability: No recent builds failed.", iconClassName: "icon-health-80plus", score: 100 }], inQueue: false, keepDependencies: false, lastBuild: run(jb[1], l.number), lastCompletedBuild: run(jb[1], l.number), lastFailedBuild: null, lastSuccessfulBuild: run(jb[1], l.number), nextBuildNumber: l.number + 1, property: [], queueItem: null, concurrentBuild: false, disabled: false }, H);
      if (jb[3] === "api/json") return json(res, 200, { _class: "hudson.model.FreeStyleBuild", actions: [{ _class: "hudson.model.CauseAction", causes: [{ _class: "hudson.triggers.TimerTrigger$TimerTriggerCause", shortDescription: "Started by timer" }] }], artifacts: [], building: false, displayName: `#${n}`, duration: l.took + ((n * 7_919) % 900), estimatedDuration: l.took, fullDisplayName: `${jb[1]} #${n}`, id: String(n), keepLog: false, number: n, queueId: n * 3 + 11, result: "SUCCESS", timestamp: t, url: `${jobUrl(jb[1])}${n}/`, builtOn: "" }, H);
      const log = `Started by timer\nRunning as SYSTEM\nBuilding on the built-in node in workspace /var/lib/jenkins/workspace/${jb[1]}\n[${jb[1]}] $ /bin/sh -xe /tmp/jenkins${parseInt(createHash("sha256").update(`${jb[1]}${n}`).digest("hex").slice(0, 12), 16)}.sh\n${jb[1] === "nightly-db-backup" ? "+ date +%F\n+ gzip\n+ pg_dump ****\n+ aws --endpoint-url http://minio:9000 s3 cp /var/backups/db s3://db-exports --recursive\n" : jb[1] === "rotate-backup-keys" ? "+ /opt/scripts/rotate.sh --dry-run\ndry run: 1 key due, nothing changed\n" : "+ kubectl --context prod rollout restart deploy/ledger-api\ndeployment.apps/ledger-api restarted\n"}Finished: SUCCESS\n`;
      return jb[3] === "consoleText" ? send(res, 200, log, "text/plain;charset=utf-8", H) : html(200, page(`${jb[1]} #${n} Console`, `<h1>Console Output</h1><pre class="console-output">${esc(log)}</pre>`));
    }
    if (/^\/job\/[\w-]+\/build(WithParameters)?$/.test(path) || (req.method === "POST" && /^\/(createItem|job\/[\w-]+\/(config\.xml|doDelete|disable))$/.test(path))) { b.emit({ event: "decoy_exploit", technique: "jenkins_write", command: `${req.method} ${path}`.slice(0, 200) }); return html(503, page("Error", "<h1>Jenkins is going to shut down</h1><p>No further builds will be performed.</p>")); }
    if (path === "/" || path === "/api/json") {
      const jobs = JENKINS_JOBS.map((j) => ({ _class: "hudson.model.FreeStyleProject", name: j, url: `http://${req.headers.host ?? "jenkins"}/job/${j}/`, color: "blue" }));
      return path === "/api/json" ? json(res, 200, { _class: "hudson.model.Hudson", mode: "NORMAL", nodeName: "", nodeDescription: "the Jenkins controller's built-in node", numExecutors: 2, description: null, jobs, primaryView: { _class: "hudson.model.AllView", name: "all", url: `http://${req.headers.host ?? "jenkins"}/` }, quietingDown: true, slaveAgentPort: 50000, useCrumbs: true, useSecurity: true, views: [{ _class: "hudson.model.AllView", name: "all", url: `http://${req.headers.host ?? "jenkins"}/` }] }, H) : html(200, page("Dashboard", `<h1>Welcome ${esc(user)}</h1><table id="projectstatus">${JENKINS_JOBS.map((j) => `<tr><td><a href="/job/${j}/">${j}</a></td></tr>`).join("")}</table><a href="/manage">Manage Jenkins</a> <a href="/script">Script Console</a>`));
    }
    const job = /^\/job\/([\w-]+)\/(config\.xml)?$/.exec(path);
    if (job && JENKINS_JOBS.includes(job[1])) {
      b.used(`jenkins read job ${job[1]}`);
      const db = (await ctx.call<{ value?: string }>("kv", client, { args: ["GET", "config:database_url"] }))?.value ?? "";
      const s3 = (await ctx.call<{ value?: string }>("kv", client, { args: ["GET", "backup:s3:access_key"] }))?.value ?? "";
      const sh = job[1] === "nightly-db-backup" ? `pg_dump "${db}" | gzip > /var/backups/db/$(date +%F)/db.sql.gz\naws --endpoint-url http://minio:9000 s3 cp /var/backups/db s3://db-exports --recursive # key ${s3}` : job[1] === "rotate-backup-keys" ? "/opt/scripts/rotate.sh --dry-run" : "kubectl --context prod rollout restart deploy/ledger-api";
      if (job[2]) return send(res, 200, `<?xml version='1.1' encoding='UTF-8'?>\n<project>\n  <description>${esc(job[1])}</description>\n  <keepDependencies>false</keepDependencies>\n  <triggers><hudson.triggers.TimerTrigger><spec>H 2 * * *</spec></hudson.triggers.TimerTrigger></triggers>\n  <builders>\n    <hudson.tasks.Shell>\n      <command>${esc(sh)}</command>\n    </hudson.tasks.Shell>\n  </builders>\n</project>\n`, "application/xml", H);
      return html(200, page(job[1], `<h1>Project ${esc(job[1])}</h1><p>Last successful build: #${builds(job[1]).number}, ${since(builds(job[1]).at)} ago</p><a href="/job/${job[1]}/config.xml">config.xml</a>`));
    }
    if (path === "/script" || path === "/scriptText" || path === "/manage/script") {
      if (req.method !== "POST") return html(200, page("Script Console", `<h1>Script Console</h1><form method="post" action="/script"><textarea name="script"></textarea><button>Run</button></form>`));
      const script = new URLSearchParams(body.toString("utf8")).get("script") ?? body.toString("utf8");
      const cmd = extractCommand(script);
      b.used("jenkins script console");
      b.emit({ event: "decoy_exploit", technique: "jenkins_script_console", command: (cmd ?? script).slice(0, 200) });
      const f = await facts(ctx), one = script.slice(0, 1_000), sum = /^\s*(?:println\s*\(?)?\s*(\d{1,9})\s*([-+*])\s*(\d{1,6})\s*\)?\s*;?\s*$/.exec(one), known = /^\s*(?:println\s*\(?)?\s*(?:(Jenkins\.(?:instance|get\(\))\.version|Jenkins\.VERSION)|(InetAddress\.(?:localHost|getLocalHost\(\))\.(?:hostName|getHostName\(\)))|(System\.getProperty\(["']user\.name["']\)))\s*\)?\s*;?\s*$/.exec(one);
      const value = sum ? String(sum[2] === "+" ? Number(sum[1]) + Number(sum[3]) : sum[2] === "-" ? Number(sum[1]) - Number(sum[3]) : Number(sum[1]) * Number(sum[3])) : known ? (known[1] ? "2.462.3" : known[2] ? f.short : "jenkins") : null;
      const printed = value !== null ? (/println/.test(script) ? value : `Result: ${value}`) : [...script.matchAll(/println\s*\(?\s*["']([^"']*)["']/g)].map((m) => m[1]).join("\n");
      const r = cmd ? await shell(ctx, client, cmd, "jenkins") : { stdout: printed ? printed + "\n" : "", stderr: "", exit_code: 0 };
      const text = r.stdout + r.stderr;
      return path === "/scriptText" ? send(res, 200, text, "text/plain;charset=utf-8", H) : html(200, page("Script Console", `<h2>Result</h2><pre>${esc(text)}</pre>`));
    }
    if (path === "/manage" || path === "/credentials/") return html(200, page("Manage Jenkins", `<h1>Manage Jenkins</h1><ul><li><a href="/script">Script Console</a></li><li><a href="/credentials/">Credentials</a>: prod-db (Username with password), minio-backup (AWS Credentials), github-deploy-key (SSH key)</li></ul>`));
    return html(404, page("Not Found", "<h2>HTTP ERROR 404 Not Found</h2>"));
  });
}

// ---------------- Tomcat Manager ----------------
export function tomcatDecoy(ctx: DeepCtx, mode: Mode): HttpServer {
  const deployed = new BoundedMap<string, Set<string>>(5_000); // client -> context paths
  const unauthorized = `<!doctype html><html lang="en"><head><title>401 Unauthorized</title></head><body><h1>401 Unauthorized</h1><p>You are not authorized to view this page. If you have not changed any configuration files, please examine the file <tt>conf/tomcat-users.xml</tt> in your installation.</p></body></html>`;
  const notFound = (p: string) => `<!doctype html><html lang="en"><head><title>HTTP Status 404 \u2013 Not Found</title></head><body><h1>HTTP Status 404 \u2013 Not Found</h1><hr class="line" /><p><b>Type</b> Status Report</p><p><b>Message</b> The requested resource [${esc(p)}] is not available</p><hr class="line" /><h3>Apache Tomcat/9.0.93</h3></body></html>`;
  return app(ctx, "tomcat", async (req, res, { b, client, url, body }) => {
    const path = url.pathname;
    const mine = deployed.get(client) ?? new Set<string>();
    const ctxPath = [...mine].find((c) => path === c || path.startsWith(c + "/"));
    if (ctxPath) {
      // A WAR the attacker deployed: the usual JSP webshell parameters run through the shell emulator.
      const f = new URLSearchParams(req.method === "POST" ? body.toString("utf8") : "");
      const cmd = url.searchParams.get("cmd") ?? url.searchParams.get("c") ?? url.searchParams.get("exec") ?? f.get("cmd") ?? f.get("c");
      if (!cmd) return send(res, 200, "<html><body></body></html>", "text/html;charset=ISO-8859-1");
      b.used("tomcat webshell");
      b.emit({ event: "decoy_exploit", technique: "webshell_command", command: cmd.slice(0, 200), context: ctxPath });
      const r = await shell(ctx, client, cmd, "tomcat");
      return send(res, 200, `<pre>${esc(r.stdout + r.stderr)}</pre>`, "text/html;charset=ISO-8859-1");
    }
    if (!/^\/(manager|host-manager)(\/|$)/.test(path)) {
      if (path === "/") return send(res, 200, `<!DOCTYPE html><html lang="en"><head><title>Apache Tomcat/9.0.93</title></head><body><h1>Apache Tomcat/9.0.93</h1><p>If you're seeing this, you've successfully installed Tomcat. Congratulations!</p><p><a href="/manager/html">Manager App</a> <a href="/host-manager/html">Host Manager</a></p></body></html>`, "text/html;charset=UTF-8");
      if (/^\/ledger-api(\/|$)/.test(path)) return path === "/ledger-api" ? (res.writeHead(302, { location: "/ledger-api/" }), void res.end()) : send(res, 401, '{"error":"unauthorized","message":"Bearer token required"}', "application/json;charset=UTF-8", { "www-authenticate": "Bearer" });
      return send(res, 404, notFound(path), "text/html;charset=utf-8");
    }
    const cred = basicAuth(req);
    if (cred) b.emit({ event: "decoy_auth", user: cred.user, method: "basic", ...sealedSecret(ctx.secret, cred.pass) });
    if (!cred || !mode.engage || !b.login(cred.user, cred.pass, "tomcat")) return send(res, 401, unauthorized, "text/html;charset=ISO-8859-1", { "www-authenticate": `Basic realm="${path.startsWith("/host-manager") ? "Tomcat Host Manager Application" : "Tomcat Manager Application"}"` });
    b.used(`tomcat manager as ${cred.user}`);
    const apps = ["/", "/manager", "/host-manager", "/ledger-api", ...mine];
    const deploy = (p: string) => {
      const c = ("/" + p.replace(/^\/+/, "").replace(/\.war$/i, "")).slice(0, 64);
      if (!/^\/[\w.-]+$/.test(c)) return null;
      if (["/manager", "/host-manager", "/ledger-api"].includes(c)) return null;
      if (mine.size < 64) mine.add(c);
      deployed.set(client, mine);
      void handPayload(ctx.call, client, `${c.slice(1)}.war`, "tomcat", body);
      b.emit({ event: "decoy_exploit", technique: "tomcat_war_deploy", command: `deploy ${c} (${body.length} bytes)` });
      return c;
    };
    if (path === "/manager/text/list") return send(res, 200, `OK - Listed applications for virtual host [localhost]\n${apps.map((a) => `${a}:running:${a === "/ledger-api" ? 3 : 0}:${a === "/" ? "ROOT" : a.slice(1)}`).join("\n")}\n`, "text/plain;charset=utf-8");
    if (path === "/manager/text/serverinfo") return send(res, 200, `OK - Server info\nTomcat Version: [Apache Tomcat/9.0.93]\nOS Name: [Linux]\nOS Version: [${(await facts(ctx)).kernel}]\nOS Architecture: [amd64]\nJVM Version: [${(({ "20.04": "17.0.12+7-Ubuntu-1ubuntu220.04", "24.04": "17.0.12+7-Ubuntu-1ubuntu224.04", "12": "17.0.12+7-Debian-2deb12u1", "7": "17.0.12+7-LTS" } as Record<string, string>)[(await facts(ctx)).os_version] ?? "17.0.12+7-Ubuntu-1ubuntu222.04")}]\nJVM Vendor: [${(({ debian: "Debian", centos: "Red Hat, Inc." } as Record<string, string>)[(await facts(ctx)).os_id] ?? "Ubuntu")}]\n`, "text/plain;charset=utf-8");
    if (path === "/manager/text/deploy" && req.method === "PUT") {
      const c = deploy(url.searchParams.get("path") ?? "/shell");
      return send(res, 200, c ? `OK - Deployed application at context path [${c}]\n` : "FAIL - Invalid context path [] was specified\n", "text/plain;charset=utf-8");
    }
    if (path === "/manager/text/undeploy") { const c = url.searchParams.get("path") ?? ""; if (!mine.delete(c)) return send(res, 200, `FAIL - No context exists named [${c}]\n`, "text/plain;charset=utf-8"); return send(res, 200, `OK - Undeployed application at context path [${c}]\n`, "text/plain;charset=utf-8"); }
    if (path === "/manager/html/upload" && req.method === "POST") {
      const name = /filename="([^"]+\.war)"/i.exec(body.subarray(0, 4096).toString("latin1"))?.[1] ?? "upload.war";
      const c = deploy(name);
      return send(res, 200, `<html><head><title>/manager</title></head><body><table><tr><td class="row-left">Message:</td><td><pre>${c ? `OK - Deployed application at context path [${esc(c)}]` : "FAIL - Invalid application"}</pre></td></tr></table></body></html>`, "text/html;charset=utf-8");
    }
    if (path.startsWith("/manager/html") || path.startsWith("/host-manager/html")) return send(res, 200, `<html><head><title>/manager</title></head><body><h1>Tomcat Web Application Manager</h1><table>${apps.map((a) => `<tr><td><a href="${a}">${a}</a></td><td>running</td></tr>`).join("")}</table><form method="post" action="/manager/html/upload" enctype="multipart/form-data"><input type="file" name="deployWar"><input type="submit" value="Deploy"></form><p>Apache Tomcat/9.0.93</p></body></html>`, "text/html;charset=utf-8");
    return send(res, 404, notFound(path), "text/html;charset=utf-8");
  });
}

// ---------------- Langflow ----------------
export function langflowDecoy(ctx: DeepCtx, mode: Mode): HttpServer {
  const tokens = new Set<string>(), uid = (x: string) => createHash("md5").update(ctx.node().id + x).digest("hex").replace(/(.{8})(.{4}).(.{3}).(.{3})(.{12})/, "$1-$2-4$3-a$4-$5");
  return app(ctx, "langflow", async (req, res, { b, client, url, body }) => {
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const out = (code: number, v: unknown) => json(res, code, v, { server: "uvicorn" });
    if (path === "/health" || path === "/health_check") return out(200, { status: "ok", chat: "ok", db: "ok" });
    if (path === "/api/v1/version") return out(200, { version: mode.engage ? "1.2.0" : "1.6.4", main_version: mode.engage ? "1.2.0" : "1.6.4", package: "Langflow" });
    if (path === "/") return send(res, 200, `<!doctype html><html lang="en"><head><meta charset="UTF-8"/><title>Langflow</title></head><body><div id="root"></div><script type="module" src="/assets/index-Bq3x1v0P.js"></script></body></html>`, "text/html; charset=utf-8", { server: "uvicorn" });
    if (path === "/api/v1/auto_login") {
      if (!mode.engage) return out(400, { detail: { message: "Auto login is disabled. Please enable it in the settings", auto_login: false } });
      const t = hex(24); tokens.add(t);
      b.used("langflow auto_login");
      return out(200, { access_token: t, refresh_token: null, token_type: "bearer" });
    }
    const bearer = /^Bearer\s+(\w+)$/i.exec(String(req.headers.authorization ?? ""))?.[1] ?? String(req.headers["x-api-key"] ?? "");
    const authed = mode.engage && (tokens.has(bearer) || !!(bearer && b.credential(bearer, "langflow")));
    if (path === "/api/v1/validate/code" && req.method === "POST") {
      if (!mode.engage) return out(403, { detail: "Not authenticated" });
      // CVE-2025-3248: unauthenticated exec of decorators and default arguments in submitted code.
      let code = "";
      try { code = String((JSON.parse(body.toString("utf8")) as { code?: unknown }).code ?? ""); } catch { return out(422, { detail: [{ type: "json_invalid", loc: ["body", 0], msg: "JSON decode error" }] }); }
      const cmd = extractCommand(code);
      b.used("langflow validate/code");
      b.emit({ event: "decoy_exploit", technique: "langflow_validate_code_rce", command: (cmd ?? code).slice(0, 200) });
      if (!cmd) return out(200, { imports: { errors: [] }, function: { errors: [] } });
      const r = await shell(ctx, client, cmd, "langflow");
      const raised = /raise\s+Exception/.test(code);
      const val = (r.stdout + r.stderr).replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/'/g, "\\'");
      return out(200, { imports: { errors: [] }, function: { errors: raised ? [`b'${val}'`] : [] } });
    }
    if (!path.startsWith("/api/")) return out(404, { detail: "Not Found" });
    if (!authed) return out(403, { detail: "Not authenticated" });
    b.used(`langflow ${path}`);
    if (path === "/api/v1/flows" || path === "/api/v1/flows/") {
      const api = (await ctx.call<{ value?: string }>("kv", client, { args: ["GET", "integrations:api_key"] }))?.value ?? "";
      return out(200, [
        { id: createHash("md5").update("support").digest("hex").replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, "$1-$2-$3-$4-$5"), name: "Ledger support agent", description: "Answers merchant tickets from the ledger replica", updated_at: new Date(Math.floor(Date.now() / 604_800_000) * 604_800_000 - 181_069_000).toISOString().slice(0, 19), data: { nodes: [{ id: "PaymentsAPI-1", data: { type: "APIRequest", node: { template: { url: { value: "https://payments.int/v2/refunds" }, headers: { value: [{ key: "Authorization", value: `Bearer ${api}` }] } } } } }] } },
      ]);
    }
    if (path === "/api/v1/variables" || path === "/api/v1/variables/") {
      const db = (await ctx.call<{ value?: string }>("kv", client, { args: ["GET", "config:database_url"] }))?.value ?? "";
      return out(200, [{ id: uid("DATABASE_URL"), name: "DATABASE_URL", type: "Generic", value: db, default_fields: [] }, { id: uid("OPENAI_API_KEY"), name: "OPENAI_API_KEY", type: "Credential", value: null, default_fields: [] }]);
    }
    return out(404, { detail: "Not Found" });
  });
}

