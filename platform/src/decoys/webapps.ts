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
import { createServer as createHttp, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { normaliseIp } from "../edge/classifier.ts";
import { BoundedMap } from "../../../engine/src/bounded.ts";
import { base, sealedSecret, type DeepCtx, type Mode } from "./deep.ts";
import { handPayload } from "./engineClient.ts";

type B = ReturnType<typeof base>;
type Shell = { stdout: string; stderr: string; exit_code: number; hostname?: string };
type FsEntry = { name: string; type: "file" | "dir"; size: number };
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
async function shell(ctx: DeepCtx, client: string, cmd: string, user: string): Promise<Shell> {
  return (await ctx.call<Shell>("shell", client, { cmd, user })) ?? { stdout: "", stderr: `sh: 1: ${cmd.split(/\s+/)[0]}: not found\n`, exit_code: 127 };
}
const host = (ctx: DeepCtx) => (ctx.node().hostname ?? `${ctx.node().id}.int`).split(".")[0];

// ---------------- Elasticsearch ----------------
export function elasticDecoy(ctx: DeepCtx, mode: Mode): HttpServer {
  const H = { "x-elastic-product": "Elasticsearch" };
  const uuid = createHash("sha256").update(`es:${ctx.node().id}`).digest("base64url").slice(0, 22);
  return app(ctx, "elasticsearch", async (req, res, { b, client, url, body }) => {
    const ct = "application/json; charset=UTF-8";
    const out = (code: number, v: unknown) => send(res, code, JSON.stringify(v), ct, H);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    if (!mode.engage) {
      const cred = basicAuth(req);
      if (cred) { b.credential(cred.pass, "elasticsearch"); b.emit({ event: "decoy_auth", user: cred.user, method: "basic", ...sealedSecret(ctx.secret, cred.pass) }); }
      const reason = cred ? `unable to authenticate user [${cred.user}] for REST request [${path}]` : `missing authentication credentials for REST request [${path}]`;
      return send(res, 401, JSON.stringify({ error: { root_cause: [{ type: "security_exception", reason, header: { "WWW-Authenticate": ['Basic realm="security" charset="UTF-8"', "Bearer realm=\"security\"", "ApiKey"] } }], type: "security_exception", reason, header: { "WWW-Authenticate": ['Basic realm="security" charset="UTF-8"', "Bearer realm=\"security\"", "ApiKey"] } }, status: 401 }), ct, { ...H, "www-authenticate": 'Basic realm="security" charset="UTF-8"' });
    }
    const tables = ((await ctx.call<Sql>("sql", client, { query: "select table_name from information_schema.tables", dialect: "postgres" }))?.rows ?? []).map((r) => String(Object.values(r)[0]));
    const count = async (t: string) => Number(Object.values((await ctx.call<Sql>("sql", client, { query: `select count(*) from ${t}`, dialect: "postgres" }))?.rows?.[0] ?? { c: 0 })[0]);
    if (path === "/") return out(200, { name: host(ctx), cluster_name: "ledger-prod", cluster_uuid: uuid, version: { number: "7.17.24", build_flavor: "default", build_type: "deb", build_hash: "fcf25fff740db6ab3ed5d145c58d70e4c3528ea7", build_date: "2024-09-05T13:51:13.218338526Z", build_snapshot: false, lucene_version: "8.11.3", minimum_wire_compatibility_version: "6.8.0", minimum_index_compatibility_version: "6.0.0-beta1" }, tagline: "You Know, for Search" });
    if (path === "/_cluster/health") return out(200, { cluster_name: "ledger-prod", status: "yellow", timed_out: false, number_of_nodes: 1, number_of_data_nodes: 1, active_primary_shards: tables.length + 2, active_shards: tables.length + 2, relocating_shards: 0, initializing_shards: 0, unassigned_shards: tables.length, delayed_unassigned_shards: 0, number_of_pending_tasks: 0, number_of_in_flight_fetch: 0, task_max_waiting_in_queue_millis: 0, active_shards_percent_as_number: 58.3 });
    if (path === "/_cat/indices" || path === "/_cat/indices/*") {
      const rows = await Promise.all(tables.map(async (t) => ({ health: "yellow", status: "open", index: t, uuid: createHash("md5").update(t).digest("base64url").slice(0, 22), pri: "1", rep: "1", "docs.count": String(await count(t)), "store.size": `${Math.round((await count(t)) * 0.61)}kb` })));
      if (url.searchParams.get("format") === "json") return out(200, rows);
      const cols = ["health", "status", "index", "uuid", "pri", "rep", "docs.count", "store.size"] as const;
      const lines = rows.map((r) => cols.map((c) => r[c]).join(" "));
      return send(res, 200, (url.searchParams.has("v") ? cols.join(" ") + "\n" : "") + lines.join("\n") + "\n", "text/plain; charset=UTF-8", H);
    }
    if (path === "/_cat/nodes") return send(res, 200, `127.0.0.1 41 93 4 0.31 0.27 0.22 cdfhilmrstw * ${host(ctx)}\n`, "text/plain; charset=UTF-8", H);
    if (path === "/_nodes" || path === "/_nodes/_local") return out(200, { _nodes: { total: 1, successful: 1, failed: 0 }, cluster_name: "ledger-prod", nodes: { [uuid]: { name: host(ctx), version: "7.17.24", roles: ["data", "ingest", "master"], os: { name: "Linux", arch: "amd64", version: "5.15.0-122-generic" }, settings: { path: { data: "/var/lib/elasticsearch", logs: "/var/log/elasticsearch", repo: ["/srv/es-snapshots"] } } } } });
    if (path === "/_mapping" || path === "/_aliases") return out(200, Object.fromEntries(tables.map((t) => [t, path === "/_aliases" ? { aliases: {} } : { mappings: { properties: {} } }])));
    const seg = path.split("/").filter(Boolean);
    const index = seg[0] && !seg[0].startsWith("_") ? seg[0] : null;
    const isSearch = seg.includes("_search"), isCount = seg[seg.length - 1] === "_count";
    if (req.method === "DELETE" || (index && /^(_delete_by_query|_close|_settings)$/.test(seg[1] ?? "") && req.method !== "GET")) {
      b.used(`elasticsearch ${req.method} ${path}`);
      b.emit({ event: "decoy_exploit", technique: "es_destructive", command: `${req.method} ${path}` });
      return out(403, { error: { root_cause: [{ type: "cluster_block_exception", reason: `index [${index ?? "_all"}] blocked by: [FORBIDDEN/8/index write (api)];` }], type: "cluster_block_exception", reason: `index [${index ?? "_all"}] blocked by: [FORBIDDEN/8/index write (api)];` }, status: 403 });
    }
    if ((req.method === "PUT" || req.method === "POST") && index && !tables.includes(index) && !isSearch && !isCount) {
      b.used(`elasticsearch write ${path}`);
      b.emit({ event: "decoy_exploit", technique: "es_write", command: `${req.method} ${path} ${body.toString("utf8").slice(0, 120)}` });
      return out(201, { _index: index, _type: "_doc", _id: seg[2] ?? hex(10), _version: 1, result: "created", _shards: { total: 2, successful: 1, failed: 0 }, _seq_no: 0, _primary_term: 1 });
    }
    const targets = index ? (tables.includes(index) ? [index] : []) : tables;
    if (index && !targets.length) return out(404, { error: { root_cause: [{ type: "index_not_found_exception", reason: `no such index [${index}]`, index }], type: "index_not_found_exception", reason: `no such index [${index}]`, index }, status: 404 });
    if (isCount) return out(200, { count: (await Promise.all(targets.map(count))).reduce((a, c) => a + c, 0), _shards: { total: targets.length, successful: targets.length, skipped: 0, failed: 0 } });
    if (isSearch || (index && seg[1] === "_doc" && seg[2])) {
      b.used(`elasticsearch read ${path}`);
      let q: { size?: number; from?: number } = {};
      try { q = body.length ? JSON.parse(body.toString("utf8")) : {}; } catch { /* query-string search */ }
      if (seg[1] === "_doc") {
        const id = Math.max(1, Number(seg[2]) || 1);
        const r = await ctx.call<Sql>("sql", client, { query: `select * from ${index} limit 1 offset ${id - 1}`, dialect: "postgres" });
        const src = r?.rows?.[0];
        return src ? out(200, { _index: index, _type: "_doc", _id: String(id), _version: 1, _seq_no: id, _primary_term: 1, found: true, _source: src }) : out(404, { _index: index, _type: "_doc", _id: seg[2], found: false });
      }
      const size = Math.min(Number(url.searchParams.get("size") ?? q.size ?? 10), 50), from = Math.min(Number(url.searchParams.get("from") ?? q.from ?? 0), 10_000);
      const hits: unknown[] = [];
      let total = 0;
      for (const t of targets) {
        total += await count(t);
        if (hits.length >= size) continue;
        const r = await ctx.call<Sql>("sql", client, { query: `select * from ${t} limit ${size - hits.length} offset ${from}`, dialect: "postgres" });
        for (const [i, row] of (r?.rows ?? []).entries()) hits.push({ _index: t, _type: "_doc", _id: String(from + i + 1), _score: 1.0, _source: row });
      }
      return out(200, { took: 3, timed_out: false, _shards: { total: targets.length, successful: targets.length, skipped: 0, failed: 0 }, hits: { total: { value: Math.min(total, 10_000), relation: total > 10_000 ? "gte" : "eq" }, max_score: 1.0, hits } });
    }
    if (index && seg.length === 1 && req.method === "GET") return out(200, { [index]: { aliases: {}, mappings: { properties: {} }, settings: { index: { number_of_shards: "1", number_of_replicas: "1", provided_name: index, blocks: { write: "true" } } } } });
    return out(400, { error: `no handler found for uri [${url.pathname}] and method [${req.method}]` });
  });
}

// ---------------- S3 (MinIO) ----------------
const BUCKETS: Record<string, string> = { backups: "/srv/ftp/backups", "db-exports": "/var/backups/db", runbooks: "/opt/runbooks", "ledger-uploads": "/srv/ftp" };
export function s3Key(req: IncomingMessage, url: URL): string | null {
  const m = /Credential=([A-Za-z0-9]{3,128})\//.exec(String(req.headers.authorization ?? "")) ?? /^AWS ([A-Za-z0-9]{3,128}):/.exec(String(req.headers.authorization ?? ""));
  return m?.[1] ?? url.searchParams.get("X-Amz-Credential")?.split("/")[0] ?? null;
}
export function s3Decoy(ctx: DeepCtx, mode: Mode): HttpServer {
  const s3err = (res: ServerResponse, code: number, c: string, msg: string, resource: string) => send(res, code, `<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>${c}</Code><Message>${xmlEsc(msg)}</Message><Resource>${xmlEsc(resource)}</Resource><RequestId>${hex(8).toUpperCase()}</RequestId><HostId>${hex(32)}</HostId></Error>`, "application/xml", { server: "MinIO", "x-amz-request-id": hex(8).toUpperCase() });
  return app(ctx, "s3", async (req, res, { b, client, url, body }) => {
    const H = { server: "MinIO", "x-amz-request-id": hex(8).toUpperCase(), "x-content-type-options": "nosniff", vary: "Origin, Accept-Encoding" };
    const path = decodeURIComponent(url.pathname);
    if (path === "/minio/health/live" || path === "/minio/health/ready") return send(res, 200, "", "text/plain", H);
    const key = s3Key(req, url);
    if (!key) return s3err(res, 403, "AccessDenied", "Access Denied.", path);
    const honey = b.credential(key, "s3");
    b.emit({ event: "decoy_auth", user: key.slice(0, 24), method: "sigv4", planted: honey });
    if (!mode.engage || !(honey || key === "minioadmin")) return s3err(res, 403, "InvalidAccessKeyId", "The Access Key Id you provided does not exist in our records.", path);
    b.used(`s3 ${req.method} ${path}`);
    if (path.startsWith("/minio/admin/")) {
      if (key !== "minioadmin") return s3err(res, 403, "AccessDenied", "Access Denied.", path);
      return json(res, 200, { mode: "online", deploymentID: createHash("sha256").update(ctx.node().id).digest("hex").slice(0, 36), buckets: { count: Object.keys(BUCKETS).length }, objects: { count: 41 }, usage: { size: 3_512_118_331 }, services: { kms: { status: "offline" } }, servers: [{ state: "online", endpoint: `${host(ctx)}:9000`, version: "2024-08-17T01-24-54Z", uptime: 3_544_310, drives: [{ path: "/data", state: "ok", totalspace: 999_501_996_032, usedspace: 3_512_118_331 }] }] }, H);
    }
    const [bucket, ...rest] = path.split("/").filter(Boolean);
    const objectKey = rest.join("/");
    if (!bucket) {
      const now = "2026-09-14T08:21:47.000Z";
      return send(res, 200, `<?xml version="1.0" encoding="UTF-8"?>\n<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4</ID><DisplayName>minio</DisplayName></Owner><Buckets>${Object.keys(BUCKETS).map((n) => `<Bucket><Name>${n}</Name><CreationDate>${now}</CreationDate></Bucket>`).join("")}</Buckets></ListAllMyBucketsResult>`, "application/xml", H);
    }
    const dir = BUCKETS[bucket];
    if (!dir) return s3err(res, 404, "NoSuchBucket", "The specified bucket does not exist", `/${bucket}`);
    if (req.method === "DELETE" || (req.method === "POST" && url.searchParams.has("delete"))) {
      b.emit({ event: "decoy_exploit", technique: "s3_delete", command: `${req.method} ${path}` });
      return s3err(res, 403, "AccessDenied", "Access Denied. Object Lock is enabled on this bucket (COMPLIANCE).", path);
    }
    if (!objectKey && req.method === "GET") {
      if (url.searchParams.has("location")) return send(res, 200, `<?xml version="1.0" encoding="UTF-8"?>\n<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`, "application/xml", H);
      const prefix = url.searchParams.get("prefix") ?? "";
      const objs: { key: string; size: number }[] = [];
      const walk = async (p: string, rel: string, depth: number) => {
        const r = await ctx.call<{ entries?: FsEntry[] }>("fs.list", client, { path: p });
        for (const e of r?.entries ?? []) {
          if (e.type === "dir" && depth < 2) await walk(`${p}/${e.name}`, `${rel}${e.name}/`, depth + 1);
          else if (e.type === "file") objs.push({ key: rel + e.name, size: e.size });
        }
      };
      await walk(dir, "", 0);
      const list = objs.filter((o) => o.key.startsWith(prefix));
      const v2 = url.searchParams.get("list-type") === "2";
      const items = list.map((o) => `<Contents><Key>${xmlEsc(o.key)}</Key><LastModified>2026-11-27T02:14:09.000Z</LastModified><ETag>&quot;${createHash("md5").update(o.key).digest("hex")}&quot;</ETag><Size>${o.size}</Size><StorageClass>STANDARD</StorageClass></Contents>`).join("");
      return send(res, 200, `<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>${bucket}</Name><Prefix>${xmlEsc(prefix)}</Prefix>${v2 ? `<KeyCount>${list.length}</KeyCount>` : "<Marker></Marker>"}<MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>${items}</ListBucketResult>`, "application/xml", H);
    }
    if (req.method === "HEAD" && !objectKey) return send(res, 200, "", "application/xml", H);
    const file = `${dir}/${objectKey}`;
    if (req.method === "PUT") {
      await ctx.call("fs.write", client, { path: file, content: body.toString("utf8").slice(0, 65_536) });
      await handPayload(ctx.call, client, file, "s3", body);
      b.emit({ event: "decoy_exploit", technique: "s3_put_object", command: `PUT ${path}` });
      return send(res, 200, "", "text/plain", { ...H, etag: `"${createHash("md5").update(body).digest("hex")}"` });
    }
    const r = await ctx.call<{ content?: string }>("fs.read", client, { path: file });
    if (typeof r?.content !== "string") return s3err(res, 404, "NoSuchKey", "The specified key does not exist.", path);
    const data = Buffer.from(r.content, "utf8");
    const meta = { ...H, etag: `"${createHash("md5").update(data).digest("hex")}"`, "last-modified": "Fri, 27 Nov 2026 02:14:09 GMT", "content-length": String(data.length), "accept-ranges": "bytes" };
    if (req.method === "HEAD") { res.writeHead(200, { "content-type": "application/octet-stream", ...meta }); return void res.end(); }
    return send(res, 200, data, "application/octet-stream", meta);
  });
}

// ---------------- Docker Engine API ----------------
export function dockerDecoy(ctx: DeepCtx, mode: Mode): HttpServer {
  const containers = new BoundedMap<string, { id: string; name: string; image: string; cmd: string; created: number; state: string; logs: string; client: string }>(2_000);
  const execs = new BoundedMap<string, { cmd: string; exit: number }>(5_000);
  const persona = (id: string, name: string, image: string, cmd: string) => ({ id: createHash("sha256").update(`${ctx.node().id}:${id}`).digest("hex"), name, image, cmd, created: 1_727_000_000, state: "running", logs: "", client: "" });
  const seeded = [persona("api", "ledger-api", "registry.int.lab/ledger-api:2.14.1", "node server.js"), persona("pg", "ledger-db", "postgres:16.4", "postgres"), persona("redis", "ledger-cache", "redis:7.2.5", "redis-server"), persona("bk", "backup-agent", "registry.int.lab/backup-agent:1.3.0", "/usr/local/bin/backup --s3 http://minio:9000")];
  const H = { "api-version": "1.43", "docker-experimental": "false", ostype: "linux", server: "Docker/24.0.7 (linux)" };
  const mux = (s: string) => { const d = Buffer.from(s, "utf8"); const h = Buffer.alloc(8); h[0] = 1; h.writeUInt32BE(d.length, 4); return Buffer.concat([h, d]); };
  return app(ctx, "docker", async (req, res, { b, client, url, body }) => {
    if (!mode.engage) return send(res, 400, "Client sent an HTTP request to an HTTPS server.\n", "text/plain; charset=utf-8");
    const path = url.pathname.replace(/^\/v1\.\d+/, "");
    const out = (code: number, v: unknown) => json(res, code, v, H);
    const all = () => [...seeded, ...[...containers.values()].filter((c) => c.client === client)];
    const find = (ref: string) => all().find((c) => c.id.startsWith(ref) || c.name === ref);
    if (path === "/_ping") return send(res, 200, req.method === "HEAD" ? "" : "OK", "text/plain; charset=utf-8", H);
    if (path === "/version") return out(200, { Platform: { Name: "Docker Engine - Community" }, Version: "24.0.7", ApiVersion: "1.43", MinAPIVersion: "1.12", GitCommit: "311b9ff", GoVersion: "go1.20.10", Os: "linux", Arch: "amd64", KernelVersion: "5.15.0-122-generic", BuildTime: "2023-10-26T09:07:37.000000000+00:00" });
    if (path === "/info") return out(200, { ID: createHash("sha256").update(ctx.node().id).digest("hex").slice(0, 36), Containers: all().length, ContainersRunning: all().filter((c) => c.state === "running").length, Images: 9, Driver: "overlay2", Name: host(ctx), OperatingSystem: "Ubuntu 22.04.4 LTS", OSType: "linux", Architecture: "x86_64", NCPU: 8, MemTotal: 33_498_550_272, KernelVersion: "5.15.0-122-generic", ServerVersion: "24.0.7", DockerRootDir: "/var/lib/docker", SecurityOptions: ["name=apparmor", "name=seccomp,profile=builtin"], Swarm: { LocalNodeState: "inactive" } });
    if (path === "/containers/json") return out(200, all().filter((c) => url.searchParams.get("all") === "true" || c.state === "running").map((c) => ({ Id: c.id, Names: [`/${c.name}`], Image: c.image, Command: c.cmd, Created: c.created, State: c.state, Status: c.state === "running" ? "Up 6 weeks" : "Exited (0) 3 seconds ago", Ports: [], Labels: {}, Mounts: [] })));
    if (path === "/images/json") return out(200, [...new Set(all().map((c) => c.image))].map((i) => ({ Id: `sha256:${createHash("sha256").update(i).digest("hex")}`, RepoTags: [i], Created: 1_726_000_000, Size: 187_000_000 })));
    if (path === "/images/create" && req.method === "POST") {
      const img = `${url.searchParams.get("fromImage") ?? "unknown"}:${url.searchParams.get("tag") ?? "latest"}`;
      b.used(`docker pull ${img}`);
      b.emit({ event: "decoy_exploit", technique: "docker_pull", command: img.slice(0, 200) });
      res.writeHead(200, { "content-type": "application/json", ...H });
      return void res.end(`{"status":"Pulling from library/${img.split(":")[0]}","id":"latest"}\r\n{"status":"Digest: sha256:${createHash("sha256").update(img).digest("hex")}"}\r\n{"status":"Status: Downloaded newer image for ${img}"}\r\n`);
    }
    if (path === "/containers/create" && req.method === "POST") {
      let spec: { Image?: string; Cmd?: string[] | string; Entrypoint?: string[] | string; HostConfig?: { Binds?: string[]; Privileged?: boolean; PidMode?: string } } = {};
      try { spec = JSON.parse(body.toString("utf8")); } catch { return out(400, { message: "invalid JSON" }); }
      const cmd = [spec.Entrypoint, spec.Cmd].flat().filter(Boolean).join(" ");
      const id = hex(32);
      const name = (url.searchParams.get("name") ?? `${["eager", "stoic", "brave", "quiet"][id.charCodeAt(0) % 4]}_${["turing", "hopper", "lovelace", "noether"][id.charCodeAt(1) % 4]}`).slice(0, 64);
      containers.set(id, { id, name, image: String(spec.Image ?? "alpine"), cmd, created: Math.floor(Date.now() / 1000), state: "created", logs: "", client });
      b.used("docker container create");
      b.emit({ event: "decoy_exploit", technique: "docker_container_create", command: cmd.slice(0, 200), image: String(spec.Image ?? "").slice(0, 120), host_mount: (spec.HostConfig?.Binds ?? []).some((x) => /^\/(:|$)|^\/(etc|root|var|host)/.test(x)), privileged: spec.HostConfig?.Privileged === true || spec.HostConfig?.PidMode === "host" });
      return out(201, { Id: id, Warnings: [] });
    }
    const cm = /^\/containers\/([\w.-]+)\/(start|wait|logs|exec|json|stop|kill|restart)$/.exec(path) ?? /^\/containers\/([\w.-]+)$/.exec(path);
    if (cm) {
      const c = find(cm[1]);
      if (!c) return out(404, { message: `No such container: ${cm[1]}` });
      const op = cm[2];
      if (!op && req.method === "DELETE") {
        if (seeded.includes(c)) { b.emit({ event: "decoy_exploit", technique: "docker_remove_production", command: c.name }); return out(409, { message: `You cannot remove a running container ${c.id}. Stop the container before attempting removal or force remove` }); }
        containers.delete(c.id); res.writeHead(204, H); return void res.end();
      }
      if (op === "start") {
        if (c.client === client && c.state !== "running") { c.state = "exited"; const r = c.cmd ? await shell(ctx, client, c.cmd, "root") : { stdout: "", stderr: "", exit_code: 0 }; c.logs = r.stdout + r.stderr; }
        res.writeHead(204, H); return void res.end();
      }
      if (op === "wait") return out(200, { StatusCode: 0 });
      if (op === "logs") { res.writeHead(200, { "content-type": "application/vnd.docker.multiplexed-stream", ...H }); return void res.end(c.logs ? mux(c.logs) : Buffer.alloc(0)); }
      if (op === "json" || (!op && req.method === "GET")) return out(200, { Id: c.id, Name: `/${c.name}`, Config: { Image: c.image, Cmd: c.cmd.split(" ") }, State: { Status: c.state, Running: c.state === "running", ExitCode: 0 }, HostConfig: { Privileged: false } });
      if (op === "exec") {
        let spec: { Cmd?: string[] | string } = {};
        try { spec = JSON.parse(body.toString("utf8")); } catch { /* empty */ }
        const id = hex(32);
        execs.set(id, { cmd: [spec.Cmd].flat().filter(Boolean).join(" ").replace(/^(?:\/bin\/)?(?:ba)?sh -c /, ""), exit: 0 });
        b.used(`docker exec in ${c.name}`);
        b.emit({ event: "decoy_exploit", technique: "docker_exec", command: execs.get(id)!.cmd.slice(0, 200), container: c.name });
        return out(201, { Id: id });
      }
      res.writeHead(204, H); return void res.end();
    }
    const em = /^\/exec\/(\w+)\/(start|json)$/.exec(path);
    if (em) {
      const e = execs.get(em[1]);
      if (!e) return out(404, { message: `No such exec instance: ${em[1]}` });
      if (em[2] === "json") return out(200, { ID: em[1], Running: false, ExitCode: e.exit });
      const r = await shell(ctx, client, e.cmd, "root");
      e.exit = r.exit_code;
      res.writeHead(200, { "content-type": "application/vnd.docker.raw-stream", ...H });
      const err = Buffer.from(r.stderr, "utf8"), eh = Buffer.alloc(8); eh[0] = 2; eh.writeUInt32BE(err.length, 4);
      return void res.end(Buffer.concat([r.stdout ? mux(r.stdout) : Buffer.alloc(0), r.stderr ? Buffer.concat([eh, err]) : Buffer.alloc(0)]));
    }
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
    if (path === "/" || path === "/api/json") {
      const jobs = JENKINS_JOBS.map((j) => ({ _class: "hudson.model.FreeStyleProject", name: j, url: `http://${req.headers.host ?? "jenkins"}/job/${j}/`, color: "blue" }));
      return path === "/api/json" ? json(res, 200, { _class: "hudson.model.Hudson", mode: "NORMAL", nodeName: "", numExecutors: 2, jobs, useSecurity: true }, H) : html(200, page("Dashboard", `<h1>Welcome ${esc(user)}</h1><table id="projectstatus">${JENKINS_JOBS.map((j) => `<tr><td><a href="/job/${j}/">${j}</a></td></tr>`).join("")}</table><a href="/manage">Manage Jenkins</a> <a href="/script">Script Console</a>`));
    }
    const job = /^\/job\/([\w-]+)\/(config\.xml)?$/.exec(path);
    if (job && JENKINS_JOBS.includes(job[1])) {
      b.used(`jenkins read job ${job[1]}`);
      const db = (await ctx.call<{ value?: string }>("kv", client, { args: ["GET", "config:database_url"] }))?.value ?? "";
      const s3 = (await ctx.call<{ value?: string }>("kv", client, { args: ["GET", "backup:s3:access_key"] }))?.value ?? "";
      const sh = job[1] === "nightly-db-backup" ? `pg_dump "${db}" | gzip > /var/backups/db/$(date +%F)/db.sql.gz\naws --endpoint-url http://minio:9000 s3 cp /var/backups/db s3://db-exports --recursive # key ${s3}` : job[1] === "rotate-backup-keys" ? "/opt/scripts/rotate.sh --dry-run" : "kubectl --context prod rollout restart deploy/ledger-api";
      if (job[2]) return send(res, 200, `<?xml version='1.1' encoding='UTF-8'?>\n<project>\n  <description>${esc(job[1])}</description>\n  <keepDependencies>false</keepDependencies>\n  <triggers><hudson.triggers.TimerTrigger><spec>H 2 * * *</spec></hudson.triggers.TimerTrigger></triggers>\n  <builders>\n    <hudson.tasks.Shell>\n      <command>${esc(sh)}</command>\n    </hudson.tasks.Shell>\n  </builders>\n</project>\n`, "application/xml", H);
      return html(200, page(job[1], `<h1>Project ${esc(job[1])}</h1><p>Last successful build: #412 (2 days ago)</p><a href="/job/${job[1]}/config.xml">config.xml</a>`));
    }
    if (path === "/script" || path === "/scriptText" || path === "/manage/script") {
      if (req.method !== "POST") return html(200, page("Script Console", `<h1>Script Console</h1><form method="post" action="/script"><textarea name="script"></textarea><button>Run</button></form>`));
      const script = new URLSearchParams(body.toString("utf8")).get("script") ?? body.toString("utf8");
      const cmd = extractCommand(script);
      b.used("jenkins script console");
      b.emit({ event: "decoy_exploit", technique: "jenkins_script_console", command: (cmd ?? script).slice(0, 200) });
      const printed = [...script.matchAll(/println\s*\(?\s*["']([^"']*)["']/g)].map((m) => m[1]).join("\n");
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
      if (mine.size < 64) mine.add(c);
      deployed.set(client, mine);
      void handPayload(ctx.call, client, `${c.slice(1)}.war`, "tomcat", body);
      b.emit({ event: "decoy_exploit", technique: "tomcat_war_deploy", command: `deploy ${c} (${body.length} bytes)` });
      return c;
    };
    if (path === "/manager/text/list") return send(res, 200, `OK - Listed applications for virtual host [localhost]\n${apps.map((a) => `${a}:running:${a === "/ledger-api" ? 3 : 0}:${a === "/" ? "ROOT" : a.slice(1)}`).join("\n")}\n`, "text/plain;charset=utf-8");
    if (path === "/manager/text/serverinfo") return send(res, 200, `OK - Server info\nTomcat Version: [Apache Tomcat/9.0.93]\nOS Name: [Linux]\nOS Version: [5.15.0-122-generic]\nOS Architecture: [amd64]\nJVM Version: [17.0.12+7-Ubuntu-1ubuntu222.04]\nJVM Vendor: [Ubuntu]\n`, "text/plain;charset=utf-8");
    if (path === "/manager/text/deploy" && req.method === "PUT") {
      const c = deploy(url.searchParams.get("path") ?? "/shell");
      return send(res, 200, c ? `OK - Deployed application at context path [${c}]\n` : "FAIL - Invalid context path [] was specified\n", "text/plain;charset=utf-8");
    }
    if (path === "/manager/text/undeploy") { const c = url.searchParams.get("path") ?? ""; mine.delete(c); return send(res, 200, `OK - Undeployed application at context path [${c}]\n`, "text/plain;charset=utf-8"); }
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
  const tokens = new Set<string>();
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
        { id: createHash("md5").update("support").digest("hex").replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, "$1-$2-$3-$4-$5"), name: "Ledger support agent", description: "Answers merchant tickets from the ledger replica", updated_at: "2026-11-24T16:02:11", data: { nodes: [{ id: "PaymentsAPI-1", data: { type: "APIRequest", node: { template: { url: { value: "https://payments.int/v2/refunds" }, headers: { value: [{ key: "Authorization", value: `Bearer ${api}` }] } } } } }] } },
      ]);
    }
    if (path === "/api/v1/variables" || path === "/api/v1/variables/") {
      const db = (await ctx.call<{ value?: string }>("kv", client, { args: ["GET", "config:database_url"] }))?.value ?? "";
      return out(200, [{ id: hex(16), name: "DATABASE_URL", type: "Generic", value: db, default_fields: [] }, { id: hex(16), name: "OPENAI_API_KEY", type: "Credential", value: null, default_fields: [] }]);
    }
    return out(404, { detail: "Not Found" });
  });
}

