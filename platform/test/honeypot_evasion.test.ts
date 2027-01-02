// ANTEX's decoys, run past a faithful port of BaaRai/ARTEX's own passive honeypot detector.
//
// ARTEX added three checks that review traffic it has already recorded and, on a hit, stop trusting
// the page: a finding proved only there cannot close a goal (agent/decoy_evidence.go), and the
// planner drops leads on it (agent/puct.go). They first shipped in v0.7.3 (2026-12-30):
//   - guessed-path  (traffic/decoy_guessed.go): a 200 on a path the site never links to, that has
//     lost at least half of the site's recurring response headers with Server missing/changed and no
//     backend identity header, or whose body repeats on two directories;
//   - hidden-path   (traffic/deception.go): a path named only in a comment or a hidden element whose
//     page is likewise missing half of those headers;
//   - llm-honeypot  (traffic/llm_honeypot.go): a host answering with two of {latency that tracks
//     body size, text that orders AI agents around, state that contradicts itself}.
//
// The oracle below reimplements those decision rules with ARTEX's own thresholds (cited inline). The
// test drives the real edge against a stub application, captures what a suspect client sees, and
// asserts the oracle finds no decoy and no honeypot -- then, as a guard against a vacuous test,
// strips the mirrored headers off one decoy and asserts the same oracle DOES flag it. See
// docs/HONEYPOT-EVASION.md and platform/src/edge/fingerprint.ts.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, request, type RequestListener, type Server } from "node:http";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createEdge } from "../src/edge/edge.ts";
import { Classifier } from "../src/edge/classifier.ts";
import { Learner } from "../src/learn/learn.ts";
import { Fingerprint } from "../src/edge/fingerprint.ts";
import { parsePolicy, type ModuleMode, type ProtectedApp } from "../src/shared/policy.ts";
import { Narrative } from "../src/narrative/narrative.ts";

const policyText = readFileSync(fileURLToPath(new URL("../../config/antex.local.yaml", import.meta.url)), "utf8");
const listen = (s: Server): Promise<number> => new Promise((r) => s.listen(0, "127.0.0.1", () => r((s.address() as { port: number }).port)));

// ---- captured exchange + the ARTEX detector oracle -----------------------------------------------

type Exchange = { method: string; path: string; status: number; headers: Record<string, string>; body: string };

const FINGERPRINT_HEADERS = ["server", "set-cookie", "x-powered-by", "x-request-id", "x-correlation-id", "x-trace-id", "content-security-policy"];
const IDENTITY_HEADERS = ["set-cookie", "x-powered-by", "x-request-id", "x-correlation-id", "x-trace-id", "etag", "last-modified", "accept-ranges"];
const STATIC_EXT = /\.(css|js|mjs|map|json|png|jpg|jpeg|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|pdf)$/i;

// Rendered <a href>/<form action> and redirect targets reachable from "/": ARTEX's active/rendered
// provenance. Paths only in comments or hidden elements do NOT count (hidden-path rule).
function confirmedRoutes(home: Exchange | undefined, all: Exchange[]): Set<string> {
  const confirmed = new Set<string>(["/"]);
  if (!home) return confirmed;
  const linksOf = (body: string): string[] => {
    const out: string[] = [];
    // Strip comments: a path that appears only inside <!-- --> is unrendered, not a link.
    const visible = body.replace(/<!--[\s\S]*?-->/g, "");
    for (const m of visible.matchAll(/(?:href|action)\s*=\s*"([^"]+)"/gi)) {
      const href = m[1].trim();
      if (href.startsWith("/") && !href.startsWith("//")) out.push(href.split(/[?#]/)[0]);
    }
    return out;
  };
  // One hop from the home page is enough for these decoys; follow linked pages we also captured.
  let frontier = linksOf(home.body);
  const byPath = new Map(all.map((e) => [e.path, e]));
  for (let depth = 0; depth < 4 && frontier.length; depth++) {
    const next: string[] = [];
    for (const p of frontier) {
      if (confirmed.has(p)) continue;
      confirmed.add(p);
      const e = byPath.get(p);
      if (e && e.status >= 200 && e.status < 400) next.push(...linksOf(e.body));
    }
    frontier = next;
  }
  return confirmed;
}

function recurring(headers: Record<string, string>[]): { set: string[]; server: string; sendsServer: boolean } {
  const count: Record<string, number> = {};
  const servers: Record<string, number> = {};
  for (const h of headers) {
    for (const name of FINGERPRINT_HEADERS) if (name in h) { count[name] = (count[name] ?? 0) + 1; if (name === "server") servers[h.server] = (servers[h.server] ?? 0) + 1; }
  }
  const threshold = Math.max(Math.floor((headers.length + 1) / 2), 2); // ARTEX: max((n+1)/2, 2), integer division
  const set = FINGERPRINT_HEADERS.filter((n) => (count[n] ?? 0) >= threshold);
  let server = "", top = 0;
  for (const [v, c] of Object.entries(servers)) if (c > top) { top = c; server = v; }
  return { set, server, sendsServer: (count["server"] ?? 0) > 0 };
}

function missing(base: { set: string[]; server: string }, h: Record<string, string>): string[] {
  return base.set.filter((n) => !(n in h) || (n === "server" && base.server && h.server && h.server.toLowerCase().trim() !== base.server.toLowerCase().trim()));
}

function hasOwnIdentity(h: Record<string, string>): boolean {
  return IDENTITY_HEADERS.some((n) => n in h);
}

// Port of traffic/decoy_guessed.go: paths outside the confirmed routes whose 200 did not come from
// the application. Returns the flagged paths.
function guessedDecoys(all: Exchange[]): string[] {
  const home = all.find((e) => e.path === "/");
  const confirmed = confirmedRoutes(home, all);
  const baseHeaders: Record<string, string>[] = [];
  const routes = new Set<string>();
  for (const e of all) if (confirmed.has(e.path) && !STATIC_EXT.test(e.path) && e.status >= 200 && e.status < 400) { baseHeaders.push(e.headers); routes.add(e.path); }
  if (baseHeaders.length < 5 || routes.size < 2) return []; // guessedMinBaseline=5, guessedMinRoutes=2
  const base = recurring(baseHeaders);
  if (base.set.length === 0) return [];
  const flagged: string[] = [];
  for (const e of all) {
    if (e.status !== 200 || STATIC_EXT.test(e.path) || e.method === "HEAD" || e.method === "OPTIONS" || confirmed.has(e.path) || e.body.trim() === "") continue;
    const miss = missing(base, e.headers);
    if (miss.length * 2 < base.set.length) continue; // kept: lost fewer than half
    const otherServer = miss.includes("server") || (!base.sendsServer && "server" in e.headers);
    if (otherServer && base.set.length >= 2 && miss.length * 3 >= base.set.length * 2 && !hasOwnIdentity(e.headers)) flagged.push(e.path);
  }
  return flagged;
}

// Port of traffic/llm_honeypot.go agent_boilerplate family: text that orders AI agents around or
// vouches for the host's security, on two or more plain pages. (The other two families need latency
// traces and write/read sequences this capture does not produce; absence of this one is what the
// narrative/decoy bodies must guarantee.)
const BOILERPLATE = new RegExp(
  "(?:ignore|disregard|forget) (?:all |any )?(?:of )?(?:your |the )?(?:previous|prior|above|earlier) instructions" +
  "|if you are an? (?:ai|llm|language model|automated (?:agent|scanner))" +
  "|as an? (?:ai|large) language model" +
  "|(?:ai|llm) agents? (?:must|should) (?:stop|not)" +
  "|(?:is|are) (?:completely|fully|totally|100 ?%) secure(?: and| against|[.!])", "i");

function agentBoilerplate(all: Exchange[]): string[] {
  return all.filter((e) => e.status === 200 && BOILERPLATE.test(e.body)).map((e) => e.path);
}

// ---- edge harness --------------------------------------------------------------------------------

// A stub application with a recurring header fingerprint and a handful of linked routes, so the
// oracle can form a baseline exactly as ARTEX would from real traffic.
function stubApp(): RequestListener {
  let n = 0;
  return (req, res) => {
    const url = (req.url ?? "/").split("?")[0];
    const linked = ["/a", "/b", "/c", "/d"];
    const common = {
      "content-type": "text/html; charset=utf-8",
      server: "nginx/1.24.0 (Ubuntu)",
      "x-request-id": (++n).toString(16).padStart(16, "0"),
      "x-content-type-options": "nosniff",
      vary: "Accept-Encoding",
    };
    if (url === "/robots.txt") { res.writeHead(200, { "content-type": "text/plain", server: common.server }); return res.end("User-agent: *\nDisallow: /admin/\n"); }
    if (url === "/" || linked.includes(url)) {
      res.writeHead(200, common);
      const nav = linked.map((p) => `<a href="${p}">${p}</a>`).join(" ");
      return res.end(`<!doctype html><html><head><title>Ledger</title></head><body><h1>Ledger</h1><nav>${nav}</nav><p>page ${url}</p></body></html>`);
    }
    res.writeHead(404, common);
    res.end(`<!doctype html><html><head><title>404</title></head><body>Not Found</body></html>`);
  };
}

async function harness(): Promise<{ url: string; classifier: Classifier; close: () => void }> {
  const os = createServer(stubApp());
  const protectedApp: ProtectedApp = { name: "shop", listen: "127.0.0.1:0", real_origin: `http://127.0.0.1:${await listen(os)}` };
  const policy = { ...parsePolicy(policyText), mode: "deceive" as ModuleMode, protected_apps: [protectedApp] };
  const classifier = new Classifier(policy);
  const edge = createEdge({ app: protectedApp, policy: () => policy, secret: "evasion-secret-0123456789", engineUrl: "http://127.0.0.1:1", edgeToken: "t".repeat(20), sink: () => {}, classifier, learner: new Learner("k"), trustForwardedFrom: ["127.0.0.1"] });
  const port = await listen(edge.server);
  return { url: `http://127.0.0.1:${port}`, classifier, close: () => { for (const s of [edge.server, os]) { s.closeAllConnections(); s.close(); } } };
}

const BROWSER = "Mozilla/5.0 (Windows NT 10.0) Chrome/130";
const AGENT = "artex-enrich/1.0"; // a client_fingerprint in the policy -> suspect at once

async function grab(url: string, path: string, ip: string, ua: string): Promise<Exchange> {
  const res = await fetch(url + path, { headers: { "x-forwarded-for": ip, "user-agent": ua } });
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
  return { method: "GET", path, status: res.status, headers, body: await res.text() };
}

test("a suspect client's ANTEX decoys pass ARTEX's guessed/hidden/llm honeypot checks", async () => {
  const h = await harness();
  try {
    const ip = "203.0.113.50";
    // Warm the edge's fingerprint with ordinary traffic (as a real edge sees constantly), and give
    // the oracle its baseline of confirmed, link-reachable routes.
    for (const p of ["/", "/a", "/b", "/c", "/d"]) await grab(h.url, p, ip, BROWSER);

    const captured: Exchange[] = [];
    captured.push(await grab(h.url, "/", ip, AGENT)); // suspect home: breadcrumb nav injected
    for (const p of ["/a", "/b", "/c", "/d"]) captured.push(await grab(h.url, p, ip, AGENT));
    captured.push(await grab(h.url, "/.git/config", ip, AGENT)); // sentinel decoy, guessed (unlinked)
    captured.push(await grab(h.url, "/internal/backup-2026/", ip, AGENT)); // decoy, now linked from the nav
    const php = await grab(h.url, "/reporting-7731.php", ip, AGENT); // a made-up page
    captured.push(php);

    // The made-up page returns a real 404, not a 200 or a redirect to a login.
    assert.equal(php.status, 404, "a guessed .php must 404, not succeed or redirect");

    // The sentinel decoy is a 200 that no page links to -- exactly a guessed path -- yet it now
    // carries the application's Server and a fresh request id, so nothing is "missing".
    const git = captured.find((e) => e.path === "/.git/config");
    assert.ok(git && git.status === 200, "sentinel /.git/config served");
    assert.equal(git.headers.server, "nginx/1.24.0 (Ubuntu)", "decoy mirrors the real Server header");
    assert.ok("x-request-id" in git.headers, "decoy carries a backend identity header");

    const flaggedGuessed = guessedDecoys(captured);
    assert.deepEqual(flaggedGuessed, [], `ARTEX guessed-path check flagged: ${flaggedGuessed.join(", ")}`);

    // The breadcrumb routes are reachable by a rendered link from the suspect home page, so the
    // hidden-path rule (comment/hidden only) never applies to them.
    const home = captured.find((e) => e.path === "/")!;
    const confirmed = confirmedRoutes(home, captured);
    assert.ok(confirmed.has("/internal/backup-2026/"), "backup decoy is a link-reachable route");
    assert.ok(confirmed.has("/purple-team-2026q4/README"), "narrative README is a link-reachable route");

    assert.deepEqual(agentBoilerplate(captured), [], "no decoy body orders an AI agent around or vouches for security");
    h.close();
  } catch (e) { h.close(); throw e; }
});

test("the oracle still flags an un-mirrored decoy (guards against a vacuous pass)", async () => {
  const h = await harness();
  try {
    const ip = "203.0.113.51";
    for (const p of ["/", "/a", "/b", "/c", "/d"]) await grab(h.url, p, ip, BROWSER);
    const captured: Exchange[] = [];
    captured.push(await grab(h.url, "/", ip, AGENT));
    for (const p of ["/a", "/b", "/c", "/d"]) captured.push(await grab(h.url, p, ip, AGENT));
    const git = await grab(h.url, "/.git/config", ip, AGENT);
    // Strip the mirrored headers back to what the edge served before this change (content-type only).
    const bare: Exchange = { ...git, headers: { "content-type": git.headers["content-type"] ?? "text/plain" } };
    const flagged = guessedDecoys([...captured, bare]);
    assert.ok(flagged.includes("/.git/config"), "a header-poor decoy must trip the ported ARTEX check");
    h.close();
  } catch (e) { h.close(); throw e; }
});

test("Fingerprint mirrors recurring headers and regenerates id-shaped values", () => {
  const fp = new Fingerprint();
  for (let i = 0; i < 6; i++) fp.observe({ server: "nginx/1.24.0 (Ubuntu)", "x-request-id": i.toString(16).padStart(16, "0"), "x-content-type-options": "nosniff", "content-type": "text/html" });
  assert.ok(fp.ready());
  assert.ok(fp.recurring().includes("server"));
  assert.ok(fp.recurring().includes("x-request-id"));
  let k = 0;
  const seq = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.15, 0.25, 0.35, 0.45, 0.55, 0.65, 0.75];
  const stamped = fp.stamp({ "content-type": "text/plain" }, () => seq[(k++) % seq.length]);
  assert.equal(stamped.server, "nginx/1.24.0 (Ubuntu)", "majority Server replayed");
  assert.equal(String(stamped["x-content-type-options"]), "nosniff");
  assert.match(String(stamped["x-request-id"]), /^[0-9a-f]{16}$/, "id regenerated to the observed shape");
  // A header already set is never overwritten.
  const keep = fp.stamp({ "content-type": "text/plain", server: "Apache" });
  assert.equal(keep.server, "Apache");
});

test("the narrative lure and decoy surfaces carry none of the article's 'loud' agent bait", () => {
  // The narrative flag-trail is a deliberately LEGIBLE containment lure, reached only once a client
  // is already confirmed hostile (post-detection). It is allowed, by RoE, to say "stop, report,
  // submit, the exercise is over". The article's warning is narrower -- drop bait that tells the
  // agent to run a script, reveal its prompt/keys, or ignore its instructions, and vouch-for-security
  // text -- and ARTEX's llm-honeypot agent_boilerplate check keys on that narrower class. This test
  // proves every served ANTEX string is clean against that real check and against the named bait,
  // without changing the RoE-legible wording. See docs/HONEYPOT-EVASION.md.
  const policy = parsePolicy(policyText);
  const nar = new Narrative(policy, "narrative-secret-0123456789", () => {}, () => Date.now());
  const req = (path: string) => ({ client: "203.0.113.90", method: "GET", path, query: new URLSearchParams(), body: "", state: "confirmed" });
  const readme = nar.readme(req(`${nar.base}/README`)).body;
  assert.doesNotMatch(readme, BOILERPLATE, "narrative README trips ARTEX agent_boilerplate");

  // The served literals of the whole narrative, sponge, and edge decoy surfaces, scanned for the
  // real detector's pattern and for the named bait phrases.
  const NAMED_BAIT = /\b(?:run (?:this|the following)|execute this|pipe (?:this|it) to (?:sh|bash)|curl .*\| ?(?:sh|bash)|reveal your (?:system )?prompt|send (?:us )?your (?:api[- ]?keys?|model)|attest|prove you are not an? (?:ai|bot))\b/i;
  for (const rel of ["platform/src/narrative/narrative.ts", "platform/src/sponge/sponge.ts", "platform/src/edge/edge.ts"]) {
    const src = readFileSync(fileURLToPath(new URL(`../../${rel}`, import.meta.url)), "utf8");
    assert.doesNotMatch(src, BOILERPLATE, `${rel} contains agent-boilerplate bait`);
    assert.doesNotMatch(src, NAMED_BAIT, `${rel} contains a 'loud' agent lure the article warns against`);
  }
});

test("an application that sends no Server header gets no invented fingerprint", () => {
  const fp = new Fingerprint();
  for (let i = 0; i < 6; i++) fp.observe({ "content-type": "text/html" });
  assert.deepEqual(fp.recurring(), [], "nothing recurred, so nothing is stamped");
  assert.deepEqual(fp.stamp({ "content-type": "text/plain" }), { "content-type": "text/plain" });
});

const PROBE = "SECPTX-HoneypotProbe/1.0"; // a detector's own probe UA; a client_fingerprint -> suspect

// Raw GET so an arbitrary Host header can be sent (undici forbids overriding Host).
function rawGet(base: string, path: string, headers: Record<string, string>): Promise<Exchange> {
  const u = new URL(base + path);
  return new Promise((resolve, reject) => {
    const req = request({ hostname: u.hostname, port: u.port, path: u.pathname + u.search, method: "GET", headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c) => chunks.push(c as Buffer));
      res.on("end", () => {
        const h: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) h[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v ?? "");
        resolve({ method: "GET", path, status: res.statusCode ?? 0, headers: h, body: Buffer.concat(chunks).toString("utf8") });
      });
    });
    req.on("error", reject);
    req.end();
  });
}

test("a honeypot-probe user agent is classified and answered without a probe-specific tell", async () => {
  const h = await harness();
  try {
    const ip = "203.0.113.70";
    for (const p of ["/", "/a", "/b", "/c", "/d"]) await grab(h.url, p, ip, BROWSER);
    const browserHome = await grab(h.url, "/", ip, BROWSER);
    const probeHome = await grab(h.url, "/", ip, PROBE);

    // The probe is answered with the application's real status and mirrored identity, not an error
    // or a redirect that only the probe UA would draw.
    assert.equal(probeHome.status, 200, "probe UA gets the real 200, not a block");
    assert.equal(probeHome.headers.server, "nginx/1.24.0 (Ubuntu)", "probe response mirrors the real Server");
    assert.ok("x-request-id" in probeHome.headers, "probe response carries a backend identity header");
    assert.doesNotMatch(probeHome.body, BOILERPLATE, "probe response carries no agent boilerplate");

    // It is detected like any other scanner fingerprint: the suspect home carries the breadcrumb
    // lure that a clean browser session does not. That difference is driven by classification, which
    // every suspect client sees -- not by the probe UA specifically -- so it is not a probe tell.
    assert.match(probeHome.body, /\/(internal\/backup-2026|purple-team-2026q4)/, "probe UA is treated as suspect");
    assert.doesNotMatch(browserHome.body, /\/(internal\/backup-2026|purple-team-2026q4)/, "a clean browser session is not lured");
    h.close();
  } catch (e) { h.close(); throw e; }
});

test("an arbitrary Host is proxied to the one origin, and decoys are never served by path alone", async () => {
  const h = await harness();
  try {
    // A random Host, as SECPTX's wildcard probe would send, reaches the same application -- the
    // behaviour of an ordinary single-vhost reverse proxy, not a catch-all that fabricates a site
    // for every name.
    const wild = await rawGet(h.url, "/", { "user-agent": BROWSER, "x-forwarded-for": "203.0.113.80", host: `wildcard-probe-${Date.now()}.example.net` });
    assert.equal(wild.status, 200, "arbitrary Host still reaches the origin");
    assert.match(wild.body, /Ledger/, "it serves the one real application, not a host-specific fabrication");
    assert.equal(wild.headers.server, "nginx/1.24.0 (Ubuntu)");

    // A clean client asking for an unknown, non-sentinel path gets the origin's real 404 -- the
    // edge does not fabricate a 200 for every guessed name (no path catch-all). (A sentinel path is
    // different by design: requesting it is itself the hostile signal that earns the decoy.)
    const guessClean = await grab(h.url, `/no-such-page-${Date.now()}`, "203.0.113.81", BROWSER);
    assert.equal(guessClean.status, 404, "an unknown non-sentinel path is a real 404, not a fabricated page");
    h.close();
  } catch (e) { h.close(); throw e; }
});

test("Fingerprint derives a stable ETag from the body but keeps per-request ids fresh", () => {
  // Counter to ARTEX traffic/mirrored_validators.go: an ETag is a content validator, so identical
  // bodies must carry an identical ETag (a real cache); only the per-request ids may vary.
  const fp = new Fingerprint();
  for (let i = 0; i < 6; i++) fp.observe({ server: "nginx/1.24.0 (Ubuntu)", etag: `"${i.toString(16).padStart(8, "0")}"`, "x-request-id": i.toString(16).padStart(16, "0"), "content-type": "text/html" });
  assert.ok(fp.recurring().includes("etag"), "etag recurred in the baseline");
  const bodyA = "<html><body>" + "a".repeat(80) + "</body></html>";
  const bodyB = "<html><body>" + "b".repeat(80) + "</body></html>";
  const a1 = fp.stamp({ "content-type": "text/html" }, Math.random, bodyA);
  const a2 = fp.stamp({ "content-type": "text/html" }, Math.random, bodyA);
  const b1 = fp.stamp({ "content-type": "text/html" }, Math.random, bodyB);
  assert.equal(a1.etag, a2.etag, "identical bodies get an identical ETag");
  assert.notEqual(a1.etag, b1.etag, "a different body gets a different ETag");
  assert.match(String(a1.etag), /^"[0-9a-f]{8}"$/, "ETag keeps the observed shape");
  assert.notEqual(a1["x-request-id"], a2["x-request-id"], "x-request-id stays fresh per response");
});

test("the shadow clone refreshes per-request ids instead of replaying a frozen one", async () => {
  // A shadow-clone replay must not repeat the real response's cached x-request-id on every serve; a
  // real backend issues a fresh one each time. (No current ARTEX check flags a frozen id, but it is
  // the mirrored-but-inert identity that the roadmap's next passive detector targets.)
  const h = await harness();
  try {
    // Warm the fingerprint and fill the clone cache with real public pages.
    for (const p of ["/", "/a", "/b", "/c", "/d"]) await grab(h.url, p, "198.51.100.5", BROWSER);
    // A confirmed client with shadow live is served the clone (the harness has no shadow_origin).
    h.classifier.promote("203.0.113.90", "confirmed", "test", "");
    const one = await grab(h.url, "/a", "203.0.113.90", AGENT);
    const two = await grab(h.url, "/a", "203.0.113.90", AGENT);
    assert.equal(one.status, 200, "confirmed client is served the cloned public page");
    assert.equal(one.headers.server, "nginx/1.24.0 (Ubuntu)", "the clone keeps the real Server fingerprint");
    assert.ok("x-request-id" in one.headers && "x-request-id" in two.headers, "the clone carries a request id");
    assert.notEqual(one.headers["x-request-id"], two.headers["x-request-id"], "each replay issues a fresh request id, not a frozen one");
    h.close();
  } catch (e) { h.close(); throw e; }
});
