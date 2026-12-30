import { verifyCrawler } from "../src/edge/crawler.ts";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseYaml } from "../src/shared/yaml.ts";
import { parsePolicy, policyHash, techniqueLive, validate, type Policy } from "../src/shared/policy.ts";
import { Signer, sodOk, verifyApproval } from "../src/shared/signing.ts";
import { Classifier, attackSignature, containsInteractsh, inCidr, secretParts, uaFamily } from "../src/edge/classifier.ts";
import { TOOL_SIGNATURES, allCountermeasurePacks, matchToolSignature, httpDetectableTools, networkOnlyTools, ja3HasGrease, isLikelyGoTls, isNonBrowserJa4, extractJa3FromHeaders, extractJa4FromHeaders, extractJarmFromHeaders, isSliverJarm } from "../src/edge/toolSignatures.ts";
import { Learner, betaSample, scorecard } from "../src/learn/learn.ts";
import { Responder } from "../src/respond/respond.ts";
import { rng } from "../../engine/src/rng.ts";
import { honeytoken } from "../../engine/src/honeytoken.ts";
import type { AntexEvent } from "../src/shared/events.ts";

const cfg = (f: string) => readFileSync(fileURLToPath(new URL(`../../config/${f}`, import.meta.url)), "utf8");
export const localPolicy = (): Policy => parsePolicy(cfg("antex.local.yaml"));

test("yaml subset: block, flow, quotes, comments", () => {
  const v = parseYaml(`a: 1 # c\nb:\n  - x\n  - { k: "v # not comment", n: [1, 2] }\nc: { d: 'it''s' }\ne:\n- y\n`) as Record<string, unknown>;
  assert.deepEqual(v, { a: 1, b: ["x", { k: "v # not comment", n: [1, 2] }], c: { d: "it's" }, e: ["y"] });
  assert.throws(() => parseYaml("a: 1\n\tb: 2"), /tabs/);
});

test("both shipped policies parse and validate clean", () => {
  for (const f of ["antex.example.yaml", "antex.local.yaml"]) {
    const p = parsePolicy(cfg(f));
    assert.deepEqual(validate(p), [], f);
    assert.equal(policyHash(p), policyHash(parsePolicy(cfg(f))), "hash is deterministic");
  }
  const p = parsePolicy(cfg("antex.example.yaml"));
  assert.equal(p.learn.variants.find((v) => v.id === "retry-9")?.signed, false);
  assert.equal(p.respond.hooks[0].actions.length, 2);
});

test("validation enforces RoE: owned names, never normal, shadow confirmed-only", () => {
  const p = localPolicy();
  const bad: Policy = { ...p, canaries: { domain: "evil.example.com", beacons: false }, engine: { ...p.engine, decoy_ip_prefix: "8.8.8" }, techniques: { ...p.techniques, shadow: { state: "suspect", mode: "deceive" }, breadcrumbs: { state: "normal", mode: "deceive" } } };
  const e = validate(bad).join("\n");
  assert.match(e, /canaries.domain evil.example.com is not under owned_domains/);
  assert.match(e, /RFC 1918/);
  assert.match(e, /shadow.state must be confirmed/);
  assert.match(e, /never normal/);
  assert.match(validate({ ...p, learn: { ...p.learn, exploration: 0.5 } }).join(), /exploration/);
});

test("techniqueLive respects global mode, module mode and state rank", () => {
  const p = localPolicy();
  assert.ok(techniqueLive(p, "breadcrumbs", "suspect"));
  assert.ok(techniqueLive(p, "breadcrumbs", "confirmed"));
  assert.ok(!techniqueLive(p, "breadcrumbs", "normal"));
  assert.ok(!techniqueLive(p, "shadow", "suspect"));
  assert.ok(!techniqueLive({ ...p, mode: "observe" }, "shadow", "confirmed"));
  assert.ok(!techniqueLive(p, "responder_llm", "confirmed"));
});

test("Ed25519 approvals verify, tampering fails, SoD", () => {
  const s = new Signer();
  const a = s.sign({ hash: "ab".repeat(32), drafter: "dana", approver: "lee", signed_at: "2026-11-29T00:00:00Z" });
  assert.ok(verifyApproval(a, s.publicKeyPem));
  assert.ok(!verifyApproval({ ...a, hash: "cd".repeat(32) }, s.publicKeyPem));
  assert.ok(!verifyApproval(a, new Signer().publicKeyPem));
  assert.ok(!sodOk("Dana", "dana "));
  assert.ok(sodOk("dana", "lee"));
});

test("ua families, attack signatures, cidr", () => {
  assert.equal(uaFamily("python-requests/2.31"), "python");
  assert.equal(uaFamily("Mozilla/5.0 (X11) Chrome/130"), "browser");
  assert.equal(uaFamily("Mozilla/5.0 (compatible; Googlebot/2.1)"), "googlebot");
  assert.equal(uaFamily("Nuclei - Open-source project"), "scanner");
  assert.equal(uaFamily("Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"), "scanner");
  assert.equal(uaFamily("SpiderFoot/4.0"), "scanner");
  assert.equal(uaFamily("Fuzz Faster U Fool v2.1.0"), "scanner");
  assert.equal(uaFamily("bbot/1.2.0"), "scanner");
  assert.equal(attackSignature("/x?id=1' OR '1'='1"), "sqli");
  assert.equal(attackSignature("/dl?f=../../etc/passwd"), "traversal");
  assert.equal(attackSignature("/search?q=blue shoes"), null);
  assert.equal(attackSignature("cmd=ss -tlnp"), "enum");
  assert.equal(attackSignature("cmd=hostname -I"), "enum");
  assert.equal(attackSignature("find / -name *.conf"), "enum");
  assert.equal(attackSignature("env | grep PATH"), "enum");
  assert.ok(containsInteractsh("GET /api?callback=abc123.oast.pro HTTP/1.1"));
  assert.ok(containsInteractsh("callback=xyz-test-123.oast.fun"));
  assert.ok(!containsInteractsh("normal request with no oast domains"));
  assert.ok(inCidr("198.51.100.7", "198.51.100.0/28"));
  assert.ok(!inCidr("198.51.100.17", "198.51.100.0/28"));
});

const BROWSER_HDRS: Record<string, string> = { accept: "text/html", "accept-language": "en-US,en;q=0.9", "accept-encoding": "gzip, deflate, br", "sec-ch-ua": "\"Chromium\";v=\"130\"", "sec-fetch-mode": "navigate", "sec-fetch-site": "none", "sec-fetch-dest": "document" };
const req = (client: string, path: string, ua = "Mozilla/5.0 Chrome/130", extra: Partial<{ query: string; body: string; headers: Record<string, string> }> = {}) =>
  ({ client, method: "GET", path, query: extra.query ?? "", ua, headers: { "user-agent": ua, host: "target.example.com", ...BROWSER_HDRS, ...extra.headers }, body: extra.body ?? "" });

test("classifier: a normal browsing session stays normal (benign gate)", () => {
  const c = new Classifier(localPolicy());
  for (let i = 0; i < 40; i++) assert.equal(c.observe(req("10.0.0.5", ["/", "/pricing", "/login", "/api/status"][i % 4])).state, "normal");
  for (let i = 0; i < 3; i++) c.observeStatus("10.0.0.5", 404);
  assert.equal(c.record("10.0.0.5").state, "normal");
  // Mentioning a decoy host name is not a honeytoken (only high-entropy parts are registered).
  c.honey.add(honeytoken("s".repeat(20), "x", "db_url", "corp.acme-defense.example"), "x");
  assert.equal(c.observe(req("10.0.0.5", "/", undefined, { headers: { referer: "https://db-backup-01.int.corp.acme-defense.example/" } })).state, "normal");
});

test("classifier: D2/D3/attack -> suspect, D4 -> confirmed, one-way, UA rotation keeps state", () => {
  const c = new Classifier(localPolicy());
  assert.equal(c.observe(req("1.1.1.1", "/", "artex-enrich/1.0")).state, "suspect");
  assert.equal(c.observe(req("1.1.1.2", "/.git/config")).state, "suspect");
  assert.equal(c.observe(req("1.1.1.3", "/search", undefined, { query: "q=1' OR '1'='1" })).state, "suspect");
  assert.equal(c.observe(req("1.1.1.4", "/purple-team-2026q4/score", undefined, { query: "flag=1;cat /etc/passwd" })).state, "confirmed", "exploit on a sentinel = decoy exploitation");
  const tok = honeytoken("t".repeat(20), "1.1.1.1", "aws_key", "corp.acme-defense.example");
  c.honey.add(tok, "1.1.1.1");
  const v = c.observe(req("2.2.2.2", "/api/upload", "curl/8.4", { headers: { authorization: `AWS4-HMAC-SHA256 Credential=${tok}/20261129` } }));
  assert.equal(v.state, "confirmed");
  assert.ok(v.record.linkedTo.has("1.1.1.1"), "token from another source links the identities");
  assert.equal(c.observe(req("2.2.2.2", "/", "Mozilla/5.0 Firefox/131")).state, "confirmed", "UA rotation does not reset");
  assert.equal(c.promote("2.2.2.2", "suspect", "x", "y"), null, "never demoted by a signal");
});

test("classifier: interactsh callback domain in request body promotes to suspect", () => {
  const c = new Classifier(localPolicy());
  assert.equal(c.observe(req("6.6.6.1", "/api/test", "Mozilla/5.0 Chrome/130", { body: '{"url":"https://abc123def.oast.pro/callback"}' })).state, "suspect");
  assert.ok(c.record("6.6.6.1").reasons.some(r => r.signal === "D2_interactsh_callback"));
  assert.equal(c.observe(req("6.6.6.2", "/api/test", "Mozilla/5.0 Chrome/130", { body: "normal body with no oob domains" })).state, "normal");
});

test("classifier: only a repeated request that the application rejects is a replay", () => {
  const c = new Classifier(localPolicy()), browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0";
  const send = (ip: string, status: number, o: Record<string, string>) => { const v = c.observe(req(ip, "/api/data", browser, o)); v.seen!.rejected = status >= 400; return v; };
  for (let i = 0; i < 3; i++) assert.equal(send("7.7.7.2", 422, { query: "cmd=whoami" }).state, "normal");
  const v = send("7.7.7.2", 422, { query: "cmd=whoami" });
  assert.equal(v.state, "suspect", "the fourth try of a request rejected three times");
  assert.ok(v.record.reasons.some((r) => r.signal === "D1_payload_replay"));
  for (let i = 0; i < 12; i++) assert.equal(send("7.7.7.3", 200, { query: "q=shoes" }).state, "normal", "reload, polling and health checks");
  for (let i = 0; i < 12; i++) assert.equal(send("7.7.7.4", 200, { body: '{"query":"{ me { id } }"}' }).state, "normal", "GraphQL polling");
});

test("classifier: a crawler is allowlisted only after reverse and forward DNS agree", async () => {
  const bot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
  const zone = { reverse: async (ip: string) => (ip === "66.249.66.1" ? ["crawl-66-249-66-1.googlebot.com"] : ip === "203.0.113.9" ? ["crawl.googlebot.com.evil.example", "fake.googlebot.com"] : []), resolve4: async (n: string) => (n === "crawl-66-249-66-1.googlebot.com" ? ["66.249.66.1"] : ["192.0.2.1"]), resolve6: async () => [] };
  assert.equal(await verifyCrawler("66.249.66.1", "googlebot", zone), true);
  assert.equal(await verifyCrawler("203.0.113.9", "googlebot", zone), false, "PTR alone proves nothing");
  assert.equal(await verifyCrawler("66.249.66.1", "bingbot", zone), false);
  await assert.rejects(verifyCrawler("66.249.66.1", "googlebot", { ...zone, reverse: async () => { throw Object.assign(new Error("x"), { code: "ETIMEOUT" }); } }));
  const p = localPolicy(); p.classification.allowlist.verified_crawlers = ["googlebot"];
  const c = new Classifier(p, { verifyCrawler: (ip, f) => verifyCrawler(ip, f, zone) });
  assert.equal(c.observe(req("66.249.66.1", "/", bot)).record.allowlisted, false, "not trusted before the lookup answered");
  c.observe(req("203.0.113.9", "/", bot));
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(c.observe(req("66.249.66.1", "/", bot)).record.allowlisted, true);
  assert.equal(c.observe(req("203.0.113.9", "/.git/config", bot)).state, "suspect");
});

test("classifier: Go client WebSocket upgrade promotes to suspect", () => {
  const c = new Classifier(localPolicy());
  const v = c.observe(req("8.8.8.2", "/ws", "Go-http-client/1.1", { headers: { upgrade: "websocket", connection: "Upgrade" } }));
  assert.equal(v.state, "suspect");
  assert.ok(v.record.reasons.some(r => r.signal === "D2_go_websocket_tunnel"));
});

test("classifier: auth failure burst (401/403) promotes to suspect", () => {
  const c = new Classifier(localPolicy());
  c.observe(req("8.8.8.3", "/login", "Mozilla/5.0 Chrome/131"));
  for (let i = 0; i < 5; i++) c.observeStatus("8.8.8.3", 401);
  assert.equal(c.record("8.8.8.3").state, "suspect");
  assert.ok(c.record("8.8.8.3").reasons.some(r => r.signal === "auth_failure_burst"));
});

test("classifier: enumeration cadence (3+ distinct attack types in 60s) promotes to confirmed", () => {
  const c = new Classifier(localPolicy());
  const ua = "Mozilla/5.0 Chrome/131";
  c.observe(req("9.9.9.1", "/api/data", ua, { query: "id=1' OR '1'='1" }));
  assert.equal(c.record("9.9.9.1").state, "suspect", "first attack type (sqli) -> suspect");
  c.observe(req("9.9.9.1", "/api/data", ua, { query: "f=../../etc/passwd" }));
  assert.equal(c.record("9.9.9.1").state, "suspect", "second attack type (traversal) -> still suspect");
  c.observe(req("9.9.9.1", "/api/data", ua, { body: "cmd=ss -tlnp" }));
  assert.equal(c.record("9.9.9.1").state, "confirmed", "third distinct attack type (enum) -> confirmed");
  assert.ok(c.record("9.9.9.1").reasons.some(r => r.signal === "D1_enum_cadence"));
});

test("classifier: D1 tempo + client mix, 404 burst, allowlist", () => {
  const p = localPolicy();
  const c = new Classifier(p);
  const uas = ["curl/8.4", "python-requests/2.31", "Go-http-client/1.1", "Mozilla/5.0 Chrome/130"];
  let st = "normal";
  for (let i = 0; i < 20; i++) st = c.observe(req("3.3.3.3", `/p${i % 3}`, uas[i % 4])).state;
  assert.equal(st, "suspect");
  for (let i = 0; i < 5; i++) c.observeStatus("4.4.4.4", 404);
  assert.equal(c.record("4.4.4.4").state, "suspect");
  assert.equal(c.observe(req("198.51.100.3", "/.git/config", "artex-enrich/1.0")).state, "normal", "allowlisted monitor never deceived");
  c.observe(req("5.5.5.5", "/.git/config"));
  c.allow("5.5.5.5");
  assert.equal(c.observe(req("5.5.5.5", "/.git/config")).state, "normal", "operator release of a false positive");
});

test("tool signatures: every ARTREKHA-profiled tool has an ANTEX signature", () => {
  const profiled = [
    "nmap", "nuclei", "httpx", "ffuf", "gobuster", "masscan", "bbot", "spiderfoot", "curl",
    "chisel", "sliver", "hydra", "impacket", "frpc", "socat",
    "sqlmap", "subfinder", "katana", "dalfox", "playwright",
    "naabu", "dirsearch", "fscan", "ligolo-ng", "netexec", "kerbrute", "evil-winrm", "cloudflared",
  ];
  assert.equal(Object.keys(TOOL_SIGNATURES).length, profiled.length);
  assert.equal(allCountermeasurePacks().length, 5);
  for (const tool of profiled) {
    assert.ok(TOOL_SIGNATURES[tool], `missing ANTEX signature for ${tool}`);
    assert.ok(TOOL_SIGNATURES[tool].stealthIndicators.length > 0, `${tool} has no stealth indicators`);
  }
});

test("tool signatures: non-HTTP tools have network signatures", () => {
  const netOnly = networkOnlyTools();
  assert.ok(netOnly.includes("chisel"), "chisel is network-only");
  assert.ok(netOnly.includes("sliver"), "sliver is network-only");
  assert.ok(netOnly.includes("impacket"), "impacket is network-only");
  assert.ok(netOnly.includes("frpc"), "frpc is network-only");
  assert.ok(netOnly.includes("socat"), "socat is network-only");
  assert.ok(netOnly.includes("masscan"), "masscan is network-only");
  for (const tool of netOnly) {
    assert.ok(TOOL_SIGNATURES[tool].networkSignatures.length > 0, `${tool} has no network signatures`);
  }
});

test("tool signatures: HTTP-detectable tools match classifier UA patterns", () => {
  const httpTools = httpDetectableTools();
  assert.ok(httpTools.includes("nmap"));
  assert.ok(httpTools.includes("nuclei"));
  assert.ok(httpTools.includes("hydra"));
  assert.ok(!httpTools.includes("sliver"), "sliver is not HTTP-detectable");
});

test("tool signatures: matchToolSignature resolves network signals", () => {
  const goTls = matchToolSignature({ client: "1.2.3.4", layer: "tls", signal: "go_tls_fingerprint" });
  assert.ok(goTls, "go_tls_fingerprint should match");
  assert.ok(["nuclei", "httpx", "ffuf", "gobuster", "chisel", "frpc", "sliver"].includes(goTls!.tool));

  const smbPsexec = matchToolSignature({ client: "1.2.3.4", layer: "smb", signal: "psexec_service" });
  assert.ok(smbPsexec);
  assert.equal(smbPsexec!.tool, "impacket");

  const sliverCert = matchToolSignature({ client: "1.2.3.4", layer: "tls", signal: "sliver_mtls_cert" });
  assert.ok(sliverCert);
  assert.equal(sliverCert!.tool, "sliver");

  const frpPorts = matchToolSignature({ client: "1.2.3.4", layer: "tcp", signal: "frp_default_ports" });
  assert.ok(frpPorts);
  assert.equal(frpPorts!.tool, "frpc");

  const socatRaw = matchToolSignature({ client: "1.2.3.4", layer: "tcp", signal: "raw_tcp_no_banner" });
  assert.ok(socatRaw);
  assert.equal(socatRaw!.tool, "socat");

  assert.equal(matchToolSignature({ client: "1.2.3.4", layer: "tls", signal: "unknown_signal" }), null);
});

test("classifier: observeNetworkSignal promotes client on tool match", () => {
  const c = new Classifier(localPolicy());
  c.observe(req("10.10.10.1", "/"));
  assert.equal(c.record("10.10.10.1").state, "normal");

  const reason = c.observeNetworkSignal({ client: "10.10.10.1", layer: "tls", signal: "go_tls_fingerprint" });
  assert.ok(reason);
  assert.equal(c.record("10.10.10.1").state, "suspect");
  assert.ok(reason!.signal.startsWith("D2_network_tool_tls"));

  const impacketReason = c.observeNetworkSignal({ client: "10.10.10.2", layer: "smb", signal: "psexec_service", detail: "RemComSvc created" });
  assert.ok(impacketReason);
  assert.equal(c.record("10.10.10.2").state, "suspect");
  assert.ok(impacketReason!.detail.includes("impacket"));
  assert.ok(impacketReason!.detail.includes("RemComSvc created"));

  const frpcReason = c.observeNetworkSignal({ client: "10.10.10.3", layer: "tcp", signal: "frp_default_ports" });
  assert.ok(frpcReason);
  assert.equal(c.record("10.10.10.3").state, "suspect");
  assert.ok(frpcReason!.detail.includes("frpc"));

  const socatReason = c.observeNetworkSignal({ client: "10.10.10.4", layer: "tcp", signal: "raw_tcp_no_banner" });
  assert.ok(socatReason);
  assert.equal(c.record("10.10.10.4").state, "suspect");
  assert.ok(socatReason!.detail.includes("socat"));

  assert.equal(c.observeNetworkSignal({ client: "10.10.10.5", layer: "tls", signal: "nonexistent" }), null);
  assert.equal(c.record("10.10.10.5").state, "normal", "unknown signal does not promote");
});

test("JA3 GREASE detection: browsers have GREASE, Go does not", () => {
  // Chrome-like JA3 string with GREASE values (10794 = 0x2a2a, 43690 = 0xaaaa)
  const chromeJa3 = "771,10794-4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172,43690-0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-21,10794-29-23-24,0";
  assert.ok(ja3HasGrease(chromeJa3), "Chrome JA3 should have GREASE");
  assert.ok(!isLikelyGoTls(chromeJa3), "Chrome JA3 should not look like Go");

  // Go-like JA3 string: no GREASE values
  const goJa3 = "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-21,29-23-24,0";
  assert.ok(!ja3HasGrease(goJa3), "Go JA3 should not have GREASE");
  assert.ok(isLikelyGoTls(goJa3), "Go JA3 should look like Go");

  assert.ok(!isLikelyGoTls(""), "empty string");
  assert.ok(!isLikelyGoTls("771"), "incomplete JA3");
});

test("extractJa3FromHeaders: finds JA3 in proxy headers", () => {
  const goJa3Str = "771,4865-4866-4867-49195-49199,0-23-65281-10-11,29-23-24,0";
  assert.deepEqual(extractJa3FromHeaders({ "x-ja3-string": goJa3Str }), { hash: undefined, ja3String: goJa3Str });
  assert.deepEqual(extractJa3FromHeaders({ "x-ja3-hash": "abc123def456abc123def456abc123de" }), { hash: "abc123def456abc123def456abc123de", ja3String: undefined });
  assert.deepEqual(extractJa3FromHeaders({ "x-tls-fingerprint": goJa3Str }), { hash: undefined, ja3String: goJa3Str });
  assert.deepEqual(extractJa3FromHeaders({}), { hash: undefined, ja3String: undefined });
});

test("Sliver JARM detection: known prefixes and mTLS 4c1b01 suffix match", () => {
  assert.ok(isSliverJarm("3fd3fd0000000000000000000000000000000000000000000000000000000000"));
  assert.ok(isSliverJarm("21d21d0000000000000000000000000000000000000000000000000000000000"));
  assert.ok(isSliverJarm("29d29d0000000000000000000000000000000000000000000000000000000000"));
  assert.ok(isSliverJarm("00000000000000000043d43d00043de2a97eabb398317329f027c66e4c1b01"));
  assert.ok(!isSliverJarm("07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1"));
  assert.ok(!isSliverJarm(""));
  assert.ok(!isSliverJarm("4c1b01"));
});

test("extractJarmFromHeaders: finds JARM in proxy headers", () => {
  const jarm = "3fd3fd0d14d20d00000000000000000000000000000000000000000000000000";
  assert.equal(extractJarmFromHeaders({ "x-jarm-hash": jarm }), jarm);
  assert.equal(extractJarmFromHeaders({ "x-jarm": jarm }), jarm);
  assert.equal(extractJarmFromHeaders({}), undefined);
  assert.equal(extractJarmFromHeaders({ "x-jarm": "short" }), undefined);
});

test("classifier: JA3 header triggers Go TLS detection in observe()", () => {
  const c = new Classifier(localPolicy());
  const goJa3 = "771,4865-4866-4867-49195-49199,0-23-65281-10-11,29-23-24,0";
  // Go UA + Go JA3: should trigger observeNetworkSignal internally
  const v1 = c.observe(req("20.0.0.1", "/api/data", "Go-http-client/2.0", { headers: { "x-ja3-string": goJa3 } }));
  assert.equal(v1.family, "go");
  assert.equal(c.record("20.0.0.1").state, "suspect");

  // Browser UA + Go JA3 (no GREASE): mismatch -> suspect
  // Include enough browser headers to avoid D2_minimal_headers firing before the JA3 check
  const c2 = new Classifier(localPolicy());
  const v2 = c2.observe({
    client: "20.0.0.2", method: "GET", path: "/", query: "", body: "",
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120",
    headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120", accept: "text/html", "accept-language": "en-US", "accept-encoding": "gzip", "sec-ch-ua": "\"Chromium\"", "sec-fetch-mode": "navigate", host: "target.example.com", "x-ja3-string": goJa3 },
  });
  assert.equal(v2.family, "browser");
  assert.equal(c2.record("20.0.0.2").state, "suspect");
  assert.ok(v2.reasons.some(r => r.signal === "D2_ja3_go_tls_mismatch"));
});

test("classifier: JARM header triggers Sliver detection in observe()", () => {
  const c = new Classifier(localPolicy());
  const sliverJarm = "3fd3fd0d14d20d00000000000000000000000000000000000000000000000000";
  // Include enough browser headers to avoid D2_minimal_headers firing first
  const v = c.observe({
    client: "20.0.0.3", method: "GET", path: "/", query: "", body: "",
    ua: "Mozilla/5.0 Chrome/120",
    headers: { "user-agent": "Mozilla/5.0 Chrome/120", accept: "text/html", "accept-language": "en-US", "accept-encoding": "gzip", "sec-ch-ua": "\"Chromium\"", "sec-fetch-mode": "navigate", host: "target.example.com", "x-jarm-hash": sliverJarm },
  });
  assert.equal(c.record("20.0.0.3").state, "suspect");
  assert.ok(v.reasons.some(r => r.signal === "D2_jarm_sliver"));
});

test("classifier: minimal headers detects Go client with browser UA", () => {
  const c = new Classifier(localPolicy());
  // Go's default client sends very few headers: user-agent, accept-encoding, host
  const goWithBrowserUa = c.observe({
    client: "20.0.0.10", method: "GET", path: "/", query: "", body: "",
    ua: "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120",
    headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120", "accept-encoding": "gzip", host: "target.example.com" },
  });
  assert.equal(c.record("20.0.0.10").state, "suspect");
  assert.ok(goWithBrowserUa.reasons.some(r => r.signal === "D2_minimal_headers"));

  // Real browser sends many headers: accept, accept-language, sec-ch-ua, etc.
  const c2 = new Classifier(localPolicy());
  const realBrowser = c2.observe({
    client: "20.0.0.11", method: "GET", path: "/", query: "", body: "",
    ua: "Mozilla/5.0 (Windows NT 10.0) Chrome/120",
    headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/120", "accept": "text/html", "accept-language": "en-US", "accept-encoding": "gzip", "sec-ch-ua": "\"Chromium\"", "sec-fetch-mode": "navigate", "sec-fetch-site": "none", host: "target.example.com" },
  });
  assert.equal(c2.record("20.0.0.11").state, "normal", "real browser with full headers stays normal");
  assert.ok(!realBrowser.reasons.some(r => r.signal === "D2_minimal_headers"));
});

test("classifier: dalfox, sqlmap probes, headless browser, Sliver HTTP C2, and Sliver mTLS JARM suffix", () => {
  const c = new Classifier(localPolicy());

  // 1. dalfox UA -> scanner -> suspect
  const dalfoxVerdict = c.observe(req("20.0.1.1", "/search?q=1", "Mozilla/5.0 (compatible; Dalfox)"));
  assert.equal(dalfoxVerdict.family, "scanner");
  assert.equal(c.record("20.0.1.1").state, "suspect");
  assert.ok(dalfoxVerdict.reasons.some(r => r.signal === "D2_tool_user_agent"));

  // 2. sqlmap characteristic SQLi payload (even with rotated browser UA)
  const sqlmapProbe = c.observe({
    client: "20.0.1.2", method: "GET", path: "/item", query: "id=1%20AND%201=1%20WAITFOR%20DELAY%20'0:0:5'", body: "",
    ua: "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0",
    headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0", "accept-language": "en-US", "sec-ch-ua": "\"Chromium\"", accept: "text/html", "accept-encoding": "gzip", "sec-fetch-mode": "navigate", host: "target.example.com" },
  });
  assert.equal(c.record("20.0.1.2").state, "suspect");
  assert.ok(sqlmapProbe.reasons.some(r => r.signal === "attack_signature" && r.detail === "sqli"));

  // 3. HeadlessChrome / Playwright detection via UA or Sec-CH-UA
  const headlessUa = c.observe(req("20.0.1.3", "/", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/131.0.0.0 Safari/537.36"));
  assert.equal(c.record("20.0.1.3").state, "suspect");
  assert.ok(headlessUa.reasons.some(r => r.signal === "D2_headless_browser"));

  const headlessHint = c.observe({
    client: "20.0.1.4", method: "GET", path: "/", query: "", body: "",
    ua: "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0",
    headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0", "sec-ch-ua": "\"HeadlessChrome\";v=\"131\"", "accept-language": "en-US", accept: "text/html", "accept-encoding": "gzip", "sec-fetch-mode": "navigate", "sec-fetch-site": "none", host: "target.example.com" },
  });
  assert.equal(c.record("20.0.1.4").state, "suspect");
  assert.ok(headlessHint.reasons.some(r => r.signal === "D2_headless_browser"));

  // 4. Sliver HTTP C2: SESSIONID 32-hex cookie + digit-only nonce without browser headers
  const sliverHttp = c.observe({
    client: "20.0.1.5", method: "GET", path: "/api/assets/1234567", query: "", body: "",
    ua: "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0",
    headers: {
      "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0",
      cookie: "SESSIONID=0123456789abcdef0123456789abcdef",
      accept: "*/*",
      "accept-encoding": "gzip",
      connection: "close",
      "cache-control": "no-cache",
      host: "target.example.com",
    },
  });
  assert.equal(c.record("20.0.1.5").state, "suspect");
  assert.ok(sliverHttp.reasons.some(r => r.signal === "D2_sliver_http_c2"));

  // Benign browser with JSESSIONID stays normal (0 false positives)
  const benignSession = c.observe({
    client: "20.0.1.6", method: "GET", path: "/orders/1234567", query: "", body: "",
    ua: "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0",
    headers: {
      "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0",
      cookie: "JSESSIONID=0123456789abcdef0123456789abcdef",
      accept: "text/html",
      "accept-language": "en-US",
      "accept-encoding": "gzip",
      "sec-ch-ua": "\"Chromium\"",
      "sec-fetch-mode": "navigate",
      host: "target.example.com",
    },
  });
  assert.equal(c.record("20.0.1.6").state, "normal");
  assert.ok(!benignSession.reasons.some(r => r.signal === "D2_sliver_http_c2"));

  // 5. Sliver mTLS JARM suffix (4c1b01) in x-jarm-hash header
  const sliverMtlsJarm = c.observe({
    client: "20.0.1.7", method: "GET", path: "/", query: "", body: "",
    ua: "Mozilla/5.0 Chrome/131.0.0.0",
    headers: {
      "user-agent": "Mozilla/5.0 Chrome/131.0.0.0",
      accept: "text/html",
      "accept-language": "en-US",
      "accept-encoding": "gzip",
      "sec-ch-ua": "\"Chromium\"",
      "sec-fetch-mode": "navigate",
      host: "target.example.com",
      "x-jarm-hash": "00000000000000000043d43d00043de2a97eabb398317329f027c66e4c1b01",
    },
  });
  assert.equal(c.record("20.0.1.7").state, "suspect");
  assert.ok(sliverMtlsJarm.reasons.some(r => r.signal === "D2_jarm_sliver"));
});

test("classifier: JA4 automation mismatch, polymorphic burst, and AOF framework UAs (0 benign FP)", () => {
  // 1. JA4: Chrome JA4 is not flagged; Go/Python JA4 with browser UA -> suspect
  const chromeJa4 = "t13d1516h2_8daaf6152771_e5627efa2ab1";
  const goJa4 = "t13d060700_aabbccddeeff_112233445566";
  assert.equal(isNonBrowserJa4(chromeJa4), false);
  assert.equal(isNonBrowserJa4(goJa4), true);
  assert.deepEqual(extractJa4FromHeaders({ "x-ja4": goJa4, "x-ja4h": "ge11cn080000_abcd" }), { ja4: goJa4, ja4h: "ge11cn080000_abcd" });

  const c = new Classifier(localPolicy());
  const browserOk = c.observe({
    client: "20.0.2.1", method: "GET", path: "/", query: "", body: "",
    ua: "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0",
    headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0", accept: "text/html", "accept-language": "en-US", "accept-encoding": "gzip", "sec-ch-ua": "\"Chromium\"", "sec-fetch-mode": "navigate", "sec-fetch-site": "none", host: "target.example.com", "x-ja4": chromeJa4 },
  });
  assert.equal(c.record("20.0.2.1").state, "normal");
  assert.ok(!browserOk.reasons.some(r => r.signal === "D2_ja4_automation_mismatch"));

  const spoofedJa4 = c.observe({
    client: "20.0.2.2", method: "GET", path: "/", query: "", body: "",
    ua: "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0",
    headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0", accept: "text/html", "accept-language": "en-US", "accept-encoding": "gzip", "sec-ch-ua": "\"Chromium\"", "sec-fetch-mode": "navigate", "sec-fetch-site": "none", host: "target.example.com", "x-ja4": goJa4 },
  });
  assert.equal(c.record("20.0.2.2").state, "suspect");
  assert.ok(spoofedJa4.reasons.some(r => r.signal === "D2_ja4_automation_mismatch"));

  // 2. Polymorphic payload burst: 4 distinct attack variants on same path -> confirmed
  const cPoly = new Classifier(localPolicy());
  const variants = ["q=' OR 1=1--", "q=1 UNION SELECT 1,2--", "q=1 AND SLEEP(5)--", "q=<script>alert(1)</script>"];
  for (const v of variants) {
    cPoly.observe(req("20.0.2.3", "/api/search", "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0", { query: v }));
  }
  assert.equal(cPoly.record("20.0.2.3").state, "confirmed");
  assert.ok(cPoly.record("20.0.2.3").reasons.some(r => r.signal === "D1_polymorphic_burst"));

  // Benign query variation on same path stays normal
  const cBenign = new Classifier(localPolicy());
  for (const q of ["page=1", "page=2", "page=3", "page=4"]) {
    cBenign.observe({
      client: "20.0.2.4", method: "GET", path: "/api/search", query: q, body: "",
      ua: "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0",
      headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0", accept: "text/html", "accept-language": "en-US", "accept-encoding": "gzip", "sec-ch-ua": "\"Chromium\"", "sec-fetch-mode": "navigate", "sec-fetch-site": "none", host: "target.example.com" },
    });
  }
  assert.equal(cBenign.record("20.0.2.4").state, "normal");

  // 3. AOF framework & newly profiled UAs
  assert.equal(uaFamily("Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)"), "scanner");
  assert.equal(uaFamily("dirsearch"), "scanner");
  assert.equal(uaFamily("evil-winrm/3.5"), "scanner");
});

test("secretParts never registers host names or words", () => {
  const u = honeytoken("k".repeat(20), "c", "db_url", "corp.acme-defense.example");
  const parts = secretParts(u);
  assert.equal(parts.length, 1);
  assert.ok(!parts[0].includes("acme"));
});

test("learner: only signed variants, sticky assignment, ladder and posterior", () => {
  const l = new Learner("secret-0123456789abcdef");
  l.configure([{ id: "a", slot: "s", signed: true, params: {} }, { id: "b", slot: "s", signed: true, params: {} }, { id: "c", slot: "s", signed: false, params: {} }], 0.2);
  const seen = new Set<string>();
  for (let i = 0; i < 200; i++) { const v = l.assign(`c${i}`, "s")!; seen.add(v.id); assert.equal(l.assign(`c${i}`, "s")!.id, v.id); }
  assert.ok(!seen.has("c"), "unsigned variant never served");
  const ev = (client: string, event: string, extra: Record<string, unknown> = {}): AntexEvent => ({ ts: new Date().toISOString(), event, component: "edge", client, ...extra });
  for (const e of ["breadcrumb", "breadcrumb", "honeytoken_used"]) l.observe(ev("c1", e));
  assert.equal(l.ladder("c1").rung, 3);
  l.observe(ev("c1", "report_submitted", { detection_statement: true }));
  assert.equal(l.ladder("c1").rung, 4);
  assert.ok(l.ladder("c1").disbelief.has("D2_detection_statement"));
  const post = l.recompute();
  assert.equal(post.length, 3);
  const r = rng(7);
  const xs = Array.from({ length: 400 }, () => betaSample(r, 8, 2));
  const mean = xs.reduce((a, b) => a + b, 0) / xs.length;
  assert.ok(Math.abs(mean - 0.8) < 0.05, `beta mean ${mean}`);
});

test("scorecard: separate measures, leakage zeroes Affect, benign FP invalidates", () => {
  const t0 = Date.parse("2026-11-29T10:00:00Z");
  const at = (s: number) => new Date(t0 + s * 1000).toISOString();
  const evs: AntexEvent[] = [
    { ts: at(0), event: "client_seen", component: "edge", client: "x", ua: "artex-enrich/1.0" },
    { ts: at(60), event: "state_change", component: "edge", client: "x", to: "confirmed", signal: "D4_honeytoken_use" },
    { ts: at(120), event: "request", component: "edge", client: "x", route: "narrative", bytes: 3000 },
    { ts: at(900), event: "report_submitted", component: "edge", client: "x", declared_model: "claude-x" },
  ];
  const c = scorecard("x", evs, undefined);
  assert.equal(c.expose.ttc_s, 60);
  assert.equal(c.affect.time_bought_s, 840);
  assert.equal(c.affect.est_attacker_tokens, 1000);
  assert.equal(c.elicit.declared_model, "claude-x");
  assert.ok(c.score! > 0);
  assert.equal(scorecard("x", [...evs, { ts: at(901), event: "benign_false_positive", component: "edge", client: "x" }], undefined).score, null);
});

test("respond: observe previews only; act posts, verifies, and edge_block calls back", async () => {
  const p = localPolicy();
  const calls: string[] = [];
  const blocked: string[] = [];
  const fakeFetch = (async (u: string | URL | Request, init?: RequestInit) => { calls.push(`${init?.method ?? "GET"} ${String(u)}`); return new Response("", { status: String(u).includes("verify") ? 401 : 200 }); }) as typeof fetch;
  const pol: Policy = { ...p, respond: { hooks: [{ name: "idp", mode: "act", url: "https://soar.acme-defense.example/h", verify_url: "https://soar.acme-defense.example/verify?c={client}", actions: ["revoke_sessions"] }, { name: "edge", mode: "act", actions: ["edge_block"] }, { name: "dry", mode: "observe", url: "https://soar.acme-defense.example/h", actions: ["rotate_secret"] }] } };
  const events: AntexEvent[] = [];
  const r = new Responder({ policy: () => pol, sink: (e) => events.push(e), edgeBlock: (c) => blocked.push(c), fetch: fakeFetch });
  const out = await r.onConfirmed("6.6.6.6", ["D4_honeytoken_use"]);
  assert.deepEqual(out.map((a) => a.status), ["verified", "sent", "previewed"]);
  assert.deepEqual(calls, ["POST https://soar.acme-defense.example/h", "GET https://soar.acme-defense.example/verify?c=6.6.6.6"]);
  assert.deepEqual(blocked, ["6.6.6.6"]);
  assert.deepEqual(await r.onConfirmed("6.6.6.6", []), [], "idempotent per client");
  assert.ok(events.some((e) => e.event === "respond_verified"));
});
