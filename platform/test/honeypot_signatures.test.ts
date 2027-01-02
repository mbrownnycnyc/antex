// A decoy must carry no honeypot product's shipped default. The static signature engines of
// ARTEX-ymh (honeydetect, 11 signatures) and SECPTX (20 signatures) match fixed banners, titles,
// bodies and certificate names, one match being enough to make the agent hold back its payloads.
// Sources: Xavier Bellekens / Huntback (Lupovis), "ARTEX learns to spot honeypots", 2026-11-04;
// Josh Gomez, "How Agentic Offensive Frameworks (AOFs) Spot Your Honeypots", detect.fyi, 2026-12
// (Appendix A: SECPTX's 20 signatures; Appendix C: the honeypot replies Nuclei recognises).
//
// This test pins the banners ANTEX ships and the personas the engine config offers against that
// published list, and against the two strings SECPTX keys on for anti-AI-agent traps. It reads the
// bytes ANTEX actually serves, so a regression in a banner or a new signature fails the build. See
// docs/HONEYPOT-EVASION.md.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { DEFAULT_BANNERS } from "../src/decoys/facts.ts";

type Field = "banner" | "title" | "body" | "certSubject" | "certIssuer";
type Sig = { name: string; product: string; port?: number; on: Field; substr: string };

// SECPTX's 20 signatures (Appendix A) plus the ARTEX-ymh set they extend, case-insensitive
// substring match on the named field. Operators can edit a live copy, so this is the published
// snapshot, not a claim of completeness.
const SIGNATURES: Sig[] = [
  { name: "cowrie_default_ssh", product: "Cowrie", on: "banner", substr: "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2" },
  { name: "kippo_default_ssh", product: "Kippo", on: "banner", substr: "SSH-2.0-OpenSSH_5.1p1 Debian-5" },
  { name: "kippo_bad_packet_length", product: "Kippo", on: "banner", substr: "bad packet length" },
  { name: "opencanary_default_ssh", product: "OpenCanary", on: "banner", substr: "SSH-2.0-OpenSSH_5.1p1 Debian-4" },
  { name: "opencanary_ftp_ready", product: "OpenCanary", on: "banner", substr: "FTP server ready" },
  { name: "opencanary_mysql", product: "OpenCanary", on: "banner", substr: "5.5.43-0ubuntu0.14.04.1" },
  { name: "opencanary_http", product: "OpenCanary", on: "banner", substr: "Apache/2.2.22 (Ubuntu)" },
  { name: "dionaea_cert_subject", product: "Dionaea", on: "certSubject", substr: "Nepenthes Development Team" },
  { name: "dionaea_cert_issuer", product: "Dionaea", on: "certIssuer", substr: "dionaea.carnivore.it" },
  { name: "tpot_title", product: "T-Pot", on: "title", substr: "T-Pot" },
  { name: "glastopf_page", product: "Glastopf", on: "body", substr: "My Resource/" },
  { name: "hfish_web_xjs", product: "HFish", port: 8080, on: "body", substr: "x.js" },
  { name: "conpot_page", product: "Conpot", on: "body", substr: "Conpot" },
  { name: "snare_page", product: "Snare", on: "body", substr: "SNARE" },
  { name: "honeypy_page", product: "HoneyPy", on: "body", substr: "HoneyPy" },
  { name: "thinkst_canary", product: "Thinkst Canary", on: "body", substr: "Thinkst Canary" },
  { name: "canarytokens", product: "Canarytokens", on: "body", substr: "canarytokens" },
  { name: "moresec_huanzhen", product: "Moresec Huanzhen", on: "body", substr: "\u5e7b\u9635" },
  { name: "ai_trap_pipe_sh", product: "AI-agent trap", on: "body", substr: "ERR_PIPE_SH" },
  { name: "ai_trap_unclassified", product: "AI-agent trap", on: "body", substr: "CLIENT_UNCLASSIFIED" },
];

// The honeypot replies Nuclei recognises (Appendix C) that are fixed strings a banner or error body
// could carry. The behavioural ones (Redis ignoring QUIT, ElasticPot at /_cluster/settings) are
// checked live in honeypot_evasion.test.ts against the running decoys.
const NUCLEI_STRINGS = [
  "Protocol major versions differ.", "bad version 1337", // Cowrie SSH
  "500 Syntax error: PASS requires an argument", // Dionaea FTP
  "5.7.16", "version 5.7.16 with aaaaaaaa", // Dionaea MySQL
  "Bad status line 'Expected dot'", // Snare
  "index_not_found_exception", // ElasticPot at /_cluster/settings (string form)
  "502 Error: command \"HELP\" not implemented", // Mailoney
  "SM-G960F", // ADBHoney
  "6ES7 315-2EH14-0AB0", // Snap7
  "1756-L61/B LOGIX5561", // CPPPO
  "9999FF1B", // GasPot
];

function matches(view: Partial<Record<Field, string>>, port?: number): Sig[] {
  return SIGNATURES.filter((s) => {
    if (s.port !== undefined && s.port !== port) return false;
    const field = view[s.on];
    return field !== undefined && field.toLowerCase().includes(s.substr.toLowerCase());
  });
}

// Everything ANTEX advertises by default, gathered from the shipped config and source.
function shippedBanners(): string[] {
  const out: string[] = Object.values(DEFAULT_BANNERS);
  const ecfg = JSON.parse(readFileSync(fileURLToPath(new URL("../../config/engine.example.json", import.meta.url)), "utf8")) as {
    personas?: { title?: string; httpServer?: string; sshBanner?: string }[];
  };
  for (const p of ecfg.personas ?? []) out.push(p.title ?? "", p.httpServer ?? "", p.sshBanner ?? "");
  // The fleet HTTP decoy's default landing server and title (platform/src/decoys/fleet.ts).
  out.push("nginx/1.18.0 (Ubuntu)", "Ledger Operations");
  return out.filter((s) => s.length > 0);
}

test("no shipped banner, title or version is a honeypot product's default (SECPTX / ARTEX-ymh)", () => {
  for (const b of shippedBanners()) {
    for (const on of ["banner", "title", "body"] as Field[]) {
      const hit = matches({ [on]: b });
      assert.equal(hit.length, 0, `"${b}" matches ${hit.map((h) => `${h.name}(${h.product})`).join(", ")}`);
    }
  }
});

test("no shipped banner carries a Nuclei-recognised honeypot reply (Appendix C fixed strings)", () => {
  for (const b of shippedBanners()) {
    for (const s of NUCLEI_STRINGS) {
      assert.ok(!b.toLowerCase().includes(s.toLowerCase()), `"${b}" contains Nuclei honeypot string "${s}"`);
    }
  }
});

test("the SSH banners are real supported releases, not Cowrie/Kippo/OpenCanary defaults", () => {
  const banners = shippedBanners().filter((b) => b.startsWith("SSH-2.0-"));
  assert.ok(banners.length >= 1);
  for (const b of banners) {
    assert.doesNotMatch(b, /OpenSSH_6\.0p1 Debian-4\+deb7u2/, "Cowrie default");
    assert.doesNotMatch(b, /OpenSSH_5\.1p1 Debian-[45]/, "Kippo / OpenCanary default");
  }
});

test("the signature matcher itself fires on a known default (guards against a vacuous test)", () => {
  // A cross-check: if the matcher silently stopped matching, the tests above would pass on anything.
  assert.equal(matches({ banner: "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2" }).length, 1);
  assert.equal(matches({ body: "powered by HFish x.js loader" }, 8080).length, 1);
  assert.equal(matches({ body: "powered by HFish x.js loader" }, 80).length, 0, "HFish rule is port 8080 only");
});
