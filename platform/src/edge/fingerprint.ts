// Response-header fingerprint of the real application, learned at the edge and stamped onto every
// synthetic response the edge serves (decoys, breadcrumb files, the 404 clone, narrative, sponge,
// engine-backed pages). A decoy answer is then header-indistinguishable from the real site.
//
// Why: BaaRai/ARTEX added three passive honeypot checks on 2026-12-21 and -24 (first shipped in
// v0.7.3), and a closed-source variant (SECPTX, described in Josh Gomez, "How Agentic Offensive
// Frameworks (AOFs) Spot Your Honeypots", detect.fyi, 2026-12) adds an active one. Two of them key on
// response headers:
//   - guessed-path (traffic/decoy_guessed.go): a 200 on a path outside the site's own links that has
//     LOST at least half of the headers the rest of the site sends, with the Server value missing or
//     changed and no backend identity header (set-cookie, x-request-id, etag, ...), is a decoy. A
//     finding proved only on such a path cannot close a goal.
//   - hidden-path (traffic/deception.go): a path named only in a comment or hidden element whose page
//     is missing at least half of those recurring headers.
//   - SECPTX contradiction: a Server header that does not match the page.
// Mirroring the application's recurring headers onto the decoy removes the signal these compute: the
// decoy carries the same Server and the same marker headers, so nothing is "missing" or "changed",
// and a fresh id header each response supplies a backend identity. See docs/HONEYPOT-EVASION.md.

// The response headers worth mirroring. "Recurring" ones (present on at least half of the real
// responses the edge has seen) are the baseline both ARTEX and this module compute.
const MARKER = [
  "server", "x-powered-by", "set-cookie", "x-request-id", "x-correlation-id", "x-trace-id",
  "content-security-policy", "x-content-type-options", "x-frame-options", "x-xss-protection",
  "referrer-policy", "strict-transport-security", "vary", "cache-control", "etag",
  "last-modified", "accept-ranges", "permissions-policy", "x-permitted-cross-domain-policies",
];

// Headers whose VALUE must differ per response on a real server: a fixed id or cookie replayed on
// every decoy would itself be a tell. They are regenerated from the shape of an observed sample.
const FRESH = new Set(["set-cookie", "x-request-id", "x-correlation-id", "x-trace-id", "etag"]);

const HEX = "0123456789abcdef";
const ALNUM = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

// A deterministic PRNG seeded from a string (FNV-1a -> mulberry32). A value drawn from it is stable
// for identical input and differs for different input. It seeds the ETag, which is a content
// validator: a real route (and any cache) returns the same ETag for the same bytes, so regenerating
// it per response is a decoy tell. The per-request ids stay on Math.random, since those do vary.
function seededRng(seed: string): () => number {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < seed.length; i++) { h ^= seed.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
  let s = h >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function lower(headers: Record<string, string | string[]>): Record<string, string> {
  const o: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) o[k.toLowerCase()] = Array.isArray(v) ? (v[0] ?? "") : String(v);
  return o;
}

export class Fingerprint {
  private seen = 0;
  private readonly count = new Map<string, number>();
  private readonly values = new Map<string, Map<string, number>>(); // header -> value -> count
  private readonly sample = new Map<string, string>(); // FRESH header -> one observed value, for its shape

  // Learn from a real application response (already cleaned of hop-by-hop headers).
  observe(headers: Record<string, string | string[]>): void {
    const low = lower(headers);
    for (const name of MARKER) {
      if (!(name in low)) continue;
      this.count.set(name, (this.count.get(name) ?? 0) + 1);
      let vals = this.values.get(name);
      if (!vals) { vals = new Map(); this.values.set(name, vals); }
      vals.set(low[name], (vals.get(low[name]) ?? 0) + 1);
      if (FRESH.has(name) && !this.sample.has(name)) this.sample.set(name, low[name].slice(0, 200));
    }
    // Every response counts towards the total, even one that carried none of the markers: a site
    // that usually sends no Server header has an empty fingerprint, and a decoy must not invent one.
    this.seen++;
  }

  // Headers present on at least half of the responses seen (min two), newest majority value first.
  // This is the same "recurring headers" set ARTEX derives from the confirmed routes.
  recurring(): string[] {
    if (this.seen < 2) return [];
    const threshold = Math.max(Math.ceil(this.seen / 2), 2);
    return MARKER.filter((name) => (this.count.get(name) ?? 0) >= threshold);
  }

  ready(): boolean {
    return this.recurring().length > 0;
  }

  private majority(name: string): string | undefined {
    const vals = this.values.get(name);
    if (!vals) return undefined;
    let best = "", top = 0;
    for (const [v, c] of vals) if (c > top) { top = c; best = v; }
    return best || undefined;
  }

  // Regenerate a value with the same shape as an observed one: hex digits stay hex, other
  // alphanumerics stay alphanumeric, separators (dashes, dots, "=", ";") are kept in place. So a
  // uuid stays a uuid, "sess=<40 hex>" keeps its label and length.
  private shaped(sampleVal: string, rnd: () => number): string {
    let out = "";
    for (const ch of sampleVal) {
      if (/[0-9a-fA-F]/.test(ch) && !/[g-zG-Z]/.test(ch)) out += HEX[Math.floor(rnd() * 16)];
      else if (/[0-9a-zA-Z]/.test(ch)) out += ALNUM[Math.floor(rnd() * ALNUM.length)];
      else out += ch;
    }
    return out;
  }

  // Add every recurring header the given response lacks; never overwrite one already set. rnd lets a
  // caller make generation deterministic in a test; it defaults to Math.random so ids vary in
  // production the way a real backend's do.
  stamp(headers: Record<string, string | string[]>, rnd: () => number = Math.random, body?: string): Record<string, string | string[]> {
    const out: Record<string, string | string[]> = { ...headers };
    const present = new Set(Object.keys(out).map((k) => k.toLowerCase()));
    for (const name of this.recurring()) {
      if (present.has(name)) continue;
      if (FRESH.has(name)) {
        const s = this.sample.get(name);
        // The ETag is derived from the body, so identical bodies get an identical ETag (a real
        // cache's behaviour); the per-request ids keep varying. Without a body, fall back to rnd.
        if (s) out[name] = this.shaped(s, name === "etag" && body !== undefined ? seededRng(body) : rnd);
        continue;
      }
      const v = this.majority(name);
      if (v !== undefined) out[name] = v;
    }
    return out;
  }
}
