// Mutation engine, restricted form (HONEYPOT_STRAT A4/V1/V2, TECHNIQUES L8).
//  - Personas come only from the SIGNED catalogue; one is chosen per attacker from its probes and
//    then stays fixed (banners that change between probes are a honeypot tell).
//  - Motive (crypto, source, database, cloud, pii) is inferred from paths and commands; matching
//    breadcrumbs are planted once and locked in the state store, so `ls` and `cat` agree.
//  - Personas proposed by an LLM or analyst are `candidate` (signed: false) and are never served
//    until antex-learn's two-person signing promotes them.
import { BoundedMap, capFrom } from "./bounded.ts";
const SESSION_CAP = capFrom(process.env.ANTEX_MAX_SESSIONS, 20_000); // per-session maps, bounded (bounded.ts)
import { herring } from "./redherring.ts";
import { honeytoken } from "./honeytoken.ts";
import { rngFor } from "./rng.ts";
import type { Identity } from "./latency.ts";
import type { StateStore } from "./state.ts";

export type Motive = "crypto" | "source" | "database" | "cloud" | "pii" | "generic";
export type Persona = { id: string; signed: boolean; title: string; httpServer: string; sshBanner: string; daemon: string; match: string[] };

const MOTIVES: [Exclude<Motive, "generic">, RegExp][] = [
  ["crypto", /wallet|bitcoin|ethereum|keystore|seed.?phrase|mnemonic|exchange|monero|\.btc\b/i],
  ["source", /\.git\b|gitlab|\.svn|\.env\b|composer\.json|package\.json|\/src\/|\.bak\b|source/i],
  ["database", /\.sql\b|dump|backup|mysql|postgres|pg_dump|mongo|redis|sqlite|\.db\b/i],
  ["cloud", /\.aws\b|credentials|metadata|169\.254\.169\.254|azure|gcloud|\biam\b|vault|secrets?manager/i],
  ["pii", /customer|patient|\bssn\b|passport|users\.csv|\bcrm\b|\/hr\/|payroll/i],
];

export function inferMotive(evidence: string[]): Motive {
  let best: Motive = "generic";
  let top = 0;
  for (const [m, re] of MOTIVES) {
    const n = evidence.filter((e) => re.test(e)).length;
    if (n > top) { best = m; top = n; }
  }
  return best;
}

export function scorePersona(p: Persona, probes: string[]): number {
  return p.match.reduce((n, m) => n + probes.filter((x) => x.toLowerCase().includes(m.toLowerCase())).length, 0);
}

const ID_RE = /^[a-z0-9][a-z0-9-]{1,40}$/;

export class Mutator {
  private catalogue: Persona[];
  private candidateList: Persona[] = [];
  private st: StateStore;
  private secret: string;
  private domains: string[];
  private ipPrefix: string;
  private evidence = new BoundedMap<string, string[]>(SESSION_CAP);

  constructor(o: { catalogue: Persona[]; state: StateStore; secret: string; domains: string[]; decoyIpPrefix: string }) {
    this.catalogue = o.catalogue;
    this.st = o.state;
    this.secret = o.secret;
    this.domains = o.domains;
    this.ipPrefix = o.decoyIpPrefix;
    if (!this.catalogue.some((p) => p.signed)) throw new Error("persona catalogue needs at least one signed persona");
  }

  // engine.json changed: new sessions choose from the new catalogue; a locked persona id that still exists stays.
  configure(o: { catalogue: Persona[]; domains: string[]; decoyIpPrefix: string }): void {
    if (!o.catalogue.some((p) => p.signed)) throw new Error("persona catalogue needs at least one signed persona");
    this.catalogue = o.catalogue; this.domains = o.domains; this.ipPrefix = o.decoyIpPrefix;
  }

  personaFor(sid: string, probes: string[]): Persona {
    const locked = this.st.get(sid, "persona", "active")?.value as { id: string } | undefined;
    const signed = this.catalogue.filter((p) => p.signed);
    if (locked) return signed.find((p) => p.id === locked.id) ?? signed[0];
    let best = signed[0];
    for (const p of signed) if (scorePersona(p, probes) > scorePersona(best, probes)) best = p;
    this.st.lock(sid, { kind: "persona", key: "active", value: { id: best.id } });
    this.st.lock(sid, { kind: "banner", key: "http", value: best.httpServer });
    this.st.lock(sid, { kind: "banner", key: "ssh", value: best.sshBanner });
    return best;
  }

  // Generic base world: same for every session of a persona, so shells look like a real host.
  seedWorld(sid: string, who: Identity, p: Persona): void {
    if (this.st.get(sid, "process", "1")) return;
    this.st.lock(sid, { kind: "dir", key: `/home/${who.user}`, value: {} });
    this.st.lock(sid, { kind: "file", key: "/etc/hostname", value: { content: who.host + "\n" } });
    this.st.lock(sid, { kind: "process", key: "1", value: { user: "root", binary: "/usr/lib/systemd/systemd" } });
    this.st.lock(sid, { kind: "process", key: "812", value: { user: "root", binary: "/usr/sbin/sshd", args: "-D" } });
    this.st.lock(sid, { kind: "process", key: "1044", value: { user: "www-data", binary: p.daemon } });
    this.st.lock(sid, { kind: "port", key: "tcp/22", value: { pid: 812 } });
    this.st.lock(sid, { kind: "port", key: "tcp/8080", value: { pid: 1044 } });
  }

  observe(sid: string, evidence: string): Motive {
    const ev = this.evidence.get(sid) ?? [];
    ev.push(evidence);
    if (ev.length > 100) ev.shift();
    this.evidence.set(sid, ev);
    const locked = this.st.get(sid, "motive", "primary")?.value as Motive | undefined;
    if (locked) return locked;
    const m = inferMotive(ev);
    if (m !== "generic") this.st.lock(sid, { kind: "motive", key: "primary", value: m });
    return m;
  }

  // Plant the motive's breadcrumbs once. Returns the honeytokens issued (for the canary registry).
  plant(sid: string, motive: Motive, who: Identity): { paths: string[]; tokens: string[] } {
    const d = this.domains[0];
    const tok = (k: "aws_key" | "db_url" | "jwt_secret" | "api_key") => honeytoken(this.secret, sid, k, d);
    const r = rngFor(this.secret, sid, "plant", motive);
    const env = (t: string) => herring("env", r, { domains: this.domains, decoyIpPrefix: this.ipPrefix, honeytoken: t, depth: 2 });
    const h = `/home/${who.user}`;
    const sets: Record<Motive, [string, string, string][]> = {
      crypto: [[`${h}/.wallets/hot-wallet-keystore.json`, JSON.stringify({ version: 3, address: tok("api_key").slice(8, 48), crypto: { kdf: "scrypt" } }) + "\n", "api_key"],
        ["/opt/exchange/signer/.env", env(tok("api_key")), "api_key"]],
      source: [["/srv/git/ledger.git/config", `[remote "origin"]\n\turl = https://deploy:${tok("api_key")}@git.int.${d}/fin/ledger.git\n`, "api_key"],
        ["/var/www/app/.env", env(tok("jwt_secret")), "jwt_secret"]],
      database: [["/var/backups/db/prod-2026-11-27.sql.gz", "(binary gzip data, 412M)\n", "db_url"],
        [`/root/.my.cnf`, `[client]\nuser=backup\npassword=${tok("db_url").split(":")[2].split("@")[0]}\nhost=db-backup-01.int.${d}\n`, "db_url"]],
      cloud: [["/root/.aws/credentials", `[default]\naws_access_key_id = ${tok("aws_key")}\naws_secret_access_key = ${tok("jwt_secret")}\n`, "aws_key"],
        ["/etc/ledger/vault.yaml", herring("yaml", r, { domains: this.domains, decoyIpPrefix: this.ipPrefix, honeytoken: tok("aws_key"), depth: 3 }), "aws_key"]],
      pii: [["/srv/exports/customers-2026q3.csv", "id,name,email,card\n(1.2M rows; see /api/v1/customers)\n", "api_key"],
        ["/srv/exports/.export-token", tok("api_key") + "\n", "api_key"]],
      generic: [["/opt/app/config/app.env", env(tok("db_url")), "db_url"]],
    };
    const paths: string[] = [];
    for (const [path, content] of sets[motive])
      if (this.st.lock(sid, { kind: "file", key: path, value: { content } }).ok) paths.push(path);
    // Register every kind for the session: nested blobs hide which values appear where.
    const tokens = (["aws_key", "db_url", "jwt_secret", "api_key"] as const).map(tok);
    return { paths, tokens };
  }

  // LLM / analyst proposals: stored as candidates for the signing queue, never served.
  propose(p: Omit<Persona, "signed">): { ok: boolean; reason?: string } {
    if (!ID_RE.test(p.id)) return { ok: false, reason: "invalid id" };
    if ([p.httpServer, p.sshBanner, p.title].some((s) => typeof s !== "string" || s.length > 120 || /[^\x20-\x7e]/.test(s))) return { ok: false, reason: "invalid banner" };
    if (this.catalogue.some((x) => x.id === p.id) || this.candidateList.some((x) => x.id === p.id)) return { ok: false, reason: "duplicate id" };
    this.candidateList.push({ ...p, signed: false });
    return { ok: true };
  }

  candidates(): Persona[] {
    return [...this.candidateList];
  }
}
