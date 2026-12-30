// Explicit personas (MITRE Engage EAC0012 Personas, SAC0002 Persona Creation): the people who "work" on
// the decoy hosts. One cast per deployment, the same on every node and for every attacker, so names seen
// over SSH, in mail and in a runbook agree. The cast is either written in engine.json (`cast`) or derived
// from the secret. RoE 1: addresses exist only in the defender's own domains.
import { rngFor } from "./rng.ts";
import { isDefenderHost } from "./schema.ts";

export type Person = {
  user: string; // login name
  name: string;
  role: string; // job title, shown in /etc/passwd and signatures
  email: string;
  uid: number;
  start: number; // working day in UTC hours, [start, end)
  end: number;
  habit: Habit; // what this person does in a shell (activity.ts)
};
export type Habit = "ops" | "dba" | "developer" | "analyst";
export type CastEntry = { name: string; user?: string; role?: string; email?: string; habit?: Habit; start?: number; end?: number };

const HABITS: readonly Habit[] = ["ops", "dba", "developer", "analyst"];
const FIRST = ["Mara", "Tobias", "Ines", "Rafael", "Keiko", "Anders", "Priya", "Callum", "Noor", "Viktor", "Elena", "Jonas"];
const LAST = ["Holm", "Vance", "Okoro", "Lindqvist", "Marsh", "Petrov", "Sato", "Brandt", "Costa", "Nyberg", "Rao", "Whitlock"];
const ROLES: Record<Habit, string> = { ops: "Site Reliability Engineer", dba: "Database Administrator", developer: "Backend Developer", analyst: "Finance Data Analyst" };
const USER_RE = /^[a-z_][a-z0-9_.-]{0,31}$/;
const SAFE_RE = /^[A-Za-z][A-Za-z0-9 .'-]{0,63}$/; // no ':' (passwd field separator) and no control characters

export function validateCast(cast: CastEntry[] | undefined, domains: readonly string[]): string[] {
  if (cast === undefined) return [];
  if (!Array.isArray(cast) || cast.length > 40) return ["cast must be a list of at most 40 people"];
  const errs: string[] = [];
  const seen = new Set<string>();
  cast.forEach((c, i) => {
    const at = `cast[${i}]`;
    if (typeof c?.name !== "string" || !SAFE_RE.test(c.name)) { errs.push(`${at}.name is invalid`); return; }
    const user = c.user ?? userOf(c.name);
    if (!USER_RE.test(user)) errs.push(`${at}.user ${user} is invalid`);
    if (seen.has(user)) errs.push(`${at}.user ${user} is duplicated`);
    seen.add(user);
    if (c.role !== undefined && !SAFE_RE.test(c.role)) errs.push(`${at}.role is invalid`);
    if (c.habit !== undefined && !HABITS.includes(c.habit)) errs.push(`${at}.habit must be ${HABITS.join("|")}`);
    if (c.email !== undefined && !/^[a-z0-9._-]+@[a-z0-9.-]+$/.test(c.email)) errs.push(`${at}.email is invalid`);
    else if (c.email !== undefined && !isDefenderHost(c.email.split("@")[1], domains)) errs.push(`${at}.email must be in a defender-owned domain (RoE 1)`);
    for (const k of ["start", "end"] as const) if (c[k] !== undefined && !(Number.isInteger(c[k]) && c[k]! >= 0 && c[k]! <= 24)) errs.push(`${at}.${k} must be an hour 0..24`);
    if ((c.start ?? 7) >= (c.end ?? 16)) errs.push(`${at}: start must be before end`);
  });
  return errs;
}

const userOf = (name: string): string => {
  const p = name.toLowerCase().replace(/[^a-z ]/g, "").split(/\s+/).filter(Boolean);
  return (p.length > 1 ? p[0][0] + p[p.length - 1] : p[0] ?? "user").slice(0, 32);
};

export function buildCast(secret: string, domains: readonly string[], cast?: CastEntry[]): Person[] {
  const r = rngFor(secret, "cast");
  const deal = (xs: readonly string[]) => { const d = [...xs]; for (let i = d.length - 1; i > 0; i--) { const j = r.int(0, i); [d[i], d[j]] = [d[j], d[i]]; } return d; };
  const first = deal(FIRST), last = deal(LAST); // no two colleagues share a name
  const entries: CastEntry[] = cast?.length ? cast : HABITS.concat("ops", "developer").map((habit, i) => ({ name: `${first[i]} ${last[i]}`, habit }));
  const used = new Set<string>();
  return entries.map((c, i) => {
    let user = c.user ?? userOf(c.name);
    while (used.has(user)) user = `${user}${i}`;
    used.add(user);
    const habit = c.habit ?? HABITS[i % HABITS.length];
    const start = c.start ?? 6 + (i % 3);
    return { user, name: c.name, role: c.role ?? ROLES[habit], email: c.email ?? `${user}@${domains[0]}`, uid: 1101 + i, start, end: c.end ?? Math.max(start + 1, 15 + (i % 3)), habit };
  });
}
