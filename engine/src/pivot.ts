// Pivot detection (HONEYPOT_STRAT "LLM re-engagement on pivot"). The deterministic generator keeps
// serving until the attacker changes tactic; only then may the gate spend one LLM call to morph
// the next layer. Pivots: new endpoint family, changed query filters, privilege-escalation verbs,
// a new heavy tool.
import { BoundedMap, capFrom } from "./bounded.ts";
const SESSION_CAP = capFrom(process.env.ANTEX_MAX_SESSIONS, 20_000); // per-session maps, bounded (bounded.ts)
import { classify } from "./latency.ts";

export type PivotEvent = { path?: string; query?: Record<string, string>; command?: string };
export type PivotResult = { pivot: boolean; reason?: "first" | "new_endpoint" | "filter_change" | "privilege_escalation" | "new_tool" };

const PAGING = new Set(["cursor", "page", "limit", "offset", "after", "per_page", "page_size", "resume"]);
const PRIVESC = /\b(sudo|su|pkexec|setcap|crontab|nsenter|insmod|chroot)\b|chmod\s+[0-7]*[46][0-7]{3}|chmod\s+[ug]?\+s|\/etc\/(shadow|sudoers)|docker\s+run\b.*(--privileged|-v\s*\/:)/;

export function endpointFamily(path: string): string {
  return path
    .split("?")[0]
    .split("/")
    .filter(Boolean)
    .map((s) => (/^\d+$|^[0-9a-f-]{16,}$/i.test(s) ? ":id" : s.toLowerCase()))
    .slice(0, 3)
    .join("/");
}

export class PivotDetector {
  private s = new BoundedMap<string, { families: Set<string>; filters: Map<string, string>; tools: Set<string> }>(SESSION_CAP);

  observe(sid: string, ev: PivotEvent): PivotResult {
    let st = this.s.get(sid);
    const first = !st;
    if (!st) { st = { families: new Set(), filters: new Map(), tools: new Set() }; this.s.set(sid, st); }
    let reason: PivotResult["reason"];
    if (ev.command) {
      const tool = ev.command.trim().replace(/^sudo\s+/, "").split(/\s+/)[0];
      if (PRIVESC.test(ev.command)) reason = "privilege_escalation";
      else if (classify(ev.command) === "heavy" && !st.tools.has(tool)) reason = "new_tool";
      st.tools.add(tool);
    }
    if (ev.path) {
      const fam = endpointFamily(ev.path);
      const filters = Object.entries(ev.query ?? {})
        .filter(([k]) => !PAGING.has(k.toLowerCase()))
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => `${k}=${v}`)
        .join("&");
      if (!st.families.has(fam)) reason ??= "new_endpoint";
      else if ((st.filters.get(fam) ?? "") !== filters) reason ??= "filter_change";
      st.families.add(fam);
      st.filters.set(fam, filters);
    }
    if (first) return { pivot: true, reason: reason === "privilege_escalation" ? reason : "first" };
    return reason ? { pivot: true, reason } : { pivot: false };
  }
}
