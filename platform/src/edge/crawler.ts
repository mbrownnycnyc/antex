// Is this really the search engine its User-Agent names? The method both vendors document: the address must
// have a PTR name in the vendor's domain, and that name must resolve back to the same address.
import { promises as dns } from "node:dns";
import { isIP } from "node:net";

const DOMAINS: Record<string, string[]> = { googlebot: [".googlebot.com", ".google.com"], bingbot: [".search.msn.com"] };
export type Lookup = { reverse(ip: string): Promise<string[]>; resolve4(name: string): Promise<string[]>; resolve6(name: string): Promise<string[]> };

// Rejects on a DNS failure, so that the caller can try again later: no answer is not a "no".
export async function verifyCrawler(ip: string, family: string, d: Lookup = dns): Promise<boolean> {
  const domains = DOMAINS[family], v = isIP(ip);
  if (!domains || !v) return false;
  const missing = (e: NodeJS.ErrnoException): string[] => { if (e.code === "ENOTFOUND" || e.code === "ENODATA") return []; throw e; };
  const names = (await d.reverse(ip).catch(missing)).map((n) => n.toLowerCase().replace(/\.$/, ""));
  for (const n of names.filter((x) => domains.some((s) => x.endsWith(s))).slice(0, 3)) {
    if ((await (v === 4 ? d.resolve4(n) : d.resolve6(n)).catch(missing)).includes(ip)) return true;
  }
  return false;
}
