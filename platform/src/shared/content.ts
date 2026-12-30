// Engine content (the data template and the personas in engine.json) under the two-person rule. The engine
// reports what it loaded, an operator proposes it, a different approver signs it, and the engine checks
// the signature against the policy key. The signed hash covers the full content, so an edit needs a new one.
import { policyHash, type Policy } from "./policy.ts";
import { verifyApproval, type SignedApproval } from "./signing.ts";

export type ContentItem = { slot: "engine.template" | "engine.persona"; id: string; content: Record<string, unknown> };

export const candidateHash = (slot: string, params: Record<string, unknown>): string => policyHash({ slot, params } as unknown as Policy);
export const contentParams = (i: ContentItem) => ({ id: i.id, content: i.content });
export const contentHash = (i: ContentItem): string => candidateHash(i.slot, contentParams(i));

type Persona = { id: string; signed: boolean };
type Content = { template: { id: string }; personas: Persona[] };
const personaItem = ({ signed: _s, ...content }: Persona): ContentItem => ({ slot: "engine.persona", id: content.id, content });

export function contentItems(cfg: Content): ContentItem[] {
  return [{ slot: "engine.template", id: cfg.template.id, content: { ...cfg.template } }, ...cfg.personas.map(personaItem)];
}

// Marks personas by their real signature (the "signed" flag in the file proves nothing) and says whether
// the engine may serve: the template and at least one persona must be signed.
export function requireSigned(cfg: Content, approvals: SignedApproval[], publicKeyPem: string | undefined): { ok: boolean; unsigned: string[] } {
  const good = new Set(publicKeyPem ? approvals.filter((a) => verifyApproval(a, publicKeyPem)).map((a) => a.hash) : []);
  for (const p of cfg.personas) p.signed = good.has(contentHash(personaItem(p)));
  const items = contentItems(cfg), unsigned = items.filter((i) => !good.has(contentHash(i)));
  return { ok: !unsigned.some((i) => i.slot === "engine.template") && cfg.personas.some((p) => p.signed), unsigned: unsigned.map((i) => `${i.slot} ${i.id}`) };
}
