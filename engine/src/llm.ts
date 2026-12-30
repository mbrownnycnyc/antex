// OpenAI-compatible chat client (LiteLLM, or a provider directly). Used by the engine's emulator.
//   ANTEX_LLM_URL + ANTEX_LLM_MODEL (+ ANTEX_LLM_KEY | ANTEX_LLM_KEY_FILE)            default client
//   ANTEX_LLM_KEY_<NODE_ID> | ANTEX_LLM_KEY_<NODE_ID>_FILE                           per decoy node key,
//     e.g. a LiteLLM virtual key with its own budget (dn-fin-01 -> DN_FIN_01) written to tmpfs by Vault Agent.
import { readFileSync } from "node:fs";
import type { LlmClient } from "./emulator.ts";

export type KeySource = string | (() => string | undefined);
export type KeyOrigin = "file" | "env" | "none";

/** Reads a trimmed secret from a tmpfs file, throwing loudly if unreadable or empty. */
export function readSecretFile(filePath: string): string {
  const value = readFileSync(filePath, "utf8").trim();
  if (!value) throw new Error(`empty secret file: ${filePath}`);
  return value;
}

function resolveKeySource(env: Record<string, string | undefined>, name: string): { key?: KeySource; origin: KeyOrigin } {
  const filePath = env[`${name}_FILE`]?.trim();
  if (filePath) {
    readSecretFile(filePath);
    return { key: () => readSecretFile(filePath), origin: "file" };
  }
  const literal = env[name]?.trim();
  return literal ? { key: literal, origin: "env" } : { origin: "none" };
}

export function litellm(url: string, model: string, key?: KeySource, timeoutMs = 8_000): LlmClient {
  return async ({ system, user, maxTokens }) => {
    const resolvedKey = typeof key === "function" ? key() : key;
    const r = await fetch(`${url.replace(/\/$/, "")}/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", ...(resolvedKey ? { authorization: `Bearer ${resolvedKey}` } : {}) },
      body: JSON.stringify({ model, max_tokens: maxTokens, temperature: 0.2, response_format: { type: "json_object" }, messages: [{ role: "system", content: system }, { role: "user", content: user }] }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!r.ok) throw new Error(`llm ${r.status}`);
    const j = (await r.json()) as { choices: { message: { content: string } }[]; usage?: { total_tokens?: number } };
    return { text: j.choices[0]?.message?.content ?? "", tokens: j.usage?.total_tokens ?? maxTokens };
  };
}

export const nodeKeyVar = (nodeId: string) => "ANTEX_LLM_KEY_" + nodeId.toUpperCase().replace(/[^A-Z0-9]/g, "_");

// Default client from the environment, plus a per-node resolver (a node's own key or _FILE when set).
export function llmFromEnv(env: Record<string, string | undefined>): { llm?: LlmClient; llmFor: (nodeId: string) => LlmClient | undefined; keySource: KeyOrigin } {
  const url = env.ANTEX_LLM_URL, model = env.ANTEX_LLM_MODEL;
  if (!url || !model) return { llm: undefined, llmFor: () => undefined, keySource: "none" };
  const baseKey = resolveKeySource(env, "ANTEX_LLM_KEY");
  const base = litellm(url, model, baseKey.key);
  const cache = new Map<string, LlmClient>();
  return {
    llm: base,
    keySource: baseKey.origin,
    llmFor: (nodeId) => {
      const nodeKey = resolveKeySource(env, nodeKeyVar(nodeId));
      if (nodeKey.origin === "none") return base;
      let c = cache.get(nodeId);
      if (!c) { c = litellm(url, model, nodeKey.key); cache.set(nodeId, c); }
      return c;
    },
  };
}
