// Decoy front-ends ask antex-engine for every answer (POST /session). The engine refuses (404) when the
// global mode is not `deceive` or the client is not suspect/confirmed (RoE 3); the caller then answers
// with its minimal observe-mode reply. `banner` is asked before any client exists, so it is sent as suspect.
import type { DecoyNode } from "../shared/policy.ts";

export type NodeSpec = Pick<DecoyNode, "id" | "hostname" | "persona" | "mutation" | "llm"> & Partial<Pick<DecoyNode, "ip" | "services">> & { host_keys?: string[] };
export type EngineCall = <T = Record<string, unknown>>(op: string, client: string, body?: Record<string, unknown>) => Promise<T | null>;

export const nodeSpec = (n: DecoyNode): NodeSpec => ({ id: n.id, hostname: n.hostname, persona: n.persona, mutation: n.mutation, llm: n.llm, ip: n.ip, services: n.services?.map((s) => ({ kind: s.kind, port: s.port })) });

export function engineClient(o: { url: string; token: string; node: () => NodeSpec; stateOf: (client: string) => string; timeoutMs?: number }): EngineCall {
  return async <T>(op: string, client: string, body: Record<string, unknown> = {}): Promise<T | null> => {
    try {
      const r = await fetch(`${o.url.replace(/\/$/, "")}/session`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-antex-edge-token": o.token, "x-antex-client": client, "x-antex-state": op === "banner" ? "suspect" : o.stateOf(client), "x-antex-fp": `decoy:${o.node().id}` },
        body: JSON.stringify({ ...body, op, node: o.node() }),
        signal: AbortSignal.timeout(o.timeoutMs ?? 30_000),
      });
      if (!r.ok) return null;
      return (await r.json()) as T;
    } catch {
      return null;
    }
  };
}

// The exact bytes of an upload, for the operator's malware sandbox (engine/src/sandbox.ts). Never executed.
export async function handPayload(call: EngineCall, client: string, name: string, source: string, data: Buffer): Promise<void> {
  if (data.length) await call("payload", client, { name, source, data: data.subarray(0, 1_048_576).toString("base64") });
}
