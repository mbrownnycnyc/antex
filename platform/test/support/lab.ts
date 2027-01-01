// Decoy lab: every decoy kind behind the real antex-engine (deceive mode, no LLM), on loopback ports.
// Used by decoy_services.test.ts and, run as a script, by real-client checks:
//   node platform/test/support/lab.ts [observe]   -> prints {"kind": port, ...} and keeps running
import { createServer as createTcp, type Server as TcpServer } from "node:net";
import type { Server as HttpServer } from "node:http";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createEngine, type EngineConfig } from "../../../engine/src/server.ts";
import { engineClient } from "../../src/decoys/engineClient.ts";
import type { DeepCtx } from "../../src/decoys/deep.ts";
import { HoneyRegistry } from "../../src/edge/classifier.ts";
import type { DecoyNode } from "../../src/shared/policy.ts";
import { loadSsh2, sshServer } from "../../src/decoys/sshd.ts";
import { nodeHostKeyPem, nodeHostKeys } from "../../src/decoys/hostkey.ts";
import { buildDecoy } from "../../src/decoys/services.ts";

export const SECRET = "lab-secret-0123456789abcdef", TOKEN = "lab-edge-token-0123456789";
export type Lab = { engineUrl: string; ports: Record<string, number>; events: Record<string, unknown>[]; states: Map<string, string>; honey: HoneyRegistry; close(): Promise<void> };

// As fleet.ts starts it, with the banner the engine gives.
async function ssh(ctx: DeepCtx, node: string, engage: boolean): Promise<TcpServer> {
  const ssh2 = await loadSsh2(), keys = await nodeHostKeys(SECRET, node), banner = (await ctx.call<{ ssh: string }>("banner", "0.0.0.0"))?.ssh ?? "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10";
  if (!ssh2) throw new Error("ssh2 is missing");
  return sshServer(ctx, ssh2, { hostKeyPem: nodeHostKeyPem(SECRET, node), hostKeys: keys.pems, banner, engage, failDelayMs: 50 });
}

export async function startLab(kinds: string[], o: { engage?: boolean } = {}): Promise<Lab> {
  const root = (p: string) => fileURLToPath(new URL(`../../../${p}`, import.meta.url));
  const events: Record<string, unknown>[] = [];
  const honey = new HoneyRegistry();
  const states = new Map<string, string>();
  const ecfg = JSON.parse(readFileSync(root("config/engine.example.json"), "utf8")) as EngineConfig;
  const eng = createEngine({ ...ecfg, secret: SECRET, edgeToken: TOKEN, mode: "deceive", timeScale: 0.001 }, {
    onEvent: (e) => {
      events.push(e as unknown as Record<string, unknown>);
      const ev = e as unknown as { event: string; tokens?: string[]; lure?: string };
      if (ev.event === "honeytoken_issued") for (const t of ev.tokens ?? []) honey.add(t, ev.lure ?? "lab");
    },
  });
  await new Promise<void>((r) => eng.server.listen(0, "127.0.0.1", () => r()));
  const url = `http://127.0.0.1:${(eng.server.address() as { port: number }).port}`;
  const node = { id: "dn-lab", placement: "same_host", hostname: "db-01.lab.example.com", persona: "nginx-api", mutation: "fixed", services: [], llm: { enabled: false, max_calls_per_attacker_hour: 0, tokens_per_hour: 0, usd_per_day: 0, usd_per_1k_tokens: 0 } } as unknown as DecoyNode;
  const rank = { normal: 0, suspect: 1, confirmed: 2 } as Record<string, number>;
  const ctx: DeepCtx = {
    node: () => node,
    call: engineClient({ url, token: TOKEN, node: () => ({ id: node.id, hostname: node.hostname, persona: node.persona, mutation: node.mutation, llm: node.llm }), stateOf: (c) => states.get(c) ?? "suspect" }),
    secret: SECRET,
    emit: (e) => events.push(e as Record<string, unknown>),
    promote: (c, to) => { if ((rank[to] ?? 0) > (rank[states.get(c) ?? "normal"] ?? 0)) states.set(c, to); },
    honey: (t) => honey.find(t),
    honeyValues: () => honey.values(),
  };
  const servers: (TcpServer | HttpServer)[] = [];
  const ports: Record<string, number> = {};
  for (const k of kinds) {
    const s = k === "ssh" ? await ssh(ctx, node.id, o.engage ?? true) : await buildDecoy(k, ctx, { engage: o.engage ?? true, secret: SECRET });
    servers.push(s);
    await new Promise<void>((r) => s.listen(0, "127.0.0.1", () => r()));
    ports[k] = (s.address() as { port: number }).port;
  }
  return {
    engineUrl: url, ports, events, states, honey,
    async close() { for (const s of servers) s.close(); (eng.server as HttpServer).closeAllConnections?.(); eng.server.close(); },
  };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const engage = process.argv[2] !== "observe";
  const kinds = (process.argv[3] ?? "postgres,mysql,mssql,elasticsearch,s3,docker,jenkins,tomcat,langflow,smb,rdp").split(",");
  const lab = await startLab(kinds, { engage });
  process.stdout.write(JSON.stringify(lab.ports) + "\n");
  void createTcp; // keep the process alive until killed
}
