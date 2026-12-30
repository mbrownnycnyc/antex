import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { EngineConfig } from "../src/server.ts";

export function testConfig(over: Partial<EngineConfig> = {}): EngineConfig {
  const p = fileURLToPath(new URL("../../config/engine.example.json", import.meta.url));
  const cfg = JSON.parse(readFileSync(p, "utf8")) as EngineConfig;
  return {
    ...cfg,
    mode: "deceive",
    secret: "test-secret-0123456789abcdef",
    edgeToken: "edge-token-0123456789abcdef",
    timeScale: 0.001,
    listen: { host: "127.0.0.1", port: 0 },
    ...over,
  };
}
