// Entrypoint: node src/main.ts [config.json]
// Env: ANTEX_ENGINE_CONFIG, ANTEX_ENGINE_SECRET, ANTEX_EDGE_TOKEN (override the file values),
//      ANTEX_MODE_FILE (kill switch: file containing off|observe|deceive, re-read every 2 s),
//      ANTEX_LLM_URL + ANTEX_LLM_MODEL (+ ANTEX_LLM_KEY): OpenAI-compatible endpoint, e.g. LiteLLM.
//      ANTEX_SANDBOX_URL / ANTEX_SANDBOX_SPOOL (+ ANTEX_SANDBOX_TOKEN[_FILE]): malware sandbox hand-off (sandbox.ts).
// The configuration file is watched: a valid change applies without a restart (configFile.ts).
// Events are written to stdout as JSON lines (ECS-ish), for the SIEM shipper.
import { readFileSync, existsSync, watchFile } from "node:fs";
import { createEngine, type EngineConfig, type Mode } from "./server.ts";
import { llmFromEnv } from "./llm.ts";
import { watchConfig } from "./configFile.ts";
import { Sandbox, sandboxFromEnv } from "./sandbox.ts";

const path = process.argv[2] ?? process.env.ANTEX_ENGINE_CONFIG ?? "../config/engine.example.json";
const cfg = JSON.parse(readFileSync(path, "utf8")) as EngineConfig;
cfg.secret = process.env.ANTEX_ENGINE_SECRET ?? cfg.secret;
cfg.edgeToken = process.env.ANTEX_EDGE_TOKEN ?? cfg.edgeToken;

const { llm, llmFor } = llmFromEnv(process.env);
const engine = createEngine(cfg, { sandbox: new Sandbox(sandboxFromEnv(process.env, (p) => readFileSync(p, "utf8")) ?? {}), llm, llmFor, onEvent: (e) => process.stdout.write(JSON.stringify(e) + "\n") });

watchConfig(() => path, engine, cfg.listen, (_p, r) =>
  process.stdout.write(JSON.stringify({ ts: new Date().toISOString(), event: r.ok ? "config_reload" : "config_rejected", errors: r.errors, needs_restart: r.needsRestart }) + "\n"));

const modeFile = process.env.ANTEX_MODE_FILE;
const readMode = () => {
  if (!modeFile || !existsSync(modeFile)) return;
  const m = readFileSync(modeFile, "utf8").trim() as Mode;
  if ((m === "off" || m === "observe" || m === "deceive") && m !== engine.mode()) {
    engine.setMode(m);
    process.stdout.write(JSON.stringify({ ts: new Date().toISOString(), event: "mode_change", mode: m }) + "\n");
  }
};
if (modeFile) { readMode(); watchFile(modeFile, { interval: 2_000 }, readMode); }

engine.server.listen(cfg.listen.port, cfg.listen.host, () => {
  process.stdout.write(JSON.stringify({ ts: new Date().toISOString(), event: "listening", host: cfg.listen.host, port: cfg.listen.port, mode: engine.mode(), llm: Boolean(llm) }) + "\n");
});
