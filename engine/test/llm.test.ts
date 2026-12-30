import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { llmFromEnv } from "../src/llm.ts";

test("ANTEX_LLM_KEY_FILE reads key from tmpfs file without env secret and picks up live rotation", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "antex-llm-test-"));
  const keyFile = join(dir, "antex-llm.key");
  const nodeFile = join(dir, "dn-fin-01.key");
  writeFileSync(keyFile, "sk-initial-key\n");
  writeFileSync(nodeFile, "sk-node-specific-key\n");

  const seenAuth: string[] = [];
  const srv = createServer((_req, res) => {
    seenAuth.push(String(_req.headers.authorization ?? ""));
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ choices: [{ message: { content: "{\"ok\":true}" } }], usage: { total_tokens: 12 } }));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  t.after(() => {
    srv.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const port = (srv.address() as { port: number }).port;
  const { llm, llmFor, keySource } = llmFromEnv({
    ANTEX_LLM_URL: `http://127.0.0.1:${port}`,
    ANTEX_LLM_MODEL: "glm-5.3",
    ANTEX_LLM_KEY_FILE: keyFile,
    ANTEX_LLM_KEY_DN_FIN_01_FILE: nodeFile,
  });

  assert.equal(keySource, "file");
  assert.ok(llm);
  await llm({ system: "s", user: "u", maxTokens: 32 });
  assert.equal(seenAuth[0], "Bearer sk-initial-key");

  // Vault Agent rotates the tmpfs secret in place without restarting the engine.
  writeFileSync(keyFile, "sk-rotated-key\n");
  await llm({ system: "s", user: "u", maxTokens: 32 });
  assert.equal(seenAuth[1], "Bearer sk-rotated-key");

  // Per-node _FILE overrides the default key file; other nodes fall back to base.
  await llmFor("dn-fin-01")!({ system: "s", user: "u", maxTokens: 32 });
  await llmFor("local")!({ system: "s", user: "u", maxTokens: 32 });
  assert.equal(seenAuth[2], "Bearer sk-node-specific-key");
  assert.equal(seenAuth[3], "Bearer sk-rotated-key");
});

test("missing or empty ANTEX_LLM_KEY_FILE fails closed at startup", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "antex-llm-empty-"));
  const emptyFile = join(dir, "empty.key");
  writeFileSync(emptyFile, "   \n");
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  assert.throws(
    () => llmFromEnv({ ANTEX_LLM_URL: "http://127.0.0.1:4000", ANTEX_LLM_MODEL: "glm-5.3", ANTEX_LLM_KEY_FILE: join(dir, "missing.key") }),
    /ENOENT|no such file/i
  );
  assert.throws(
    () => llmFromEnv({ ANTEX_LLM_URL: "http://127.0.0.1:4000", ANTEX_LLM_MODEL: "glm-5.3", ANTEX_LLM_KEY_FILE: emptyFile }),
    /empty secret file/
  );
});
