// The image builds only from what each Dockerfile stage copies. This walks the imports of the code a stage
// runs and fails when a file outside the copied paths is needed (the build broke that way once: the
// console imported tables from platform/src, which the web stage did not have).
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, statSync, rmSync, mkdtempSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { createServer as createTls } from "node:https";
import type { AddressInfo } from "node:net";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

type Stage = { name: string; copies: string[] };
function stages(): Stage[] {
  const out: Stage[] = [];
  for (const line of readFileSync(join(ROOT, "deploy/Dockerfile"), "utf8").split("\n")) {
    const from = /^FROM \S+(?: AS (\S+))?/.exec(line);
    if (from) { out.push({ name: from[1] ?? "runtime", copies: [] }); continue; }
    const copy = /^COPY (?!--from)(.+)$/.exec(line);
    if (copy) out.at(-1)!.copies.push(...copy[1].trim().split(/\s+/).slice(0, -1));
  }
  return out;
}

function walk(dir: string): string[] {
  return readdirSync(dir).filter((n) => n !== "node_modules" && n !== "dist").flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : /\.tsx?$/.test(n) ? [p] : [];
  });
}

function reachable(entries: string[]): Map<string, string> {
  const seen = new Map<string, string>(); // file -> first importer
  const todo = entries.map((e) => [e, "(entry)"]);
  while (todo.length) {
    const [file, by] = todo.pop()!;
    if (seen.has(file)) continue;
    seen.set(file, by);
    for (const m of readFileSync(file, "utf8").matchAll(/(?:from|import)\s*\(?\s*["'](\.{1,2}\/[^"']+)["']/g)) {
      const base = resolve(dirname(file), m[1]);
      const hit = [base, `${base}.ts`, `${base}.tsx`, join(base, "index.ts")].find((c) => existsSync(c) && statSync(c).isFile());
      if (hit && /\.tsx?$/.test(hit)) todo.push([hit, relative(ROOT, file)]);
    }
  }
  return seen;
}

for (const [stage, entries] of [["web", () => walk(join(ROOT, "web/src"))], ["runtime", () => [join(ROOT, "platform/src/main.ts"), join(ROOT, "platform/src/healthcheck.ts")]]] as const) {
  test(`Dockerfile stage '${stage}' copies every file its code imports`, () => {
    const copies = stages().find((s) => s.name === stage)!.copies;
    const missing = [...reachable(entries())].map(([f, by]) => ({ file: relative(ROOT, f), by }))
      .filter(({ file }) => !copies.some((c) => file === c || file.startsWith(c.replace(/\/$/, "") + "/")));
    assert.deepEqual(missing, [], `add a COPY to the '${stage}' stage`);
  });
}

function healthcheck(arg: string): Promise<number> {
  return new Promise((r) => spawn(process.execPath, [join(ROOT, "platform/src/healthcheck.ts"), arg], { stdio: "ignore" }).on("exit", (c) => r(c ?? -1)));
}

test("healthcheck: loopback http and https with a self-signed certificate; an http probe finds https; errors fail", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "antex-hc-"));
  const plain = createServer((q, s) => { s.writeHead(q.url === "/ok" ? 200 : 503); s.end(); });
  await new Promise<void>((r) => plain.listen(0, "127.0.0.1", r));
  const p = (plain.address() as AddressInfo).port;
  try {
    assert.equal(await healthcheck(`http://127.0.0.1:${p}/ok`), 0);
    assert.equal(await healthcheck(`http://127.0.0.1:${p}/bad`), 1);
    const key = join(dir, "k.pem"), cert = join(dir, "c.pem");
    if (spawnSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=antex.example"]).status !== 0) { t.skip("openssl not found"); return; }
    const tls = createTls({ key: readFileSync(key), cert: readFileSync(cert) }, (q, s) => { s.writeHead(q.url === "/ok" ? 200 : 503); s.end(); });
    await new Promise<void>((r) => tls.listen(0, "127.0.0.1", r));
    const q = (tls.address() as AddressInfo).port;
    try {
      assert.equal(await healthcheck(`https://127.0.0.1:${q}/ok`), 0, "https argument");
      assert.equal(await healthcheck(`https://127.0.0.1:${q}/bad`), 1, "https but unhealthy");
      assert.equal(await healthcheck(`http://127.0.0.1:${q}/ok`), 0, "http argument, console on TLS");
    } finally { tls.closeAllConnections(); tls.close(); }
  } finally { plain.closeAllConnections(); plain.close(); rmSync(dir, { recursive: true, force: true }); }
});
