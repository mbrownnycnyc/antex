// engine.json without a restart: the file is read again when it changes and handed to Engine.reload. A file
// that does not parse or validate is reported and ignored, so a half-written save cannot take the engine down.
import { readFileSync } from "node:fs";
import { validateEngineConfig, type Engine, type EngineConfig } from "./server.ts";

export type ReloadResult = { ok: boolean; errors: string[]; needsRestart: string[]; waiting?: boolean };
// `seen` gets every valid file. `unsigned` names the content that still lacks its two-person signature
// (platform/src/shared/content.ts): such a file is not loaded, and is tried again until it is signed.
export type ReloadGate = { seen?: (next: EngineConfig) => void; unsigned?: (next: EngineConfig) => string[] };

export function reloadFrom(path: string, eng: Pick<Engine, "reload">, listen: { host: string; port: number } | null, gate: ReloadGate = {}): ReloadResult {
  let next: EngineConfig;
  try { next = JSON.parse(readFileSync(path, "utf8")) as EngineConfig; } catch (e) { return { ok: false, errors: [(e as Error).message], needsRestart: [] }; }
  // With signatures required, the file's own "signed" flags prove nothing either way.
  const shape = gate.unsigned && Array.isArray(next?.personas) ? { ...next, personas: next.personas.map((p) => ({ ...p, signed: true })) } : next;
  if (validateEngineConfig(shape).length === 0) {
    gate.seen?.(next);
    const open = gate.unsigned?.(next) ?? [];
    if (open.length) return { ok: false, errors: [`not signed yet: ${open.join(", ")}`], needsRestart: [], waiting: true };
  }
  const errors = eng.reload(next);
  const moved = listen && next?.listen && (next.listen.host !== listen.host || next.listen.port !== listen.port);
  return { ok: errors.length === 0, errors, needsRestart: moved ? ["listen"] : [] };
}

// `path` may change between polls: the setup wizard creates <data>/engine.json while the engine still runs on
// the example. Polling (not inotify) also works on bind mounts and network shares.
export function watchConfig(path: () => string, eng: Pick<Engine, "reload">, listen: { host: string; port: number } | null, done: (path: string, r: ReloadResult) => void, gate: ReloadGate = {}, interval = 2_000): () => void {
  let last = "", waiting = false;
  const sig = () => { try { return path() + "\0" + readFileSync(path(), "utf8"); } catch { return ""; } };
  last = sig();
  const t = setInterval(() => {
    const s = sig();
    const changed = s !== last;
    if (!s || (!changed && !waiting)) return;
    last = s;
    const r = reloadFrom(path(), eng, listen, changed ? gate : { unsigned: gate.unsigned });
    waiting = r.waiting === true;
    if (changed || !waiting) done(path(), r);
  }, interval);
  t.unref();
  return () => clearInterval(t);
}
