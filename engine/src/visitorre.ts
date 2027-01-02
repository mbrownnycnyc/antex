// Patterns that a visitor writes (grep, sed, globs, LIKE, KEYS). JavaScript's engine backtracks, so a short pattern
// can run for years and stop every decoy in the process. Here a match that takes too long counts as no match.
import vm from "node:vm";

const box: { run: (() => unknown) | null } = { run: null }, room = vm.createContext(box), call = new vm.Script("run()");
const LIMIT = 250, FULL = 1_000;
let inside = false, left = FULL, at = performance.now(); // slow patterns share one allowance, which refills by 100 ms a second

/** Runs `fn` and stops it when its patterns take too long; then the answer is `late`. */
export function bounded<T>(fn: () => T, late: T): T {
  if (inside) return fn();
  const t = performance.now();
  left = Math.min(FULL, left + (t - at) / 10); at = t;
  inside = true; box.run = fn;
  try { return call.runInContext(room, { timeout: left >= LIMIT ? LIMIT : 20 }) as T; } catch (e) {
    if ((e as { code?: string }).code !== "ERR_SCRIPT_EXECUTION_TIMEOUT") throw e;
    left = Math.max(0, left - (performance.now() - t));
    return late;
  } finally { inside = false; box.run = null; }
}

/** A RegExp for a visitor's pattern. After it has been stopped once it never matches again. */
export class VisitorRe extends RegExp {
  #slow = (this.source.match(/[*+?{(]/g) ?? []).length;
  #dead = false;
  override exec(s: string): RegExpExecArray | null {
    if (this.#dead) { this.lastIndex = 0; return null; }
    if (!this.#slow || (this.#slow === 1 && s.length < 2_000)) return super.exec(s);
    const r = bounded<RegExpExecArray | null | undefined>(() => super.exec(s), undefined);
    if (r !== undefined) return r;
    this.#dead = true; this.lastIndex = 0;
    return null;
  }
}
