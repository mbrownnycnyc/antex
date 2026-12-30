// Hash routing: #/<view>[/<id>][?k=v&...]. Every drill-down is a link, so the back button works and
// any filtered view can be shared. Legacy hashes without the slash (#clients) still resolve.
import { useMemo, useSyncExternalStore } from "react";

export type Route = { view: string; id: string | null; q: URLSearchParams };
export type Query = Record<string, string | number | undefined | null>;

export function parseHash(h: string): Route {
  const raw = h.replace(/^#\/?/, "");
  const cut = raw.indexOf("?");
  const path = cut < 0 ? raw : raw.slice(0, cut);
  const segs = path.split("/").filter(Boolean).map((s) => { try { return decodeURIComponent(s); } catch { return s; } });
  return { view: segs[0] ?? "overview", id: segs[1] ?? null, q: new URLSearchParams(cut < 0 ? "" : raw.slice(cut + 1)) };
}

export function hrefFor(view: string, id?: string | null, q?: Query): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(q ?? {})) if (v !== undefined && v !== null && v !== "") sp.set(k, String(v));
  const qs = sp.toString();
  return `#/${view}${id ? `/${encodeURIComponent(id)}` : ""}${qs ? `?${qs}` : ""}`;
}

const subscribe = (cb: () => void) => { window.addEventListener("hashchange", cb); return () => window.removeEventListener("hashchange", cb); };
const snapshot = () => window.location.hash;
export function useRoute(): Route {
  const h = useSyncExternalStore(subscribe, snapshot, () => "");
  return useMemo(() => parseHash(h), [h]);
}

export const navigate = (view: string, id?: string | null, q?: Query) => { window.location.hash = hrefFor(view, id, q); };

// Change some query keys of the current route (undefined removes a key); pushes history.
export function patchQuery(r: Route, patch: Query) {
  const cur: Query = Object.fromEntries(r.q.entries());
  navigate(r.view, r.id, { ...cur, ...patch });
}
