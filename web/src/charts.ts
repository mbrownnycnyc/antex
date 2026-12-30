// Chart theme: every Plotly colour comes from the console's CSS tokens (blue Deception variant), so
// the charts follow the design system instead of carrying their own palette.
const FALLBACK: Record<string, string> = {
  "--bg-canvas": "#080b11", "--bg-panel": "#0f131b", "--bg-elevated": "#161b25", "--border-subtle": "#232a36", "--border-strong": "#303949",
  "--text-primary": "#e2e6ee", "--text-secondary": "#a6b2c5", "--text-muted": "#748299", "--accent-primary": "#3b82f6", "--accent-primary-soft": "#93c5fd",
  "--accent-amber": "#f59e0b", "--accent-amber-soft": "#ffc174", "--accent-cyan": "#06b6d4", "--accent-cyan-bright": "#4cd7f6",
  "--accent-emerald": "#10b981", "--accent-emerald-bright": "#56e5a9", "--accent-red": "#ef4444", "--accent-red-bright": "#ffb4ab",
};
export function tok(name: string): string {
  try {
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return v || FALLBACK[name] || "#888888";
  } catch { return FALLBACK[name] ?? "#888888"; }
}
export const rgba = (hex: string, a: number) => {
  const m = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!m) return hex;
  const n = parseInt(m[1], 16);
  return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
};

export const FONT_MONO = '"JetBrains Mono", Consolas, monospace';

// Series colours by meaning (state, kind) so the same thing has the same colour in every chart.
export const stateColor = (s: string) => ({ normal: tok("--text-muted"), suspect: tok("--accent-amber"), confirmed: tok("--accent-primary"), blocked: tok("--accent-red") } as Record<string, string>)[s] ?? tok("--text-muted");
export function seriesColors(): string[] {
  return [tok("--accent-primary"), tok("--accent-cyan"), tok("--accent-amber"), tok("--accent-emerald"), tok("--accent-red"), tok("--accent-primary-soft"), tok("--accent-cyan-bright"), tok("--accent-amber-soft"), tok("--text-muted")];
}
export const colorFor = (name: string, names: string[]) => seriesColors()[Math.max(0, names.indexOf(name)) % seriesColors().length];

// Axes shared by the bar and line charts.
export function axes(extra: { x?: Record<string, unknown>; y?: Record<string, unknown> } = {}) {
  const base = { gridcolor: rgba(tok("--text-primary"), 0.06), zerolinecolor: tok("--border-strong"), linecolor: tok("--border-subtle"), tickfont: { family: FONT_MONO, size: 11, color: tok("--text-secondary") }, automargin: true };
  return { xaxis: { ...base, ...(extra.x ?? {}) }, yaxis: { ...base, ...(extra.y ?? {}) } };
}
