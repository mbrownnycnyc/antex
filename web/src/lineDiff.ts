// Line diff (LCS) for policy texts: small inputs (a few hundred lines), so O(n*m) is fine.
export type DiffLine = { op: " " | "+" | "-"; text: string };

export function lineDiff(before: string, after: string): DiffLine[] {
  const a = before.replace(/\r\n/g, "\n").split("\n"), b = after.replace(/\r\n/g, "\n").split("\n");
  const n = a.length, m = b.length;
  const lcs = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) lcs[i][j] = a[i] === b[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
  const out: DiffLine[] = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { out.push({ op: " ", text: a[i] }); i++; j++; }
    else if (lcs[i + 1][j] >= lcs[i][j + 1]) out.push({ op: "-", text: a[i++] });
    else out.push({ op: "+", text: b[j++] });
  }
  while (i < n) out.push({ op: "-", text: a[i++] });
  while (j < m) out.push({ op: "+", text: b[j++] });
  return out;
}

// Changed lines with `context` unchanged lines around each change; gaps become a single "..." line.
export function diffHunks(d: DiffLine[], context = 2): (DiffLine | null)[] {
  const keep = new Array(d.length).fill(false);
  d.forEach((l, i) => { if (l.op !== " ") for (let k = Math.max(0, i - context); k <= Math.min(d.length - 1, i + context); k++) keep[k] = true; });
  const out: (DiffLine | null)[] = [];
  d.forEach((l, i) => { if (keep[i]) out.push(l); else if (out.length && out[out.length - 1] !== null) out.push(null); });
  if (out[out.length - 1] === null) out.pop();
  return out;
}
