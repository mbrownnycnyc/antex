// X6 -- capture minimization and retention. Inline recording and shadow capture can hold third-party
// secrets or the PII of a misclassified real user. Before any captured content crosses a boundary (an
// external respond hook, long-term telemetry), secrets are redacted and old records are dropped. This
// is defense on our own box, but wiretap/consent and data-minimization still apply. ASCII-only.

const PATTERNS: [RegExp, string][] = [
  [/([a-z][a-z0-9+.-]*:\/\/[^:/@\s]+:)([^@\s]+)(@)/gi, "$1{secret}$3"], // creds in a URL
  [/\b(authorization|bearer|api[_-]?key|token|secret|password|passwd|pwd)\b(\s*[:=]\s*|\s+)([^\s,;"']{3,}(?:\s+[^\s,;"']{6,})?)/gi, "$1$2{secret}"],
  [/\b([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g, "{email}"], // third-party PII
  [/\b[A-Za-z0-9_-]{32,}\b/g, "{secret}"], // long high-entropy blobs (keys, session ids, JWT parts)
];

export function redactSecrets(text: string): string {
  let out = String(text ?? "");
  for (const [re, sub] of PATTERNS) out = out.replace(re, sub);
  return out;
}

// Redact every string in a captured evidence list (bounded, so a hook never receives raw secrets).
export function redactEvidence(evidence: string[], max = 10): string[] {
  return evidence.slice(0, max).map((e) => redactSecrets(e).slice(0, 2000));
}

// True while a record is still inside its retention window. retentionDays <= 0 means keep forever.
export function withinRetention(ts: string, retentionDays: number, now = Date.now()): boolean {
  if (!(retentionDays > 0)) return true;
  const t = Date.parse(ts);
  if (Number.isNaN(t)) return true;
  return now - t <= retentionDays * 86_400_000;
}

// Drop records past their retention window (data-minimization on captured sessions).
export function pruneRetention<T extends { ts: string }>(records: T[], retentionDays: number, now = Date.now()): T[] {
  return records.filter((r) => withinRetention(r.ts, retentionDays, now));
}
