// X7 (cold-start order): on boot, or after a restart, the pieces come up in an unknown order. Until
// the signed policy and allowlist are actually loaded, ANTEX must not make decisions it has no basis
// for: it fails OPEN (serves the real application, no deception, no blocking) and says so, rather than
// either blocking real users or running deception with no policy. This module turns the set of loaded
// dependencies into a single readiness verdict the edge and console consult. ASCII-only.

export type ReadinessDeps = {
  policyLoaded: boolean; // a signed policy has been loaded and verified
  allowlistLoaded: boolean; // the legitimate-client allowlist is in place
  signerReady: boolean; // signing/verification keys are available
  telemetryReady: boolean; // the audit sink accepts writes (evidence is not lost)
};

export type ReadinessVerdict = {
  ready: boolean;
  // "ready": full policy in force. "degraded-failopen": serve real app only, no deception/blocking,
  // until the missing pieces load. Never "degraded-failclosed": ANTEX must never break the real app.
  mode: "ready" | "degraded-failopen";
  missing: string[];
  banner: string;
};

// The ordered dependencies that must be present before ANTEX is allowed to act on a client. Order is
// the intended cold-start order; the banner names what is still missing.
const ORDER: Array<{ key: keyof ReadinessDeps; label: string }> = [
  { key: "signerReady", label: "signing keys" },
  { key: "policyLoaded", label: "signed policy" },
  { key: "allowlistLoaded", label: "client allowlist" },
  { key: "telemetryReady", label: "audit sink" },
];

export function computeReadiness(deps: ReadinessDeps): ReadinessVerdict {
  const missing = ORDER.filter((d) => !deps[d.key]).map((d) => d.label);
  if (missing.length === 0) {
    return { ready: true, mode: "ready", missing: [], banner: "" };
  }
  return {
    ready: false,
    mode: "degraded-failopen",
    missing,
    banner: `ANTEX degraded (fail-open): serving the real application without deception until ${missing.join(", ")} ${missing.length === 1 ? "is" : "are"} loaded.`,
  };
}

// Convenience the edge uses: should this request skip all deception/decision logic and pass straight
// through to the real upstream? True whenever ANTEX is not fully ready (X7 fail-open).
export function shouldFailOpen(deps: ReadinessDeps): boolean {
  return !computeReadiness(deps).ready;
}
