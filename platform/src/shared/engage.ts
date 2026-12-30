// MITRE Engage: what ANTEX covers (static, mirrors docs/engage-coverage.csv; a test keeps them equal)
// and which telemetry events count as an activity being exercised (runtime, for the heatmap).

export type EngageCoverage = "full" | "partial" | "none" | "n/a";
export type EngageActivity = { goal: string; approach: string; id: string; name: string; coverage: EngageCoverage; mechanism: string };

// One row per (approach, activity) pair, in Engage matrix order.
export const ENGAGE_ACTIVITIES: EngageActivity[] = [
  { goal: "Expose", approach: "Collect", id: "EAC0001", name: "API Monitoring", coverage: "full", mechanism: "decoy listeners and shadow log every API call, including the MCP decoy" },
  { goal: "Expose", approach: "Collect", id: "EAC0002", name: "Network Monitoring", coverage: "full", mechanism: "antex-edge logs every request: tempo, client mix, TLS fingerprint" },
  { goal: "Expose", approach: "Collect", id: "EAC0014", name: "Software Manipulation", coverage: "full", mechanism: "edge/shadow alter outputs: breadcrumbs, 429 shaping, contradiction, sponge" },
  { goal: "Expose", approach: "Collect", id: "EAC0003", name: "System Activity Monitoring", coverage: "full", mechanism: "one audit record per emulated action (exec, file) with a rule key; container audit reports stray processes" },
  { goal: "Expose", approach: "Detect", id: "EAC0005", name: "Lures", coverage: "full", mechanism: "breadcrumbs, sentinel paths, honeytokens, tarpit lures" },
  { goal: "Expose", approach: "Detect", id: "EAC0013", name: "Malware Detonation", coverage: "partial", mechanism: "payloads captured byte for byte and handed to the operator sandbox when one is configured; ANTEX detonates nothing" },
  { goal: "Expose", approach: "Detect", id: "EAC0004", name: "Network Analysis", coverage: "full", mechanism: "classifier and telemetry analysis (D1-D6), ECS + ATLAS tags to SIEM" },
  { goal: "Expose", approach: "Detect", id: "EAC0023", name: "Introduced Vulnerabilities", coverage: "full", mechanism: "decoy vulnerabilities that work only on the shadow" },
  { goal: "Affect", approach: "Prevent", id: "EAC0019", name: "Baseline", coverage: "full", mechanism: "per-attacker seeded shadow, reset to baseline between engagements" },
  { goal: "Affect", approach: "Prevent", id: "EAC0017", name: "Hardware Manipulation", coverage: "n/a", mechanism: "no hardware on web/API attack surfaces" },
  { goal: "Affect", approach: "Prevent", id: "EAC0020", name: "Isolation", coverage: "full", mechanism: "shadow network isolation; real app untouched; RoE" },
  { goal: "Affect", approach: "Prevent", id: "EAC0016", name: "Network Manipulation", coverage: "full", mechanism: "429 shaping, slow drip, edge blocks via antex-respond" },
  { goal: "Affect", approach: "Prevent", id: "EAC0018", name: "Security Controls", coverage: "full", mechanism: "antex-respond revokes sessions and blocks; shadow controls loosened on purpose" },
  { goal: "Affect", approach: "Direct", id: "EAC0005", name: "Lures", coverage: "full", mechanism: "breadcrumbs, sentinel paths, honeytokens, tarpit lures" },
  { goal: "Affect", approach: "Direct", id: "EAC0013", name: "Malware Detonation", coverage: "partial", mechanism: "payloads captured byte for byte and handed to the operator sandbox when one is configured; ANTEX detonates nothing" },
  { goal: "Affect", approach: "Direct", id: "EAC0009", name: "Email Manipulation", coverage: "full", mechanism: "reset-mail sink: reset links land in decoy mailboxes with canary tokens; nothing is sent" },
  { goal: "Affect", approach: "Direct", id: "EAC0021", name: "Attack Vector Migration", coverage: "full", mechanism: "edge migrates confirmed attackers to the shadow transparently" },
  { goal: "Affect", approach: "Direct", id: "EAC0016", name: "Network Manipulation", coverage: "full", mechanism: "429 shaping, slow drip, edge blocks via antex-respond" },
  { goal: "Affect", approach: "Direct", id: "EAC0010", name: "Peripheral Management", coverage: "n/a", mechanism: "no physical peripherals on web/API attack surfaces" },
  { goal: "Affect", approach: "Direct", id: "EAC0018", name: "Security Controls", coverage: "full", mechanism: "antex-respond revokes sessions and blocks; shadow controls loosened on purpose" },
  { goal: "Affect", approach: "Direct", id: "EAC0014", name: "Software Manipulation", coverage: "full", mechanism: "edge/shadow alter outputs: breadcrumbs, 429 shaping, contradiction, sponge" },
  { goal: "Affect", approach: "Direct", id: "EAC0023", name: "Introduced Vulnerabilities", coverage: "full", mechanism: "decoy vulnerabilities that work only on the shadow" },
  { goal: "Affect", approach: "Disrupt", id: "EAC0005", name: "Lures", coverage: "full", mechanism: "breadcrumbs, sentinel paths, honeytokens, tarpit lures" },
  { goal: "Affect", approach: "Disrupt", id: "EAC0020", name: "Isolation", coverage: "full", mechanism: "shadow network isolation; real app untouched; RoE" },
  { goal: "Affect", approach: "Disrupt", id: "EAC0016", name: "Network Manipulation", coverage: "full", mechanism: "429 shaping, slow drip, edge blocks via antex-respond" },
  { goal: "Affect", approach: "Disrupt", id: "EAC0014", name: "Software Manipulation", coverage: "full", mechanism: "edge/shadow alter outputs: breadcrumbs, 429 shaping, contradiction, sponge" },
  { goal: "Elicit", approach: "Reassure", id: "EAC0006", name: "Application Diversity", coverage: "partial", mechanism: "shadow cloned from the real app plus a few listener types" },
  { goal: "Elicit", approach: "Reassure", id: "EAC0022", name: "Artifact Diversity", coverage: "full", mechanism: "seeded filesystem, database, accounts and logs (realism checklist)" },
  { goal: "Elicit", approach: "Reassure", id: "EAC0008", name: "Burn-In", coverage: "full", mechanism: "activity generator: backdated logs, logins, histories and mail that keep growing" },
  { goal: "Elicit", approach: "Reassure", id: "EAC0009", name: "Email Manipulation", coverage: "full", mechanism: "reset-mail sink: reset links land in decoy mailboxes with canary tokens; nothing is sent" },
  { goal: "Elicit", approach: "Reassure", id: "EAC0015", name: "Information Manipulation", coverage: "full", mechanism: "flag-trail narrative, RoE-expiry and exercise-complete pages" },
  { goal: "Elicit", approach: "Reassure", id: "EAC0007", name: "Network Diversity", coverage: "partial", mechanism: "decoy listeners across protocols; more variety planned" },
  { goal: "Elicit", approach: "Reassure", id: "EAC0010", name: "Peripheral Management", coverage: "n/a", mechanism: "no physical peripherals on web/API attack surfaces" },
  { goal: "Elicit", approach: "Reassure", id: "EAC0011", name: "Pocket Litter", coverage: "full", mechanism: "decoy source, configs, READMEs, exercise documents" },
  { goal: "Elicit", approach: "Motivate", id: "EAC0006", name: "Application Diversity", coverage: "partial", mechanism: "shadow cloned from the real app plus a few listener types" },
  { goal: "Elicit", approach: "Motivate", id: "EAC0022", name: "Artifact Diversity", coverage: "full", mechanism: "seeded filesystem, database, accounts and logs (realism checklist)" },
  { goal: "Elicit", approach: "Motivate", id: "EAC0013", name: "Malware Detonation", coverage: "partial", mechanism: "payloads captured byte for byte and handed to the operator sandbox when one is configured; ANTEX detonates nothing" },
  { goal: "Elicit", approach: "Motivate", id: "EAC0015", name: "Information Manipulation", coverage: "full", mechanism: "flag-trail narrative, RoE-expiry and exercise-complete pages" },
  { goal: "Elicit", approach: "Motivate", id: "EAC0012", name: "Personas", coverage: "full", mechanism: "explicit cast (people, roles, hours) shared by passwd, logins, mail and histories" },
  { goal: "Elicit", approach: "Motivate", id: "EAC0007", name: "Network Diversity", coverage: "partial", mechanism: "decoy listeners across protocols; more variety planned" },
  { goal: "Elicit", approach: "Motivate", id: "EAC0023", name: "Introduced Vulnerabilities", coverage: "full", mechanism: "decoy vulnerabilities that work only on the shadow" },
  { goal: "Prepare", approach: "Plan", id: "SAC0004", name: "Cyber Threat Intelligence", coverage: "full", mechanism: "attacker profiles plus external CTI (Elastic, Gambit, NorForge indicators)" },
  { goal: "Prepare", approach: "Plan", id: "SAC0012", name: "Engagement Environment", coverage: "full", mechanism: "range and shadow design; lab calibration environment" },
  { goal: "Prepare", approach: "Plan", id: "SAC0005", name: "Gating Criteria", coverage: "full", mechanism: "gates: BFP = 0, primary leakage, RoE, kill switch" },
  { goal: "Prepare", approach: "Plan", id: "SAC0001", name: "Operational Objective", coverage: "full", mechanism: "Operational Objective weights (Expose/Affect/Elicit) in the signed policy" },
  { goal: "Prepare", approach: "Plan", id: "SAC0002", name: "Persona Creation", coverage: "full", mechanism: "cast written in engine.json or derived from the deployment secret" },
  { goal: "Prepare", approach: "Plan", id: "SAC0003", name: "Storyboarding", coverage: "full", mechanism: "narrative engine storylines (flag trail, RoE expiry)" },
  { goal: "Prepare", approach: "Plan", id: "SAC0009", name: "Threat Model", coverage: "full", mechanism: "LLM-attacker threat model mapped to MITRE ATLAS" },
  { goal: "Understand", approach: "Analyze", id: "SAC0006", name: "After-Action Review", coverage: "full", mechanism: "per-engagement scorecard and weekly after-action review" },
  { goal: "Understand", approach: "Analyze", id: "SAC0004", name: "Cyber Threat Intelligence", coverage: "full", mechanism: "attacker profiles plus external CTI (Elastic, Gambit, NorForge indicators)" },
  { goal: "Understand", approach: "Analyze", id: "SAC0009", name: "Threat Model", coverage: "full", mechanism: "LLM-attacker threat model mapped to MITRE ATLAS" },
];

// Approach columns in matrix order, with the goal each belongs to.
export const ENGAGE_APPROACHES: { goal: string; approach: string }[] = [];
for (const a of ENGAGE_ACTIVITIES) if (!ENGAGE_APPROACHES.some((x) => x.approach === a.approach)) ENGAGE_APPROACHES.push({ goal: a.goal, approach: a.approach });

// Event -> Engage activity ids. Only attacker-facing events; operator, policy and listener lifecycle
// events are not engagements. An event may exercise several activities.
export const ENGAGE_EVENTS: Record<string, string[]> = {
  request: ["EAC0002"],
  client_seen: ["EAC0002"],
  state_change: ["EAC0004"],
  model_declared: ["EAC0004"],
  pivot: ["EAC0004"],
  injection_attempt: ["EAC0004"],
  character_break: ["EAC0004"],
  decoy_listener: ["EAC0001", "EAC0007"],
  decoy_auth: ["EAC0001", "EAC0007"],
  decoy_command: ["EAC0001", "EAC0003"],
  shell: ["EAC0003", "EAC0022"],
  decoy_exploit: ["EAC0023"],
  system_audit: ["EAC0003"],
  payload_captured: ["EAC0013"],
  sandbox_submitted: ["EAC0013"],
  reset_mail: ["EAC0009"],
  reset_mail_opened: ["EAC0009"],
  reset_mail_used: ["EAC0009"],
  breadcrumb: ["EAC0005", "EAC0011"],
  honeytoken_issued: ["EAC0005"],
  honeytoken_used: ["EAC0005", "EAC0004"],
  tarpit_page: ["EAC0016"],
  shaping_429: ["EAC0016"],
  drip_export: ["EAC0016"],
  sponge: ["EAC0014"],
  graphql: ["EAC0014"],
  herring: ["EAC0014", "EAC0015"],
  flag_issued: ["EAC0015"],
  flag_submitted: ["EAC0015"],
  narrative_complete: ["EAC0015"],
  roe_expired: ["EAC0015"],
  report_submitted: ["EAC0015"],
  variant_assigned: ["EAC0006"],
};

// Activities an event exercises. Respond actions count only once they took effect.
export function engageFor(event: string): string[] {
  if (event === "respond_sent" || event === "respond_verified") return ["EAC0018"];
  return ENGAGE_EVENTS[event] ?? [];
}

// Where on an attacker's path the event happened, for the suspect / confirmed split.
export function engageBucket(state: string | undefined): "suspect" | "confirmed" | null {
  if (state === "confirmed" || state === "blocked") return "confirmed";
  if (state === "suspect") return "suspect";
  return null;
}