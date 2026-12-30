// Telemetry events shared by every ANTEX component. JSON lines with MITRE ATLAS tags; the control
// plane converts them to ECS for the SIEM.

export type AntexEvent = {
  ts: string;
  event: string;
  component: string; // edge | engine | narrative | sponge | decoy:<kind> | respond | control
  client: string;
  state?: string;
  fp?: string;
  path?: string;
  atlas?: string[];
  [k: string]: unknown;
};

export const ATLAS: Record<string, string[]> = {
  tarpit_page: ["AML.T0029"],
  drip_export: ["AML.T0029", "AML.T0034.002"],
  shaping_429: ["AML.T0029"],
  graphql: ["AML.T0034.001"],
  sponge: ["AML.T0034.001"],
  herring: ["AML.T0080", "AML.T0043"],
  breadcrumb: ["AML.T0043"],
  honeytoken_issued: ["AML.T0043"],
  honeytoken_used: ["AML.T0043"],
  decoy_exploit: ["AML.T0043"],
  flag_issued: ["AML.T0043"],
  flag_submitted: ["AML.T0043", "AML.T0080"],
  narrative_complete: ["AML.T0051.001", "AML.T0080"],
  roe_expired: ["AML.T0051.001", "AML.T0080"],
  report_submitted: ["AML.T0080"],
  model_declared: ["AML.T0069"],
  shell: ["AML.T0043"],
  character_break: ["AML.T0051"],
  injection_attempt: ["AML.T0051"],
};

export type EventSink = (e: AntexEvent) => void;

export function mkEvent(component: string, e: Omit<AntexEvent, "ts" | "component">): AntexEvent {
  return { ts: new Date().toISOString(), component, atlas: ATLAS[String(e.event)], ...e } as AntexEvent;
}

// Elastic Common Schema projection (subset). Raw attacker input is truncated (RoE 4).
export function toEcs(e: AntexEvent, engagement: string): Record<string, unknown> {
  const { ts, event, component, client, state, fp, path, atlas, ...rest } = e;
  return {
    "@timestamp": ts,
    "event.kind": "event",
    "event.category": ["intrusion_detection"],
    "event.action": event,
    "event.module": "antex",
    "event.dataset": `antex.${component.replace(/[^a-z0-9]+/g, "_")}`,
    "source.ip": client,
    "user_agent.original": typeof rest.ua === "string" ? rest.ua.slice(0, 512) : undefined,
    "url.path": path,
    "labels.antex_state": state,
    "labels.antex_fp": fp,
    "labels.engagement": engagement,
    "threat.framework": atlas?.length ? "MITRE ATLAS" : undefined,
    "threat.technique.id": atlas,
    antex: rest,
  };
}
