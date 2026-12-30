// Network self-awareness: where can a client actually reach each ANTEX surface?
//
// A process only sees its own interfaces. In Docker (bridge networking) those are container addresses
// (172.x) and a listener on 0.0.0.0 says nothing about the LAN address. So every role reports what it
// knows (RoleInfo: interfaces, whether it is in a container, the container->host port publications from
// compose, and the operator's ANTEX_ADVERTISE_HOST), and the control plane works out each surface's
// reachable address, then test-connects to it (probe).
//
//   ANTEX_ADVERTISE_HOST   the address or name your LAN uses for this host, e.g. 192.0.2.130
//   ANTEX_PORT_MAP         container:host port publications of this role, e.g. "8080:8088,2222:2222"
import { existsSync } from "node:fs";
import { hostname, networkInterfaces } from "node:os";

export type RoleInfo = {
  role: string;
  hostname: string;
  container: boolean;
  interfaces: { iface: string; address: string }[];
  advertise_host: string | null;
  port_map: Record<string, number>;
  at: string;
};
export type AddressSource = "advertised" | "adjacent" | "bound" | "interface" | "browser";
export type Reach = { address: string; source: AddressSource };
export type Endpoint = {
  surface: "console" | "edge" | "decoy";
  name: string;
  kind: string;
  node?: string;
  listen: string;
  addresses: Reach[];
  published_port: number | null; // port a client uses when the address is only known from the browser
  note?: string;
  probe?: "open" | "closed" | "unchecked";
};

export function parsePortMap(raw: string | undefined): Record<string, number> {
  const out: Record<string, number> = {};
  for (const part of (raw ?? "").split(/[\s,]+/).filter(Boolean)) {
    const m = /^(\d{1,5}):(\d{1,5})$/.exec(part);
    if (m) out[m[1]] = Number(m[2]);
  }
  return out;
}

export function localRoleInfo(role: string, env: Record<string, string | undefined> = process.env): RoleInfo {
  const interfaces: RoleInfo["interfaces"] = [];
  for (const [iface, list] of Object.entries(networkInterfaces())) {
    for (const a of list ?? []) if (a.family === "IPv4" && !a.internal) interfaces.push({ iface, address: a.address });
  }
  const adv = env.ANTEX_ADVERTISE_HOST?.trim();
  return {
    role, hostname: hostname(), interfaces,
    container: existsSync("/.dockerenv") || env.ANTEX_IN_CONTAINER === "1",
    advertise_host: adv && /^[a-zA-Z0-9.:-]{1,253}$/.test(adv) ? adv : null,
    port_map: parsePortMap(env.ANTEX_PORT_MAP),
    at: new Date().toISOString(),
  };
}

const splitListen = (listen: string): [string, number] => {
  const i = listen.lastIndexOf(":");
  return [listen.slice(0, i).replace(/^\[|\]$/g, "") || "0.0.0.0", Number(listen.slice(i + 1))];
};
const wildcard = (h: string) => h === "0.0.0.0" || h === "::" || h === "";
const loopback = (h: string) => h.startsWith("127.") || h === "::1" || h === "localhost";

// The addresses a client uses for one listener, from the role that runs it.
export function reachFor(listen: string, info: RoleInfo | undefined, o: { adjacent?: boolean } = {}): { addresses: Reach[]; published_port: number | null; note?: string } {
  const [host, port] = splitListen(listen);
  if (o.adjacent) return { addresses: [{ address: `${host}:${port}`, source: "adjacent" }], published_port: port };
  if (loopback(host)) return { addresses: [], published_port: null, note: "bound to loopback: not reachable from the network" };
  const published = info ? (info.port_map[String(port)] ?? (info.container ? null : port)) : null;
  if (!info) return { addresses: [], published_port: null, note: "this role has not reported yet" };
  if (info.container && published === null) return { addresses: [], published_port: null, note: `port ${port} is not published by compose (add it to the service's ports and ANTEX_PORT_MAP)` };
  if (info.advertise_host) return { addresses: [{ address: `${info.advertise_host}:${published}`, source: "advertised" }], published_port: published };
  if (!wildcard(host) && !info.container) return { addresses: [{ address: `${host}:${port}`, source: "bound" }], published_port: port };
  if (!info.container) return { addresses: info.interfaces.map((i) => ({ address: `${i.address}:${port}`, source: "interface" as const })), published_port: port, note: info.interfaces.length ? undefined : "no non-loopback IPv4 interface" };
  return { addresses: [], published_port: published, note: "inside Docker the LAN address is not visible: set ANTEX_ADVERTISE_HOST in .env" };
}
