// Adjacent decoy IPs. The `decoys` container for adjacent nodes sits on a macvlan network (its own MAC
// on the LAN) with CAP_NET_ADMIN; for each adjacent node it adds the node's IP to that interface and a
// source route, so replies to a node leave through the LAN gateway with the node's address. Only IPs
// inside a network the signed policy declared (RoE 1) ever get here. Without ANTEX_DECOY_MANAGE_ADDRESSES
// the address must already exist on the host (for example a static alias the operator configured).
import { execFile } from "node:child_process";
import { networkInterfaces } from "node:os";
import { parseCidr, type DecoyNetwork } from "../shared/policy.ts";

export type RunResult = { code: number; stdout: string; stderr: string };
export type Runner = (cmd: string, args: string[]) => Promise<RunResult>;

const execRunner: Runner = (cmd, args) => new Promise((resolve) => {
  execFile(cmd, args, { timeout: 10_000 }, (err, stdout, stderr) => resolve({ code: err ? (typeof (err as { code?: unknown }).code === "number" ? (err as { code: number }).code : 1) : 0, stdout: String(stdout), stderr: String(stderr) }));
});

export class AddressManager {
  private readonly o: { manage: boolean; runner: Runner; defaultInterface: string; table: number; log: (s: string) => void; platform: string };
  private readonly added = new Map<string, { prefix: number; iface: string; routed: boolean }>();

  constructor(o: { manage: boolean; runner?: Runner; defaultInterface?: string; table?: number; log?: (s: string) => void; platform?: string }) {
    this.o = { manage: o.manage, runner: o.runner ?? execRunner, defaultInterface: o.defaultInterface ?? "eth0", table: o.table ?? 4210, log: o.log ?? (() => {}), platform: o.platform ?? process.platform };
  }

  // Loopback (127/8) counts as present: the lab and the tests use 127.0.0.x as "adjacent" addresses.
  present(ip: string): boolean {
    if (ip.startsWith("127.")) return true;
    return Object.values(networkInterfaces()).some((l) => (l ?? []).some((a) => a.address === ip));
  }

  async ensure(ip: string, net: DecoyNetwork | undefined): Promise<{ ok: true } | { ok: false; error: string }> {
    if (this.added.has(ip) || (!this.o.manage && this.present(ip))) return { ok: true };
    if (!this.o.manage) return { ok: false, error: `address ${ip} is not configured on this host; run adjacent nodes in the decoy-lan container (ANTEX_DECOY_MANAGE_ADDRESSES=1, NET_ADMIN, macvlan) or add the address yourself` };
    if (this.o.platform !== "linux") return { ok: false, error: "managing addresses needs Linux (iproute2)" };
    if (!net) return { ok: false, error: `no declared network contains ${ip}` };
    const c = parseCidr(net.cidr);
    if (!c) return { ok: false, error: `bad cidr ${net.cidr}` };
    const iface = net.interface ?? this.o.defaultInterface;
    const show = await this.o.runner("ip", ["-o", "-4", "addr", "show", "dev", iface]);
    if (show.code !== 0) return { ok: false, error: `interface ${iface}: ${show.stderr.trim() || "not found"}` };
    if (!new RegExp(`\\sinet ${ip.replace(/\./g, "\\.")}/`).test(show.stdout)) {
      const add = await this.o.runner("ip", ["addr", "add", `${ip}/${c.bits}`, "dev", iface]);
      if (add.code !== 0) return { ok: false, error: `ip addr add ${ip}: ${add.stderr.trim()}` };
    }
    let routed = false;
    if (net.gateway) {
      const t = String(this.o.table);
      const r1 = await this.o.runner("ip", ["route", "replace", "default", "via", net.gateway, "dev", iface, "table", t]);
      const rules = await this.o.runner("ip", ["rule", "show"]);
      const has = new RegExp(`from ${ip.replace(/\./g, "\\.")} lookup ${t}\\b`).test(rules.stdout);
      const r2 = has ? { code: 0, stdout: "", stderr: "" } : await this.o.runner("ip", ["rule", "add", "from", `${ip}/32`, "table", t, "priority", "1000"]);
      routed = r1.code === 0 && r2.code === 0;
      if (!routed) this.o.log(`source route for ${ip} via ${net.gateway} failed: ${(r1.stderr || r2.stderr).trim()}`);
    }
    this.added.set(ip, { prefix: c.bits, iface, routed });
    this.o.log(`decoy address ${ip}/${c.bits} on ${iface}${routed ? ` (replies via ${net.gateway})` : ""}`);
    return { ok: true };
  }

  async release(ip: string): Promise<void> {
    const a = this.added.get(ip);
    if (!a) return;
    if (a.routed) await this.o.runner("ip", ["rule", "del", "from", `${ip}/32`, "table", String(this.o.table)]);
    await this.o.runner("ip", ["addr", "del", `${ip}/${a.prefix}`, "dev", a.iface]);
    this.added.delete(ip);
    this.o.log(`decoy address ${ip} released`);
  }

  async releaseAll(): Promise<void> {
    for (const ip of [...this.added.keys()]) await this.release(ip);
  }
}
