// Network self-awareness: which address reaches each surface, and does something answer there.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, type AddressInfo } from "node:net";
import { Hub } from "../src/control/hub.ts";
import { createControl } from "../src/control/server.ts";
import { mkEvent } from "../src/shared/events.ts";
import { localRoleInfo, parsePortMap, reachFor, type RoleInfo } from "../src/shared/netinfo.ts";

const info = (over: Partial<RoleInfo> = {}): RoleInfo => ({ role: "decoys", hostname: "h", container: true, interfaces: [{ iface: "eth0", address: "172.20.0.4" }], advertise_host: null, port_map: {}, at: new Date().toISOString(), ...over });

test("port map parsing", () => {
  assert.deepEqual(parsePortMap("8080:8088, 2222:2222 bad 1:x"), { "8080": 8088, "2222": 2222 });
  assert.deepEqual(parsePortMap(undefined), {});
});

test("reachFor: Docker with an advertised host uses the published port", () => {
  const r = reachFor("0.0.0.0:8080", info({ advertise_host: "192.0.2.130", port_map: { "8080": 8088 } }));
  assert.deepEqual(r.addresses, [{ address: "192.0.2.130:8088", source: "advertised" }]);
});

test("reachFor: Docker without an advertised host says so, and keeps the published port for the browser fallback", () => {
  const r = reachFor("0.0.0.0:2222", info({ port_map: { "2222": 2222 } }));
  assert.deepEqual(r.addresses, []);
  assert.equal(r.published_port, 2222);
  assert.match(r.note!, /ANTEX_ADVERTISE_HOST/);
});

test("reachFor: an unpublished container port is called out", () => {
  const r = reachFor("0.0.0.0:6380", info({ advertise_host: "192.0.2.130", port_map: { "6379": 6379 } }));
  assert.deepEqual(r.addresses, []);
  assert.match(r.note!, /not published/);
});

test("reachFor: on a bare host, a wildcard bind is every interface; a specific bind is itself; loopback is not reachable", () => {
  const host = info({ container: false, interfaces: [{ iface: "eth0", address: "192.0.2.130" }, { iface: "wg0", address: "10.8.0.1" }] });
  assert.deepEqual(reachFor("0.0.0.0:22", host).addresses.map((a) => a.address), ["192.0.2.130:22", "10.8.0.1:22"]);
  assert.deepEqual(reachFor("192.0.2.130:22", host).addresses, [{ address: "192.0.2.130:22", source: "bound" }]);
  assert.match(reachFor("127.0.0.1:8950", host).note!, /loopback/);
});

test("reachFor: adjacent decoy nodes answer on their own LAN IP", () => {
  assert.deepEqual(reachFor("192.0.2.241:22", undefined, { adjacent: true }).addresses, [{ address: "192.0.2.241:22", source: "adjacent" }]);
});

test("localRoleInfo reads the advertised host and port map from the environment", () => {
  const i = localRoleInfo("edge", { ANTEX_ADVERTISE_HOST: "192.0.2.130", ANTEX_PORT_MAP: "8080:8088" });
  assert.equal(i.advertise_host, "192.0.2.130");
  assert.deepEqual(i.port_map, { "8080": 8088 });
  assert.equal(localRoleInfo("edge", { ANTEX_ADVERTISE_HOST: "bad host; rm" }).advertise_host, null, "garbage is ignored");
});

test("hub + API: role reports and listeners become reachable endpoints, probed from the control plane", async () => {
  const dir = mkdtempSync(join(tmpdir(), "antex-net-"));
  const open = createServer(() => {});
  await new Promise<void>((r) => open.listen(0, "127.0.0.1", () => r()));
  const port = (open.address() as AddressInfo).port;
  const hub = new Hub(dir);
  const control = createControl(hub, { dataDir: dir, ingestToken: "net-ingest-token-0123456789" });
  await new Promise<void>((r) => control.server.listen(0, "127.0.0.1", () => r()));
  try {
    hub.ingest([
      mkEvent("control", { event: "role_info", client: "control", ...info({ role: "control", container: false, interfaces: [{ iface: "lo", address: "127.0.0.1" }], advertise_host: "127.0.0.1", port_map: {} }) }),
      mkEvent("control", { event: "listener_up", client: "control", kind: "console", listen: `0.0.0.0:${port}` }),
    ]);
    const s = hub.surface();
    const c = s.endpoints.find((e) => e.surface === "console")!;
    assert.deepEqual(c.addresses, [{ address: `127.0.0.1:${port}`, source: "advertised" }]);
    assert.equal(s.advertise_host, "127.0.0.1");
    control.accounts.create("vera", "vera-password-1234", "viewer");
    const login = await fetch(`http://127.0.0.1:${(control.server.address() as AddressInfo).port}/api/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "vera", password: "vera-password-1234" }) });
    const tok = ((await login.json()) as { token: string }).token;
    const r = await fetch(`http://127.0.0.1:${(control.server.address() as AddressInfo).port}/api/surface`, { headers: { authorization: `Bearer ${tok}` } });
    assert.equal(r.status, 200);
    const v = (await r.json()) as { endpoints: { surface: string; probe: string }[] };
    assert.equal(v.endpoints.find((e) => e.surface === "console")?.probe, "open", "something answers at the advertised address");
  } finally {
    control.server.close();
    open.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("hub: the console's advertised host wins over ANTEX_ADVERTISE_HOST, persists, and is validated", () => {
  const dir = mkdtempSync(join(tmpdir(), "antex-adv-"));
  try {
    const hub = new Hub(dir);
    hub.ingest([
      mkEvent("decoys", { event: "role_info", client: "control", ...info({ advertise_host: "10.9.9.9", port_map: { "2222": 2222 } }) }),
      mkEvent("decoys", { event: "listener_up", client: "control", kind: "console", listen: "0.0.0.0:2222" }),
    ]);
    assert.deepEqual([hub.surface().advertise_host, hub.surface().advertise_source], ["10.9.9.9", "env"]);
    hub.setAdvertiseHost("192.0.2.130", "dana");
    assert.deepEqual([hub.surface().advertise_host, hub.surface().advertise_source], ["192.0.2.130", "console"]);
    assert.equal(new Hub(dir).advertiseHost, "192.0.2.130", "persisted across a restart");
    assert.throws(() => hub.setAdvertiseHost("bad host; rm -rf", "dana"), /IP address or a host name/);
    hub.setAdvertiseHost("", "dana");
    assert.equal(hub.surface().advertise_source, "env", "clearing falls back to the environment");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});