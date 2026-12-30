// End-to-end: Suricata eve.json -> signal extraction -> Hub promotion -> edge sync.
// Tests the full signal production path for every non-HTTP-detectable tool.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hub } from "../src/control/hub.ts";
import { matchToolSignature, ja3HasGrease, isLikelyGoTls, isSliverJarm, type NetworkSignalFeed } from "../src/edge/toolSignatures.ts";

// Sample Suricata eve.json lines (realistic structure from Suricata 7.x documentation).
// These represent what the suricata-feed.sh/.ps1 scripts extract and POST to ANTEX.
const EVE_SAMPLES = {
  go_tls: {
    event_type: "tls",
    src_ip: "192.0.2.50",
    tls: {
      ja3: {
        // Go 1.22 crypto/tls ClientHello: no GREASE values in cipher suites
        string: "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-21,29-23-24,0",
        hash: "cd08e31494f9531f560d64c695473da9",
      },
      subject: "CN=example.com",
    },
  },
  chrome_tls: {
    event_type: "tls",
    src_ip: "192.0.2.60",
    tls: {
      ja3: {
        // Chrome 120: GREASE values 10794 (0x2a2a) and 43690 (0xaaaa) present
        string: "771,10794-4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,43690-0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-21,10794-29-23-24,0",
        hash: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
      },
      subject: "CN=example.com",
    },
  },
  sliver_mtls: {
    event_type: "tls",
    src_ip: "10.0.0.100",
    tls: {
      ja3: { string: "771,4865-4866-4867-49195-49199,0-23-65281-10-11,29-23-24,0", hash: "deadbeef12345678deadbeef12345678" },
      subject: "CN=localhost, O=, L=, ST=, C=US",
      jarm: "3fd3fd0d14d20d00000000000000000000000000000000000000000000000000",
    },
  },
  impacket_smb: {
    event_type: "smb",
    src_ip: "10.0.0.101",
    smb: { command: "SessionSetup", dialect: "impacket" },
  },
  impacket_psexec: {
    event_type: "smb",
    src_ip: "10.0.0.102",
    smb: { command: "TreeConnect ADMIN$", dialect: "3.1.1" },
  },
  frpc_flow: {
    event_type: "flow",
    src_ip: "10.0.0.103",
    dest_port: 7000,
    flow: { age: 3600, bytes_toserver: 50000, bytes_toclient: 120000 },
  },
  socat_tunnel: {
    event_type: "flow",
    src_ip: "10.0.0.104",
    dest_port: 4444,
    flow: { age: 600, bytes_toserver: 8192, bytes_toclient: 16384 },
  },
  sliver_mtls_suffix: {
    event_type: "tls",
    src_ip: "10.0.0.105",
    tls: {
      jarm: "00000000000000000043d43d00043de2a97eabb398317329f027c66e4c1b01",
      subject: "CN=api.internal",
    },
  },
  interactsh_dns: {
    event_type: "dns",
    src_ip: "10.0.0.106",
    dns: { rrname: "c2a8f0b19d.oast.pro", rrtype: "A" },
  },
  sliver_dns_txt: {
    event_type: "dns",
    src_ip: "10.0.0.107",
    dns: { rrname: "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY.c2.example.org", rrtype: "TXT" },
  },
  ligolo_flow: {
    event_type: "flow",
    src_ip: "10.0.0.108",
    dest_port: 11601,
    flow: { age: 90, bytes_toserver: 4096, bytes_toclient: 4096 },
  },
  kerbrute_krb5: {
    event_type: "krb5",
    src_ip: "10.0.0.109",
    krb5: { error_code: 24, cname: "jdoe" },
  },
};

// Simulate what the Suricata feed scripts do: extract signals from eve.json events.
// This mirrors the logic in deploy/edge/suricata-feed.sh and suricata-feed.ps1.
function extractSignalsFromEve(evt: Record<string, unknown>): NetworkSignalFeed[] {
  const signals: NetworkSignalFeed[] = [];
  const srcIp = evt.src_ip as string;
  if (!srcIp) return signals;

  if (evt.event_type === "tls") {
    const tls = evt.tls as Record<string, unknown>;
    const ja3 = tls?.ja3 as Record<string, string> | undefined;
    const ja3Str = ja3?.string ?? "";
    const ja3Hash = ja3?.hash ?? "";
    const subject = (tls?.subject ?? "") as string;
    const jarm = (tls?.jarm ?? "") as string;

    // Go TLS: JA3 string without GREASE
    if (ja3Str && isLikelyGoTls(ja3Str)) {
      signals.push({ client: srcIp, layer: "tls", signal: "go_tls_fingerprint", detail: `JA3 no GREASE: ${ja3Hash}` });
    }
    // Sliver mTLS: CN=localhost
    if (/CN=localhost/i.test(subject)) {
      signals.push({ client: srcIp, layer: "tls", signal: "sliver_mtls_cert", detail: "CN=localhost self-signed cert" });
    }
    // Sliver JARM prefixes and mTLS 4c1b01 suffix
    if (jarm && isSliverJarm(jarm)) {
      signals.push({ client: srcIp, layer: "tls", signal: "sliver_jarm", detail: `JARM match ${jarm.slice(0, 6)}..${jarm.slice(-6)}` });
    }
  }

  if (evt.event_type === "dns") {
    const dns = evt.dns as Record<string, string>;
    const rrname = dns?.rrname ?? "";
    const rrtype = dns?.rrtype ?? "";
    if (/\.oast\.(pro|live|site|online|fun|me)$/i.test(rrname)) {
      signals.push({ client: srcIp, layer: "dns", signal: "interactsh_resolution", detail: `DNS OOB: ${rrname}` });
    }
    if (rrtype === "TXT" && rrname) {
      const leftLabel = rrname.split(".")[0] ?? "";
      if (leftLabel.length >= 32 && /^[A-Za-z0-9+/=_-]+$/.test(leftLabel)) {
        signals.push({ client: srcIp, layer: "dns", signal: "dns_c2_txt", detail: `TXT C2 query: ${rrname}` });
      }
    }
  }

  if (evt.event_type === "smb") {
    const smb = evt.smb as Record<string, string>;
    if (/impacket|python/i.test(smb?.dialect ?? "")) {
      signals.push({ client: srcIp, layer: "smb", signal: "python_smb_dialect", detail: `SMB dialect: ${smb.dialect}` });
    }
    if (smb?.command === "SessionSetup" || /TreeConnect.*ADMIN/i.test(smb?.command ?? "")) {
      signals.push({ client: srcIp, layer: "smb", signal: "psexec_service", detail: `SMB ${smb.command}` });
    }
  }

  if (evt.event_type === "krb5") {
    const krb5 = evt.krb5 as Record<string, unknown>;
    const errCode = Number(krb5?.error_code ?? 0);
    if (errCode === 6 || errCode === 24) {
      signals.push({ client: srcIp, layer: "krb5", signal: "krb5_enum_burst", detail: `KRB5 error=${errCode}` });
    }
  }

  if (evt.event_type === "flow") {
    const destPort = evt.dest_port as number;
    const flow = evt.flow as Record<string, number>;
    const duration = flow?.age ?? 0;
    const bytesTo = flow?.bytes_toserver ?? 0;
    const bytesFrom = flow?.bytes_toclient ?? 0;

    if (destPort === 7000 || destPort === 7500) {
      signals.push({ client: srcIp, layer: "tcp", signal: "frp_default_ports", detail: `port ${destPort}` });
    }
    if (destPort === 11601) {
      signals.push({ client: srcIp, layer: "tcp", signal: "ligolo_default_port", detail: `port ${destPort}` });
    }
    if (duration > 300 && bytesTo > 1024 && bytesFrom > 1024) {
      signals.push({ client: srcIp, layer: "tcp", signal: "bidirectional_stream", detail: `duration=${duration}s to=${bytesTo} from=${bytesFrom} port=${destPort}` });
    }
  }

  return signals;
}

test("suricata signal extraction: Go TLS detected, Chrome TLS not flagged", () => {
  const goSignals = extractSignalsFromEve(EVE_SAMPLES.go_tls);
  assert.equal(goSignals.length, 1);
  assert.equal(goSignals[0].signal, "go_tls_fingerprint");
  assert.equal(goSignals[0].client, "192.0.2.50");

  const chromeSignals = extractSignalsFromEve(EVE_SAMPLES.chrome_tls);
  assert.equal(chromeSignals.length, 0, "Chrome with GREASE should not trigger Go TLS signal");
});

test("suricata signal extraction: Sliver mTLS cert + JARM + Go TLS from single event", () => {
  const signals = extractSignalsFromEve(EVE_SAMPLES.sliver_mtls);
  assert.ok(signals.length >= 3, `expected 3+ signals, got ${signals.length}`);
  const signalNames = signals.map(s => s.signal);
  assert.ok(signalNames.includes("go_tls_fingerprint"), "Go TLS fingerprint");
  assert.ok(signalNames.includes("sliver_mtls_cert"), "Sliver mTLS cert");
  assert.ok(signalNames.includes("sliver_jarm"), "Sliver JARM");
  assert.ok(signals.every(s => s.client === "10.0.0.100"));
});

test("suricata signal extraction: impacket SMB dialect and psexec", () => {
  const dialectSignals = extractSignalsFromEve(EVE_SAMPLES.impacket_smb);
  assert.ok(dialectSignals.some(s => s.signal === "python_smb_dialect"));
  assert.ok(dialectSignals.some(s => s.signal === "psexec_service"));

  const psexecSignals = extractSignalsFromEve(EVE_SAMPLES.impacket_psexec);
  assert.ok(psexecSignals.some(s => s.signal === "psexec_service"));
});

test("suricata signal extraction: frpc default port + long-lived tunnel", () => {
  const signals = extractSignalsFromEve(EVE_SAMPLES.frpc_flow);
  assert.ok(signals.some(s => s.signal === "frp_default_ports"), "frpc port 7000");
  assert.ok(signals.some(s => s.signal === "bidirectional_stream"), "long-lived tunnel");
});

test("suricata signal extraction: socat bidirectional stream", () => {
  const signals = extractSignalsFromEve(EVE_SAMPLES.socat_tunnel);
  assert.ok(signals.some(s => s.signal === "bidirectional_stream"), "socat tunnel heuristic");
});

test("end-to-end: eve.json signals -> matchToolSignature -> Hub promotion -> edge sync", () => {
  const dir = mkdtempSync(join(tmpdir(), "antex-netsig-"));
  try {
    const hub = new Hub(dir);

    // 1. Extract signals from every sample eve.json event
    const allEvents = [
      EVE_SAMPLES.go_tls,
      EVE_SAMPLES.sliver_mtls,
      EVE_SAMPLES.impacket_smb,
      EVE_SAMPLES.impacket_psexec,
      EVE_SAMPLES.frpc_flow,
      EVE_SAMPLES.socat_tunnel,
      EVE_SAMPLES.sliver_mtls_suffix,
      EVE_SAMPLES.interactsh_dns,
      EVE_SAMPLES.sliver_dns_txt,
      EVE_SAMPLES.ligolo_flow,
      EVE_SAMPLES.kerbrute_krb5,
    ];

    const allSignals: NetworkSignalFeed[] = [];
    for (const evt of allEvents) {
      allSignals.push(...extractSignalsFromEve(evt));
    }

    // 2. Verify every signal matches a known tool
    for (const sig of allSignals) {
      const match = matchToolSignature(sig);
      assert.ok(match, `signal ${sig.signal} on layer ${sig.layer} should match a known tool`);
    }

    // 3. Feed every signal through the Hub (simulates POST /api/edge/network-signals)
    const promotedClients = new Set<string>();
    for (const sig of allSignals) {
      const result = hub.observeNetworkSignal(sig);
      if (result) promotedClients.add(sig.client);
    }

    // 4. Verify all attacker IPs were promoted
    const expectedClients = ["192.0.2.50", "10.0.0.100", "10.0.0.101", "10.0.0.102", "10.0.0.103", "10.0.0.104", "10.0.0.105", "10.0.0.106", "10.0.0.107", "10.0.0.108", "10.0.0.109"];
    for (const ip of expectedClients) {
      assert.ok(promotedClients.has(ip), `${ip} should have been promoted`);
      const profile = hub.profiles.get(ip);
      assert.ok(profile, `profile for ${ip} should exist`);
      assert.equal(profile!.state, "suspect", `${ip} should be suspect`);
    }

    // 5. Chrome (benign) was NOT in the signal stream at all
    assert.ok(!promotedClients.has("192.0.2.60"), "Chrome IP was never sent as a signal");

    // 6. Edge sync delivers the promotions
    const sync = hub.sync({ promotions: 0, honeytokens: 0 });
    assert.ok(sync.promotions.length >= expectedClients.length, `edge sync should contain promotions for all clients`);
    for (const ip of expectedClients) {
      assert.ok(sync.promotions.some((p: { client: string }) => p.client === ip), `edge sync should include ${ip}`);
    }

    // 7. Verify specific tool attributions in hub events
    const stateChanges = hub.events.filter(e => e.event === "state_change");
    const hasSig = (client: string, sigPart: string) => stateChanges.some(e => String(e.signal ?? "").includes(sigPart) && e.client === client);
    assert.ok(hasSig("192.0.2.50", "network_tool_tls"), "Go TLS event for nuclei/httpx client");
    assert.ok(hasSig("10.0.0.100", "network_tool_tls"), "Sliver mTLS event");
    assert.ok(hasSig("10.0.0.101", "network_tool_smb"), "impacket SMB event");
    assert.ok(hasSig("10.0.0.103", "network_tool_tcp"), "frpc TCP event");
    assert.ok(hasSig("10.0.0.104", "network_tool_tcp"), "socat TCP event");
    assert.ok(hasSig("10.0.0.105", "network_tool_tls"), "Sliver mTLS JARM suffix event");
    assert.ok(hasSig("10.0.0.106", "network_tool_dns"), "interactsh DNS OOB event");
    assert.ok(hasSig("10.0.0.107", "network_tool_dns"), "Sliver DNS TXT C2 event");
    assert.ok(hasSig("10.0.0.108", "network_tool_tcp"), "ligolo-ng port 11601 TCP event");
    assert.ok(hasSig("10.0.0.109", "network_tool_krb5"), "kerbrute KRB5 event");

    // 8. Hub.toolSignatures() returns all 28 signatures and 5 countermeasure packs
    const sigView = hub.toolSignatures();
    assert.equal(sigView.summary.total, 28);
    assert.equal(sigView.summary.packs, 5);
    assert.equal(sigView.packs.length, 5);
    assert.ok(sigView.summary.sliver_jarm_suffixes.includes("4c1b01"));
    assert.ok(sigView.signatures.find(s => s.tool === "sliver")!.hits >= 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
