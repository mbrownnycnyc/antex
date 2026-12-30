// Tool signatures: detection intelligence mirrored from ARTREKHA tool profiles.
// Each entry documents what the ARTREKHA steering engine tells ARTEX tools to do
// (both default and stealth-mode behavior), so ANTEX can detect both configurations.
//
// HTTP-layer signals are enforced by the classifier directly.
// Network-layer signals require external sensor integration (reverse proxy JA3 headers,
// IDS/Suricata feeds, or packet capture) and are matched by observeNetworkSignal().

export interface ToolSignature {
  tool: string;
  httpDetectable: boolean;
  defaultUaPatterns: RegExp[];
  stealthIndicators: string[];
  networkSignatures: NetworkSignature[];
}

export interface NetworkSignature {
  layer: "tls" | "tcp" | "dns" | "smb" | "krb5";
  signal: string;
  description: string;
}

export const TOOL_SIGNATURES: Record<string, ToolSignature> = {
  nmap: {
    tool: "nmap",
    httpDetectable: true,
    defaultUaPatterns: [/nmap\s*scripting\s*engine/i, /nmap\.org/i],
    stealthIndicators: [
      "Stealth mode rotates UA to browser strings -- detect via scan cadence instead",
      "Uses -T2 timing in stealth: slower but still sequential port probes",
    ],
    networkSignatures: [
      { layer: "tcp", signal: "syn_scan_window_1024", description: "SYN scan: TCP window 1024, MSS 1460" },
    ],
  },
  nuclei: {
    tool: "nuclei",
    httpDetectable: true,
    defaultUaPatterns: [/nuclei/i],
    stealthIndicators: [
      "Stealth mode uses -rl 5 and browser UAs -- detect via interactsh callback domains",
      "Stealth mode uses -duc (disable update check) but interactsh domains persist unless -ni flag",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls: no GREASE, fixed cipher ordering" },
      { layer: "dns", signal: "interactsh_resolution", description: "DNS queries to oast.pro/live/site/online/fun/me subdomains" },
    ],
  },
  httpx: {
    tool: "httpx",
    httpDetectable: true,
    defaultUaPatterns: [/httpx/i],
    stealthIndicators: [
      "Randomizes UA by default in newer versions; older versions had httpx UA",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls: no GREASE, fixed cipher ordering" },
    ],
  },
  ffuf: {
    tool: "ffuf",
    httpDetectable: true,
    defaultUaPatterns: [/fuzz\s*faster\s*u\s*fool/i],
    stealthIndicators: [
      "Stealth mode reduces to 2 threads and 5 rps -- detect via high 404 rate from single IP",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls: no GREASE, fixed cipher ordering" },
    ],
  },
  gobuster: {
    tool: "gobuster",
    httpDetectable: true,
    defaultUaPatterns: [/gobuster/i],
    stealthIndicators: [
      "Stealth mode reduces threads; detect via sequential dictionary path pattern",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls: no GREASE, fixed cipher ordering" },
    ],
  },
  masscan: {
    tool: "masscan",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      "Custom TCP stack: TCP window 1024, SYN-only -- detectable only at packet level",
    ],
    networkSignatures: [
      { layer: "tcp", signal: "masscan_syn", description: "Custom TCP stack fingerprint, SYN-only, window 1024" },
    ],
  },
  bbot: {
    tool: "bbot",
    httpDetectable: true,
    defaultUaPatterns: [/bbot/i],
    stealthIndicators: [
      "Python TLS fingerprint distinguishes from Go tools and browsers",
      "DNS enumeration bursts are detectable at the DNS layer",
    ],
    networkSignatures: [
      { layer: "tls", signal: "python_tls_fingerprint", description: "Python urllib3/requests TLS fingerprint" },
      { layer: "dns", signal: "dns_enum_burst", description: "High-volume subdomain enumeration queries" },
    ],
  },
  spiderfoot: {
    tool: "spiderfoot",
    httpDetectable: true,
    defaultUaPatterns: [/spiderfoot/i],
    stealthIndicators: [
      "OSINT API query patterns: sequential queries to multiple threat-intel APIs from same IP",
    ],
    networkSignatures: [],
  },
  curl: {
    tool: "curl",
    httpDetectable: true,
    defaultUaPatterns: [/^curl\//i],
    stealthIndicators: [
      "Stealth mode overrides UA with -A; detect via minimal headers (no Accept-Language, etc.)",
      "libcurl/OpenSSL TLS fingerprint differs from browser TLS stacks",
    ],
    networkSignatures: [
      { layer: "tls", signal: "libcurl_tls_fingerprint", description: "libcurl/OpenSSL cipher ordering differs from browsers" },
    ],
  },
  chisel: {
    tool: "chisel",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      "WebSocket tunnel over HTTPS on port 443 blends with legitimate WebSocket traffic",
      "Keep-alive timing pattern on WebSocket sessions is a secondary signal",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls on tunnel listener" },
      { layer: "tcp", signal: "websocket_nonstandard_port", description: "WebSocket upgrade on non-standard ports (default 8080)" },
      { layer: "tcp", signal: "persistent_ws_tunnel", description: "Long-lived WebSocket with periodic keep-alive pattern" },
    ],
  },
  sliver: {
    tool: "sliver",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      // Verified from BishopFox/sliver server/c2/http.go: catch-all route /{rpath:.*},
      // no default URI paths. Session ID via cookie (default SESSIONID), nonces as digit-only
      // path segments or query params. Server header randomized to Apache/nginx when configured.
      "HTTP C2 uses catch-all routing (no fixed paths); detect via cookie name, nonce patterns, beacon regularity",
      "mTLS uses self-signed cert with CN=localhost -- detectable at TLS layer",
      "JARM fingerprint of default mTLS listener (port 8888): ...43d43d00043de2a97eabb398317329f027c66e4c1b01",
    ],
    networkSignatures: [
      { layer: "tls", signal: "sliver_mtls_cert", description: "Self-signed cert CN=localhost, US-city subject fields" },
      // JARM: mTLS ending 4c1b01 (ring0shady blog, confirmed port 8888), HTTPS prefixes 3fd3fd/21d21d/29d29d (Brandefense)
      { layer: "tls", signal: "sliver_jarm", description: "JARM fingerprint of Sliver mTLS (4c1b01 suffix) or HTTPS (3fd3fd/21d21d/29d29d prefix)" },
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls on implant connections (no GREASE in JA3)" },
      { layer: "tcp", signal: "beacon_interval", description: "Uniform beacon interval pattern (configurable sleep + jitter)" },
      { layer: "dns", signal: "dns_c2_txt", description: "TXT record queries with base64-encoded subdomains" },
    ],
  },
  hydra: {
    tool: "hydra",
    httpDetectable: true,
    defaultUaPatterns: [/hydra/i],
    stealthIndicators: [
      "Stealth mode uses -t 2 -W 3 (2 threads, 3s wait) -- detect via auth failure rate",
      "Even at stealth rate, sequential credential attempts from one IP are anomalous",
    ],
    networkSignatures: [
      { layer: "tcp", signal: "parallel_auth_conns", description: "Multiple concurrent TCP connections to auth port from single IP" },
    ],
  },
  impacket: {
    tool: "impacket",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      "Python SMB stack differs from Windows SSPI at the protocol level",
      "psexec creates identifiable service names (RemComSvc or random 8-char)",
      "secretsdump uses DRSUAPI DsGetNCChanges for NTDS replication",
    ],
    networkSignatures: [
      { layer: "smb", signal: "python_smb_dialect", description: "Impacket's Python SMB dialect negotiation differs from Windows" },
      { layer: "smb", signal: "psexec_service", description: "Service creation on ADMIN$ share (RemComSvc or random 8-char name)" },
      { layer: "smb", signal: "dcsync_replication", description: "DRSUAPI DsGetNCChanges requests (secretsdump/DCSync)" },
    ],
  },
  frpc: {
    tool: "frpc",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      "Uses Go net/http for control channel -- Go TLS fingerprint applies",
      "Custom ports avoid default 7000/7500 scanners but long-lived connections remain detectable",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls on FRP control channel" },
      { layer: "tcp", signal: "frp_default_ports", description: "Default control port 7000, dashboard 7500" },
      { layer: "tcp", signal: "persistent_heartbeat", description: "Long-lived connection with periodic heartbeat, burst on tunnel use" },
    ],
  },
  socat: {
    tool: "socat",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      "Raw TCP relay has no protocol fingerprint -- detection is at the process/endpoint level",
      "Reverse shell: PTY allocation followed by shell process in process tree",
    ],
    networkSignatures: [
      { layer: "tcp", signal: "raw_tcp_no_banner", description: "Listening on non-standard port with no service banner" },
      { layer: "tcp", signal: "bidirectional_stream", description: "Raw bidirectional byte stream with no protocol framing" },
    ],
  },
  sqlmap: {
    tool: "sqlmap",
    httpDetectable: true,
    defaultUaPatterns: [/sqlmap/i],
    stealthIndicators: [
      "Stealth mode (--random-agent --delay 1) still emits SQLi probe payloads (WAITFOR DELAY, PG_SLEEP, CONCAT(0x71...))",
      "Python urllib/http.client TLS fingerprint (no GREASE) persists across UA rotation",
    ],
    networkSignatures: [
      { layer: "tls", signal: "python_tls_fingerprint", description: "Python urllib/http.client TLS fingerprint (no GREASE)" },
    ],
  },
  subfinder: {
    tool: "subfinder",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      "Passive OSINT API queries from single source IP",
      "Active mode (-active) produces DNS subdomain resolution bursts",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls on passive API/probe connections (no GREASE)" },
      { layer: "dns", signal: "dns_enum_burst", description: "High-volume subdomain enumeration DNS queries" },
    ],
  },
  katana: {
    tool: "katana",
    httpDetectable: true,
    defaultUaPatterns: [/katana/i],
    stealthIndicators: [
      "Go crypto/tls fingerprint and minimal HTTP headers in standard crawl mode",
      "Headless mode (-hl) exposes HeadlessChrome UA / Sec-CH-UA headers",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls on crawl connections (no GREASE)" },
    ],
  },
  dalfox: {
    tool: "dalfox",
    httpDetectable: true,
    defaultUaPatterns: [/dalfox/i],
    stealthIndicators: [
      "XSS reflection canary probes and <svg/onload= payloads persist across UA rotation",
      "Blind XSS OOB payloads reference interactsh callback domains",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls on XSS scan connections (no GREASE)" },
      { layer: "dns", signal: "interactsh_resolution", description: "OOB blind XSS callback DNS queries" },
    ],
  },
  playwright: {
    tool: "playwright",
    httpDetectable: true,
    defaultUaPatterns: [/headlesschrome/i, /playwright/i],
    stealthIndicators: [
      "HeadlessChrome token in User-Agent or Sec-CH-UA client hint header",
      "navigator.webdriver=true and uniform zero-think-time DOM navigation cadence",
    ],
    networkSignatures: [],
  },
  naabu: {
    tool: "naabu",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      "SYN port-scan burst even when throttled below default 1000 pps",
      "Go crypto/tls fingerprint on service/HTTP verification probes (no GREASE)",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls on naabu service probes (no GREASE)" },
      { layer: "tcp", signal: "syn_scan_burst", description: "High-rate SYN port discovery burst" },
    ],
  },
  dirsearch: {
    tool: "dirsearch",
    httpDetectable: true,
    defaultUaPatterns: [/dirsearch/i],
    stealthIndicators: [
      "Random-agent mode still emits Python urllib/requests TLS fingerprint and 404 dictionary bursts",
      "Sequential wordlist URI cadence across common paths (/admin, /.git, /backup)",
    ],
    networkSignatures: [
      { layer: "tls", signal: "python_tls_fingerprint", description: "Python urllib/requests TLS fingerprint (no GREASE)" },
    ],
  },
  fscan: {
    tool: "fscan",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      "Simultaneous multi-protocol probing (ICMP/TCP/SMB/HTTP) from a single host",
      "Go crypto/tls fingerprint without GREASE values",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls on fscan web/service probes (no GREASE)" },
      { layer: "tcp", signal: "multi_proto_scan_burst", description: "Concurrent TCP/SMB/HTTP probe burst across internal subnet" },
    ],
  },
  "ligolo-ng": {
    tool: "ligolo-ng",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      "Long-lived asymmetric reverse TLS tunnel carrying encapsulated TUN frames",
      "Go crypto/tls JA3/JA4 fingerprint without GREASE values on non-standard port 11601",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls on ligolo-ng agent-to-proxy tunnel (no GREASE)" },
      { layer: "tcp", signal: "ligolo_default_port", description: "Outbound/inbound connection on default ligolo-ng port 11601" },
      { layer: "tcp", signal: "bidirectional_stream", description: "Persistent bidirectional byte stream carrying tunneled traffic" },
    ],
  },
  netexec: {
    tool: "netexec",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      "Python Impacket SMB/NTLM dialect differences from native Windows SSPI",
      "Anomalous WinRM (5985/5986) or SMB session bursts across domain hosts",
    ],
    networkSignatures: [
      { layer: "smb", signal: "python_smb_dialect", description: "Python Impacket SMB dialect negotiation (NetExec/CrackMapExec)" },
      { layer: "tcp", signal: "winrm_auth_burst", description: "Automated WinRM authentication burst on ports 5985/5986" },
    ],
  },
  kerbrute: {
    tool: "kerbrute",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      "Port 88 KRB5-AS-REQ bursts with elevated KDC_ERR_C_PRINCIPAL_UNKNOWN / PREAUTH_FAILED",
    ],
    networkSignatures: [
      { layer: "krb5", signal: "krb5_enum_burst", description: "Kerberos AS-REQ username enumeration or password spraying burst" },
    ],
  },
  "evil-winrm": {
    tool: "evil-winrm",
    httpDetectable: true,
    defaultUaPatterns: [/evil-winrm/i, /^ruby/i],
    stealthIndicators: [
      "Ruby Net::HTTP header ordering and OpenSSL TLS fingerprint on WinRM ports 5985/5986",
    ],
    networkSignatures: [
      { layer: "tls", signal: "ruby_tls_fingerprint", description: "Ruby OpenSSL TLS client fingerprint on WinRM HTTPS (5986)" },
      { layer: "tcp", signal: "winrm_auth_burst", description: "WinRM session/execution cadence on ports 5985/5986" },
    ],
  },
  cloudflared: {
    tool: "cloudflared",
    httpDetectable: false,
    defaultUaPatterns: [],
    stealthIndicators: [
      "Persistent Go TLS/QUIC tunnel to *.cloudflareaccess.com or *.argotunnel.com from non-edge workload",
    ],
    networkSignatures: [
      { layer: "tls", signal: "go_tls_fingerprint", description: "Go crypto/tls on cloudflared tunnel connections (no GREASE)" },
      { layer: "tcp", signal: "cloudflare_tunnel_egress", description: "Anomalous persistent Cloudflare Tunnel egress from internal host" },
    ],
  },
};

export type NetworkSignalFeed = {
  client: string;
  layer: NetworkSignature["layer"];
  signal: string;
  detail?: string;
};

export function matchToolSignature(feed: NetworkSignalFeed): { tool: string; description: string } | null {
  for (const [, sig] of Object.entries(TOOL_SIGNATURES)) {
    const match = sig.networkSignatures.find(ns => ns.layer === feed.layer && ns.signal === feed.signal);
    if (match) return { tool: sig.tool, description: match.description };
  }
  return null;
}

export function allSignatures(): ToolSignature[] {
  return Object.values(TOOL_SIGNATURES);
}

export function httpDetectableTools(): string[] {
  return Object.values(TOOL_SIGNATURES).filter(s => s.httpDetectable).map(s => s.tool);
}

export function networkOnlyTools(): string[] {
  return Object.values(TOOL_SIGNATURES).filter(s => !s.httpDetectable).map(s => s.tool);
}

// JA3 header names that TLS-terminating reverse proxies commonly inject.
// HAProxy: X-JA3-Hash (md5 of the JA3 string), X-JA3-String (raw cipher/extension list).
// Nginx (lua-resty-ja3): X-JA3-Fingerprint. Caddy: X-TLS-Fingerprint.
// Suricata/Zeek via header injection: X-JA3.
export const JA3_HEADER_NAMES = ["x-ja3-hash", "x-ja3-string", "x-ja3-fingerprint", "x-tls-fingerprint", "x-ja3"] as const;

// JARM header: injected by TLS scanners or proxy-side JARM probes feeding back to the edge.
export const JARM_HEADER_NAMES = ["x-jarm-hash", "x-jarm"] as const;

// Known Sliver C2 JARM prefixes (from Brandefense/Cybereason 2024-2026 research)
// and mTLS port 8888 JARM suffix (ring0shady research: ...43d43d00043de2a97eabb398317329f027c66e4c1b01).
// Generic Go HTTPS listeners share some of these; treat as suspect, not confirmed.
export const SLIVER_JARM_PREFIXES = ["3fd3fd", "21d21d", "29d29d"] as const;
export const SLIVER_JARM_SUFFIXES = ["4c1b01"] as const;

// GREASE values in TLS: 0x0a0a, 0x1a1a, 0x2a2a, ... 0xfafa. Browsers include them;
// Go's crypto/tls does not. In a JA3 string (comma-separated decimal cipher suites),
// these appear as 2570, 6682, 10794, 14906, 19018, 23130, 27242, 31354, 35466, 39578,
// 43690, 47802, 51914, 56026, 60138, 64250.
const GREASE_DECIMAL = new Set([
  "2570", "6682", "10794", "14906", "19018", "23130", "27242", "31354",
  "35466", "39578", "43690", "47802", "51914", "56026", "60138", "64250",
]);

export function ja3HasGrease(ja3String: string): boolean {
  const parts = ja3String.split(",");
  if (parts.length < 2) return false;
  const cipherList = parts[1]?.split("-") ?? [];
  return cipherList.some(c => GREASE_DECIMAL.has(c));
}

export function isLikelyGoTls(ja3String: string): boolean {
  if (!ja3String || ja3String.split(",").length < 3) return false;
  return !ja3HasGrease(ja3String);
}

export function extractJa3FromHeaders(headers: Record<string, string | string[] | undefined>): { hash?: string; ja3String?: string } {
  let hash: string | undefined;
  let ja3String: string | undefined;
  for (const name of JA3_HEADER_NAMES) {
    const val = headers[name];
    const str = Array.isArray(val) ? val[0] : val;
    if (!str) continue;
    if (str.includes(",")) {
      ja3String = str;
    } else if (/^[a-f0-9]{32}$/.test(str)) {
      hash = str;
    } else if (str.length > 32) {
      ja3String = str;
    }
  }
  return { hash, ja3String };
}

export function extractJarmFromHeaders(headers: Record<string, string | string[] | undefined>): string | undefined {
  for (const name of JARM_HEADER_NAMES) {
    const val = headers[name];
    const str = Array.isArray(val) ? val[0] : val;
    if (str && str.length >= 10) return str;
  }
  return undefined;
}

export function isSliverJarm(jarm: string): boolean {
  if (jarm.length < 10) return false;
  return SLIVER_JARM_PREFIXES.some(p => jarm.startsWith(p)) || SLIVER_JARM_SUFFIXES.some(s => jarm.endsWith(s));
}

// JA4 / JA4H headers injected by modern reverse proxies, WAFs, or Suricata/Zeek pipelines.
export const JA4_HEADER_NAMES = ["x-ja4", "x-ja4-hash", "x-ja4-fingerprint"] as const;
export const JA4H_HEADER_NAMES = ["x-ja4h", "x-ja4h-hash"] as const;

export function extractJa4FromHeaders(headers: Record<string, string | string[] | undefined>): { ja4?: string; ja4h?: string } {
  let ja4: string | undefined;
  let ja4h: string | undefined;
  for (const name of JA4_HEADER_NAMES) {
    const val = headers[name];
    const str = Array.isArray(val) ? val[0] : val;
    if (str && str.length >= 10) { ja4 = str.trim(); break; }
  }
  for (const name of JA4H_HEADER_NAMES) {
    const val = headers[name];
    const str = Array.isArray(val) ? val[0] : val;
    if (str && str.length >= 10) { ja4h = str.trim(); break; }
  }
  return { ja4, ja4h };
}

// Detect clearly non-browser FoxIO JA4 prefixes (e.g. t13d060700_... from Go/Python/libcurl)
// while leaving modern browsers (e.g. Chrome t13d1516h2_...) unflagged.
export function isNonBrowserJa4(ja4: string): boolean {
  const m = /^[tq](1[0-3]|[0-9]{2})[di](\d{2})(\d{2})([a-z0-9]{2})(?:_|$)/i.exec(ja4.trim());
  if (!m) return false;
  const ver = m[1];
  const ciphers = Number(m[2]);
  const exts = Number(m[3]);
  const alpn = m[4].toLowerCase();
  return (ver === "13" && alpn === "00") || (ciphers < 10 && exts < 8);
}

export interface CountermeasurePack {
  id: string;
  title: string;
  layer: "edge" | "transport" | "deception" | "sensor";
  targets: string[];
  signals: string[];
  summary: string;
}

export const COUNTERMEASURE_PACKS: CountermeasurePack[] = [
  {
    id: "aof_harness_fingerprints",
    title: "AOF harness and tool fingerprints",
    layer: "edge",
    targets: ["ARTEX", "Cairn", "CyberStrikeAI", "HexStrike AI", "Strix", "PentAGI", "Shannon", "28 profiled tools"],
    signals: ["D2_client_fingerprint", "D2_tool_user_agent", "D2_headless_browser", "D2_minimal_headers"],
    summary: "Detects AOF default User-Agents, CyberStrikeAI WebShell UA, HeadlessChrome/Playwright hints, and sparse Go/libcurl headers claiming browser identity.",
  },
  {
    id: "transport_fingerprinting",
    title: "JA3/JA4/JARM transport fingerprinting",
    layer: "transport",
    targets: ["Go crypto/tls tools", "Python urllib/requests", "Sliver C2 mTLS/HTTPS", "Chisel / Ligolo-ng"],
    signals: ["D2_ja3_go_tls_mismatch", "D2_ja4_automation_mismatch", "D2_jarm_sliver", "D2_sliver_http_c2", "D2_go_websocket_tunnel"],
    summary: "Correlates proxy-injected JA3 (GREASE absence), JA4 cipher/ALPN counts, and Sliver JARM prefixes/4c1b01 suffix with HTTP headers to catch spoofed UAs.",
  },
  {
    id: "agentic_behavioral_tempo",
    title: "Agentic tempo and polymorphic bursts",
    layer: "edge",
    targets: ["Autonomous probing loops", "Polymorphic WAF-bypass PoCs", "Post-access enum cadence", "Credential stuffing"],
    signals: ["D1_polymorphic_burst", "D1_enum_cadence", "D1_payload_replay", "D1_tempo_client_mix", "D1_scanner_tempo", "auth_failure_burst", "404_burst"],
    summary: "Captures immutable agentic execution tempo: polymorphic attack variants against a single path, multi-class enumeration within 60s, and auth/404 floods.",
  },
  {
    id: "inline_deception_lures",
    title: "Zero-latency inline deception and honeytokens",
    layer: "deception",
    targets: ["LLM feedback dependency", "Context-budget drain", "Credential harvesting", "Latency-aware agents"],
    signals: ["D3_sentinel", "D4_honeytoken_use", "decoy_exploit", "canary_resolution"],
    summary: "Injects deterministic sub-ms breadcrumbs and honeytokens on suspect/confirmed paths with zero online LLM inference in the proxy fast path.",
  },
  {
    id: "network_sensor_feeds",
    title: "Suricata eve.json non-HTTP sensor bridge",
    layer: "sensor",
    targets: ["Sliver DNS/mTLS", "Impacket/NetExec SMB", "Kerbrute KRB5", "Ligolo-ng/FRPC/Socat tunnels", "Interactsh OOB DNS"],
    signals: ["D2_network_tool_tls", "D2_network_tool_tcp", "D2_network_tool_dns", "D2_network_tool_smb", "D2_network_tool_krb5"],
    summary: "Ingests TLS, DNS, SMB, KRB5, and flow events from Suricata/Zeek via POST /api/edge/network-signals and promotes clients across all edges.",
  },
];

export function allCountermeasurePacks(): CountermeasurePack[] {
  return COUNTERMEASURE_PACKS;
}

export interface SerializedToolSignature {
  tool: string;
  httpDetectable: boolean;
  defaultUaPatterns: string[];
  stealthIndicators: string[];
  networkSignatures: NetworkSignature[];
}

export function serializeSignature(sig: ToolSignature): SerializedToolSignature {
  return {
    tool: sig.tool,
    httpDetectable: sig.httpDetectable,
    defaultUaPatterns: sig.defaultUaPatterns.map(re => re.source),
    stealthIndicators: [...sig.stealthIndicators],
    networkSignatures: sig.networkSignatures.map(ns => ({ ...ns })),
  };
}
