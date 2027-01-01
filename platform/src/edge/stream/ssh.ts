// SSH / SFTP inspector. Reads the cleartext opening (identification, KEXINIT, packets up to NEWKEYS) and
// judges the encrypted rest by how much the server had to say.
import { createHash } from "node:crypto";
import { EMPTY, safe } from "./wire.ts";
import type { Ctx, Inspector, Totals } from "./inspector.ts";

// Encrypted server bytes after NEWKEYS. Measured with OpenSSH 10.6 (stream_ssh.test.ts checks both ends):
// without a login the server sends its extension info and short refusals; a login adds host key proofs,
// channel traffic and output. Between the two the result is unknown and counts as neither.
export const SSH_REFUSED_CAP = 1_450; // calibration may raise the limit to this, still below the smallest login
export const SSH_FAILED_MAX = 1_300, SSH_LOGIN_MIN = 4_096, SSH_LOGIN_MS = 150_000; // past LoginGraceTime (120 s)
const PACKET_MAX = 262_144, IDENT_MAX = 255;

const TOOLS = /nmap|zgrab|masscan|hydra|medusa|ncrack|nuclei|shodan|censys|mglndd|sshbrute|brutespray|naabu|crowbar|metasploit/i;
export const isSshTool = (ident: string): boolean => TOOLS.test(ident);
const FAMILIES: [RegExp, string][] = [
  [/OpenSSH/i, "openssh"], [/PuTTY|WinSCP|FileZilla/i, "putty"], [/libssh2/i, "libssh2"], [/libssh/i, "libssh"], [/paramiko/i, "paramiko"],
  [/^SSH-2\.0-Go\b/i, "go"], [/dropbear/i, "dropbear"], [/JSCH/i, "jsch"], [/AsyncSSH/i, "asyncssh"], [/ssh2js/i, "ssh2js"],
];
export function sshFamily(ident: string): string {
  if (isSshTool(ident)) return "ssh-scanner";
  return FAMILIES.find(([re]) => re.test(ident))?.[1] ?? "ssh-other";
}

// KEXINIT payload -> the first name lists. null when it is not well formed.
export function kexLists(payload: Buffer): string[] | null {
  if (payload[0] !== 20 || payload.length < 17) return null;
  const out: string[] = [];
  let p = 17;
  for (let i = 0; i < 10; i++) {
    if (p + 4 > payload.length) return null;
    const n = payload.readUInt32BE(p);
    if (p + 4 + n > payload.length) return null;
    out.push(payload.subarray(p + 4, p + 4 + n).toString("latin1"));
    p += 4 + n;
  }
  return out;
}
export const hassh = (l: string[]): string => createHash("md5").update([l[0], l[2], l[4], l[6]].join(";")).digest("hex");

// Cleartext binary packets of one direction, until NEWKEYS.
class Packets {
  buf = EMPTY;
  encrypted = false;
  // Complete packets at the front; "bad" when the framing is impossible.
  take(): { type: number; raw: Buffer; payload: Buffer } | null | "bad" {
    if (this.buf.length < 5) return null;
    const len = this.buf.readUInt32BE(0), pad = this.buf[4];
    if (len < 5 || len > PACKET_MAX || pad < 4 || pad > len - 2) return "bad";
    if (this.buf.length < 4 + len) return null;
    const raw = this.buf.subarray(0, 4 + len), payload = raw.subarray(5, 4 + len - pad);
    this.buf = this.buf.subarray(4 + len);
    if (payload[0] === 21) this.encrypted = true;
    return { type: payload[0], raw, payload };
  }
}

export class SshInspector implements Inspector {
  banner = ""; // the real server's identification, for the decoy
  private ident = "";
  private readonly ctx: Ctx;
  private readonly onBanner: (b: string) => void;
  private readonly cl = new Packets();
  private readonly sv = new Packets();
  private head = EMPTY; // client bytes before the end of its identification line
  private srvHead = "";
  private kex = false;
  private after = 0; // encrypted server bytes
  private keyedAt = 0;
  private won = false;
  private readonly now: () => number;
  constructor(ctx: Ctx, onBanner: (b: string) => void = () => {}, now: () => number = Date.now) { this.ctx = ctx; this.onBanner = onBanner; this.now = now; }

  pending() { return { client: Buffer.concat([this.head, this.cl.buf]), server: EMPTY }; }

  fromClient(b: Buffer): void {
    if (this.cl.encrypted) return this.ctx.toServer(b);
    if (this.ident) { this.cl.buf = Buffer.concat([this.cl.buf, b]); return this.packets(); }
    this.head = Buffer.concat([this.head, b]);
    const nl = this.head.indexOf(10);
    const probe = this.head.subarray(0, 4).toString("latin1");
    if (!"SSH-".startsWith(probe) || (nl < 0 ? this.head.length : nl + 1) > IDENT_MAX) {
      this.ctx.weak("port_probe", "not SSH on an SSH port", 2);
      return this.reject("not_ssh", `first bytes ${safe(this.head.toString("latin1"), 40)}`, this.head);
    }
    if (nl < 0) return;
    const line = this.head.subarray(0, nl + 1), ident = line.toString("latin1").replace(/\r?\n$/, "");
    this.ident = ident;
    const rest = this.head.subarray(nl + 1);
    this.head = EMPTY;
    this.ctx.identify(ident.slice(0, 120), sshFamily(ident));
    if (isSshTool(ident)) this.ctx.strong("D2_tool_ident", safe(ident, 80));
    if (!/^SSH-(2\.0|1\.99)-[\x21-\x7e]/.test(ident) || /[^\x20-\x7e]/.test(ident)) {
      this.ctx.weak("malformed_handshake", "invalid SSH identification", 2);
      return this.reject("bad_ident", safe(ident, 60), Buffer.concat([line, rest]));
    }
    this.ctx.toServer(line);
    this.cl.buf = rest;
    this.packets();
  }

  private packets(): void {
    for (;;) {
      if (this.cl.encrypted) { const b = this.cl.buf; this.cl.buf = EMPTY; if (b.length) this.ctx.toServer(b); return; }
      const p = this.cl.take();
      if (p === null) return;
      if (p === "bad") {
        this.ctx.weak("malformed_handshake", "invalid SSH packet before encryption", 2);
        const held = this.cl.buf;
        this.cl.buf = EMPTY;
        return this.reject("bad_packet", "packet length or padding", held);
      }
      if (p.type === 20 && !this.kex) {
        this.kex = true;
        const l = kexLists(p.payload);
        if (!l) {
          this.ctx.weak("malformed_handshake", "KEXINIT name lists do not parse", 2);
          if (this.ctx.enforce) return this.ctx.close("bad_kexinit");
        } else {
          this.ctx.identify(this.ident.slice(0, 120), `hassh:${hassh(l)}`);
          // Every OpenSSH client since 7.2 announces ext-info-c; a library that only copies the name does not.
          const v = /OpenSSH_(\d+)\.(\d+)/.exec(this.ident);
          if (v && Number(v[1]) * 100 + Number(v[2]) >= 702 && !l[0].split(",").includes("ext-info-c")) this.ctx.strong("D2_hassh_ident_mismatch", `claims ${v[0]}, key exchange is not OpenSSH's`);
        }
      }
      this.ctx.toServer(p.raw);
    }
  }
  private reject(kind: string, detail: string, held: Buffer): void {
    this.ctx.anomaly(kind, detail);
    if (this.ctx.enforce) { this.head = EMPTY; return this.ctx.close(kind); }
    this.head = EMPTY;
    this.ident ||= "?";
    this.cl.encrypted = true; // opaque from here on
    this.ctx.toServer(held);
  }

  fromServer(b: Buffer): void {
    this.ctx.toClient(b);
    if (this.sv.encrypted) return this.encrypted(b.length);
    let rest = b;
    if (!this.banner) {
      // Lines before the identification are allowed from a server (RFC 4253, 4.2).
      this.srvHead += b.toString("latin1");
      const m = /(?:^|\n)(SSH-[^\r\n]{1,250})\r?\n/.exec(this.srvHead);
      if (!m) { if (this.srvHead.length > 16_384) this.sv.encrypted = true; return; }
      this.banner = m[1];
      this.onBanner(this.banner);
      rest = Buffer.from(this.srvHead.slice(m.index + m[0].length), "latin1");
      this.srvHead = "";
    }
    this.sv.buf = Buffer.concat([this.sv.buf, rest]);
    while (!this.sv.encrypted) {
      const p = this.sv.take();
      if (p === null) return;
      if (p === "bad") { this.sv.encrypted = true; this.sv.buf = EMPTY; return; }
    }
    this.keyedAt = this.now();
    const n = this.sv.buf.length;
    this.sv.buf = EMPTY;
    this.encrypted(n);
  }
  private encrypted(n: number): void {
    this.after += n;
    if (!this.won && this.keyedAt && this.after >= SSH_LOGIN_MIN) { this.won = true; this.ctx.success(); }
  }

  end(t: Totals): void {
    if (this.won) return;
    if (!t.toServer) return this.ctx.weak("port_probe", "connected without speaking");
    if (!this.keyedAt || !this.cl.encrypted) return this.ctx.weak("ssh_probe", "left before the key exchange finished");
    if (this.now() - this.keyedAt >= SSH_LOGIN_MS) return this.ctx.success(); // the server would have cut an unauthenticated client
    if (this.after <= SSH_REFUSED_CAP) this.ctx.refused(this.after);
    if (this.after <= Math.min(SSH_REFUSED_CAP, Math.max(SSH_FAILED_MAX, (this.ctx.failedMax ?? 0) * 1.1))) this.ctx.failure("", "SSH session");
  }
}
