// RDP inspector: X.224 connection request, the server's choice, then the TLS ClientHello or (legacy
// security) the MCS channel list. The rest is encrypted; a login shows in the amount of screen data.
import { EMPTY, clientHello, safe } from "./wire.ts";
import type { Ctx, Inspector, Totals } from "./inspector.ts";

export const RDP_DESKTOP_MIN = 65_536, RDP_FAILED_MAX = 20_480;
const SCAN_MAX = 16_384;
const SSL = 1, HYBRID = 2, HYBRID_EX = 8;
const SCANNER_COOKIE = /^(nmap|masscan|zgrab|hydra|ncrack|crowbar|rdpscan|bluekeep)/i;
const NLA_REQUIRED = Buffer.from([0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x03, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00]);

// One X.224 Connection Request (MS-RDPBCGR 2.2.1.1). null: incomplete; "bad": not one.
export function connectionRequest(b: Buffer): { size: number; cookie: string; routing: boolean; protocols: number } | null | "bad" {
  if (b.length && b[0] !== 3) return "bad";
  if (b.length < 4) return null;
  const size = b.readUInt16BE(2);
  if (b[1] !== 0 || size < 11 || size > 1_024) return "bad";
  if (b.length < size) return null;
  const li = b[4];
  if (li !== size - 5 || (b[5] & 0xf0) !== 0xe0) return "bad";
  let p = 11, cookie = "", routing = false, protocols = 0;
  if (b[p] === 0x43) { // "Cookie: "
    const end = b.indexOf("\r\n", p, "latin1");
    if (end < 0 || end + 2 > size) return "bad";
    const line = b.subarray(p, end).toString("latin1");
    cookie = /^Cookie: mstshash=(.*)$/.exec(line)?.[1] ?? "";
    routing = /^Cookie: msts=/.test(line);
    p = end + 2;
  }
  if (p < size) {
    if (size - p < 8 || b[p] !== 1 || b.readUInt16LE(p + 2) !== 8) return "bad";
    protocols = b.readUInt32LE(p + 4);
    if (size - p > 8 && !(b[p + 1] & 0x08)) return "bad"; // only a correlation info may follow
  }
  return { size, cookie, routing, protocols };
}

export class RdpInspector implements Inspector {
  private readonly ctx: Ctx;
  private phase: "request" | "confirm" | "tls" | "mcs" | "open" = "request";
  private buf = EMPTY;
  private srv = EMPTY;
  private user = "";
  private asked = false;
  private won = false;
  private fromSrv = 0;
  constructor(ctx: Ctx) { this.ctx = ctx; }
  pending() { return { client: this.buf, server: EMPTY }; }

  fromClient(b: Buffer): void {
    if (this.phase === "open") return this.ctx.toServer(b);
    this.buf = Buffer.concat([this.buf, b]);
    if (this.phase === "request") this.request();
    else if (this.phase === "tls") this.hello();
    else if (this.phase === "mcs") this.mcs();
    // "confirm": hold what the client sends until the server has chosen the security layer
    else if (this.buf.length > SCAN_MAX) this.open();
  }
  private open(): void { this.phase = "open"; const b = this.buf; this.buf = EMPTY; if (b.length) this.ctx.toServer(b); }

  private request(): void {
    const r = connectionRequest(this.buf);
    if (r === null) return;
    if (r === "bad") {
      this.ctx.weak("port_probe", "not an RDP connection request", 2);
      this.ctx.anomaly("bad_x224", safe(this.buf.toString("latin1"), 40));
      return this.ctx.enforce ? this.ctx.close("bad_x224") : this.open();
    }
    this.asked = true;
    this.user = r.cookie;
    this.ctx.identify("", `rdp:${r.protocols.toString(16)}${r.cookie ? "c" : ""}${r.routing ? "r" : ""}`);
    if (SCANNER_COOKIE.test(r.cookie)) this.ctx.strong("D2_tool_ident", `mstshash=${safe(r.cookie, 32)}`);
    if (r.cookie) {
      this.ctx.honey(r.cookie);
      const { distinct } = this.ctx.tally("rdp_user", r.cookie);
      if (distinct >= 6) this.ctx.strong("D1_user_enumeration", `${distinct} RDP user names in 10 min`);
    }
    if (!(r.protocols & SSL) && !(r.protocols & (HYBRID | HYBRID_EX))) this.ctx.weak("legacy_security", "client offers only legacy RDP security");
    if (this.ctx.requireNla && this.ctx.enforce && !(r.protocols & (HYBRID | HYBRID_EX))) {
      this.ctx.toClient(NLA_REQUIRED);
      return this.ctx.close("nla_required");
    }
    this.phase = "confirm";
    const pdu = this.buf.subarray(0, r.size);
    this.buf = this.buf.subarray(r.size);
    this.ctx.toServer(pdu);
  }

  private hello(): void {
    const h = clientHello(this.buf);
    if (h === null && this.buf.length < SCAN_MAX) return;
    if (h && h !== "bad") this.ctx.identify("", h.ja4);
    else this.ctx.anomaly("no_tls", "the server chose TLS, the client did not speak it");
    this.open();
  }
  // Legacy security: the MCS Connect Initial names the virtual channels in clear text. Only exploits for
  // CVE-2019-0708 ask for MS_T120, which is internal to the server.
  private seen = 0;
  private mcs(): void {
    if (/MS_T120/i.test(this.buf.toString("latin1"))) {
      this.ctx.strong("attack_signature", "MS_T120 channel request (CVE-2019-0708)");
      if (this.ctx.enforce) return this.ctx.close("ms_t120");
    }
    this.seen += this.buf.length;
    if (this.seen > SCAN_MAX) return this.open();
    // Keep the last bytes: the name may be split between two segments. A complete PDU never waits.
    const keep = partialSuffix(this.buf, "MS_T120");
    const out = this.buf.subarray(0, this.buf.length - keep);
    this.buf = this.buf.subarray(this.buf.length - keep);
    if (out.length) this.ctx.toServer(out);
  }

  fromServer(b: Buffer): void {
    this.fromSrv += b.length;
    if (this.phase === "confirm") {
      this.srv = Buffer.concat([this.srv, b]);
      if (this.srv.length >= 11) {
        const len = this.srv.readUInt16BE(2), neg = this.srv.length >= 19 && len >= 19 && this.srv[11] === 2;
        const chosen = neg ? this.srv.readUInt32LE(15) : 0;
        this.phase = chosen ? "tls" : "mcs";
        this.srv = EMPTY;
        this.ctx.toClient(b);
        if (this.buf.length) { if (this.phase === "tls") this.hello(); else this.mcs(); }
        return;
      }
    }
    this.ctx.toClient(b);
    if (!this.won && this.fromSrv >= RDP_DESKTOP_MIN) { this.won = true; this.ctx.success(); }
  }

  end(t: Totals): void {
    if (this.won) return;
    if (!t.toServer) return this.ctx.weak("port_probe", "connected without speaking");
    if (!this.asked || this.phase === "confirm") return;
    this.ctx.refused(this.fromSrv);
    if (this.fromSrv <= Math.min(RDP_FAILED_MAX * 2, Math.max(RDP_FAILED_MAX, (this.ctx.failedMax ?? 0) * 1.1))) this.ctx.failure(this.user, "RDP session");
  }
}
function partialSuffix(b: Buffer, word: string): number {
  const tail = b.subarray(Math.max(0, b.length - word.length + 1)).toString("latin1").toUpperCase();
  for (let n = tail.length; n > 0; n--) if (word.startsWith(tail.slice(-n))) return n;
  return 0;
}
