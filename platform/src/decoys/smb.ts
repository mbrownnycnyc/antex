// SMB decoy (SMB 2.1 over direct TCP 445; SMB1 negotiates are upgraded the way Windows does).
//   refuse: NTLM session setup always ends in STATUS_LOGON_FAILURE.
//   engage: NTLMv2 logins with weak or planted passwords succeed (signed with the real session key);
//           a null session sees IPC$ and can enumerate shares (srvsvc NetrShareEnum over DCE/RPC), which is
//           the lure; disk shares map onto the engine's world (list, read, upload; delete/rename refused).
import type { Socket } from "node:net";
import { createHash, createHmac } from "node:crypto";
import { normaliseIp } from "../edge/classifier.ts";
import { base, mtimeFor, sealedSecret, type DeepCtx, type Mode } from "./deep.ts";
import { W, WEAK_PASSWORDS, filetime } from "./wire.ts";
import { challengeMessage, findNtlm, newChallenge, parseAuthenticate, spnegoInit, spnegoResp, verifyNtlmv2, type Identity } from "./ntlm.ts";
import { handPayload } from "./engineClient.ts";

const S = { OK: 0, MORE: 0xc0000016, LOGON_FAILURE: 0xc000006d, ACCESS_DENIED: 0xc0000022, BAD_NETWORK_NAME: 0xc00000cc, NOT_FOUND: 0xc0000034, NO_MORE_FILES: 0x80000006, END_OF_FILE: 0xc0000011, NOT_SUPPORTED: 0xc00000bb, INVALID_PARAMETER: 0xc000000d, FILE_CLOSED: 0xc0000128, USER_SESSION_DELETED: 0xc0000203, FS_DRIVER_REQUIRED: 0xc000019c, OBJECT_NAME_COLLISION: 0xc0000035 } as const;
import { facts } from "./facts.ts";
import { bodyOf, sendable, type FileBody, type FsEntry, type FsReply } from "./files.ts";
type Share = { name: string; type: number; remark: string; path?: string; admin?: boolean };
export const SHARES: Share[] = [
  { name: "ADMIN$", type: 0x80000000, remark: "Remote Admin", admin: true },
  { name: "backups", type: 0, remark: "Nightly database exports", path: "/srv/ftp/backups" },
  { name: "C$", type: 0x80000000, remark: "Default share", admin: true },
  { name: "db-exports", type: 0, remark: "Ledger DB export staging", path: "/var/backups/db" },
  { name: "IPC$", type: 0x80000003, remark: "Remote IPC" },
  { name: "ops", type: 0, remark: "Runbooks and scripts", path: "/opt/runbooks" },
  { name: "public", type: 0, remark: "", path: "/srv/ftp" },
];
type Open = { id: bigint; kind: "pipe" | "file" | "dir"; path: string; size: number; mtime?: number; content?: Buffer; write?: Buffer[]; listed?: boolean; rpcOut: Buffer[] };

// ---------- DCE/RPC (srvsvc) ----------
const NDR = Buffer.from("045d888aeb1cc9119fe808002b10486002000000", "hex");
function rpcHeader(ptype: number, callId: number, body: Buffer): Buffer {
  return Buffer.concat([new W().u8(5).u8(0).u8(ptype).u8(0x03).u32(0x10).u16(16 + body.length).u16(0).u32(callId).out(), body]);
}
function rpcBindAck(req: Buffer): Buffer {
  const callId = req.readUInt32LE(12);
  const n = req[24];
  const results = new W().u8(n).zero(3);
  let p = 28;
  for (let i = 0; i < n; i++) {
    const nts = req[p + 2];
    let ok = false;
    for (let t = 0; t < nts; t++) if (req.subarray(p + 24 + t * 20, p + 24 + t * 20 + 20).equals(NDR)) ok = true;
    if (ok) results.u16(0).u16(0).buf(NDR); else results.u16(2).u16(2).zero(20);
    p += 24 + nts * 20;
  }
  const addr = Buffer.from("\\PIPE\\srvsvc\0", "latin1");
  const sec = new W().u16(addr.length).buf(addr);
  while ((sec.length + 24) % 4) sec.u8(0);
  return rpcHeader(12, callId, Buffer.concat([new W().u16(4280).u16(4280).u32(0x12345).out(), sec.out(), results.out()]));
}
function ndrString(w: W, s: string): void {
  const v = Buffer.from(s + "\0", "utf16le"), n = s.length + 1;
  w.u32(n).u32(0).u32(n).buf(v);
  while (w.length % 4) w.u8(0);
}
export function shareEnumStub(shares: Share[]): Buffer {
  const w = new W().u32(1).u32(1).u32(0x20000).u32(shares.length).u32(0x20004).u32(shares.length);
  shares.forEach((s, i) => w.u32(0x20008 + i * 8).u32(s.type).u32(0x2000c + i * 8));
  for (const s of shares) { ndrString(w, s.name); ndrString(w, s.remark); }
  return w.u32(shares.length).u32(0x20100).u32(0).u32(0).out();
}
function rpcRequest(req: Buffer, shares: Share[]): Buffer {
  const callId = req.readUInt32LE(12), opnum = req.readUInt16LE(22);
  if (opnum !== 15) return rpcHeader(3, callId, new W().u32(0).u16(0).u8(0).u8(0).u32(0x1c010002).u32(0).out());
  const stub = shareEnumStub(shares);
  return rpcHeader(2, callId, Buffer.concat([new W().u32(stub.length).u16(0).u8(0).u8(0).out(), stub]));
}
const rpc = (req: Buffer, shares: Share[]) => (req[2] === 11 ? rpcBindAck(req) : req[2] === 0 ? rpcRequest(req, shares) : Buffer.alloc(0));

// ---------- file information ----------
const attrs = (dir: boolean) => (dir ? 0x10 : 0x80);
const times = (path: string, mtime?: number) => filetime((mtime ?? mtimeFor(path)) * 1000);
function dirEntry(cls: number, idx: number, e: FsEntry, path: string): Buffer | null {
  const name = Buffer.from(e.name, "utf16le"), t = times(path, e.mtime), dir = e.type === "dir", size = BigInt(dir ? 0 : e.size);
  const common = (w: W) => w.u32(idx).u64(t).u64(t).u64(t).u64(t).u64(size).u64((size + 4095n) & ~4095n).u32(attrs(dir)).u32(name.length);
  const fid = BigInt("0x" + createHash("md5").update(path).digest("hex").slice(0, 12));
  switch (cls) {
    case 0x01: return common(new W().u32(0)).buf(name).out();
    case 0x02: return common(new W().u32(0)).u32(0).buf(name).out();
    case 0x03: return common(new W().u32(0)).u32(0).u8(0).u8(0).zero(24).buf(name).out();
    case 0x25: return common(new W().u32(0)).u32(0).u8(0).u8(0).zero(24).u16(0).u64(fid).buf(name).out();
    case 0x26: return common(new W().u32(0)).u32(0).u32(0).u64(fid).buf(name).out();
    case 0x0c: return new W().u32(0).u32(idx).u32(name.length).buf(name).out();
  }
  return null;
}
function packEntries(entries: Buffer[]): Buffer {
  const out: Buffer[] = [];
  entries.forEach((e, i) => {
    const pad = i < entries.length - 1 ? (8 - (e.length % 8)) % 8 : 0;
    const b = Buffer.concat([e, Buffer.alloc(pad)]);
    if (i < entries.length - 1) b.writeUInt32LE(b.length, 0);
    out.push(b);
  });
  return Buffer.concat(out);
}

export function smbDecoy(ctx: DeepCtx, mode: Mode): (sock: Socket) => void {
  return (sock) => {
    const client = normaliseIp(sock.remoteAddress);
    const b = base(ctx, "smb", client);
    b.touched();
    let hostShort = ((ctx.node().hostname ?? "FS-01").split(".")[0] || "FS-01").toUpperCase().slice(0, 15);
    let dnsDomain = (ctx.node().hostname ?? "fs-01.corp.local").split(".").slice(1).join(".") || "corp.local";
    const identity = (): Identity => ({ netbiosDomain: dnsDomain.split(".")[0].toUpperCase().slice(0, 15), netbiosHost: hostShort, dnsDomain, dnsHost: `${hostShort.toLowerCase()}.${dnsDomain}` });
    let id = identity(), boot = Date.now() - 41 * 86_400_000;
    const serverGuid = createHash("md5").update(`smb:${ctx.node().id}`).digest();
    // The name and start time of the host every other service on this node shows.
    let buf = Buffer.alloc(0), busy = facts(ctx).then((f) => { boot = f.boot + 31_000; if (!ctx.node().hostname && f.hostname.includes(".")) { hostShort = f.short.toUpperCase().slice(0, 15); dnsDomain = f.hostname.split(".").slice(1).join("."); id = identity(); } });
    let challenge = newChallenge(), sessionId = 0n, sessionKey: Buffer | null = null, user = "", authed = false, nullSession = false, raw = false;
    const trees = new Map<number, Share>();
    const opens = new Map<bigint, Open>();
    let nextTree = 1, nextFile = 1n, lastFile = 0n, lastTree = 0;
    sock.setTimeout(600_000, () => sock.destroy());

    const frame = (msg: Buffer) => { const h = Buffer.alloc(4); h.writeUInt32BE(msg.length); h[0] = 0; return Buffer.concat([h, msg]); };
    const reply = (req: Buffer, status: number, body: Buffer, o: { tree?: number; sign?: boolean } = {}) => {
      const cmd = req.readUInt16LE(12), msgId = req.readBigUInt64LE(24), credits = Math.max(1, req.readUInt16LE(14));
      const h = new W().buf(Buffer.from([0xfe, 0x53, 0x4d, 0x42])).u16(64).u16(0).u32(status).u16(cmd).u16(credits)
        .u32(0x01 | (o.sign ? 0x08 : 0)).u32(0).u64(msgId).u32(0xfeff).u32(o.tree ?? req.readUInt32LE(36)).u64(sessionId).zero(16).out();
      const msg = Buffer.concat([h, body]);
      if (o.sign && sessionKey) createHmac("sha256", sessionKey).update(msg).digest().copy(msg, 48, 0, 16);
      if (!sock.destroyed) sock.write(frame(msg));
    };
    const error = (req: Buffer, status: number) => reply(req, status, new W().u16(9).u8(0).u8(0).u32(0).u8(0).out(), { sign: signed(req) });
    const signed = (req: Buffer) => !!sessionKey && (req.readUInt32LE(16) & 0x08) !== 0;
    const negotiateBody = (dialect: number) => {
      const sec = spnegoInit(), now = filetime();
      return new W().u16(65).u16(0x01).u16(dialect).u16(0).buf(serverGuid).u32(dialect === 0x02ff ? 0 : 0x07).u32(8_388_608).u32(8_388_608).u32(8_388_608).u64(now).u64(filetime(boot)).u16(128).u16(sec.length).u32(0).buf(sec).out();
    };
    const list = (path: string) => ctx.call<FsReply>("fs.list", client, { path, user: "svc_backup" });
    const stat = async (path: string): Promise<FsEntry | null> => {
      const r = await list(path);
      if (!r || r.error) return null;
      if (r.self) return { ...r.self, size: r.self.type === "dir" ? 0 : r.self.size };
      const leaf = path.split("/").pop()!;
      const only = r.entries?.length === 1 ? r.entries[0] : null;
      return only && only.type === "file" && only.name === leaf ? only : { name: leaf, type: "dir", size: 0 };
    };
    const fileBasic = (o: Open) => { const t = times(o.path, o.mtime); return new W().u64(t).u64(t).u64(t).u64(t).u32(attrs(o.kind === "dir")).u32(0).out(); };
    const fileStandard = (o: Open) => new W().u64(BigInt((o.size + 4095) & ~4095)).u64(BigInt(o.size)).u32(1).u8(0).u8(o.kind === "dir" ? 1 : 0).u16(0).out();

    const onSmb1 = (msg: Buffer) => {
      // SMB1 NEGOTIATE that offers SMB2: answer with an SMB2 NEGOTIATE response for the wildcard dialect.
      if (msg[4] !== 0x72 || !msg.includes(Buffer.from("SMB 2."))) return void sock.destroy();
      const fake = Buffer.alloc(64); fake.writeUInt16LE(0, 12); fake.writeUInt16LE(1, 14);
      reply(fake, S.OK, negotiateBody(0x02ff));
    };
    const onSmb2 = async (req: Buffer) => {
      const cmd = req.readUInt16LE(12);
      const body = req.subarray(64);
      // Related compound requests (create + query + close) name the file just created with all-ones.
      if ((req.readUInt32LE(16) & 0x04) && req.readUInt32LE(36) === 0xffffffff) req.writeUInt32LE(lastTree, 36);
      const fid = () => { const v = fidRaw(); return v === 0xffffffffffffffffn ? lastFile : v; };
      const fidRaw = () => body.readBigUInt64LE(cmd === 5 ? 0 : cmd === 6 ? 8 : cmd === 8 ? 16 : cmd === 9 ? 16 : cmd === 11 ? 8 : cmd === 14 ? 8 : cmd === 16 ? 24 : cmd === 17 ? 16 : 8);
      if (cmd === 0) {
        const n = body.readUInt16LE(2);
        const dialects = Array.from({ length: n }, (_, i) => body.readUInt16LE(36 + i * 2));
        return reply(req, S.OK, negotiateBody(dialects.includes(0x0210) ? 0x0210 : 0x0202));
      }
      if (cmd === 1) {
        const off = body.readUInt16LE(12), len = body.readUInt16LE(14);
        const blob = req.subarray(off, off + len);
        raw = blob.subarray(0, 7).toString("latin1") === "NTLMSSP";
        const ntlm = findNtlm(blob);
        if (!ntlm) return error(req, S.INVALID_PARAMETER);
        const type = ntlm.readUInt32LE(8);
        if (sessionId === 0n) sessionId = BigInt("0x" + createHash("sha1").update(challenge).digest("hex").slice(0, 15)) | 1n;
        if (type === 1) {
          challenge = newChallenge();
          const tok = challengeMessage(id, challenge);
          const out = raw ? tok : spnegoResp(1, tok);
          return reply(req, S.MORE, new W().u16(9).u16(0).u16(72).u16(out.length).buf(out).out());
        }
        const a = parseAuthenticate(ntlm);
        if (!a) return error(req, S.INVALID_PARAMETER);
        user = a.user;
        b.emit({ event: "decoy_listener", workstation: a.workstation, domain: a.domain });
        if (a.anonymous) {
          b.emit({ event: "decoy_auth", user: "", method: "ntlm_null_session", domain: a.domain });
          if (!mode.engage) return error(req, S.LOGON_FAILURE);
          authed = true; nullSession = true;
          const out = raw ? Buffer.alloc(0) : spnegoResp(0);
          return reply(req, S.OK, new W().u16(9).u16(0x02).u16(72).u16(out.length).buf(out).out());
        }
        const v = verifyNtlmv2(a, challenge, [...WEAK_PASSWORDS, a.user, ...(ctx.honeyValues?.() ?? [])]);
        const honey = v ? b.credential(v.password, "smb") : false;
        b.emit({ event: "decoy_auth", user: a.user, domain: a.domain, method: "ntlmv2", ...(v ? sealedSecret(ctx.secret, v.password) : {}), matched: v ? (honey ? "planted" : "weak") : "none" });
        if (!mode.engage || !v) { sessionId = 0n; return error(req, S.LOGON_FAILURE); }
        authed = true; sessionKey = v.sessionKey;
        b.used(`smb login as ${a.domain ? a.domain + "\\" : ""}${a.user}`);
        const out = raw ? Buffer.alloc(0) : spnegoResp(0);
        const clientRequiresSigning = (body[3] & 0x02) !== 0;
        return reply(req, S.OK, new W().u16(9).u16(0).u16(72).u16(out.length).buf(out).out(), { sign: clientRequiresSigning || signed(req) });
      }
      if (!authed) return error(req, S.USER_SESSION_DELETED);
      const sign = signed(req);
      if (cmd === 2) { authed = false; return reply(req, S.OK, new W().u16(4).u16(0).out(), { sign }); }
      if (cmd === 13) return reply(req, S.OK, new W().u16(4).u16(0).out(), { sign });
      if (cmd === 3) {
        const off = body.readUInt16LE(4), len = body.readUInt16LE(6);
        const path = req.subarray(off, off + len).toString("utf16le");
        const name = path.split("\\").pop() ?? "";
        const share = SHARES.find((s) => s.name.toLowerCase() === name.toLowerCase());
        b.emit({ event: "decoy_command", command: `tree connect ${path}`.slice(0, 200) });
        if (!share) return error(req, S.BAD_NETWORK_NAME);
        if (share.admin || (nullSession && share.name !== "IPC$")) { b.emit({ event: "decoy_exploit", technique: share.admin ? "smb_admin_share" : "smb_null_share_access", command: share.name }); return error(req, S.ACCESS_DENIED); }
        const t = nextTree++;
        trees.set(t, share); lastTree = t;
        if (share.path) b.used(`smb share ${share.name}`);
        return reply(req, S.OK, new W().u16(16).u8(share.name === "IPC$" ? 2 : 1).u8(0).u32(0x30).u32(0).u32(share.name === "IPC$" ? 0x1f01ff : 0x1201bf).out(), { tree: t, sign });
      }
      const share = trees.get(req.readUInt32LE(36));
      if (cmd === 4) { trees.delete(req.readUInt32LE(36)); return reply(req, S.OK, new W().u16(4).u16(0).out(), { sign }); }
      if (!share) return error(req, 0xc00000c9); // NETWORK_NAME_DELETED
      if (cmd === 5) {
        const disp = body.readUInt32LE(36), nOff = body.readUInt16LE(44), nLen = body.readUInt16LE(46);
        const name = req.subarray(nOff, nOff + nLen).toString("utf16le").replace(/\\/g, "/").replace(/^\/+/, "");
        let o: Open;
        if (share.name === "IPC$") {
          if (!/^srvsvc$/i.test(name)) return error(req, S.NOT_FOUND);
          o = { id: nextFile++, kind: "pipe", path: "srvsvc", size: 0, rpcOut: [] };
        } else {
          const path = name ? `${share.path}/${name}` : share.path!;
          const e = await stat(path);
          const creates = disp === 2 || disp === 3 || disp === 5 || (disp === 0 && !e);
          b.emit({ event: "decoy_command", command: `open ${share.name}/${name}`.slice(0, 200) });
          if (!e && !creates) return error(req, S.NOT_FOUND);
          if (e && disp === 2) return error(req, S.OBJECT_NAME_COLLISION);
          if (creates && (!e || e.type === "file")) { o = { id: nextFile++, kind: "file", path, size: 0, mtime: Math.floor(Date.now() / 1000), write: [], rpcOut: [] }; b.emit({ event: "decoy_exploit", technique: "smb_upload", command: `${share.name}/${name}` }); }
          else o = { id: nextFile++, kind: e!.type === "dir" ? "dir" : "file", path, size: e!.size, mtime: e!.mtime, rpcOut: [] };
        }
        opens.set(o.id, o); lastFile = o.id;
        const t = times(o.path, o.mtime);
        return reply(req, S.OK, new W().u16(89).u8(0).u8(0).u32(o.write ? 2 : 1).u64(t).u64(t).u64(t).u64(t).u64(BigInt((o.size + 4095) & ~4095)).u64(BigInt(o.size)).u32(o.kind === "pipe" ? 0x80 : attrs(o.kind === "dir")).u32(0).u64(o.id).u64(o.id).u32(0).u32(0).out(), { sign });
      }
      const o = opens.get(fid());
      if (cmd === 6) {
        if (o?.write) {
          const up = Buffer.concat(o.write);
          await ctx.call("fs.write", client, { path: o.path, ...sendable(up), user: "svc_backup" });
          await handPayload(ctx.call, client, o.path, "smb", up);
        }
        opens.delete(fid());
        return reply(req, S.OK, new W().u16(60).u16(0).u32(0).zero(32).u64(0).u64(0).u32(0).out(), { sign });
      }
      if (cmd === 12) return; // CANCEL: no response
      if (cmd === 7 || cmd === 10) return reply(req, S.OK, new W().u16(4).u16(0).out(), { sign });
      if (cmd === 15) return error(req, S.NOT_SUPPORTED);
      if (cmd === 11 && !o) { const code = body.readUInt32LE(4); return error(req, code === 0x00060194 ? S.FS_DRIVER_REQUIRED : S.NOT_SUPPORTED); }
      if (!o) return error(req, S.FILE_CLOSED);
      if (cmd === 9) {
        const dOff = body.readUInt16LE(2), len = body.readUInt32LE(4);
        const data = req.subarray(dOff, dOff + len);
        if (o.kind === "pipe") o.rpcOut.push(rpc(data, SHARES));
        else if (o.write) { if (o.write.reduce((n, c) => n + c.length, 0) < 1_048_576) o.write.push(Buffer.from(data)); }
        else return error(req, S.ACCESS_DENIED);
        return reply(req, S.OK, new W().u16(17).u16(0).u32(len).u32(0).u16(0).u16(0).out(), { sign });
      }
      if (cmd === 8) {
        const len = body.readUInt32LE(4), off = Number(body.readBigUInt64LE(8));
        let data: Buffer;
        if (o.kind === "pipe") { data = o.rpcOut.shift() ?? Buffer.alloc(0); if (!data.length) return error(req, S.END_OF_FILE); }
        else {
          if (o.kind === "dir") return error(req, S.INVALID_PARAMETER);
          if (!o.content) {
            o.content = bodyOf(await ctx.call<FileBody>("fs.read", client, { path: o.path, user: "svc_backup" })) ?? Buffer.alloc(0); o.size = o.content.length;
            b.used(`smb read ${o.path}`);
            b.emit({ event: "decoy_command", command: `read ${o.path}`.slice(0, 200) });
          }
          if (off >= o.content.length) return error(req, S.END_OF_FILE);
          data = o.content.subarray(off, off + Math.min(len, 1_048_576));
        }
        return reply(req, S.OK, Buffer.concat([new W().u16(17).u8(80).u8(0).u32(data.length).u32(0).u32(0).out(), data]), { sign });
      }
      if (cmd === 11) {
        const code = body.readUInt32LE(4), inOff = body.readUInt32LE(24), inLen = body.readUInt32LE(28);
        if (code === 0x0011c017 && o.kind === "pipe") {
          const out = rpc(req.subarray(inOff, inOff + inLen), SHARES);
          b.emit({ event: "decoy_command", command: "srvsvc NetrShareEnum" });
          return reply(req, S.OK, Buffer.concat([new W().u16(49).u16(0).u32(code).u64(o.id).u64(o.id).u32(112).u32(0).u32(112).u32(out.length).u32(0).u32(0).out(), out]), { sign });
        }
        return error(req, code === 0x00060194 ? S.FS_DRIVER_REQUIRED : S.NOT_SUPPORTED);
      }
      if (cmd === 14) {
        const cls = body[2], flags = body[3];
        if (flags & 0x11) o.listed = false;
        if (o.kind !== "dir") return error(req, S.INVALID_PARAMETER);
        if (o.listed) return error(req, S.NO_MORE_FILES);
        o.listed = true;
        const r = await list(o.path);
        b.used(`smb list ${o.path}`);
        b.emit({ event: "decoy_command", command: `dir ${o.path}`.slice(0, 200) });
        const rows: FsEntry[] = [{ name: ".", type: "dir", size: 0 }, { name: "..", type: "dir", size: 0 }, ...(r?.entries ?? [])];
        const ents = rows.map((e, i) => dirEntry(cls, i, e, `${o.path}/${e.name}`));
        if (ents.some((e) => e === null)) return error(req, 0xc0000003);
        const data = packEntries(ents as Buffer[]);
        return reply(req, S.OK, Buffer.concat([new W().u16(9).u16(72).u32(data.length).out(), data]), { sign });
      }
      if (cmd === 16) {
        const type = body[2], cls = body[3];
        let data: Buffer | null = null;
        if (type === 1) {
          if (!o.content && o.kind === "file" && !o.write) { o.content = bodyOf(await ctx.call<FileBody>("fs.read", client, { path: o.path, user: "svc_backup" })) ?? Buffer.alloc(0); o.size = o.content.length; }
          const nm = Buffer.from("\\" + o.path.split("/").pop(), "utf16le");
          if (cls === 4) data = fileBasic(o);
          else if (cls === 5) data = fileStandard(o);
          else if (cls === 6) data = new W().u64(BigInt("0x" + createHash("md5").update(o.path).digest("hex").slice(0, 12))).out();
          else if (cls === 7) data = new W().u32(0).out();
          else if (cls === 34) { const t = times(o.path, o.mtime); data = new W().u64(t).u64(t).u64(t).u64(t).u64(BigInt((o.size + 4095) & ~4095)).u64(BigInt(o.size)).u32(attrs(o.kind === "dir")).u32(0).out(); }
          else if (cls === 35) data = new W().u32(attrs(o.kind === "dir")).u32(0).out();
          else if (cls === 18) data = Buffer.concat([fileBasic(o), fileStandard(o), new W().u64(1).u32(0).u32(0x1201bf).u64(0).u32(0).u32(0).u32(nm.length).buf(nm).out()]);
          else if (cls === 22 && o.kind === "file") { const n = Buffer.from("::$DATA", "utf16le"); data = new W().u32(0).u32(n.length).u64(BigInt(o.size)).u64(BigInt((o.size + 4095) & ~4095)).buf(n).out(); }
        } else if (type === 2) {
          const label = Buffer.from(share.name.toUpperCase(), "utf16le");
          if (cls === 1) data = new W().u64(filetime(Date.UTC(2024, 2, 9))).u32(0x7a3c51e2).u32(label.length).u8(0).u8(0).buf(label).out();
          else if (cls === 3) data = new W().u64(244_190_646n).u64(181_337_112n).u32(8).u32(512).out();
          else if (cls === 7) data = new W().u64(244_190_646n).u64(181_337_112n).u64(181_337_112n).u32(8).u32(512).out();
          else if (cls === 4) data = new W().u32(7).u32(0x20).out();
          else if (cls === 5) { const fs = Buffer.from("NTFS", "utf16le"); data = new W().u32(0x00c706ff).u32(255).u32(fs.length).buf(fs).out(); }
          else if (cls === 11) data = new W().u32(512).u32(4096).u32(4096).u32(512).u32(0x0b).u32(0).u32(0).out();
        } else if (type === 3) return error(req, S.ACCESS_DENIED);
        if (!data) return error(req, 0xc0000003);
        return reply(req, S.OK, Buffer.concat([new W().u16(9).u16(72).u32(data.length).out(), data]), { sign });
      }
      if (cmd === 17) {
        const cls = body[3];
        if (cls === 10 || cls === 13 || cls === 64) { b.emit({ event: "decoy_exploit", technique: cls === 10 ? "smb_rename" : "smb_delete", command: o.path }); return error(req, S.ACCESS_DENIED); }
        return reply(req, S.OK, new W().u16(2).out(), { sign });
      }
      return error(req, S.NOT_SUPPORTED);
    };
    sock.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      if (buf.length > 4_194_304) return sock.destroy();
      while (buf.length >= 4) {
        const len = buf.readUInt32BE(0) & 0x00ffffff;
        if (buf.length < 4 + len) return;
        const msg = buf.subarray(4, 4 + len);
        buf = buf.subarray(4 + len);
        if (msg.length >= 4 && msg[0] === 0xff && msg.subarray(1, 4).toString("latin1") === "SMB") { onSmb1(msg); continue; }
        if (msg.length < 64 || msg[0] !== 0xfe || msg.subarray(1, 4).toString("latin1") !== "SMB") return void sock.destroy();
        // Compounded requests: split on NextCommand.
        let p = 0;
        while (p < msg.length) {
          const next = msg.readUInt32LE(p + 20);
          const one = Buffer.from(next ? msg.subarray(p, p + next) : msg.subarray(p));
          busy = busy.then(() => onSmb2(one)).catch(() => { sock.destroy(); });
          if (!next) break;
          p += next;
        }
      }
    });
    sock.on("error", () => sock.destroy());
  };
}
