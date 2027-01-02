// Three places where the ssh2 package does not speak like OpenSSH, and any `ssh -v` shows it before a login:
//   - its server-sig-algs list misses a comma ("...nistp521rsa-sha2-512") and never has OpenSSH's entries;
//   - a login method it does not know ends the connection, where sshd answers "try another";
//   - a refused port forwarding carries no text, where sshd says "open failed".
// The corrections use the package's internals, so each one checks that they are there and otherwise does nothing.
const SK = "sk-ssh-ed25519@openssh.com", SKE = "sk-ecdsa-sha2-nistp256@openssh.com", EC = "ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521";
// What sshd of this version announces after the key exchange.
export function extInfoOf(banner: string): [string, string][] {
  const m = /OpenSSH_(\d+)\.(\d+)/.exec(banner), v = m ? Number(m[1]) * 100 + Number(m[2]) : 809;
  if (v < 708) return [["server-sig-algs", "rsa-sha2-256,rsa-sha2-512"]];
  const bound: [string, string][] = v >= 809 ? [["publickey-hostbound@openssh.com", "0"]] : [];
  if (v >= 906) return [["server-sig-algs", `ssh-ed25519,${EC},${SK},${SKE},rsa-sha2-512,rsa-sha2-256`], ...bound, ["ping@openssh.com", "0"]];
  return [["server-sig-algs", `ssh-ed25519,${v >= 802 ? SK + "," : ""}ssh-rsa,rsa-sha2-256,rsa-sha2-512,ssh-dss,${EC}${v >= 802 ? "," + SKE : ""}${v >= 804 ? ",webauthn-sk-ecdsa-sha2-nistp256@openssh.com" : ""}`], ...bound];
}
const str = (s: string | Buffer) => { const b = Buffer.from(s as string), n = Buffer.alloc(4); n.writeUInt32BE(b.length); return Buffer.concat([n, b]); };
export function extInfoPacket(ext: [string, string][]): Buffer {
  const n = Buffer.alloc(5); n[0] = 7; n.writeUInt32BE(ext.length, 1); // SSH_MSG_EXT_INFO
  return Buffer.concat([n, ...ext.flatMap(([k, v]) => [str(k), str(v)])]);
}

const BARE = Buffer.from([0, 0, 0, 5, 2, 0, 0, 0, 3]); // the SFTP version packet of ssh2
export function sftpVersion(banner: string): Buffer {
  const m = /OpenSSH_(\d+)\.(\d+)/.exec(banner), v = m ? Number(m[1]) * 100 + Number(m[2]) : 809;
  const ext: [string, string][] = [["posix-rename@openssh.com", "1"], ["statvfs@openssh.com", "2"], ["fstatvfs@openssh.com", "2"], ["hardlink@openssh.com", "1"], ["fsync@openssh.com", "1"]];
  if (v >= 800) ext.push(["lsetstat@openssh.com", "1"]);
  if (v >= 805) ext.push(["limits@openssh.com", "1"]);
  if (v >= 807) ext.push(["expand-path@openssh.com", "1"]);
  if (v >= 900) ext.push(["copy-data", "1"]);
  if (v >= 901) ext.push(["home-directory", "1"], ["users-groups-by-id@openssh.com", "1"]);
  const body = Buffer.concat([BARE.subarray(4), ...ext.flatMap(([k, x]) => [str(k), str(x)])]), n = Buffer.alloc(4);
  n.writeUInt32BE(body.length);
  return Buffer.concat([n, body]);
}
// An SFTP extended reply, sent the way the package sends its own packets.
export function sftpReply(sftp: object, id: number, numbers: (number | bigint)[]): boolean {
  const s = sftp as { _protocol?: Proto; outgoing?: { id: number; state: string; window: number } };
  if (!s._protocol?.channelData || s.outgoing?.state !== "open") return false;
  const b = Buffer.alloc(9 + numbers.length * 8);
  b.writeUInt32BE(b.length - 4); b[4] = 201; b.writeUInt32BE(id >>> 0, 5);
  numbers.forEach((n, i) => b.writeBigUInt64BE(BigInt(n), 9 + i * 8));
  s.outgoing.window -= b.length;
  s._protocol.channelData(s.outgoing.id, b);
  return true;
}

type Kex = { remoteExtInfoEnabled?: boolean };
type Handler = (p: unknown, user: string, service: string, method: string, data: unknown) => void;
type Proto = { _kex?: Kex; _packetRW?: { write: { allocStart: number; alloc(n: number): Buffer; finalize(b: Buffer): Buffer } }; _cipher?: { encrypt(b: Buffer): void }; _handlers?: { USERAUTH_REQUEST?: Handler }; authFailure?(methods: string[], partial: boolean): void; channelData?(to: number, data: Buffer | string): void; channelOpenFail?(to: number, reason: number, text?: string): void };
const KNOWN = /^(none|password|publickey|hostbased|keyboard-interactive)$/;
// The key of a "publickey-hostbound" request (boolean, algorithm, key, ...). Nobody's key is accepted here, so it
// is handled as the plain request.
export function boundKey(raw: unknown): { keyAlgo: string; key: Buffer } | null {
  if (!Buffer.isBuffer(raw) || raw.length < 9) return null;
  const n = raw.readUInt32BE(1), at = 5 + n;
  if (at + 4 > raw.length) return null;
  const k = raw.readUInt32BE(at);
  return at + 4 + k <= raw.length ? { keyAlgo: raw.toString("latin1", 5, at), key: Buffer.from(raw.subarray(at + 4, at + 4 + k)) } : null;
}
export function likeOpenSsh(conn: object, banner: string, methods: string[]): void {
  const proto = (conn as { _protocol?: Proto })._protocol;
  if (!proto) return;
  const fail = proto.channelOpenFail;
  if (fail) proto.channelOpenFail = (to, reason, text) => fail.call(proto, to, reason, text || (reason === 3 ? "unknown channel type" : "open failed"));
  // ssh2's SFTP answers "version 3" and nothing else; sftp-server lists its extensions with it.
  const data = proto.channelData, hello = sftpVersion(banner);
  if (data) proto.channelData = (to, b) => data.call(proto, to, Buffer.isBuffer(b) && b.equals(BARE) ? hello : b);
  const ask = proto._handlers?.USERAUTH_REQUEST;
  if (ask && proto._handlers) proto._handlers.USERAUTH_REQUEST = (p, user, service, method, data) => {
    if (KNOWN.test(method)) return ask(p, user, service, method, data);
    const key = method === "publickey-hostbound-v00@openssh.com" ? boundKey(data) : null;
    return key ? ask(p, user, service, "publickey", key) : proto.authFailure?.(methods, false);
  };
  if (!proto._packetRW || !("_kex" in proto)) return;
  let kex = proto._kex, wanted = false, sent = false;
  Object.defineProperty(proto, "_kex", { configurable: true, enumerable: true, get: () => kex, set: (k?: Kex) => {
    kex = k;
    if (k) Object.defineProperty(k, "remoteExtInfoEnabled", { configurable: true, get: () => false, set: (v: boolean) => { if (!sent) wanted = v; } });
  } });
  (conn as { on(ev: string, fn: () => void): void }).on("handshake", () => {
    if (sent || !wanted || !proto._packetRW || !proto._cipher) return;
    sent = true;
    const body = extInfoPacket(extInfoOf(banner)), w = proto._packetRW.write, at = w.allocStart, packet = w.alloc(body.length);
    packet.set(body, at);
    proto._cipher.encrypt(w.finalize(packet));
  });
}
