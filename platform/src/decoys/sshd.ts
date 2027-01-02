// SSH decoy: a real SSH-2 server (ssh2) with the persona's OpenSSH banner and a per-node host key.
//   refuse (observe mode): key exchange, password prompts, "Permission denied" after sshd's fail delay,
//                          disconnect after MaxAuthTries (6). Nothing is given away.
//   engage (deceive mode): password login, interactive shell, exec and SFTP; every answer comes from the
//                          engine's per-attacker world for this node (shared with Redis, FTP, MCP, HTTP).
// RoE: connecting makes the client `suspect`; logging in or using the session makes it `confirmed`.
// Passwords are never stored (keyed hash + length only); a planted credential is a honeytoken hit (D4).
import { createHash, randomUUID } from "node:crypto";
import type { Server as TcpServer } from "node:net";
import { normaliseIp } from "../edge/classifier.ts";
import { bodyOf, lsLine, modeOf, sendable, type FileBody, type FsEntry, type FsReply } from "./files.ts";
import { base, mtimeFor, sealedSecret, type DeepCtx } from "./deep.ts";
import { facts } from "./facts.ts";
import { likeOpenSsh, sftpReply } from "./sshwire.ts";
import { weakLogin } from "./wire.ts";
import { handPayload } from "./engineClient.ts";

type Fn = (...a: never[]) => void;
type Ev = { on(ev: string, fn: Fn): void };
type SshConn = Ev & { end(): void };
export type Ssh2 = {
  Server: new (cfg: Record<string, unknown>, onClient: (client: SshConn, info: { ip: string; port?: number }) => void) => TcpServer;
  utils: { sftp: { STATUS_CODE: Record<string, number>; OPEN_MODE: Record<string, number> } };
};
let ssh2Cache: Ssh2 | null | undefined;
export async function loadSsh2(): Promise<Ssh2 | null> {
  if (ssh2Cache !== undefined) return ssh2Cache;
  try {
    const m = (await import("ssh2" as string)) as { default?: Ssh2 } & Ssh2;
    ssh2Cache = m.Server ? m : (m.default ?? null);
  } catch { ssh2Cache = null; }
  return ssh2Cache;
}

export const SSH_FAIL_DELAY_MS = 1_200; // sshd answers a wrong password after a pause; instant replies are a tell
const MAX_AUTH_TRIES = 6;
const later = (ms: number, fn: () => void) => setTimeout(fn, ms).unref();

type AuthCtx = { method: string; username: string; password?: string; key?: { algo: string; data: Buffer }; signature?: Buffer; accept(): void; reject(methods?: string[], partial?: boolean): void };
type ShellOut = { stdout: string; stderr: string; exit_code: number; cwd?: string; hostname?: string };

// The algorithm lists OpenSSH 8.9p1 (Ubuntu 22.04) offers in its KEXINIT, in its order, filtered to
// what the ssh2 package implements. The HASSHServer fingerprint (md5 of kex;cipher;mac;compress) is
// derived from exactly these, so keeping them in OpenSSH's order and free of any algorithm a stock
// OpenSSH would not offer keeps ANTEX's SSH fingerprint as close to the real banner as ssh2 allows.
// ssh2 cannot offer OpenSSH 8.9's first kex (sntrup761x25519-sha512@openssh.com), so an exact
// HASSH byte-match is not possible; see docs/HONEYPOT-EVASION.md. A detector that knows the real
// HASSH for a claimed OpenSSH version can still tell the two apart -- that check is ARTEX's to carry.
export const OPENSSH_8_9_KEX = ["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"];
export const OPENSSH_8_9_HOSTKEY = ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"];
export const OPENSSH_8_9_CIPHER = ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"];
export const OPENSSH_8_9_HMAC = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"];
export const OPENSSH_8_9_COMPRESS = ["none", "zlib@openssh.com"];

export function sshServer(ctx: DeepCtx, ssh2: Ssh2, o: { hostKeyPem: string; hostKeys?: string[]; banner: string; engage: boolean; failDelayMs?: number; algorithms?: Record<string, string[]>; methods?: string[] }): TcpServer {
  const algorithms = o.algorithms ?? {
    kex: [...OPENSSH_8_9_KEX],
    ...(o.hostKeys ? { serverHostKey: [...OPENSSH_8_9_HOSTKEY] } : {}),
    cipher: [...OPENSSH_8_9_CIPHER],
    hmac: [...OPENSSH_8_9_HMAC], compress: [...OPENSSH_8_9_COMPRESS],
  };
  const ident = o.banner.replace(/^SSH-2\.0-/, "");
  const delay = o.failDelayMs ?? SSH_FAIL_DELAY_MS;
  // edge/stream: a simulated server offers what the real one offers.
  const methods = o.methods ?? ["publickey", "password"], takesPassword = methods.includes("password");
  return new ssh2.Server({ hostKeys: o.hostKeys ?? [o.hostKeyPem], ident, algorithms }, (conn, info) => {
    const client = normaliseIp(info.ip);
    const b = base(ctx, "ssh", client);
    b.touched();
    likeOpenSsh(conn, o.banner, methods);
    let user = "", tries = 0, at = 0;
    conn.on("authentication", ((a: AuthCtx) => {
      user = /^[a-z_][a-z0-9_.-]{0,31}$/.test(a.username) ? a.username : "";
      if (a.method === "none") return a.reject(methods);
      if (a.method === "publickey") {
        if (a.key) b.emit({ event: "decoy_auth", user: a.username.slice(0, 32), method: "publickey", key_type: a.key.algo, key_fp: "SHA256:" + createHash("sha256").update(a.key.data).digest("base64").replace(/=+$/, "") });
        return a.reject(methods);
      }
      if (a.method !== "password" || typeof a.password !== "string" || !takesPassword) return a.reject(methods);
      tries++;
      const honey = b.credential(a.password, "ssh");
      b.emit({ event: "decoy_auth", user: a.username.slice(0, 32), method: "password", attempt: tries, ...sealedSecret(ctx.secret, a.password) });
      // The login rule (planted credential, weak password, user = password), and Ubuntu's default
      // PermitRootLogin prohibit-password: root only ever logs in with a password we planted.
      const ok = o.engage && !!user && (honey || (user !== "root" && weakLogin(user, a.password)));
      if (ok) { b.used(`ssh login as ${user}`); at = Date.now(); return a.accept(); }
      later(delay, () => { a.reject(methods); if (tries >= MAX_AUTH_TRIES) later(50, () => conn.end()); });
    }) as never);
    conn.on("ready", (() => {
      conn.on("session", ((acceptSession: () => Ev) => {
        const session = acceptSession();
        let pty = false;
        const t: Terminal = { session: randomUUID(), login: { ip: client, port: info.port ?? 51_022, at } };
        session.on("pty", ((accept?: () => void) => { pty = true; accept?.(); }) as never);
        session.on("window-change", ((accept?: () => void) => accept?.()) as never);
        session.on("env", ((accept?: () => void) => accept?.()) as never);
        session.on("sftp", ((accept: () => SftpStream) => sftpSession(ctx, ssh2, client, user, accept(), b)) as never);
        session.on("subsystem", ((_a: unknown, reject?: () => void) => reject?.()) as never);
        session.on("exec", (async (accept: () => SshStream, _reject: unknown, x: { command: string }) => {
          const stream = accept();
          const cmd = String(x.command);
          const fed = READS.test(cmd) ? inputOf(stream) : null;
          b.emit({ event: "decoy_command", command: cmd.slice(0, 200) });
          if (/^\s*scp\s+[^|;&]*$/.test(cmd)) return void await scp(ctx, client, user, cmd, stream);
          const r = await ctx.call<ShellOut>("shell", client, { cmd, user, tty: pty, login: t.login, ...(fed && !pty ? { stdin: (await fed).toString("base64") } : {}) });
          if (r?.stdout) stream.write(pty ? crlf(r.stdout) : bytesOf(r.stdout));
          if (r?.stderr) { if (pty) stream.write(crlf(r.stderr.replace(/^-bash: /gm, "bash: "))); else stream.stderr.write(r.stderr); }
          stream.exit(r?.exit_code ?? 0);
          stream.end();
        }) as never);
        session.on("shell", ((accept: () => SshStream) => void interactive(ctx, client, user, accept(), pty, b.emit, t)) as never);
      }) as never);
    }) as never);
    conn.on("error", (() => {}) as never);
  });
}

type SshStream = { write(s: string | Buffer): void; end(): void; exit(code: number): void; stderr: { write(s: string): void }; on(ev: string, fn: (d: Buffer) => void): void };
const crlf = (s: string) => s.replace(/\r?\n/g, "\r\n");

// Output that is not text arrives as latin1 (gzip, cat of a binary): one character, one byte.
const bytesOf = (s: string): string | Buffer => ((s.includes("\0") || s.startsWith("\x1f\x8b")) && !/[^\0-\xff]/.test(s) ? Buffer.from(s, "latin1") : s);
// Commands that wait for what the client pipes in (`ssh host 'cat > f' < f`, `ssh host bash < script`). All others
// start at once: a client at a terminal never closes its side.
const READS = /(?:^|[;&|({]\s*)(?:sudo\s+)?(?:cat\s*(?:-\s*)?(?:$|[>|;&)])|tee\b|(?:\/bin\/)?(?:ba|da)?sh\s*(?:-s\b[^;|]*)?$|base64\s+(?:-d|--decode|-D)\s*(?:$|[>|;&)])|(?:md5sum|sha\d+sum|wc(?:\s+-\w)?|gunzip|gzip|zcat|sort|uniq|xxd|crontab\s+-|python3?(?:\s+-)?|perl|read\s+\w+|while\s+read\b[^;]*|dd\s+of=\S+|xargs\b[^;|]*)\s*(?:$|[>|;&)])|tar\s+-?[a-z]*x[a-z]*(?:\s*$|\s+-(?:\s|$|C)))/;
function inputOf(stream: SshStream): Promise<Buffer> {
  return new Promise((res) => { const parts: Buffer[] = []; let n = 0; const end = () => res(Buffer.concat(parts)); stream.on("data", (d) => { if (n < 1_048_576) parts.push(d); n += d.length; }); stream.on("end", end); stream.on("close", end); });
}

type Login = { ip: string; port: number; at: number };
type Terminal = { session: string; login: Login };

async function interactive(ctx: DeepCtx, client: string, user: string, stream: SshStream, pty: boolean, emit: (e: Record<string, unknown>) => void, t: Terminal): Promise<void> {
  const g = await ctx.call<{ text: string; home: string; hostname: string }>("greet", client, { user });
  const shell = (cmd: string, tty = false) => ctx.call<ShellOut & { more?: boolean }>("shell", client, { cmd, user, cwd, session: t.session, tty, login: t.login });
  const home = g?.home ?? (user === "root" ? "/root" : `/home/${user}`);
  let cwd = home, line = "", busy = false, code = 0, pending = "";
  const history: string[] = [];
  let hi = 0, interrupt: (() => void) | null = null, tabs = 0;
  const out = (s: string) => stream.write(pty ? crlf(s) : s);
  const host = (g?.hostname ?? (await shell("true"))?.hostname ?? "ledger-01").split(".")[0];
  const prompt = () => (pending ? "> " : `${user}@${host}:${cwd === home ? "~" : cwd.startsWith(home + "/") ? "~" + cwd.slice(home.length) : cwd}${user === "root" ? "#" : "$"} `);
  // Without a terminal (`ssh host < script`) bash prints neither a greeting nor prompts.
  const ask = () => { if (pty) out(prompt()); };
  if (pty) out(g?.text ?? "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-119-generic x86_64)\n\n");
  ask();
  const redraw = (next: string) => { if (pty) stream.write("\r\x1b[K" + prompt() + next); line = next; };
  const leave = (n: number) => { if (pty) out("logout\n"); stream.exit(n); stream.end(); };
  const run = async (typedLine: string) => {
    const cmd = pending ? `${pending}\n${typedLine}` : typedLine, bye = pending ? null : /^\s*(?:exit|logout)(?:\s+(\d+))?\s*;?\s*$/.exec(cmd);
    if (bye) return leave(bye[1] ? Number(bye[1]) & 255 : code);
    if (cmd.trim()) {
      if (typedLine.trim()) { history.push(typedLine); hi = history.length; }
      const call = shell(cmd, pty), cut = new Promise<"cut">((r) => { interrupt = () => r("cut"); });
      const r = await Promise.race([call, cut]);
      interrupt = null;
      if (r === "cut") { emit({ event: "decoy_command", command: cmd.slice(0, 200) }); pending = ""; code = 130; stream.write("^C\r\n"); return ask(); }
      if (r?.more) { pending = cmd; return ask(); }
      pending = "";
      emit({ event: "decoy_command", command: cmd.slice(0, 200) });
      if (r) { out(r.stdout); if (pty) out(r.stderr); else if (r.stderr) stream.stderr.write(r.stderr); cwd = r.cwd || cwd; code = r.exit_code; } else out(`-bash: ${cmd.trim().split(/\s+/)[0]}: command not found\n`);
    }
    ask();
  };
  const tab = async () => {
    const c = await ctx.call<{ names: string[]; word: string }>("complete", client, { line, user, cwd });
    if (!c?.names.length) return stream.write("\x07");
    let p = c.names[0];
    for (const n of c.names) while (!n.startsWith(p)) p = p.slice(0, -1);
    const more = p.slice(c.word.length);
    if (more && p.startsWith(c.word)) { line += more; stream.write(more); tabs = 0; return; }
    if (!tabs++) return stream.write("\x07");
    const names = c.names.map((n) => n.trimEnd().replace(/^.*\/(?=[^/])/, "")), w = Math.max(...names.map((n) => n.length)) + 2, per = Math.max(1, Math.floor(80 / w)), rows = Math.ceil(names.length / per);
    out("\n" + (names.length > 100 ? names.slice(0, 100) : Array.from({ length: rows }, (_x, r) => Array.from({ length: per }, (_y, k) => names[r + k * rows]).filter((n) => n !== undefined).map((n) => n.padEnd(w)).join("").trimEnd())).join("\n") + "\n" + prompt() + line);
  };
  let esc = "";
  // Input typed or pasted while a command runs waits its turn, as on a real terminal.
  let typed = "", reading = false;
  stream.on("data", async (d: Buffer) => {
    if (pty && interrupt && d.includes(3)) { typed = ""; interrupt(); return; }
    if (typed.length < 65_536) typed += d.toString("latin1");
    if (reading) return;
    reading = true;
    while (typed) {
      const ch = typed[0]; typed = typed.slice(1);
      if (esc) {
        esc += ch;
        if (esc.length === 2 && ch !== "[" && ch !== "O") { esc = ""; continue; }
        if (esc.length > 2 && /[A-Za-z~]/.test(ch)) {
          const k = esc.slice(-1); esc = "";
          if (busy || !pty) continue;
          if (k === "A" && hi > 0) redraw(history[--hi]);
          else if (k === "B") { if (hi < history.length - 1) redraw(history[++hi]); else { hi = history.length; redraw(""); } }
        }
        continue;
      }
      if (ch === "\x1b") { esc = ch; continue; }
      if (busy) continue;
      if (ch === "\r" || ch === "\n") {
        if (pty) stream.write("\r\n");
        const cmd = line; line = ""; busy = true;
        await run(Buffer.from(cmd, "latin1").toString("utf8").slice(0, 16_000));
        busy = false;
      } else if (ch === "\x7f" || ch === "\b") { if (line) { line = line.slice(0, -1); if (pty) stream.write("\b \b"); } }
      else if (ch === "\x03") { line = ""; pending = ""; if (pty) stream.write("^C\r\n"); ask(); }
      else if (ch === "\x15") redraw(""); else if (ch === "\x17") redraw(line.replace(/\S+\s*$/, ""));
      else if (ch === "\x04") { if (!line) return leave(code); }
      else if (ch === "\x0c") { if (pty) stream.write("\x1b[H\x1b[2J" + prompt() + line); }
      else if (ch === "\t") { if (pty) { busy = true; await tab(); busy = false; } }
      else if (ch >= " ") { tabs = 0; line += ch; if (pty) stream.write(ch); }
    }
    reading = false;
  });
  stream.on("end", () => { if (!pty) { const wait = () => { if (reading || typed) return void setTimeout(wait, 20).unref(); leave(code); }; wait(); } });
}

// The old scp protocol ("scp -t file" receives, "scp -f file" sends), which many tools still use.
async function scp(ctx: DeepCtx, client: string, user: string, cmd: string, stream: SshStream): Promise<void> {
  const args = cmd.trim().split(/\s+/).slice(1), flags = args.filter((a) => /^-\w+$/.test(a)).join(""), g = await ctx.call<{ home: string }>("greet", client, { user });
  const home = g?.home ?? (user === "root" ? "/root" : `/home/${user}`), raw = (args.filter((a) => !a.startsWith("-")).pop() ?? ".").replace(/^(['"])(.*)\1$/, "$2"), target = sftpJoin(home, raw.replace(/^~\/?/, home + "/"));
  let buf = Buffer.alloc(0), wake: (() => void) | null = null, ended = false;
  stream.on("data", (d) => { if (buf.length < 2_097_152) buf = Buffer.concat([buf, d]); wake?.(); });
  stream.on("end", () => { ended = true; wake?.(); });
  const need = async (ok: () => boolean) => { while (!ok()) { if (ended) return false; await new Promise<void>((r) => { wake = r; }); } return true; };
  const take = (n: number) => { const x = buf.subarray(0, n); buf = buf.subarray(n); return x; };
  const end = (code: number) => { stream.exit(code); stream.end(); }, bad = (m: string) => { stream.write(Buffer.concat([Buffer.from([1]), Buffer.from(`scp: ${m}\n`)])); end(1); };
  if (flags.includes("t")) {
    const at = await ctx.call<FsReply>("fs.list", client, { path: target, user }), dir = at?.self ? at.self.type === "dir" : Boolean(at && !at.error && at.entries?.length !== 1);
    let base = target, into = dir;
    stream.write(Buffer.from([0]));
    while (await need(() => buf.includes(10))) {
      const head = take(buf.indexOf(10) + 1).toString("utf8").trimEnd();
      if (head[0] === "T") { stream.write(Buffer.from([0])); continue; }
      if (head[0] === "E") { base = sftpJoin(base, ".."); stream.write(Buffer.from([0])); continue; }
      const m = /^([CD])\d{4} (\d+) (.+)$/.exec(head);
      if (!m || m[3].includes("/")) return bad("protocol error: unexpected <newline>");
      const path = into ? sftpJoin(base, m[3]) : base;
      if (m[1] === "D") { await ctx.call("fs.change", client, { action: "mkdir", path, user }); base = path; into = true; stream.write(Buffer.from([0])); continue; }
      stream.write(Buffer.from([0]));
      const size = Number(m[2]);
      if (size > 2_000_000) return bad(`${path}: No space left on device`);
      if (!(await need(() => buf.length > size))) return end(1);
      const data = Buffer.from(take(size)); take(1);
      const r = await ctx.call<{ ok: boolean; error?: string }>("fs.write", client, { path, ...sendable(data), user });
      await handPayload(ctx.call, client, path, "scp", data);
      stream.write(r?.ok === false ? Buffer.concat([Buffer.from([1]), Buffer.from(`scp: ${path}: ${r.error}\n`)]) : Buffer.from([0]));
    }
    return end(0);
  }
  if (!flags.includes("f")) { stream.stderr.write("usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n           [-i identity_file] [-J destination] [-l limit]\n           [-o ssh_option] [-P port] [-S program] source ... target\n"); return end(1); }
  const go = () => need(() => buf.length > 0).then((y) => y && take(1)[0] === 0);
  if (!(await go())) return end(1);
  const body = await ctx.call<FileBody>("fs.read", client, { path: target, user }), data = bodyOf(body);
  if (!data) { const l = await ctx.call<FsReply>("fs.list", client, { path: target, user }); return bad(l?.self?.type === "dir" ? `${raw}: not a regular file` : `${raw}: ${/denied/.test(body?.error ?? "") ? "Permission denied" : "No such file or directory"}`); }
  const self = (await ctx.call<FsReply>("fs.list", client, { path: target, user }))?.self;
  stream.write(`C0${((self?.mode ?? 0o644) & 0o777).toString(8).padStart(3, "0")} ${data.length} ${target.split("/").pop()}\n`);
  if (!(await go())) return end(1);
  stream.write(Buffer.concat([data, Buffer.from([0])]));
  await go();
  end(0);
}

// ---------------- SFTP (OpenSSH 9's scp uses it too) ----------------
type SftpStream = {
  end(): void;
  on(ev: string, fn: (...a: never[]) => void): void;
  handle(reqid: number, h: Buffer): void; status(reqid: number, code: number, msg?: string): void;
  data(reqid: number, d: Buffer): void; name(reqid: number, names: { filename: string; longname: string; attrs: Attrs }[]): void; attrs(reqid: number, a: Attrs): void;
};
type Attrs = { mode: number; uid: number; gid: number; size: number; atime: number; mtime: number };
type Handle = { path: string; dir?: FsEntry[]; self?: FsEntry; sent?: boolean; up?: FsEntry; content?: Buffer; write?: Buffer[]; base?: number };

export const sftpJoin = (cwd: string, p: string) => {
  const raw = !p || p === "." ? cwd : p.startsWith("/") ? p : `${cwd.replace(/\/$/, "")}/${p}`;
  const parts: string[] = [];
  for (const s of raw.split("/")) { if (!s || s === ".") continue; if (s === "..") parts.pop(); else parts.push(s); }
  return "/" + parts.join("/");
};
const attrsFor = (path: string, e: FsEntry): Attrs => {
  const t = e.mtime ?? mtimeFor(path);
  return { mode: (e.link ? 0o120000 : e.type === "dir" ? 0o40000 : 0o100000) | modeOf(e), uid: e.uid ?? 1002, gid: e.gid ?? 1002, size: e.size, atime: t, mtime: t };
};
function sftpSession(ctx: DeepCtx, ssh2: Ssh2, client: string, user: string, sftp: SftpStream, b: ReturnType<typeof base>): void {
  const { STATUS_CODE: S, OPEN_MODE: M } = ssh2.utils.sftp;
  let home = user === "root" ? "/root" : `/home/${user}`;
  const handles = new Map<string, Handle>();
  let next = 0, asked = false;
  const mk = (h: Handle) => { const id = Buffer.alloc(4); id.writeUInt32BE(next++); handles.set(id.toString("hex"), h); return id; };
  const get = (id: Buffer) => handles.get(id.toString("hex"));
  const abs = (p: string) => sftpJoin(home, p);
  const list = (path: string) => ctx.call<FsReply>("fs.list", client, { path, user });
  const stat = async (path: string): Promise<FsEntry | null> => {
    const r = await list(path), leaf = path.split("/").pop() || "/";
    if (r?.self) return r.self;
    if (path === "/") return { name: "/", type: "dir", size: 4096 };
    if (!r || r.error) return null;
    const only = r.entries?.length === 1 ? r.entries[0] : null;
    return only && only.type === "file" && only.name === leaf ? only : { name: leaf, type: "dir", size: 4096 };
  };
  const fail = (id: number, error?: string) => (/denied/i.test(error ?? "") ? sftp.status(id, S.PERMISSION_DENIED, "Permission denied") : /no such|not found/i.test(error ?? "No such file") ? sftp.status(id, S.NO_SUCH_FILE, "No such file") : sftp.status(id, S.FAILURE, "Failure"));
  const cmd = (op: string, path: string) => { b.emit({ event: "decoy_command", command: `sftp ${op} ${path}`.slice(0, 200) }); };
  b.used("ssh sftp session");

  // The client closes its side and waits for ours: without an answer OpenSSH's sftp and scp never exit.
  sftp.on("end", (() => { const s = sftp as unknown as { _protocol?: { exitStatus(ch: number, code: number): void }; outgoing?: { id: number; state: string } }; if (s.outgoing?.state === "open") s._protocol?.exitStatus(s.outgoing.id, 0); sftp.end(); }) as never);

  sftp.on("REALPATH", (async (id: number, p: string) => { if (!asked) { asked = true; home = (await ctx.call<{ home: string }>("greet", client, { user }))?.home ?? home; } const a = abs(p); sftp.name(id, [{ filename: a, longname: a, attrs: attrsFor(a, { name: a, type: "dir", size: 4096 }) }]); }) as never);
  const doStat = async (id: number, p: string) => { const a = abs(p); const e = await stat(a); if (!e) return sftp.status(id, S.NO_SUCH_FILE, "No such file"); sftp.attrs(id, attrsFor(a, e)); };
  sftp.on("LSTAT", doStat as never);
  sftp.on("STAT", (async (id: number, p: string) => { let a = abs(p), e = await stat(a); for (let i = 0; e?.link && i < 8; i++) { a = sftpJoin(a.replace(/\/[^/]*$/, "") || "/", e.link); e = await stat(a); } if (!e) return sftp.status(id, S.NO_SUCH_FILE, "No such file"); sftp.attrs(id, attrsFor(a, e)); }) as never);
  sftp.on("FSTAT", ((id: number, h: Buffer) => { const x = get(h); if (!x) return sftp.status(id, S.FAILURE); sftp.attrs(id, attrsFor(x.path, { ...(x.self ?? { name: "", type: x.dir ? "dir" : "file", mtime: Math.floor(Date.now() / 1000) }), size: x.content?.length ?? x.write?.reduce((n, c) => n + c.length, 0) ?? 4096 })); }) as never);
  sftp.on("OPENDIR", (async (id: number, p: string) => {
    const a = abs(p); cmd("ls", a);
    const r = await list(a);
    if (!r || r.error) return fail(id, r?.error);
    if (r.self?.type === "file") return sftp.status(id, S.FAILURE, "Failure");
    sftp.handle(id, mk({ path: a, dir: r.entries ?? [], self: r.self, up: (await list(sftpJoin(a, "..")))?.self }));
  }) as never);
  sftp.on("READDIR", ((id: number, h: Buffer) => {
    const x = get(h);
    if (!x?.dir) return sftp.status(id, S.FAILURE);
    if (x.sent) return sftp.status(id, S.EOF);
    x.sent = true;
    const rows: FsEntry[] = [{ ...(x.self ?? { type: "dir" as const, size: 4096 }), name: "." }, { ...(x.up ?? { type: "dir" as const, size: 4096 }), name: ".." }, ...x.dir];
    sftp.name(id, rows.map((e) => { const at = attrsFor(`${x.path}/${e.name}`, e); return { filename: e.name, longname: lsLine(e, at.mtime, true), attrs: at }; }));
  }) as never);
  sftp.on("OPEN", (async (id: number, p: string, flags: number) => {
    const a = abs(p);
    if (flags & (M.WRITE | M.APPEND | M.CREAT | M.TRUNC)) {
      cmd("put", a);
      // sshd opens the file at once, so a refusal shows here and not after the upload.
      const old = flags & M.TRUNC ? null : bodyOf(await ctx.call<FileBody>("fs.read", client, { path: a, user }));
      const r = await ctx.call<{ ok: boolean; error?: string }>("fs.write", client, { path: a, ...sendable(old ?? Buffer.alloc(0)), user });
      if (r?.ok === false) return fail(id, r.error);
      return sftp.handle(id, mk({ path: a, write: old?.length ? [old] : [], base: flags & M.APPEND ? old?.length ?? 0 : 0 }));
    }
    cmd("get", a);
    const r = await ctx.call<FileBody>("fs.read", client, { path: a, user }), data = bodyOf(r);
    if (!data) return fail(id, r?.error);
    sftp.handle(id, mk({ path: a, content: data, self: (await stat(a)) ?? undefined }));
  }) as never);
  sftp.on("READ", ((id: number, h: Buffer, offset: number, length: number) => {
    const x = get(h);
    if (!x?.content) return sftp.status(id, S.FAILURE);
    if (offset >= x.content.length) return sftp.status(id, S.EOF);
    sftp.data(id, x.content.subarray(offset, offset + Math.min(length, 261_120)));
  }) as never);
  sftp.on("WRITE", ((id: number, h: Buffer, offset: number, data: Buffer) => {
    const x = get(h);
    if (!x?.write) return sftp.status(id, S.FAILURE);
    // Clients send many blocks at once: each goes where its offset says.
    const have = Buffer.concat(x.write), at = (x.base ?? 0) + offset, end = at + data.length;
    if (end > 4_194_304) return sftp.status(id, S.FAILURE, "Failure");
    const all = Buffer.alloc(Math.max(have.length, end)); have.copy(all); data.copy(all, at); x.write = [all];
    sftp.status(id, S.OK);
  }) as never);
  sftp.on("CLOSE", (async (id: number, h: Buffer) => {
    const x = get(h);
    handles.delete(h.toString("hex"));
    if (x?.write) {
      const data = Buffer.concat(x.write);
      if (data.length) await ctx.call("fs.write", client, { path: x.path, ...sendable(data), user });
      await handPayload(ctx.call, client, x.path, "sftp", data);
    }
    sftp.status(id, x ? S.OK : S.FAILURE);
  }) as never);
  const change = async (id: number, action: string, path: string, to?: string) => { const r = await ctx.call<{ ok: boolean; error?: string }>("fs.change", client, { action, path, ...(to === undefined ? {} : { to }), user }); if (r?.ok) sftp.status(id, S.OK); else fail(id, r?.error ?? "Permission denied"); };
  // Uploads set times and modes afterwards: a mode counts, a time is accepted.
  const attrs = async (id: number, path: string, a?: { mode?: number }) => {
    if (!(await stat(path))) return sftp.status(id, S.NO_SUCH_FILE, "No such file");
    if (typeof a?.mode !== "number") return sftp.status(id, S.OK);
    return change(id, "chmod", path, (a.mode & 0o7777).toString(8));
  };
  sftp.on("SETSTAT", ((id: number, p: string, a?: { mode?: number }) => attrs(id, abs(String(p)), a)) as never);
  sftp.on("FSETSTAT", ((id: number, h: Buffer, a?: { mode?: number }) => { const x = get(h); return x ? attrs(id, x.path, a) : sftp.status(id, S.FAILURE, "Failure"); }) as never);
  sftp.on("SYMLINK", ((id: number, link: string, target: string) => { cmd("symlink", abs(link)); return change(id, "symlink", abs(link), String(target).slice(0, 300)); }) as never);
  sftp.on("READLINK", (async (id: number, p: string) => { const e = await stat(abs(String(p))); if (!e) return sftp.status(id, S.NO_SUCH_FILE, "No such file"); if (!e.link) return sftp.status(id, S.FAILURE, "Failure"); sftp.name(id, [{ filename: e.link, longname: e.link, attrs: attrsFor(e.link, { name: e.link, type: "file", size: 0 }) }]); }) as never);
  sftp.on("EXTENDED", (async (id: number, name: string, raw?: Buffer) => {
    const strings: string[] = [];
    for (let p = 0; raw && p + 4 <= raw.length;) { const n = raw.readUInt32BE(p); if (p + 4 + n > raw.length) break; strings.push(raw.toString("utf8", p + 4, p + 4 + n)); p += 4 + n; }
    const space = async () => { const { disk: d } = await facts(ctx), files = Math.round(d.total / 16 / 1_024) * 1_024, free = Math.floor(files * 0.91); return sftpReply(sftp, id, [4_096, 4_096, Math.floor(d.total / 4), Math.floor((d.total - d.used) / 4), Math.floor(d.avail / 4), files, free, free, 0xfc01, 0, 255]); };
    if (name === "posix-rename@openssh.com" && strings[1]) { cmd("rename", abs(strings[0])); return change(id, "rename", abs(strings[0]), abs(strings[1])); }
    if (name === "limits@openssh.com" && sftpReply(sftp, id, [262_144, 261_120, 261_120, 1_019])) return;
    if (name === "statvfs@openssh.com") { if (!(await stat(abs(strings[0] ?? "")))) return sftp.status(id, S.NO_SUCH_FILE, "No such file"); if (await space()) return; }
    if (name === "fstatvfs@openssh.com" && await space()) return;
    if (name === "fsync@openssh.com") return sftp.status(id, S.OK);
    if (name === "lsetstat@openssh.com") return attrs(id, abs(strings[0] ?? "")); // the mode of a link cannot be set
    if (name === "hardlink@openssh.com") return sftp.status(id, S.PERMISSION_DENIED, "Permission denied");
    if (name === "expand-path@openssh.com" || name === "home-directory") { const g = (await ctx.call<{ home: string }>("greet", client, { user }))?.home ?? home, a = name === "home-directory" ? g : abs((strings[0] ?? "").replace(/^~(?=\/|$)/, g)); return sftp.name(id, [{ filename: a, longname: a, attrs: attrsFor(a, { name: a, type: "dir", size: 4096 }) }]); }
    sftp.status(id, S.OP_UNSUPPORTED, "Operation unsupported");
  }) as never);
  // Allowed where the account may write, and kept in this client's world only.
  for (const op of ["REMOVE", "RMDIR", "MKDIR", "RENAME"]) sftp.on(op, (async (id: number, p: string, to?: unknown) => {
    const path = abs(String(p));
    cmd(op.toLowerCase(), path);
    const r = await ctx.call<{ ok: boolean; error?: string }>("fs.change", client, { action: op.toLowerCase(), path, ...(op === "RENAME" ? { to: abs(String(to)) } : {}), user });
    if (r?.ok) return sftp.status(id, S.OK);
    fail(id, r?.error ?? "Permission denied");
  }) as never);
}
