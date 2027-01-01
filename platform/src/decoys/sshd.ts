// SSH decoy: a real SSH-2 server (ssh2) with the persona's OpenSSH banner and a per-node host key.
//   refuse (observe mode): key exchange, password prompts, "Permission denied" after sshd's fail delay,
//                          disconnect after MaxAuthTries (6). Nothing is given away.
//   engage (deceive mode): password login, interactive shell, exec and SFTP; every answer comes from the
//                          engine's per-attacker world for this node (shared with Redis, FTP, MCP, HTTP).
// RoE: connecting makes the client `suspect`; logging in or using the session makes it `confirmed`.
// Passwords are never stored (keyed hash + length only); a planted credential is a honeytoken hit (D4).
import { createHash } from "node:crypto";
import type { Server as TcpServer } from "node:net";
import { normaliseIp } from "../edge/classifier.ts";
import { base, lsLine, mtimeFor, sealedSecret, type DeepCtx } from "./deep.ts";
import { weakLogin } from "./wire.ts";
import { handPayload } from "./engineClient.ts";

type Fn = (...a: never[]) => void;
type Ev = { on(ev: string, fn: Fn): void };
type SshConn = Ev & { end(): void };
export type Ssh2 = {
  Server: new (cfg: Record<string, unknown>, onClient: (client: SshConn, info: { ip: string }) => void) => TcpServer;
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

export function sshServer(ctx: DeepCtx, ssh2: Ssh2, o: { hostKeyPem: string; banner: string; engage: boolean; failDelayMs?: number; algorithms?: Record<string, string[]>; methods?: string[] }): TcpServer {
  const ident = o.banner.replace(/^SSH-2\.0-/, "");
  const delay = o.failDelayMs ?? SSH_FAIL_DELAY_MS;
  // edge/stream: a simulated server offers what the real one offers.
  const methods = o.methods ?? ["publickey", "password"], takesPassword = methods.includes("password");
  return new ssh2.Server({ hostKeys: [o.hostKeyPem], ident, ...(o.algorithms ? { algorithms: o.algorithms } : {}) }, (conn, info) => {
    const client = normaliseIp(info.ip);
    const b = base(ctx, "ssh", client);
    b.touched();
    let user = "", tries = 0;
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
      if (ok) { b.used(`ssh login as ${user}`); return a.accept(); }
      later(delay, () => { a.reject(methods); if (tries >= MAX_AUTH_TRIES) later(50, () => conn.end()); });
    }) as never);
    conn.on("ready", (() => {
      conn.on("session", ((acceptSession: () => Ev) => {
        const session = acceptSession();
        let pty = false;
        session.on("pty", ((accept?: () => void) => { pty = true; accept?.(); }) as never);
        session.on("window-change", ((accept?: () => void) => accept?.()) as never);
        session.on("env", ((accept?: () => void) => accept?.()) as never);
        session.on("sftp", ((accept: () => SftpStream) => sftpSession(ctx, ssh2, client, user, accept(), b)) as never);
        session.on("subsystem", ((_a: unknown, reject?: () => void) => reject?.()) as never);
        session.on("exec", (async (accept: () => SshStream, _reject: unknown, x: { command: string }) => {
          const stream = accept();
          const cmd = String(x.command);
          b.emit({ event: "decoy_command", command: cmd.slice(0, 200) });
          if (/^\s*scp\s/.test(cmd)) { stream.stderr.write("scp: legacy protocol disabled; use sftp (scp -s)\n"); stream.exit(1); return stream.end(); }
          const r = await ctx.call<ShellOut>("shell", client, { cmd, user });
          if (r?.stdout) stream.write(r.stdout);
          if (r?.stderr) stream.stderr.write(r.stderr);
          stream.exit(r?.exit_code ?? 0);
          stream.end();
        }) as never);
        session.on("shell", ((accept: () => SshStream) => void interactive(ctx, client, user, accept(), pty, b.emit)) as never);
      }) as never);
    }) as never);
    conn.on("error", (() => {}) as never);
  });
}

type SshStream = { write(s: string | Buffer): void; end(): void; exit(code: number): void; stderr: { write(s: string): void }; on(ev: string, fn: (d: Buffer) => void): void };
const crlf = (s: string) => s.replace(/\r?\n/g, "\r\n");

// Yesterday evening, at a time that stays the same for one client during the day.
function lastLogin(client: string): string {
  const day = Math.floor(Date.now() / 86_400_000) - 1, h = createHash("sha256").update(`${client}|${day}`).digest();
  const t = new Date((day * 86_400 + 17 * 3_600 + (h.readUInt16BE(0) % 18_000)) * 1000).toUTCString(); // "Wed, 23 Dec 2026 17:00:00 GMT"
  return `${t.slice(0, 3)} ${t.slice(8, 11)} ${t.slice(5, 7).replace(/^0/, " ")} ${t.slice(17, 25)} ${t.slice(12, 16)}`;
}

async function interactive(ctx: DeepCtx, client: string, user: string, stream: SshStream, pty: boolean, emit: (e: Record<string, unknown>) => void): Promise<void> {
  const home = user === "root" ? "/root" : `/home/${user}`;
  let cwd = home, line = "", busy = false;
  const history: string[] = [];
  let hi = 0;
  const out = (s: string) => stream.write(pty ? crlf(s) : s);
  const first = await ctx.call<ShellOut>("shell", client, { cmd: "true", user, cwd });
  const host = (first?.hostname ?? "ledger-01").split(".")[0];
  const prompt = () => `${user}@${host}:${cwd === home ? "~" : cwd.startsWith(home + "/") ? "~" + cwd.slice(home.length) : cwd}${user === "root" ? "#" : "$"} `;
  const motd = await ctx.call<ShellOut>("shell", client, { cmd: "cat /etc/motd", user, cwd });
  out(`Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-122-generic x86_64)\n\n${motd && motd.exit_code === 0 && motd.stdout.trim() ? motd.stdout.trimEnd() + "\n\n" : ""}Last login: ${lastLogin(client)} from 10.40.99.17\n`);
  out(prompt());
  const redraw = (next: string) => { if (pty) stream.write("\r\x1b[K" + prompt() + next); line = next; };
  const run = async (cmd: string) => {
    if (/^\s*(exit|logout)\s*$/.test(cmd)) { out("logout\n"); stream.exit(0); stream.end(); return; }
    if (cmd.trim()) {
      history.push(cmd); hi = history.length;
      emit({ event: "decoy_command", command: cmd.slice(0, 200) });
      const r = await ctx.call<ShellOut>("shell", client, { cmd, user, cwd });
      if (r) { out(r.stdout + r.stderr); cwd = r.cwd || cwd; } else out(`-bash: ${cmd.trim().split(/\s+/)[0]}: command not found\n`);
    }
    out(prompt());
  };
  let esc = "";
  // Input typed or pasted while a command runs waits its turn, as on a real terminal.
  let typed = "", reading = false;
  stream.on("data", async (d: Buffer) => {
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
        await run(cmd.slice(0, 2_000));
        busy = false;
      } else if (ch === "\x7f" || ch === "\b") { if (line) { line = line.slice(0, -1); if (pty) stream.write("\b \b"); } }
      else if (ch === "\x03") { line = ""; if (pty) stream.write("^C\r\n"); out(prompt()); }
      else if (ch === "\x04") { if (!line) { out("logout\n"); stream.exit(0); stream.end(); return; } }
      else if (ch === "\x0c") { if (pty) stream.write("\x1b[H\x1b[2J" + prompt() + line); }
      else if (ch === "\t") { if (pty) stream.write("\x07"); }
      else if (ch >= " ") { line += ch; if (pty) stream.write(ch); }
    }
    reading = false;
  });
}

// ---------------- SFTP (OpenSSH 9's scp uses it too) ----------------
type SftpStream = {
  end(): void;
  on(ev: string, fn: (...a: never[]) => void): void;
  handle(reqid: number, h: Buffer): void; status(reqid: number, code: number, msg?: string): void;
  data(reqid: number, d: Buffer): void; name(reqid: number, names: { filename: string; longname: string; attrs: Attrs }[]): void; attrs(reqid: number, a: Attrs): void;
};
type Attrs = { mode: number; uid: number; gid: number; size: number; atime: number; mtime: number };
type FsEntry = { name: string; type: "file" | "dir"; size: number };
type Handle = { path: string; dir?: FsEntry[]; sent?: boolean; content?: Buffer; write?: Buffer[] };

export const sftpJoin = (cwd: string, p: string) => {
  const raw = !p || p === "." ? cwd : p.startsWith("/") ? p : `${cwd.replace(/\/$/, "")}/${p}`;
  const parts: string[] = [];
  for (const s of raw.split("/")) { if (!s || s === ".") continue; if (s === "..") parts.pop(); else parts.push(s); }
  return "/" + parts.join("/");
};
const attrsFor = (path: string, e: { type: "file" | "dir"; size: number }): Attrs => {
  const t = mtimeFor(path);
  return { mode: e.type === "dir" ? 0o40755 : 0o100644, uid: 1002, gid: 1002, size: e.size, atime: t, mtime: t };
};
function sftpSession(ctx: DeepCtx, ssh2: Ssh2, client: string, user: string, sftp: SftpStream, b: ReturnType<typeof base>): void {
  const { STATUS_CODE: S, OPEN_MODE: M } = ssh2.utils.sftp;
  const home = user === "root" ? "/root" : `/home/${user}`;
  const handles = new Map<string, Handle>();
  let next = 0;
  const mk = (h: Handle) => { const id = Buffer.alloc(4); id.writeUInt32BE(next++); handles.set(id.toString("hex"), h); return id; };
  const get = (id: Buffer) => handles.get(id.toString("hex"));
  const abs = (p: string) => sftpJoin(home, p);
  const list = (path: string) => ctx.call<{ entries?: FsEntry[]; error?: string }>("fs.list", client, { path, user });
  const stat = async (path: string): Promise<FsEntry | null> => {
    if (path === "/") return { name: "/", type: "dir", size: 4096 };
    const r = await list(path);
    if (!r || r.error) return null;
    const leaf = path.split("/").pop()!;
    const only = r.entries?.length === 1 ? r.entries[0] : null;
    return only && only.type === "file" && only.name === leaf ? only : { name: leaf, type: "dir", size: 4096 };
  };
  const cmd = (op: string, path: string) => { b.emit({ event: "decoy_command", command: `sftp ${op} ${path}`.slice(0, 200) }); };
  b.used("ssh sftp session");

  // The client closes its side and waits for ours: without an answer OpenSSH's sftp and scp never exit.
  sftp.on("end", (() => { const s = sftp as unknown as { _protocol?: { exitStatus(ch: number, code: number): void }; outgoing?: { id: number; state: string } }; if (s.outgoing?.state === "open") s._protocol?.exitStatus(s.outgoing.id, 0); sftp.end(); }) as never);

  sftp.on("REALPATH", (async (id: number, p: string) => { const a = abs(p); sftp.name(id, [{ filename: a, longname: a, attrs: attrsFor(a, { type: "dir", size: 4096 }) }]); }) as never);
  const doStat = async (id: number, p: string) => { const a = abs(p); const e = await stat(a); if (!e) return sftp.status(id, S.NO_SUCH_FILE, "No such file"); sftp.attrs(id, attrsFor(a, e)); };
  sftp.on("STAT", doStat as never);
  sftp.on("LSTAT", doStat as never);
  sftp.on("FSTAT", ((id: number, h: Buffer) => { const x = get(h); if (!x) return sftp.status(id, S.FAILURE); sftp.attrs(id, attrsFor(x.path, { type: x.dir ? "dir" : "file", size: x.content?.length ?? 0 })); }) as never);
  sftp.on("OPENDIR", (async (id: number, p: string) => {
    const a = abs(p); cmd("ls", a);
    const r = await list(a);
    if (!r || r.error) return sftp.status(id, S.NO_SUCH_FILE, "No such file");
    sftp.handle(id, mk({ path: a, dir: r.entries ?? [] }));
  }) as never);
  sftp.on("READDIR", ((id: number, h: Buffer) => {
    const x = get(h);
    if (!x?.dir) return sftp.status(id, S.FAILURE);
    if (x.sent) return sftp.status(id, S.EOF);
    x.sent = true;
    const rows = [{ name: ".", type: "dir" as const, size: 4096 }, { name: "..", type: "dir" as const, size: 4096 }, ...x.dir];
    sftp.name(id, rows.map((e) => { const at = attrsFor(`${x.path}/${e.name}`, e); return { filename: e.name, longname: lsLine(e.name, e.type, e.size, at.mtime), attrs: at }; }));
  }) as never);
  sftp.on("OPEN", (async (id: number, p: string, flags: number) => {
    const a = abs(p);
    if (flags & (M.WRITE | M.APPEND | M.CREAT | M.TRUNC)) { cmd("put", a); return sftp.handle(id, mk({ path: a, write: [] })); }
    cmd("get", a);
    const r = await ctx.call<{ content?: string; error?: string }>("fs.read", client, { path: a, user });
    if (!r || typeof r.content !== "string") return sftp.status(id, r?.error && /denied/i.test(r.error) ? S.PERMISSION_DENIED : S.NO_SUCH_FILE, r?.error ?? "No such file");
    sftp.handle(id, mk({ path: a, content: Buffer.from(r.content, "utf8") }));
  }) as never);
  sftp.on("READ", ((id: number, h: Buffer, offset: number, length: number) => {
    const x = get(h);
    if (!x?.content) return sftp.status(id, S.FAILURE);
    if (offset >= x.content.length) return sftp.status(id, S.EOF);
    sftp.data(id, x.content.subarray(offset, offset + Math.min(length, 32_768)));
  }) as never);
  sftp.on("WRITE", ((id: number, h: Buffer, _offset: number, data: Buffer) => {
    const x = get(h);
    if (!x?.write) return sftp.status(id, S.FAILURE);
    if (x.write.reduce((n, c) => n + c.length, 0) < 1_048_576) x.write.push(Buffer.from(data));
    sftp.status(id, S.OK);
  }) as never);
  sftp.on("CLOSE", (async (id: number, h: Buffer) => {
    const x = get(h);
    handles.delete(h.toString("hex"));
    if (x?.write) {
      const data = Buffer.concat(x.write);
      await ctx.call("fs.write", client, { path: x.path, content: data.toString("utf8").slice(0, 65_536), user });
      await handPayload(ctx.call, client, x.path, "sftp", data);
    }
    sftp.status(id, x ? S.OK : S.FAILURE);
  }) as never);
  // Uploads set times and modes afterwards; accept that quietly. Structural changes are refused like a
  // locked-down service account.
  sftp.on("SETSTAT", ((id: number) => sftp.status(id, S.OK)) as never);
  sftp.on("FSETSTAT", ((id: number) => sftp.status(id, S.OK)) as never);
  for (const op of ["REMOVE", "RMDIR", "MKDIR", "RENAME"]) sftp.on(op, ((id: number, p: string) => { cmd(op.toLowerCase(), abs(String(p))); sftp.status(id, S.PERMISSION_DENIED, "Permission denied"); }) as never);
  for (const op of ["READLINK", "SYMLINK", "EXTENDED"]) sftp.on(op, ((id: number) => sftp.status(id, S.OP_UNSUPPORTED)) as never);
}
