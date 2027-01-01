// What a stock OpenSSH client sees of the SSH decoy before and after a login.
import { test } from "node:test";
import assert from "node:assert/strict";
import { boundKey, extInfoOf, extInfoPacket } from "../src/decoys/sshwire.ts";
import { startLab } from "./support/lab.ts";

test("server-sig-algs is a list OpenSSH of that version sends, every name on its own", () => {
  for (const b of ["SSH-2.0-OpenSSH_7.4", "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.11", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"]) {
    const [name, list] = extInfoOf(b)[0];
    assert.equal(name, "server-sig-algs");
    for (const a of list.split(",")) assert.match(a, /^(ssh-(ed25519|rsa|dss)|rsa-sha2-(256|512)|ecdsa-sha2-nistp(256|384|521)|(webauthn-)?sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$/);
  }
  assert.equal(extInfoOf("SSH-2.0-OpenSSH_7.4").length, 1);
  assert.equal(extInfoPacket([["a", "b"]]).toString("hex"), "0700000001000000016100000001" + "62");
  assert.equal(boundKey(Buffer.from("00ffffffff0000000000", "hex")), null, "a broken request is no key");
});

test("the ssh2 client logs in, pipes into a command, reads a binary back whole and is refused a forward", async () => {
  const lab = await startLab(["ssh"], { engage: true });
  type Ch = { on(ev: string, fn: (d: Buffer) => void): Ch; end(s?: string): void };
  type C = { on(ev: string, fn: (e: Error) => void): C; connect(c: Record<string, unknown>): void; end(): void; exec(cmd: string, cb: (e: Error | undefined, ch: Ch) => void): void; forwardOut(a: string, b: number, c: string, d: number, cb: (e?: Error & { reason?: number }) => void): void };
  const m = (await import("ssh2" as string)) as { default: { Client: new () => C } }, c = new m.default.Client();
  const seen: string[] = [];
  await new Promise<void>((res, rej) => { c.on("ready", () => res()).on("error", rej).connect({ host: "127.0.0.1", port: lab.ports.ssh, username: "svc_ops", password: "changeme", debug: (s: string) => seen.push(s) }); });
  const run = (cmd: string, input?: string) => new Promise<Buffer>((res, rej) => c.exec(cmd, (e, ch) => { if (e) return rej(e); const o: Buffer[] = []; ch.on("data", (d) => o.push(d)); ch.on("close", () => res(Buffer.concat(o))); if (input !== undefined) ch.end(input); }));
  assert.ok(seen.some((s) => /EXT_INFO/.test(s)), "the corrected EXT_INFO arrives");
  assert.equal(String(await run("cat > /tmp/in; wc -c < /tmp/in", "hello\n")).trim(), "6");
  const { createHash } = await import("node:crypto");
  const bin = await run("cat /bin/true");
  assert.equal(createHash("md5").update(bin).digest("hex"), String(await run("md5sum /bin/true")).slice(0, 32));
  const no = await new Promise<Error & { reason?: number } | undefined>((res) => c.forwardOut("127.0.0.1", 1, "127.0.0.1", 5432, (e) => res(e)));
  assert.match(String(no?.message), /open failed/);
  c.end();
  await lab.close();
});

test("SFTP offers sftp-server's extensions, keeps modes and bytes, and shows links", async () => {
  const lab = await startLab(["ssh"], { engage: true });
  type Cb<T> = (e: (Error & { code?: number }) | undefined, v: T) => void;
  type Sftp = { _extensions: Record<string, string>; writeFile(p: string, b: Buffer, cb: Cb<void>): void; readFile(p: string, cb: Cb<Buffer>): void; ext_openssh_rename(a: string, b: string, cb: Cb<void>): void; ext_openssh_statvfs(p: string, cb: Cb<{ f_blocks: number; f_bsize: number }>): void; chmod(p: string, m: number, cb: Cb<void>): void; stat(p: string, cb: Cb<{ mode: number; size: number }>): void; lstat(p: string, cb: Cb<{ mode: number }>): void; readlink(p: string, cb: Cb<string>): void };
  type C = { on(ev: string, fn: (e: Error) => void): C; connect(c: Record<string, unknown>): void; end(): void; sftp(cb: Cb<Sftp>): void };
  const m = (await import("ssh2" as string)) as { default: { Client: new () => C } }, c = new m.default.Client();
  await new Promise<void>((res, rej) => { c.on("ready", () => res()).on("error", rej).connect({ host: "127.0.0.1", port: lab.ports.ssh, username: "svc_ops", password: "changeme" }); });
  const wait = <T>(f: (cb: Cb<T>) => void) => new Promise<T>((res, rej) => f((e, v) => (e ? rej(e) : res(v))));
  const s = await wait<Sftp>((cb) => c.sftp(cb)), bin = Buffer.from(Array.from({ length: 3_000 }, (_x, i) => i % 256));
  assert.equal(s._extensions["posix-rename@openssh.com"], "1");
  assert.equal(s._extensions["statvfs@openssh.com"], "2");
  await wait<void>((cb) => s.writeFile("/tmp/a.bin", bin, cb));
  await wait<void>((cb) => s.chmod("/tmp/a.bin", 0o600, cb));
  await wait<void>((cb) => s.ext_openssh_rename("/tmp/a.bin", "/tmp/b.bin", cb));
  assert.ok((await wait<Buffer>((cb) => s.readFile("/tmp/b.bin", cb))).equals(bin), "a renamed binary keeps its bytes");
  assert.equal((await wait<{ mode: number }>((cb) => s.stat("/tmp/b.bin", cb))).mode & 0o7777, 0o600);
  assert.equal((await wait<{ mode: number }>((cb) => s.lstat("/bin", cb))).mode & 0o170000, 0o120000);
  assert.equal((await wait<{ mode: number }>((cb) => s.stat("/bin", cb))).mode & 0o170000, 0o40000);
  assert.equal(await wait<string>((cb) => s.readlink("/bin", cb)), "usr/bin");
  const v = await wait<{ f_blocks: number }>((cb) => s.ext_openssh_statvfs("/", cb));
  assert.ok(Number(v.f_blocks) > 1_000_000);
  c.end();
  await lab.close();
});
