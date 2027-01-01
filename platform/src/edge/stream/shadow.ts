// Where a confirmed client goes instead of the real service. SSH and RDP: the existing decoys, run inside
// the edge process on the accepted socket, so the decoy sees the client's own address. Mail and SIP: a
// simulator (sim.ts). All of them talk like the real service, as its profile recorded it (profile.ts).
import type { Server as TcpServer, Socket } from "node:net";
import type { Duplex } from "node:stream";
import { base, type DeepCtx } from "../../decoys/deep.ts";
import { engineClient, nodeSpec } from "../../decoys/engineClient.ts";
import { nodeHostKeyPem } from "../../decoys/hostkey.ts";
import { rdpDecoy } from "../../decoys/rdp.ts";
import { loadSsh2, sshServer } from "../../decoys/sshd.ts";
import { appNode, type DecoyNode, type Policy, type ProtectedApp } from "../../shared/policy.ts";
import type { AntexEvent } from "../../shared/events.ts";
import { TLSSocket, type SecureContext } from "node:tls";
import type { Profile } from "./profile.ts";
import { imapDialogue, sipReply, smtpDialogue, sshAlgorithms } from "./sim.ts";
import type { SipMsg } from "./sip.ts";
import type { Classifier } from "../classifier.ts";

export type ShadowOpts = {
  app: ProtectedApp; policy: () => Policy | null; classifier: Classifier; secret: string; engineUrl: string; edgeToken: string;
  profile: () => Profile;
  emit: (e: Omit<AntexEvent, "ts" | "component">) => void;
};
const later = (ms: number) => new Promise<void>((r) => setTimeout(r, ms).unref());

export class Shadow {
  private readonly o: ShadowOpts;
  private ssh: { key: string; server: TcpServer } | null = null;
  constructor(o: ShadowOpts) { this.o = o; }

  private ctx(client: string): DeepCtx {
    const node = (): DecoyNode => appNode(this.o.policy(), this.o.app);
    return {
      node, secret: this.o.secret,
      call: engineClient({ url: this.o.engineUrl, token: this.o.edgeToken, node: () => nodeSpec(node()), stateOf: (c) => this.o.classifier.record(c).state }),
      emit: (e) => this.o.emit({ ...e, client: String((e as { client?: unknown }).client ?? client) }),
      promote: (c, to, signal, detail) => { const r = this.o.classifier.promote(c, to, signal, detail); if (r) this.o.emit({ event: "state_change", client: c, to, signal, detail, state: to }); },
      honey: (t) => this.o.classifier.honey.find(t),
      honeyValues: () => this.o.classifier.honey.values(),
    };
  }

  async sshSession(sock: Socket, client: string): Promise<void> {
    const ssh2 = await loadSsh2(), real = this.o.profile().ssh;
    if (!ssh2 || !real) { sock.destroy(); return; }
    const key = JSON.stringify(real);
    if (this.ssh?.key !== key) this.ssh = { key, server: sshServer(this.ctx(client), ssh2, { hostKeyPem: nodeHostKeyPem(this.o.secret, appNode(this.o.policy(), this.o.app).id), banner: real.banner, engage: true, algorithms: sshAlgorithms(real.kex, ssh2), methods: real.methods.length ? real.methods : undefined, failDelayMs: real.failMs || undefined }) };
    (this.ssh.server as unknown as { injectSocket(s: Socket): void }).injectSocket(sock);
  }
  rdpSession(sock: Socket, client: string): void {
    const real = this.o.profile().rdp;
    rdpDecoy(this.ctx(client), { engage: true }, this.o.secret, real ? { names: real.names ?? undefined, flags: real.flags, refusal: real.refusal ? Buffer.from(real.refusal, "hex") : undefined, cn: real.cn || undefined } : {})(sock);
  }

  mailSession(sock: Socket, client: string, imap: boolean, secure: SecureContext | null, encrypted = false): void {
    const ctx = this.ctx(client), kind = imap ? "imap" : "smtp", b = base(ctx, kind, client);
    const host = appNode(this.o.policy(), this.o.app).hostname ?? "mail";
    const sim = { profile: this.o.profile(), host, client, canTls: !!secure && !encrypted, encrypted,
      saw: (command: string) => b.emit({ event: "decoy_command", command }), // verbs only: arguments may name real people
      secret: (v: string) => { b.credential(v, kind); } };
    const talk = (s: Duplex, tls: boolean) => {
      sim.encrypted = tls; sim.canTls = !!secure && !tls;
      const d = imap ? imapDialogue(sim) : smtpDialogue(sim);
      lines(s, async (line) => {
        const r = d.answer(line);
        await later(r.ms);
        if (r.close) { s.end(r.text); return false; }
        if (r.startTls) {
          s.write(r.text);
          const t = new TLSSocket(sock, { isServer: true, secureContext: secure! });
          t.on("error", () => sock.destroy());
          talk(t, true);
          return false;
        }
        if (r.text) s.write(r.text);
        return true;
      });
      if (!tls || encrypted) { const g = d.greeting(); setTimeout(() => { if (!s.destroyed) s.write(g.text); }, g.ms).unref(); }
    };
    talk(sock, encrypted);
  }
  sipAnswer(m: SipMsg, port: number, client: string): Buffer | null { return sipReply(this.o.profile(), m, client, port); }
}

// One line at a time, strictly in order, with bounded memory and a lifetime. `on` returns false to stop.
function lines(sock: Duplex, on: (line: string) => Promise<boolean>): void {
  let buf = "", busy = false, n = 0;
  const end = setTimeout(() => sock.destroy(), 300_000);
  end.unref();
  const next = async () => {
    if (busy) return;
    busy = true;
    for (let nl = buf.indexOf("\n"); nl >= 0 && !sock.destroyed; nl = buf.indexOf("\n")) {
      const line = buf.slice(0, nl).replace(/\r$/, "");
      buf = buf.slice(nl + 1);
      if (++n > 500) { sock.destroy(); break; }
      if (!(await on(line))) { sock.off("data", data); buf = ""; break; }
    }
    busy = false;
  };
  const data = (d: Buffer) => { buf += d.toString("latin1"); if (buf.length > 65_536) return void sock.destroy(); void next(); };
  sock.on("data", data);
  sock.on("error", () => sock.destroy());
  sock.on("close", () => clearTimeout(end));
}
