// What a protocol inspector is given and what it must provide. An inspector holds back bytes only while it
// has to (pending), and passes everything else on through the context.
import { EMPTY } from "./wire.ts";

export type Totals = { toServer: number; toClient: number; ms: number };
export type Ctx = {
  app: string;
  enforce: boolean; // deceive mode: the origin gets the normalized form. false: bytes stay as they came
  maxFailures: number;
  failedMax?: number; // measured size of a refused session, if there was a calibration run
  requireNla: boolean;
  terminate: boolean; // STARTTLS is answered by the edge, so the exchange stays readable
  toServer(b: Buffer): void;
  toClient(b: Buffer): void;
  strong(signal: string, detail: string): void;
  weak(signal: string, detail: string, pts?: number): void;
  tally(key: string, value?: string): { count: number; distinct: number };
  count(key: string): number;
  failure(user?: string, what?: string): void;
  success(): void; // the protocol itself proved it: a login, or a message accepted
  identify(software: string, fp: string): void;
  honey(text: string): void; // is this a credential we planted? (never stored or logged)
  anomaly(kind: string, detail: string): void; // a deviation from the protocol, reported once per kind
  observed(key: string, text: string, arg: string, tag: string, ms: number): void; // what the real service answered
  refused(bytes: number): void; // a session that ended without a login had this much to say
  close(why: string): void;
  startTls(): void; // both sides have agreed on STARTTLS (terminate only)
};
export interface Inspector {
  fromClient(b: Buffer): void;
  fromServer(b: Buffer): void;
  end(t: Totals): void;
  pending(): { client: Buffer; server: Buffer }; // held bytes, for failing open without losing any
}

export class RawPipe implements Inspector {
  private readonly c: Pick<Ctx, "toServer" | "toClient">;
  constructor(c: Pick<Ctx, "toServer" | "toClient">) { this.c = c; }
  fromClient(b: Buffer): void { this.c.toServer(b); }
  fromServer(b: Buffer): void { this.c.toClient(b); }
  end(): void {}
  pending() { return { client: EMPTY, server: EMPTY }; }
}
