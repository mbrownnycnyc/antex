# Fronting SSH, RDP, mail and SIP

ANTEX fronts more than HTTP. This document is the design and the per-protocol plan. Code:
`platform/src/edge/stream/`. Operator reference: `platform/README.md`, "Stream apps".

## 1. Scope

A service belongs behind the edge only if strangers, or users from unpredictable places, have a real
reason to reach it.

| Fronted | Origin URL | Why it is reasonably public |
|---|---|---|
| SSH, SFTP | `ssh://host:22` | administrators and file exchange from anywhere |
| RDP | `rdp://host:3389` | remote users. A VPN or RD Gateway is still the better answer |
| SMTP (MX) | `smtp://host:25` | the one service that must accept strangers |
| Mail submission | `submission://host:587`, `submissions://host:465` | the owner's users from anywhere |
| IMAP | `imap://host:143`, `imaps://host:993` | the owner's users from anywhere |
| SIP | `sip://host:5060` (UDP and TCP) | trunks and remote phones |

Refused by policy validation, on purpose: Telnet, FTP, SMB, MQTT, Redis and databases. There is no reason
to expose them, so the fix is to close them, not to proxy them. They are good **decoys**: nobody has a
legitimate reason to touch one.

## 2. Principles

1. **The decision is made when a connection opens.** An SSH or TLS session is bound to its server by the
   handshake and cannot be moved to a decoy halfway. Evidence from one connection decides where the next
   one goes. A connection already open to the real service is cut when its client becomes `confirmed`.
2. **No decryption of what is end-to-end.** SSH keys and RDP Network Level Authentication are bound to the
   server's own key; terminating them would break them. ANTEX reads the cleartext opening and judges the
   rest by its shape. Mail can be terminated, as an option, because mail TLS is hop by hop.
3. **Only the protocol's own success teaches the baseline.** A session that never logged in, or a message
   that was not accepted, is never training data. An attacker without credentials cannot move the norm.
4. **Unusual is not hostile.** A baseline anomaly is an alert and at most one weak signal. It never
   deceives or blocks anybody by itself (RoE 2, 3).
5. **Fail open.** An inspector that throws is replaced by a plain pipe, no byte is lost, and the edge
   reports `edge_degraded`.
6. **A wrong verdict must be survivable.** Diverted mail is told to retry later, never accepted and
   dropped. Nothing in this design moves a client to `confirmed` except a planted credential or a decoy.
7. **A forgeable address is not evidence.** A UDP source counts only after it has echoed a nonce that the
   real server sent to it.

## 3. Shared machinery

- **Proxying**: backpressure both ways, half-close, TCP keepalive, connect timeout, total and per-client
  connection caps, open tunnels cut on verdict, PROXY protocol v1/v2 in and out. Without PROXY protocol the
  real server sees only the edge's address, which breaks SPF, block lists and fail2ban.
- **Normalization**: each protocol has one strict reading, and in `deceive` mode the origin receives only
  that reading. In `observe` mode nothing is changed: deviations are reported.
- **Evidence** (`evidence.ts`): per client, in a 10 minute window.
  - *strong* signals: one is enough for `suspect`.
  - *weak* signals have points. `suspect` needs 3 points from at least 2 different signals, so one odd but
    harmless trait repeated forever never adds up.
  - *tallies*: failed logins, distinct user names (kept only as keyed hashes), rejected recipients.
  - *trust*: a client with a successful session is not promoted by weak signals or failure counts for 30
    days. Mistyped passwords do not turn a user into an attacker.
- **Baseline** (`baseline.ts`): per app, learned from successful sessions: client fingerprints, source
  networks (keyed hash of the /24 or /48), hour of day, session volume, and failures per 5 minutes across
  all clients. It reports nothing until it has enough days and sessions. One client can teach it only so
  much per day, and a fingerprint or network becomes normal only after several days or sources. It is kept
  by the control plane and survives an edge restart.
- **Two alerts** come from it: `baseline_anomaly` (a *successful* login that is new in at least two ways:
  the signature of a stolen credential) and `app_anomaly` (failures across all clients far above normal:
  a distributed attack that no single address shows).

## 4. Per-protocol plans

### SSH and SFTP

- **Visible**: both identification strings, both KEXINIT messages (HASSH), packet framing up to NEWKEYS,
  then only sizes and times.
- **Normalize**: identification line at most 255 printable characters and version 2; KEXINIT well formed
  and within the packet limit. Other protocols on the port are closed.
- **Detect**: attack-tool identification (strong); an identification that claims OpenSSH with a key
  exchange OpenSSH never sends (strong); banner grabs and aborted key exchanges (weak); sessions that end
  with too few encrypted bytes to have logged in (failed login). Short automation runs fall between
  "failed" and "logged in" and count as neither.
- **Baseline**: HASSH + software, network, hour, volume.
- **Divert**: the SSH decoy, in the edge process, with the real server's banner,
  algorithm order, login methods and refusal delay. The host key differs, so
  a real user diverted by mistake gets a warning rather than silently typing into a decoy.

### RDP

- **Visible**: the X.224 connection request (mstshash user, requested protocols), the server's choice, the
  TLS ClientHello (JA4), then sizes. Without TLS, the MCS channel list.
- **Normalize**: TPKT and X.224 lengths must agree. `require_nla` refuses clients that do not offer NLA,
  which removes the pre-authentication surface behind BlueKeep.
- **Detect**: the `MS_T120` channel request (strong, connection closed); scanner cookies (strong); many
  user names from one client (strong); sessions that end before a desktop could have been drawn (failed
  login). A real desktop is orders of magnitude larger, so this split is clear.
- **Divert**: the RDP decoy, with the real server's names, flags and certificate name.

### SMTP (MX) and submission

- **Visible**: everything until STARTTLS. With `tls: terminate`, everything.
- **Normalize**: one line ending and one end-of-message. Bare CR or LF inside a message becomes CRLF and
  lines that would then look like the end of the message are dot-stuffed, which closes SMTP smuggling.
  `BDAT` is passed by byte count. Commands sent together with STARTTLS are discarded. Command lines are
  limited. Data sent before the greeting is held.
- **Detect**: exploit strings in commands (strong, not forwarded); STARTTLS injection (strong); repeated
  VRFY/EXPN (strong); recipient harvesting, measured as rejected against accepted (strong); relay probes
  (strong); known botnet HELO names (strong); failed logins and many user names (strong); talking before
  the greeting, smuggling sequences, other protocols (weak: a relay can carry another sender's fault).
- **Baseline**: success is a message accepted (MX) or a login (submission).
- **Divert**: the simulator (section 5). It answers in the real server's words, but no recipient is ever
  refused for good and no message accepted: a legitimate server diverted by mistake queues and retries.

### IMAP

- **Visible**: the exchange before login. After login, and after STARTTLS, nothing is read.
- **Normalize**: line endings, line length, and literal size before login, where past overflows were.
- **Detect**: failed logins, many user names, planted credentials, exploit strings.
- **Divert**: the simulator (section 5). Every login fails.

`imaps` and `submissions` without termination: the TLS ClientHello (JA4) and volume only.

### SIP

- **Visible**: all signalling. Media (RTP) does not pass the edge.
- **Proxying**: UDP is relayed like a NAT: one upstream socket per client address and port, kept as long
  as the registration. The PBX must answer to the source port (`force_rport`) and use symmetric RTP. TCP is
  framed by Content-Length.
- **Normalize**: a parsable start line, the mandatory headers exactly once (compact forms included),
  matching Content-Length, size limit. The original bytes are forwarded, never rewritten.
- **Detect**: scanner user agents, failed registrations, extension enumeration, calls to many numbers
  without being registered (toll fraud).
- **Spoofing**: until an address has answered a challenge with the server's nonce, its messages can be
  dropped but never change a client's state. Unproven senders are rate limited, so the edge is no amplifier.
- **Divert**: the simulator over UDP (challenge, then refusal), at most one answer per client every 200 ms.
  Silence until it is ready. TCP is closed.

## 5. Simulators are built from the real service

Canned decoy text gives itself away to somebody who has already seen the real server. So the simulator is
generated from a profile of the service, in three steps (`probe.ts`, `profile.ts`, `sim.ts`):

1. **Interrogation.** At the first start, every 30 days, and when the service changes, the edge asks the real
   service what any stranger may ask: greeting, capabilities, the answers to unknown and early commands,
   refusals, error limit, SSH algorithms, RDP names, SIP headers. At most two failed logins with a name that
   does not exist (SSH: one), one recipient at `example.invalid`, no message. Each question is asked twice with
   different values; what differs becomes a placeholder. `node platform/src/edge/stream/probe.ts ssh://host:22`
   prints the result.
2. **Calibration.** The owner runs ARTREKHA, under their own signed scope, against the edge once, from the
   range in `calibration`. This records how the service reacts to an attack: refusals, refused session sizes,
   and which detections would have fired. The attack is never held against the address. Three sessions are
   the minimum.
3. **Traffic.** Greetings and capabilities seen by normal clients fill gaps. A changed greeting marks the
   profile as old and starts a new interrogation. Nothing after a login is ever recorded.

**This is a gate, not advice.** Until steps 1 and 2 are done, a confirmed client is disconnected instead of
deceived, and the console, the log and the `app_calibration` event name what is missing and what to do next.
The profile is kept by the control plane, so a restart does not repeat this.

What cannot be copied: private keys. The SSH host key and the RDP certificate's key differ from the real ones.
A `calibration` range is a blind spot while it is open: keep it to single addresses and a short window.

## 6. Modes

| | `off` / no policy | `observe` | `deceive` |
|---|---|---|---|
| Bytes | plain pipe | unchanged | normalized |
| Classification, baseline | no | yes | yes |
| `suspect` | real service | real service | real service; `connection_shaping` may delay it |
| `confirmed` (shadow live) | real service | real service | simulator when ready, otherwise closed |
| `blocked` | real service | real service | closed |

`normalize: observe` on an app keeps the bytes unchanged in `deceive` mode as well.

## 7. Limits

- SSH and RDP login results are inferred from traffic shape. A server that sends a long banner after a
  failed login can look like a success; adjust `auth_failures`.
- What happens inside a logged-in session is not seen.
- Mail content is never scanned for spam or malware. Keep the filter on the mail server.
- SIP over TLS and RTP are not fronted.
- Several users behind one address share one verdict, as with HTTP.
- The allowlist accepts IPv4 ranges only. IPv6 clients are tracked by single address.
