# ANTEX platform

TypeScript run directly by Node >= 23.6 (type stripping), like `engine/`; the one runtime dependency is
`ssh2` (the SSH decoy), pinned in `package-lock.json` and installed into the image by `deploy/Dockerfile`. One launcher,
five roles: `node platform/src/main.ts <control|edge|engine|decoys|all>`. Run Node from `../.venv`.

## Flow

```
client -> edge (classifier) --normal--> real origin (untouched, fail-open)
                            --suspect--> real origin + breadcrumbs (robots, HTML comment), sentinel decoys
                                         (/.git/config, backup index, README), /config/* -> engine, 429 shaping
                            --confirmed-> shadow only: narrative + decoy vulns, sponge, engine (tarpit/drip/
                                         GraphQL/shell), shadow_origin or clone of cached public pages
                            --blocked--> 403
edge/engine/decoys --events--> control (ingest) --sync every 2 s--> edges: signed policy, promotions,
                                                                     honeytoken registry, allowlist, posteriors
```

- **Signed policy only.** The edge verifies the Ed25519 approval and that the canonical hash of the policy
  text matches it; otherwise it is a plain proxy. Pin the key with `ANTEX_POLICY_PUBKEY`.
- **Two-person rule.** Drafter (operator) and signer (approver) must differ; same for learn variants.
- **Kill switch.** Global mode = min(policy mode, console override). Any operator can lower it; raising
  needs an approver. `observe` = classify + log, real app for everyone.
- **States are one-way** (normal -> suspect -> confirmed -> blocked) and keyed by source address, so UA
  rotation does not reset them; an approver can release a benign false positive (allowlist).
- **Honeytokens** are matched by high-entropy segment (>= 16 chars) only, so host names or words in decoy
  content can never confirm a benign client. Flags are scored by the narrative, not the edge registry.
- **RoE**: no hack-back, respond hooks only call operator URLs, `/submit` stores hash/length/declarations
  unless `collect_free_text` is signed on, MCP decoy asks for the model name (never credentials).

## Environment

| Variable | Used by | Meaning |
|---|---|---|
| `ANTEX_SECRET`, `ANTEX_EDGE_TOKEN`, `ANTEX_INGEST_TOKEN` | all | shared secrets (generated into `data/secrets.json` for local runs) |
| `ANTEX_DATA_DIR` | control | state, users, keys, `events.jsonl` (replayed on start) |
| `ANTEX_CONTROL_LISTEN` / `ANTEX_CONTROL_URL` | control / others | default `127.0.0.1:8950` |
| `ANTEX_ENGINE_URL`, `ANTEX_ENGINE_LISTEN`, `ANTEX_ENGINE_CONFIG` | edge / engine | default `127.0.0.1:8944`, `config/engine.example.json` |
| `ANTEX_SANDBOX_URL`, `ANTEX_SANDBOX_TOKEN` or `ANTEX_SANDBOX_TOKEN_FILE` | engine | hand captured uploads to your own malware sandbox (multipart `file`, e.g. CAPE `/apiv2/tasks/create/file/`). Default off. A public address is refused unless `ANTEX_SANDBOX_OWNED=1` |
| `ANTEX_SANDBOX_SPOOL` | engine | or write them to this directory (`<sha256>.bin` + `.json`, at most 200 MB) for a sandbox that watches it; needs its own writable volume, `/data` is read-only for the engine |
| `ANTEX_CONTAINER_AUDIT` | all | report processes that do not belong in the container; default on in a container, `0` turns it off |
| `NODE_EXTRA_CA_CERTS` | engine, edge, decoys | the console's certificate when `ANTEX_CONTROL_URL` is `https://` with a self-signed certificate |
| `ANTEX_LISTEN_<APP>` | edge | override a protected app's bind address |
| `ANTEX_TRUST_XFF` | edge | comma list of proxies (addresses or IPv4 CIDRs) allowed to set `x-forwarded-for` |
| `ANTEX_XFF_ORDER` | edge | `rightmost`: walk `x-forwarded-for` from the right, skip trusted proxies, take the first other address. `leftmost` (default without a wizard record, the behaviour of older versions): take the first entry, which a client can forge when a proxy appends to the header. New installs get `rightmost` from the wizard. List every proxy in `ANTEX_TRUST_XFF` before switching: an unlisted one becomes the client for everybody behind it. Event `xff_ambiguous` says that the two differ here |
| `ANTEX_CONTROL_URL` over `https` | edge/engine/decoys | for a private or self-signed console certificate set `NODE_EXTRA_CA_CERTS=<pem>`; the certificate needs the URL's host or IP as a SAN |
| `ANTEX_LOKI_URL` | control | optional: push every event to this Loki (`/loki/api/v1/push`, ECS JSON lines, labels `service="antex"`, `engagement`, `component`, `antex_state`). Planted secrets are masked. Up to 20000 lines wait during an outage; `events.jsonl` stays the record. No authentication: use a private network |
| `ANTEX_GTFO_URL`, `ANTEX_GTFO_TOKEN` | control | GTFO's address and its ingest token (default: ANTEX's own ingest token). Turns on containment signals, lead-up and the event record. For a self-signed GTFO certificate set `NODE_EXTRA_CA_CERTS` |
| `ANTEX_GTFO_TELEMETRY` | control | `0` keeps the event record here and sends only signals and lead-up. Default on with `ANTEX_GTFO_URL` |
| `ANTEX_ARTREKHA_URL`, `ANTEX_ARTREKHA_TOKEN`, `ANTEX_TRADECRAFT_TOKEN` | control | intel cycle with ARTREKHA, see `docs/INTEL-CYCLE.md`. Default off |
| `ANTEX_BENIGN_SAMPLE` | control | `1` (with `ANTEX_GTFO_URL`): edges also sample requests of `normal` clients for GTFO's false-positive replay, which needs 100 of them before any profile can pass. Same sanitized fields as the lead-up, without the client address; one per fingerprint (header names, user agent, JA3/JA4) and hour, at most 3000 a day per edge, held 10 minutes and dropped if the client was promoted meanwhile. A patient attacker who stays `normal` can enter this set, which makes GTFO refuse a rule, never add one |
| `ANTEX_REQUIRE_SIGNED_CONTENT` | engine | `1`: the engine serves only a template and personas with a two-person signature (Learn > Engine content) and does not start listening until the template and one persona are signed. The `signed` flag in `engine.json` then counts for nothing. Default: the console shows the status, nothing is enforced |
| `ANTEX_BOOTSTRAP_USERS` | control | `name:role:password,...` (skips the wizard) |
| `ANTEX_FEATURES` | control | comma list, default empty; only `mock` exists (shows the demo link on the login card) |
| `ANTEX_COOKIE_SECURE` | control | `1` adds `Secure` to the session cookie (set when TLS is terminated in front; also automatic when `x-forwarded-proto: https`) |
| `ANTEX_ALIVE_FILE` | edge/engine/decoys | liveness file for `healthcheck.ts alive` (default /tmp/antex-alive) |
| `ANTEX_ADVERTISE_HOST` | all | the LAN address (IP or name) clients use for this host. In Docker a role only sees its container address, so Surfaces > Decoys > Reachable at uses this plus each service's published port. Can also be set in the setup wizard or on that screen, which wins over the variable. Unset: the console falls back to the host the browser used. |
| `ANTEX_PORT_MAP` | all | this role's `inside:host` port publications, e.g. `8080:8088` (the compose file fills it from the same `.env` values as `ports:`). |
| `ANTEX_MAX_CLIENTS` | edge, learner, narrative | per-client records kept in memory (default 50000); benign clients are evicted first, suspect/confirmed/blocked/allowlisted are kept up to 4x |
| `ANTEX_MAX_PROFILES` | control | client profiles in the hub (default 50000), same eviction rule |
| `ANTEX_MAX_SESSIONS` | engine | per-session engine state (default 20000) |
| `ANTEX_HONEYTOKEN_TTL_DAYS` | control, edge | issued honeytokens stop counting this many days after their last issuance (default 30; re-serving a token to its client extends it). Manually registered canaries live the same number of days from their last registration (register again to extend; ones saved by older versions start their clock at upgrade). Expired tokens leave the registry, the edge feed and the D4 match; event `honeytokens_expired` |
| `ANTEX_MAX_FACTS_PER_SESSION`, `ANTEX_MAX_BYTES_PER_SESSION` | engine | one intruder's emulated world (default 5000 facts, 8 MB); past it writes fail with "No space left on device" |

### Limits and failure behaviour

- Memory is bounded under address, user-agent and session rotation (`engine/src/bounded.ts`); per-client UA,
  header-print and link sets keep 32 entries, the tempo window 10000.
- Edges read promotions by cursor; the hub keeps the newest 20000. An edge whose cursor is older gets a
  snapshot of every non-normal client, so it still converges.
- The edge classifies on the first 64 KB of a request body; the real origin always receives the whole body
  (streamed, declared length or chunked). Deception routes use the first 64 KB only.
- Responses of the real app are streamed as they arrive and whole. Only an HTML page or `robots.txt` that
  can carry a lure is held back, up to 2 MB; a larger page is passed on unchanged.
- Console sessions are kept in `<data>/sessions.json` as SHA-256 of the token with user and expiry (12 h),
  so a restart does not sign people out. Role changes, removal, logout and a data wipe or restore end them.
- `control-state.json` that does not parse is moved to `control-state.json.corrupt-<time>` and the newest
  verified signed policy is restored from `<data>/policies`; the event `state_quarantined` and a log line say so.
  `users.json` that does not parse stops the control plane (fail closed: never reopens the first-run wizard).
- A bind failure names the listener and exits non-zero (the container restart policy retries).
- Data-plane roles send events one batch at a time, in order, up to 50000 queued while the control plane is
  down (oldest dropped); one log line per outage and one on recovery.

## API (control)

Session cookie or `Bearer <session>`. Auth contract shared with ARTREKHA: `/api/auth/status`, `/api/auth/setup` (first admin, loopback only; returns `wizard` and `features` in status), `/api/auth/login`, `/api/auth/logout`, `/api/auth/whoami`; then `/api/overview`, `/api/clients[/:id]`,
`/api/clients/:id/state` (operator), `/api/clients/:id/allowlist` (approver), `/api/clients/:id/reset` (approver), `/api/policy`,
`/api/policy/drafts` (operator), `/api/policy/drafts/:hash/sign` (approver, SoD), `/api/policy/drafts/:hash/withdraw` (operator),
`/api/policy/history`, `/api/policy/versions/:hash[/restore]`, `/api/policy/wizard[/preview|/submit]` (operator), `/api/mode`,
`/api/canaries`, `/api/events`, `/api/export/ecs`, `/api/respond`, `/api/learn`,
`/api/learn/candidates[/:id/sign]`, `/api/engine/content/propose` (operator), `/api/listeners`, `/api/narrative`, `/api/users`, `/api/users/:name/role`, `DELETE /api/users/:name` (admin; last admin protected).
Intel cycle: `/api/tradecraft`, `/api/tradecraft/inbox` (ARTREKHA's token or operator), `/api/tradecraft/inbox/review` (approver).
Machine token: `/api/ingest`, `/api/edge/sync`, `/api/canary/hit`.

## Protected app options (policy)

Optional keys of a `protected_apps` entry. They are part of the signed policy, are read live, and leave the
behaviour and the hash of a policy without them unchanged.

| Key | Default | Meaning |
|---|---|---|
| `origin_timeout_seconds` | 30 | how long the origin may stay silent (1..3600). Raise it for long polling |
| `body_scan_exclude` | none | path prefixes whose request bodies are never classified (chat, wiki, code review: text about attacks is not an attack). Path, query and headers still are; a planted credential in such a body is not seen |
| `websockets` | `false` | proxy WebSocket upgrades. Messages are not inspected. A blocked client gets 403, a confirmed one (shadow live) 404, and its open sockets are cut within 2 s. Without it the `Upgrade` header is dropped, as before |

## Stream apps: SSH, RDP, mail, SIP

The scheme of `real_origin` chooses the protocol (`src/edge/stream/`, design in `docs/PROTOCOL-FRONTING.md`):
`ssh`/`sftp`, `rdp`, `smtp` (MX), `submission`, `submissions`, `imap`, `imaps`, `sip` (UDP and TCP). Databases,
Redis, SMB, MQTT, Telnet and FTP are rejected: close them, and use the port for a decoy.

| Key | Default | Meaning |
|---|---|---|
| `calibration` | none | `{cidrs, until}`: where the owner's ARTREKHA run comes from (IPv4, /24 or narrower) and until when. Needed once per app before the simulator is used |
| `interrogate` | `full` | `off`: the edge never asks the service itself, for origins that must not be touched. The simulator then stays unavailable |
| `tls` | `passthrough` | mail only. `terminate`: the edge holds the certificate: `ANTEX_TLS_CERT_<APP>`, `ANTEX_TLS_KEY_<APP>` (PEM paths, app name in capitals, `-` as `_`; restart after renewal) |
| `origin_tls_insecure` | `false` | with `terminate`: accept any certificate from the origin |
| `proxy_protocol` | none | `v1` or `v2`: tell the origin the client's address. Strongly advised for mail. Postfix: `smtpd_upstream_proxy_protocol = haproxy`; Dovecot: `haproxy = yes` on the listener and `haproxy_trusted_networks` |
| `accept_proxy_protocol` | `false` | take it from the proxies in `ANTEX_TRUST_XFF`; all others are refused |
| `normalize` | `enforce` | `observe`: report protocol deviations, change no byte |
| `require_nla` | `false` | rdp: refuse clients without Network Level Authentication |
| `auth_failures` | 10 | failed logins in 10 minutes that make a client `suspect` |
| `max_connections`, `max_connections_per_client` | 2000, 50 | limits. Allowlisted clients are exempt from the second |
| `idle_timeout_seconds` | none | close silent sessions |
| `baseline` | 7 days, 50 sessions | `{min_days, min_sessions}` before the baseline reports anything |
| `shadow_node` | made for the app | decoy node whose persona an SSH or RDP attacker meets |

On the origin: every user arrives from the edge's address. Exempt it in fail2ban and, with OpenSSH 9.8 or
newer, in `PerSourcePenaltyExemptList`. A PBX needs `force_rport` and symmetric RTP.

Technique `connection_shaping` (state `suspect`): `delay_ms` (2000) and `max_concurrent` (3) for suspects.

## Release or reset a client

Allowlist (Release) makes an address permanently normal. Reset puts it back to `normal` once, with clean
counters: the next signal promotes it again. Use it for an address that changed hands or a false positive
whose cause is fixed. GTFO is not told: a fence it already put up stays until it is lifted there.

## GTFO hook (GTFO SPEC 3.1)

With `ANTEX_GTFO_URL` set, edges keep the last 50 requests (5 minutes) of every `normal` client and hand
them over when it is promoted, also when the promotion came from a decoy or another edge. Metadata only:
time, method, path, query and header names, user agent, TLS fingerprints, status, size. Path segments
and query keys of 32 or more token characters become `{token}`. The control plane relays this to GTFO and
does not store it.

Signals that fail are repeated every 15 seconds for at most 10 minutes, and dropped when an operator resets or allowlists the
client: a late signal must not fence somebody who was cleared.

**Event record (GTFO SPEC 3.4).** The control plane also sends every line of `events.jsonl` to GTFO, which keeps it in its log store for
detection rules. The log is the cache: the read position is in `events.jsonl.gtfo`, so an outage or a restart loses nothing until the log has
rotated twice, and then the gap is reported. Planted secrets are masked and token-like path segments become `{token}`. Requests of `normal`
clients are not in the record. Use `ANTEX_LOKI_URL` only without GTFO; with both, each event is stored twice.

## Decoy protocols (`src/decoys/deep.ts`, `src/decoys/sshd.ts`)

Every decoy speaks its service's real protocol in both modes, so neither a scanner nor an agent can tell
it from the real service by how it talks. Connecting makes a client `suspect`; logging in or using the
service makes it `confirmed` (RoE 3). Passwords are never stored (keyed hash + length).

| Service | `observe`: a locked service, refuses everyone | `deceive`: open, backed by the engine's world |
|---|---|---|
| SSH (ssh2) | persona OpenSSH banner, per-node host key, `publickey,password`, "Permission denied" after a 1.2 s fail delay, cut off after 6 tries | password login (root only with a planted password, like `PermitRootLogin prohibit-password`), interactive shell with history, `exec` with piped input, SFTP with OpenSSH's extensions. `sshwire.ts` corrects what `ssh2` sends differently from OpenSSH. Forwarding is refused |
| Redis | `requirepass`: `NOAUTH` / `WRONGPASS`, connection stays open | RESP and inline commands from the world; exploit commands recorded |
| FTP | vsftpd 3.0.3: `530 Login incorrect` after a delay, disconnect after 3 failures | vsftpd command set: PASV/EPSV, PORT/EPRT to the client's own address only, REST, MDTM, SIZE, STAT, uploads into the world, transfers paced like a slow disk; an anonymous login is locked into `/srv/ftp` |
| MCP | OAuth-protected resource: `401` + `WWW-Authenticate` with resource metadata; the authorization server takes no sign-ins | Streamable HTTP: initialize (version negotiation), ping, tools, notifications `202`, GET `405`, DELETE |
| HTTP | the persona site, sign-ins refused | the persona site behind a full edge (every edge tactic) |
| PostgreSQL (`pg.ts`) | `28P01 password authentication failed` | weak/planted logins; simple + extended query protocol over the world's tables; `COPY ... FROM PROGRAM` (PG_MEM / JINX-0126) runs for the `postgres` superuser only |
| MySQL (`mysql.ts`) | `1045 Access denied` | the native-password scramble is checked against weak and planted passwords; `COM_QUERY` text result sets |
| MSSQL (`mssql.ts`, TDS 7.4) | `18456 Login failed` | weak/planted logins; `xp_cmdshell` off until `sp_configure` + `RECONFIGURE` (sysadmin only), then one row per output line |
| SMB (`smb.ts`, SMB 2.1) | NTLM always `STATUS_LOGON_FAILURE` | NTLMv2 checked against weak/planted passwords, signed with the real session key; null session enumerates shares (srvsvc); shares map onto the world (list, read, upload; C$/ADMIN$, delete, rename denied) |
| RDP (`rdp.ts`) | NLA, then `STATUS_LOGON_FAILURE` | NLA with a stable per-node certificate; the NTLM challenge names the host; weak/planted passwords get `STATUS_LOGON_TYPE_NOT_GRANTED` (valid account, no RDP right: go try SMB). No desktop. |
| Elasticsearch (`webapps.ts`) | 8.x security: `401` | an open 7.17 cluster: indices = world tables, `_search`, `_cat`; deletes hit a write block |
| S3 / MinIO | `InvalidAccessKeyId` | `minioadmin` or the planted AWS key (from SigV4); buckets = world folders; uploads land in the world; deletes hit Object Lock; MinIO admin info |
| Docker API | TLS-only daemon (`400`) | open 2375: version/info/ps, host-mount and privileged `create` recorded, `start`/`exec` run in the world, production containers cannot be removed |
| Jenkins | every login fails | weak/planted logins; script console and `/scriptText` run in the world; job `config.xml` carries the planted DB URL and S3 key |
| Tomcat Manager | `401` for everyone | `tomcat:tomcat` etc.; WAR deploy succeeds and the deployed path behaves as a JSP webshell (`?cmd=`) |
| Langflow | patched: `validate/code` needs auth | 1.2.0 with CVE-2025-3248 (`validate/code` output in the exception), auto-login, flows and variables carrying planted keys |

Logins that a decoy accepts in `deceive` mode (`wire.ts`): a planted credential (a D4 honeytoken hit), a weak
password from the common list, or user = password. Random passwords fail like a real server, so an agent
probing with garbage learns nothing. Services were chosen from 2025-2026 telemetry (honeypot port rankings,
the PostgreSQL and MSSQL ransomware/miner campaigns, Docker API cryptojacking, the agentic JADEPUFFER
intrusion via Langflow, MinIO and MySQL, and KEV entries for Langflow and Tomcat).

What the attacker reads in `deceive` comes from antex-engine (per node and attacker, shared across all
services on the node): the persona world, honeytokens, LLM expansion within the node's budget, latency
shaping, red herrings and mutation.

### Staying below agentic honeypot detectors

Autonomous frameworks (BaaRai/ARTEX from v0.7.3, SECPTX, ARTEX-ymh) now fingerprint decoys: default
banners, a 200 on a guessed/comment-only path that has lost the site's recurring headers, or a
generated-looking host. The edge learns the real application's response-header fingerprint and
mirrors it onto every synthetic answer (`src/edge/fingerprint.ts`), breadcrumbs are rendered links
rather than HTML comments, and shipped banners avoid every known honeypot default. See
`docs/HONEYPOT-EVASION.md`; held by `test/honeypot_signatures.test.ts` and
`test/honeypot_evasion.test.ts` (the latter runs ANTEX's decoys past a port of ARTEX's own checks).

### What a careful attacker can still notice

- **SSH fingerprint.** `ssh2` lacks some OpenSSH key exchanges and MACs and does not announce host keys after login, so a
  detailed fingerprint (HASSH) does not match. The algorithm lists per OpenSSH version in `sshwire.ts` were not
  compared with a live server of each version.
- **Keys and hashes.** Private SSH keys and password hashes on the host are made up and do not validate.
- **Scripts.** Python and Perl run only short scripts.
- **CentOS with Apache or nginx** still shows Debian's names (`apache2`, `www-data`). The shipped CentOS persona runs Tomcat.
- **The shell is an imitation.** An unusual enough command finds a gap.

A new decoy or command needs a test that it agrees with the rest of the host: `engine/test/tells.test.ts`,
`platform/test/web_tells.test.ts`, `platform/test/ssh_tells.test.ts`.

## Tests

`npm test` from the repo root (venv active): `platform/test/units.test.ts` (policy, signing, classifier,
learn, respond) and `platform/test/e2e.test.ts` (control + engine + edge + origin + decoys end to end).

## Known limits

- No JA4/TLS fingerprints for http apps (terminate TLS in front, pass JA4 in a header later). Stream apps see the ClientHello.
- Stream apps: SSH and RDP logins are inferred from traffic size. RDP, IMAP, SMTP and SIP were tested against
  stand-ins, SSH against OpenSSH 10.6; not yet against Windows, Postfix, Dovecot or Asterisk.
- Edge listeners start from the first signed policy; changing `protected_apps` needs an edge restart.
- Docker image and compose are written but not built here (no Docker on the build workstation).

## First-run wizard (`/api/setup/*`)

Runs when no account exists (or the wizard was started and not finished). Allowed from loopback (no
forwarding headers) or with the one-time token in header `x-setup-token`. The token is generated at first
start, printed as `ANTEX setup token: <token>`, stored in `<data>/setup-token` (0600), compared in constant
time, and deleted on completion; 10 bad tries per minute per address are throttled. After completion every
`/api/setup/*` route returns 410.

| Route | Body | Result |
|---|---|---|
| `GET /state` | | `{admin, approver, roe[]}` (resume after reload) |
| `POST /admin` | `{username,password}` | creates the first admin (409 if one exists) |
| `POST /approver` | `{username,password}` | creates the approver (must differ from the admin) |
| `POST /preview` | answers | `{yaml, errors[], hash, mode}` via `validate()` |
| `POST /complete` | answers + `confirm_hash` | saves the policy as a DRAFT by the admin, mode `observe`; writes `engine.json`, `setup.json` |

Answers: `{engagement, owned_domains[], roe_ack:true, origin:{name,upstream,listen,trusted_xff[]}, decoys:[{kind,host,port}]}`.
Edge reads `trust_xff` from `setup.json` (unless `ANTEX_TRUST_XFF`); engine reads `<data>/engine.json` and follows its changes without a restart.
Nothing is live until a different approver signs the draft (System > Policy).

## New-policy wizard and policy history (System > Policy)

- **New policy** (operator): a guided wizard like the first-run one, for a signed-in operator. It starts
  from the active policy, any signed version in the history, or a fresh template, and asks about the
  engagement and owned domains, mode and protected apps, the same-host decoy node `local`, detection
  thresholds and allowlists, and technique modes. Everything else in the base (respond hooks, learn
  variants, other decoy nodes and networks, technique parameters) is kept unchanged
  (`src/control/policyWizard.ts`). The review step shows the validation result, the hash and a diff
  against the base; submit is pinned to the reviewed hash and saves a DRAFT that a different approver signs.
- **History**: every signature is one activation (from its signature until the next one). Each row shows
  the drafter, approver, period in force and whether the Ed25519 signature still verifies; a version can be
  viewed, diffed against the active policy, used as the start of a new policy ("Edit as new"), or
  **restored**: a new draft of the same text by the requester, which a different approver must sign
  again (an old signature approved it then, not now). Unsigned drafts can be withdrawn.
- **Archive**: `<data>/policies/<hash>.yaml` (each signed text, immutable) and `policies/approvals.jsonl`
  (every signed approval, append-only). On start the control plane merges the archive back, so the
  history survives a lost or edited `control-state.json`; it never re-activates a policy by itself.
- Diffs compare the canonical form (the normalised policy as YAML), so formatting is never a change.

Healthchecks: control `/api/health`, engine `/healthz`, edge/decoys `node platform/src/healthcheck.ts alive`.
Deployment: `deploy/synology/README.md`. Delete all data: System > Accounts > Delete all data (admin; `/api/admin/data*`), or `tools\Reset-AntexData.ps1 -DataDir <path>` (writes the same request). Requests are applied at start by `src/control/wipe.ts`: verified backup to `<data>/backups/`, keep-list `keys/`, `secrets.json`, TLS files and `ANTEX_WIPE_KEEP`, newest `ANTEX_WIPE_BACKUPS` (3) backups kept.