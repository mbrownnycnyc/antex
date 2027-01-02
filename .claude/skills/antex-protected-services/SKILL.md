---
name: antex-protected-services
description: Interview the owner to enumerate the services and applications ANTEX will front and protect - per service its name, upstream address and port, protocol (HTTP, SSH/SFTP, RDP, SMTP, IMAP, SIP), fronted paths, companion auth service, and the allowlist of legitimate clients, monitors and crawlers. Emits a generic protected-services scope the ANTEX setup/policy wizard consumes. Use before the setup wizard or a new-policy draft, or when someone asks what ANTEX should sit in front of, which upstreams the edge proxies, or who must never be deceived.
---

# ANTEX protected-services scope

Produces one file per engagement:

- `config/protected-services.private.yaml`: the services ANTEX fronts, with the legitimate-client
  allowlist. It is **gitignored** (`config/*.private.yaml`) and holds the owner's real upstreams and
  monitors; it never enters the repository. The setup wizard (first run) and the New-policy wizard
  (System > Policy) read it to fill `protected_apps[]` and `classification.allowlist`.

This skill only interviews and writes the scope. The owner still drafts and signs the policy in the
console (a drafter and a different approver, e.g. `dana` operator and `lee` approver). Deception stays
off until the policy is signed and the mode is raised, both separate human actions (RoE 4, 5).

## Rules

- `docs/RULES-OF-ENGAGEMENT.md` is binding. Every service is on a system, domain or address range the
  owner **owns or is contracted to defend** (RoE 1); defender-owned names only (RoE 2).
- **The allowlist is a safety control, not a convenience.** Normal users, search engines, uptime
  monitors and allowlisted testers must always get the real application, never a decoy (RoE 4). A
  service added without its monitors and health checks allowlisted will get them deceived once the mode
  is `deceive`. Enumerate them.
- **Discovery is read-only.** Never read a secret, an env value or a policy key on a host, and never
  touch a deception edge or decoy (that marks the client as an attacker).
- **No real values in the repository.** Collect the owner's real upstreams, hosts and monitor IPs at
  run time and write them only to `config/protected-services.private.yaml`. Everything committed stays
  generic: `example.lan`, documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`),
  generic personas (`dana`, `lee`).
- **ASCII only** in files and logs.

## Workflow

Track the steps in `TASKS.md` (repo convention).

1. **Analyze and discover first**, read-only. Run the `analyze-service-architecture` skill (same
   repository): its manifest already lists the containers, the edge's current `protected_apps[].listen`
   and `real_origin`, the targets and the surrounding infrastructure. Every question it answers is a
   question you skip. Confirm each discovered upstream with the owner rather than assuming it.

2. **Interview, one service at a time.** For each application ANTEX will front, collect:

   - **name** - short, lowercase, starts with a letter (`[a-z][a-z0-9_-]{0,31}`); it names the edge
     listener and appears in telemetry. Example: `chat`, `wiki`, `ledger`.
   - **upstream** - the real origin the edge proxies to, as an `http(s)://host:port` URL. Example:
     `http://192.0.2.20:8008`. This is a real address: it goes only in the private scope file.
   - **listen** - where the ANTEX edge accepts clients, `host:port` (default `0.0.0.0:8080`). In a
     split container deployment this is the in-container port the compose file publishes.
   - **protocol** - `http` (also `matrix`, `graphql`, other HTTP-based), or a stream protocol: `ssh`/`sftp`,
     `rdp`, `smtp`, `submission`, `submissions`, `imap`, `imaps`, `sip`. The scheme goes into `real_origin`.
     A database, Redis, SMB, MQTT, Telnet or FTP is not fronted: tell the owner to close it to the
     internet, and offer a decoy on that port.
   - for a stream protocol also - TLS `passthrough` or `terminate` (mail), whether the origin accepts the
     PROXY protocol, and the **calibration source**: the address ARTREKHA will attack from, and a short
     window. Without one ARTREKHA run the edge disconnects confirmed attackers instead of deceiving them.
   - **fronted paths** - the path prefixes ANTEX serves for this upstream (default `/`). For a Matrix
     homeserver, for example, the client-server and federation API prefixes. Paths the edge must pass
     through untouched (well-known, health) are noted here too.
   - **companion auth service** - the identity/SSO/login upstream this service depends on (name +
     upstream URL), if any. Front it as its own service or record that it is out of scope, so a login
     flow is never half-deceived.
   - **allowlist for this service** - the legitimate clients, uptime monitors, synthetic checks,
     backup jobs and crawlers that must always reach the real application: their source CIDRs and, for
     crawlers, their verified names (e.g. `googlebot`, `bingbot`). Capture user-agent strings only as a
     hint; ANTEX verifies crawlers, it does not trust a UA string.

   Use at most a few `AskUserQuestion` rounds, then one message for whatever is left. Prefer the
   values discovery already found; only ask to confirm or fill gaps.

3. **Confirm the global allowlist.** Some entries are engagement-wide, not per-service: the owner's
   office/VPN egress CIDRs, the monitoring system, the vulnerability scanner used for authorized
   testing. List them once at the top of the scope. When in doubt, allowlist - a missed monitor is a
   false positive that erodes trust in the deployment; it is never a security hole, because `observe`
   mode already serves everyone the real application.

4. **Emit the scope** to `config/protected-services.private.yaml` (see the shape below). Keep it
   generic in the repo: never commit a filled copy. If the owner wants a committed example, write
   `config/protected-services.example.yaml` with placeholders only.

5. **Hand to the wizard.** Tell the owner where each field lands:
   - `services[].{name,listen,upstream}` -> the setup wizard's protected-origin step, or the
     New-policy wizard's `protected_apps[]` (`name`, `listen`, `real_origin`).
   - `allowlist.cidrs` (global + per-service) -> `classification.allowlist.cidrs`.
   - `allowlist.verified_crawlers` -> `classification.allowlist.verified_crawlers`.
   - Known-benign client fingerprints, if any -> reviewed before they touch
     `classification.suspect.client_fingerprints` (that list marks clients *suspect*; never put a
     legitimate client there).
   The owner reviews the generated policy YAML and its hash in the wizard, then drafts and signs it.

6. **Report**: the path of the scope file, the services and allowlist entries captured, any upstream or
   monitor you could not confirm (left as `<FILL: ...>`), and the reminder that the policy is still a
   draft in `observe` until a second person signs it.

## Scope shape (placeholders only - never commit real values)

```yaml
# config/protected-services.private.yaml  (gitignored)
engagement: example-engagement
owned_domains: [example.lan]

# Allowlisted everywhere: these always get the real application, never a decoy (RoE 4).
allowlist:
  cidrs:
    - 192.0.2.0/24        # office / VPN egress
    - 198.51.100.10/32    # uptime monitor
    - 203.0.113.5/32      # authorized scanner (your own)
  verified_crawlers: [googlebot, bingbot]

services:
  - name: chat
    protocol: matrix                 # HTTP-based; Synapse-style homeserver
    listen: "0.0.0.0:8080"           # where the ANTEX edge accepts clients
    upstream: "http://192.0.2.20:8008"   # real origin (example address)
    fronted_paths: ["/_matrix/", "/_synapse/client/"]
    passthrough_paths: ["/.well-known/matrix/", "/health"]
    auth_service: { name: sso, upstream: "http://192.0.2.21:443" }
    allowlist:
      cidrs: ["198.51.100.20/32"]    # this service's federation/health peers
      verified_crawlers: []

  - name: wiki
    protocol: http
    listen: "0.0.0.0:8081"
    upstream: "http://192.0.2.22:3000"
    fronted_paths: ["/"]
    passthrough_paths: ["/api/healthz"]
    auth_service: null               # or a name + upstream, or "out of scope"
    allowlist:
      cidrs: []
      verified_crawlers: [googlebot]
```

## Limits

- ANTEX edges front HTTP, SSH/SFTP, RDP, mail and SIP (`docs/PROTOCOL-FRONTING.md`). Anything else, such as
  a database or SMB, should be closed; on its port use a **decoy** (Surfaces > Decoys).
- The scope is advisory input for the wizard; it changes nothing by itself. Nothing is enforced until
  the policy that consumes it is drafted, signed by a second person, and the mode is raised past
  `observe`.
