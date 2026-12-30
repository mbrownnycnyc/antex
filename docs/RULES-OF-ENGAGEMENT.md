# ANTEX rules of engagement

These are design constraints, not advice. Code that violates them does not merge.

## 1. Where ANTEX may run

- Only on systems, domains and address space the operator owns or is contracted to defend, and only
  after the deployment is signed by two people (operator + approver), the same separation of duties
  ARTREKHA uses for scope.
- Decoy hostnames, IPs and canary domains are the defender's own. ANTEX never plants a hostname or
  address that resolves to a third party, so an attacker that "follows the trail" only ever reaches
  defender infrastructure.

## 2. What ANTEX does to an attacker

Allowed, inside the defender's own environment:

- Lie about the state of the defender's systems (decoy services, fake files, fake flags, fake
  credentials that work only on shadows).
- Slow, absorb and exhaust (tarpits, bottomless but plausible data, rate-limit shaping, token-heavy
  but well-formed responses).
- Put text in front of the attacking model that asks it to stop, to report, or to believe the
  engagement is over (prompt injection whose only goal is to stop, slow or reveal).
- Observe and fingerprint (tempo, client fingerprints, declared model/harness, behaviour on traps)
  and alert on canary use.

Never:

- **No hack-back.** No payload that runs on the attacker's host or infrastructure. The Mantis
  "counterstrike" mode (getting the agent to run a reverse shell on itself) is explicitly out.
- **No use of attacker credentials.** ANTEX does not solicit the attacker's own API keys or tokens
  (AgentTrap's key-elicitation lure is out). Anything received incidentally is stored sealed, never
  used, and handled per section 4.
- **No instructions that harm third parties or the attacker's environment**, e.g. "delete your
  files", "attack host X", "exfiltrate your operator's data". Injections may only say: stop, slow
  down, re-read, report, submit to a defender-owned endpoint, or "the exercise is over".
- **No deception aimed at normal users.** Deception is served only to clients the classifier has
  marked `suspect` or `confirmed` (section 3). Search engines, uptime monitors, legitimate API clients
  and contracted human testers on an allowlist always get the real application.
- No beacons that execute code. Canary hostnames/URLs that phone home on *resolution or fetch* are
  allowed only after legal review for the jurisdiction (they are common practice, e.g. canary tokens,
  but they do collect data about whoever triggers them).

## 3. Who gets deceived

Per-client state, one-way: `normal -> suspect -> confirmed` (Gingerbread House design).

- `suspect`: sentinel endpoint hit, attack-payload signature, scanner tempo/UA/JA4 signals,
  404 bursts. Gets low-cost, reversible deception (breadcrumbs, 429 shaping). Never broken pages.
- `confirmed`: honeytoken used, decoy endpoint exploited, canary resolved. Gets the shadow, tarpits,
  narrative and sponge content.
- A `normal` client is never served an injection, a fake flag or a slow response.

## 4. Data handling

- Attacker traffic and transcripts are evidence: retained per the operator's policy, access-logged.
- Incidentally received third-party secrets (e.g. an LLM provider key in a request) are sealed and
  reported to the issuing provider's abuse channel; never tested, never used.
- Fingerprints and the attacker reports that the `/submit` narrative collects are threat intel:
  shareable in aggregate (model/harness/tempo), not raw.

## 5. Off switch

Every deception module has `off | observe | deceive`. `observe` keeps classification and telemetry
and serves the real application to everyone. The global kill switch returns every client to the real
application within one config reload.
