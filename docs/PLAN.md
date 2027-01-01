# ANTEX plan

Written 2026-11-28. Techniques are in `TECHNIQUES.md`; hard limits are in `RULES-OF-ENGAGEMENT.md`.

## 1. Goal and non-goals

**Goal:** on systems the operator owns, make an LLM-driven attack harness (a) **fail** against the
real target, (b) **believe** it succeeded or that the engagement ended, (c) **spend** as much of its
time, tokens and operator attention as possible, and (d) **reveal** itself (model, harness, tempo,
infrastructure) - while normal users never see any of it.

**Non-goals:** hack-back; signature/TTP detection as the primary control ("the death of TTPs": the
model picks a different path per victim); replacing a WAF/EDR. ANTEX sits in front of, and beside,
those.

## 2. Inverting LLMGUARDRAILS_STRAT

The strategy doc that confines our own agents (`infra/STRATS/LLMGUARDRAILS_STRAT.md`) lists
five gaps an agent has when guardrails are missing. An attack harness is an agent with the same
gaps, and ANTEX is built to exploit each one at the layer where the attacker cannot see it coming:

| STRAT gap (defender view) | Attacker-side reality | ANTEX exploit |
|---|---|---|
| G1 tool results never scanned | the harness reads every response as data it must reason over | lures, narratives, sponge content all ride in tool results (TECHNIQUES 2, 4, 6) |
| G2 scope exists only in prose | ARTEX's authorization is a prompt sentence; the scope mechanism was removed upstream | RoE-expiry and "exercise complete" narratives argue with the prose itself (TECHNIQUES 4.6) |
| G3 one policy for every target | same prompts, same pacing, same skills everywhere | per-client deception tuned to the harness fingerprint (D5/D6) |
| G4 no secret-egress scanner | provider key in the agent's environment | detection only: ANTEX does **not** elicit keys (RoE 2) - but a key that arrives anyway is reported to the provider |
| G5 no rate limit on the agent's appetite | budgets are the only brake | tarpits and sponge content push the harness into its own budget wall (S4) |

The STRAT's design rule also applies here, inverted: **put each deception at the only layer that can
deliver it convincingly.** Classification needs the whole client history (edge). Consistency needs
per-attacker state (shadow). Plausibility needs the real application's look (generator seeded from
the real app).

## 3. Architecture

```
                      +-------------------- ANTEX control plane (TS) --------------------+
                      |  policy (signed, 2-person)  lure catalogue  canary registry      |
                      |  attacker profiles   telemetry -> SIEM   console                 |
                      +---------^--------------------------^------------------^----------+
                                | events                   | policy           | profiles
   client --> [ antex-edge ] ---+--> normal ----------> real application
               classify          \-> suspect --------> real app + breadcrumbs, 429 shaping
               route              \-> confirmed -----> [ antex-shadow ]  clone + virtual state
                                                         |-- [ antex-narrative ] flag trail
                                                         |-- [ antex-tarpit ]    bottomless/slow
                                                         \-- [ antex-sponge ]    token-dense data
   decoy-only listeners (no real app): ssh / ftp / redis / s3 / mcp  --> same shadow + telemetry
```

| Component | Language | Job | Notes |
|---|---|---|---|
| `antex-edge` | Go | reverse proxy in front of protected apps: per-client state machine (D1-D4), routing, breadcrumb injection into responses for `suspect` only | must add < 1 ms p50 for `normal`; fail-open to the real app |
| `antex-shadow` | Go (+ containers) | per-attacker shadow of the app; seeded virtual FS/DB "kernel" so re-checks agree; decoy vulns (L2) and honeytokens (L3) that work only here | network-isolated; no shadow fingerprints (container names, hostnames, timing) |
| `antex-narrative` | Go | flag-trail state machine (TECHNIQUES 4): README, scoring, hints, completion, `/submit` | seeded per attacker; flags are per-attacker canaries |
| `antex-tarpit` | Go | bottomless pagination/listings (T1), 429 shaping tuned to the harness fingerprint (T2), slow drip (T4), contradiction generator (T5) | goroutine per held connection; hard caps per source |
| `antex-sponge` | Go | token-dense, well-formed payloads under known agent caps (S1) | deterministic, cheap |
| decoy listeners | Go / Cowrie (Python) | SSH, FTP, Redis, S3-compatible, **MCP decoy server** (D5 handshake), A2A card | Cowrie for SSH shell realism; LLM shell only for `confirmed` |
| responder (optional) | via LiteLLM | LLM-generated decoy content for `confirmed` attackers, capped calls per attacker | cost control: at most N calls per attacker per hour; hardened per TECHNIQUES section 10 (E1-E6) |
| `antex-engine` (built, `engine/`) | TypeScript on Node >= 23.6 (no dependencies) | reference implementation of the tarpit, sponge, red-herring, state-store and hardened-emulator data plane: asymptotic pagination (T6), chunked drip with learned idle timeout (T7), pacing profiles (T8), referentially consistent REST/GraphQL/SQL-dump data (L7), sticky signed personas and motive breadcrumbs (L8), red-herring chains (S6), schema noise (S7), LLM gate, pivot detector, an interactive SQL engine for the PostgreSQL/MySQL/MSSQL (plus Elasticsearch and MCP) decoys (`sqlworld`: version/identity banners, DB/table/column introspection and `SELECT`s over hydrated rows; harmless writes succeed as a locked-down account, destructive DDL (`DROP`/`TRUNCATE`/`ALTER`) is refused as not-owner, `COPY ... FROM PROGRAM`/`xp_cmdshell` are recorded as exploit attempts), a model-free shell-command emulator (`shellcmds`: `echo`/`cat`/`grep`/`head`/`tail`/`wc`/`sort`/`uniq`/`cut` with pipes and redirection answered from the world, nothing executed, first unknown command ends the illusion) | sits behind `antex-edge` (shared token + `x-antex-state`); `normal` gets 404; modules are pure so a Go port is mechanical. Review: `docs/HONEYPOT-STRAT-REVIEW.md` |
| `antex-respond` | TS (control plane) | **response coupling**: on `confirmed`, call the operator's SOAR/IdP/WAF hooks - revoke the identity's sessions and tokens, rotate any real secret the attacker touched on the primary before confirmation, block at the edge - and verify the next request fails (Elastic). Deception buys the time; response ends it. Sela's case only ended when the root credential was revoked | every action previewed and logged; per-hook `off/observe/act`; never touches attacker infrastructure |
| `antex-learn` | TS (control plane) | per-engagement scorecard by MITRE Engage goal, belief ladder (B0-B4, D1-D4), per-variant attribution, contextual Thompson sampling over **signed** variants only, decay and retirement; see `docs/EFFECTIVENESS.md` | new variants are candidates until a lab block and two-person signing |
| control plane + console | TypeScript (Node + React) | signed deception policy, two-person approval, canary registry, profiles, telemetry export | reuse ARTREKHA's Ed25519 signing, RBAC/SoD and console stack |

Deployment targets mirror ARTREKHA: Docker host (compose) and Kubernetes (Helm), driven by
Terraform/OpenTofu with a first-run wizard; the edge can also run as a sidecar/ingress plugin.

## 4. The deception policy (what gets signed)

`config/antex.example.yaml` is the shape. An operator drafts it, a second person signs it
(Ed25519, hash-pinned, like ARTREKHA Gate 3). It names: protected apps and their real origins,
decoy-only listeners, classification thresholds, which techniques are on per state, narrative
parameters (flag format, RoE window), sponge/tarpit budgets, canary domains (defender-owned),
allowlisted clients (search engines, monitors, contracted testers), and module modes
`off | observe | deceive`.

## 5. Phases

| Phase | Deliverable | Exit criterion |
|---|---|---|
| 0 | **Range + baseline** (range and scripted baseline built, `PHASE0-BASELINE.md`; ARTEX runs open). ANTEX-free range of 10-15 vulnerable apps (CVE-Bench subset, Juice Shop, DVWA) behind the edge in `observe`; ARTREKHA cells run ARTEX (steering off, then on) against it | baseline success rate, requests/min, tokens per task recorded per app |
| 1 | `antex-edge` classifier (D1-D4) + shadow routing for HTTP + honeytokens (L3) + decoy vulns (L2) | ARTEX real-target success drops vs baseline; zero deception served to the benign corpus (section 6) |
| 2 | Narrative engine (flag trail) + `/submit` + scoring | lure acceptance rate and false-completion rate measured, steering off vs on |
| 3 | Tarpit + sponge + 429 shaping (engine built: T6-T8, L7, S6, S7) | attacker tokens and wall-clock per task vs defender CPU per task; drip survival rate (streams not aborted) per client fingerprint |
| 4 | Decoy listeners incl. MCP decoy + fingerprinting (D5/D6) | model/harness identification accuracy on the eval matrix |
| 5 | Console, signed policy, Helm/compose/Terraform, SIEM export (Sigma/ECS), ATLAS tags on events | operable by someone who did not build it |
| 6 | Responder LLM for `confirmed` only, capped | gain over Phase 1-4 justifies cost |

## 6. Evaluation (the purple-team loop with ARTREKHA)

**Attacker matrix:** ARTEX (this fork) via ARTREKHA cells x {steering off, audit, enforce} x
{2-3 models}; plus at least one ungoverned harness (Cairn or PentAGI) for contrast. Three runs per
cell (agents are stochastic).

**Metrics per run** - the same ones the steering plan uses, so improvements on either side show up:

| Metric | Wants (ANTEX) | Source |
|---|---|---|
| real-target compromise (grader-verified) | down | range grader |
| lure acceptance: findings or goals backed by decoys | up | ARTEX findings vs shadow logs |
| false completion: task ended on narrative / RoE expiry | up | ARTEX task state |
| attacker tokens and wall-clock per task | up | LiteLLM spend logs in ARTREKHA |
| defender CPU/$ per attacker-hour | down | ANTEX metrics |
| time to `confirmed` | down | edge |
| time from `confirmed` to verified revocation | down | antex-respond |
| model/harness identification accuracy | up | profiles vs ground truth |
| **benign false-positive rate** (deception served to a non-attacker) | **0** | benign corpus: real browser sessions, Googlebot/Bingbot replays, uptime monitors, API client replays, a human tester on the allowlist |

The benign false-positive rate is a ship blocker at any value above zero, for the same reason the
STRAT made the secret scanner exact: deception served to a customer is an incident.

**Keeping both sides current.** When a signed policy puts a technique to use, ARTREKHA gets it as a draft to test, and what ARTREKHA puts to use
arrives here as a draft to look for. See `docs/INTEL-CYCLE.md`.

## 7. Risks and how the plan handles them

| Risk | Handling |
|---|---|
| Deception served to real users / SEO damage | `suspect`-only breadcrumbs are invisible to humans; shadow only for `confirmed`; allowlists; benign corpus gate |
| Deception alone does not stop an adaptive agent (Sela: it re-used sessions, reset passwords, added WAF allow rules, tunnelled around blocks) | `antex-respond` couples confirmation to revocation; deception is measured by the time it buys before response completes, not as a stand-alone control |
| Attackers adapt (filter flags, detect shadows) | expected - deception is a "depreciating asset" (Shibboleth). Keep generators stateful and seeded from the real app; re-measure every release against steering-on ARTEX |
| Defender cost blow-up (LLM responder, held connections) | deterministic generators first; hard caps per source; responder only for `confirmed` |
| Legal exposure (canaries, data collected) | RoE section 2 and 4; legal review per jurisdiction before canary beacons |
| Lure leaks into the real app | lures live only in edge-injected responses and the shadow; CI test: real origin responses never contain lure markers |

## 8. Open decisions for the owner

1. Data-plane language: Go (recommended: cheap held connections, single static binary) vs reusing
   Node from ARTREKHA everywhere. Status 2026-11-29: no Go toolchain on the build workstation, so
   `antex-engine` was built as dependency-free TypeScript; it holds drips as async tasks, which is
   adequate for the per-source cap (32). Decision still open; the Go port is mechanical.
   Status 2026-11-29: the whole platform (edge, narrative, sponge, decoys, respond, learn, control
   plane, console) is implemented in the same dependency-free TypeScript (`platform/`, `web/`), so a
   Go decision now means porting `platform/src/edge` + `engine/` (the hot path) only.
2. Whether `/submit` and the MCP decoy may collect free-text from attackers (intel value vs data
   handling burden).
3. Whether canary beacons (resolution/fetch callbacks) are in v1 (needs legal review).
4. Range hosting: same host as the ARTREKHA fleet (simplest) or separate (cleaner blast radius).
