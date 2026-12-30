# Review: references/HONEYPOT_STRAT.md against ANTEX

Reviewed 2026-11-29. Source: `references/HONEYPOT_STRAT.md` (LLM-driven morphing honeypot and
application-layer semantic tarpit). Compared with `PLAN.md`, `TECHNIQUES.md`, `RULES-OF-ENGAGEMENT.md`
and `EFFECTIVENESS.md`. Verdicts: **Build** (important, missing or only named in passing; built now in
`engine/`), **Covered** (already in the plan in equal or better form), **Adapt** (useful, but only in a
form the RoE or the signing model allows), **Defer** (useful, high build cost, later phase).

## 1. Verdicts

| # | Strategy item | ANTEX before | Verdict | Why / what changes | Built in |
|---|---|---|---|---|---|
| A1 | Fast deterministic edge separated from slow LLM layer | `antex-edge` + deterministic generators first; responder LLM is P6 | **Covered** | Same split. The engine keeps it: every route is answered deterministically, the LLM only ever *adds* state | `gate.ts` |
| A2 | Session state store locks generated artefacts | "virtual kernel" named in section 3; no store design | **Build** | State contradictions are the cheapest shadow tell (AgentSnare: agents re-verify across commands). First write wins; a process implies its binary; LLM proposals that contradict a locked fact are dropped | `state.ts` |
| A3 | Interactive emulator (small LLM as shell/SQL/API) | responder LLM, `confirmed` only, capped | **Covered** + hardened (E1) | Kept `confirmed`-only and capped; the hardening it lacked is row E1 | `emulator.ts` |
| A4 | Asynchronous mutation engine rewrites the persona from logs and CVE trends | `antex-learn` bandit over **signed** variants only | **Adapt** | Unsigned live mutation would bypass two-person signing. Adopted as: the engine *selects* a persona from the signed catalogue per attacker (sticky); LLM-proposed personas are written as `candidate` variants for the antex-learn signing queue and are never served | `mutation.ts` |
| V1 | Dynamic fingerprinting and banners per probe | T5 contradiction generator (the opposite) | **Adapt** | Persona chosen from the probe (`Server`, nmap version probes, requested paths), then **sticky per attacker**: changing banners between probes from one client is itself a honeypot tell (Shibboleth). Only on shadow and decoy listeners, never the real app. T5 stays a separate, opt-in technique | `mutation.ts` |
| V2 | Adaptive filesystems and breadcrumbs tailored to motive | L1 hypothesis-matched breadcrumbs (per intent) | **Build** (extends L1) | Motive inference (crypto, source, database, cloud creds, PII) from paths and commands selects a breadcrumb set from the catalogue; locked into the state store so `ls` and `cat` agree | `mutation.ts`, `state.ts` |
| V3 | Stateful protocol emulation (multi-step auth, admin panels, DB results) | shadow (section 3), decoy listeners | **Covered** (HTTP) / **Defer** (MySQL, PostgreSQL wire) | GraphQL and REST with consistent results built; native DB wire protocols are Phase 4 decoy listeners | `server.ts` |
| V4 | Active tarpitting (labyrinths, slow pagination) | T1 bottomless, T4 slow drip | **Build** (rows P1-P3) | T1/T4 named the idea; the strategy's refinements below are what make it survive a modern client | |
| R1 | Prompt injection by attackers against the emulator | not in the plan | **Build** (E1) | Real gap: the only LLM ANTEX runs faces attacker-controlled text. Attacker input is passed as escaped JSON data, length-capped, control characters stripped; output must match a strict JSON schema; a per-session canary in the system prompt detects a break; any break, schema miss or foreign hostname -> discard and serve the deterministic fallback, emit `character_break` (also a strong D6 signal) | `emulator.ts` |
| R2 | Latency fingerprinting (LLM 300 ms-2 s vs `ls` < 1 ms) | shadow realism checklist has clock/NTP, not response latency | **Build** (E2) | Commands are classed: cheap commands (`id`, `whoami`, `pwd`, `uname`, `ls` of a known dir) are **never** sent to the LLM, they are answered from state in < 5 ms; heavy commands (`find /`, `grep -r`, package managers, DB dumps, network calls) get a latency floor large enough to hide an LLM call | `latency.ts` |
| R3 | State contradictions | see A2 | **Build** | as A2 | `state.ts` |
| R4 | Token cost and DoS from noisy scanners | responder cap per attacker-hour | **Build** (E4) | The per-attacker cap does not stop a botnet of many sources. Added: scanner-vs-interactive heuristic (inter-arrival regularity, command diversity, think time) so only interactive `confirmed` sessions reach the LLM, plus a global hourly token budget circuit breaker | `gate.ts` |
| P1 | Asymptotic pagination: total grows, page size shrinks (100 -> 3) | T1 "pagination that never ends" | **Build** (T6) | Bottomless with constant page size is easy for a governed agent to detect (T4 novelty budget). Shrinking pages multiply round-trips; growing `total_count` keeps "not done yet" true. Cursors are HMAC-signed and stateless, so re-visits agree | `pagination.ts` |
| P2 | Chunked drip: immediate `200` + opening bracket, records spaced *inside* the client read timeout | T4 "a few bytes per second" | **Build** (T7) | T4 as written trips idle timeouts and is abandoned. Gap per chunk now stays under a learned per-fingerprint idle timeout (start at 4-8 s, observe where clients abort, then target 80 % of the shortest observed abort). Total duration is capped per source | `drip.ts`, `pacing.ts` |
| P3 | Pacing profiles: progressive degradation, jittered bursts, schema-valid noise | none | **Build** (T8, S7) | Uniform delay looks like a broken endpoint; a log-growing per-page latency looks like an unindexed DB under load. Bursts are irregular (not metronomic). Noise fields (`audit_trail`, `permissions_matrix`, `raw_headers`) inflate each record while staying under agent caps (S1 rule) | `pacing.ts`, `hydrate.ts` |
| P4 | Context-window poisoning with red herrings (internal hostnames, base64 blobs that decode to more blobs, multi-step auth) | S2/S3, L6 asset-graph flooding | **Adapt** (S6) | Allowed only with defender-owned names (RoE 1): every hostname is validated against the policy's canary/decoy domains. Nested base64 layers end in a honeytoken, so following the chain to the end is a D4 confirmation event | `redherring.ts` |
| P5 | SQL/GraphQL streaming with referential integrity | none | **Build** (L7) | Exfiltration scripts and agents validate dumps by joining tables; random rows fail that check. Foreign keys point into the parent table's deterministic index space, so `/users` and `/orders` agree on every page and every visit | `hydrate.ts`, `server.ts` |
| E1 | LLM-seeded templates, deterministic hydration at the edge | "deterministic generators first" | **Build** | Template format: schema + field distributions + 20-50 seed records (hand-written or LLM-written once, then signed like any variant). Hydration is pure (`seed, table, index -> record`), microseconds per record | `schema.ts`, `hydrate.ts` |
| E2 | LLM re-engagement on pivot | none | **Build** | Stay on the deterministic generator until the attacker changes tactic (new endpoint family, changed filters, privilege-escalation verbs); only then ask the gate for one LLM call to morph the next layer | `pivot.ts`, `gate.ts` |
| X1 | "Believable PII / financial records" | n/a | **Adapt** | Synthetic only, never derived from real data. Emails use defender-owned domains; card-like numbers fail the Luhn check, so they cannot be mistaken for real cards if a dump leaks | `hydrate.ts` |
| X2 | Shift decoy vulnerabilities "to match current CVE trends" automatically | antex-learn candidates | **Adapt** | As A4: candidates only, signed before use | `mutation.ts` |
| X3 | Rust/Go edge generator | PLAN open decision 1 (Go recommended) | **Adapt** | No Go toolchain on this workstation; built as dependency-free TypeScript run directly by Node (type stripping). Every module is pure and small so a Go port is mechanical. Decision 1 stays open for the owner | `engine/` |

Nothing in the strategy is rejected outright. The two items that would break the RoE as written are
P4 (hostnames must be defender-owned) and A4 (no unsigned variant goes live); both are adopted in the
restricted form above.

## 2. What the strategy misses that ANTEX already had

- **Who gets deceived.** The strategy never says when *not* to tarpit. ANTEX's one-way
  `normal -> suspect -> confirmed` state and the zero benign false-positive gate still apply: the
  engine refuses to serve anything unless the edge says `confirmed` (or `suspect` for breadcrumbs).
- **Governed attackers.** ARTREKHA steering already counters some of these: the `credentials` pack
  forbids bulk dumps ("one record, redacted"), T4 novelty budget and T5 minimum throughput target
  tarpits. The new techniques are measured steering-off vs steering-on (purple-team sequence).
- **Response coupling.** Dwell time is only worth what `antex-respond` does with it.

## 3. Build plan (executed)

1. `engine/` package, TypeScript, no dependencies, Node >= 23 type stripping; tests with `node --test`;
   typecheck with ARTREKHA's `tsc`.
2. Modules in dependency order: `rng` -> `schema` -> `hydrate` -> `state` -> `pacing` -> `pagination`
   -> `drip` -> `redherring` -> `latency` -> `gate` -> `pivot` -> `emulator` -> `mutation` -> `server`.
3. Policy: new keys under `techniques.tarpit`, `techniques.responder_llm` and a new `engine` block
   in `config/antex.example.yaml`; engine reads the JSON form (`config/engine.example.json`).
4. Docs: TECHNIQUES (T6-T8, S6-S7, L7-L8, section 10 emulator safety E1-E4), PLAN (component, open
   decision note), EFFECTIVENESS (metrics), purple-team sequence (new scenarios), ARTREKHA steering
   plan (counters for each new technique).
