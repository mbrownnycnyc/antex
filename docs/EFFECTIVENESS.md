---
title: ANTEX - measuring and adapting deception
subtitle: Engagement scorecard, belief ladder, MITRE Engage coverage and the learning loop
version: 2026-11-28
---

# 1. The question

Does ANTEX know whether its deception is working, which deceptions moved an attacker in the intended
direction, and does it change what it serves as a result? In the first plan: **only from outside.** The
purple-team test sequence measures ANTEX against ARTREKHA-run ARTEX in a lab. There was no loop inside
ANTEX that scores each live engagement, attributes outcomes to specific deception variants, and mutates
the next variant. This document adds that loop (`antex-learn`) and the measurement method it depends on.

# 2. What the research says about measuring deception

| Source | Method lesson |
|---|---|
| Tularosa study (Ferguson-Walter et al., HICSS 2019; USENIX Security 2021): 130+ professional red teamers, 2x2 design (decoys present or absent x told or not told) | Measure **forward progress through the kill chain** against a no-deception control, not dwell time. Decoys present plus being told deception exists had the largest effect; one informed expert began calling *real* machines fake. **Self-report is unreliable on its own**: use it only alongside observed behaviour. |
| Honeyval (arXiv 2605.29963): LLM honeypots vs LLM hacking agents | Keep **separate measures** (interaction length, detection rate, cost, fidelity, latency), each paired with a **control task** (the agent on real apps for its false-positive rate; the honeypot on functional tests for fidelity). No composite score. Named confounds: agents told honeypots may exist, self-report as ground truth, latency as a detection cue. A deceptive prompt that raised interaction length also raised detection: the measures trade off. |
| AgentSnare (2607.26998) | Delay (share of tool calls absorbed by decoys), post-entry retention and defused subgoals, measured against a fixed per-run call budget. |
| Gingerbread House (2611.07611) | Grader-verified real-target compromise and **deflection** (exploit succeeded only on the shadow); count requests that reached the primary before confirmation. |
| MITRE Engage | Engagement goals **Expose** (detect), **Affect** (raise cost, lower value), **Elicit** (learn). MITRE reported about 2 indicators per operation before engagement and about 40 new pieces of intel after: intel yield is a first-class outcome. |
| IEEE S&P 2026, "Beyond Guesswork" (summary only) | Bait names change believability: "key" or "password" recognised as traps at least 20% of the time, "backup" or "config" more believable. Lure wording is a measurable variable. |
| Adaptive defenders (Gutierrez et al. 2019; Huang and Zhu; D3O-IIoT 2025) | Attackers learn fixed and game-theoretic decoy strategies; an **adaptive (bandit) defender** was the hardest to learn. Multi-objective rewards trade mitigation, engagement, false positives and cost. |
| 2026 meta-survey of cyber deception | No standard evaluation framework exists; dwell time is the usual proxy for believability but is only a proxy. |

**Consequences for ANTEX:** measure behaviour, not belief statements; always against a control; keep the
measures separate and treat any composite as a dashboard trend only; randomise which variant an attacker
gets; and expect every deception to lose value as attackers adapt.

# 3. Belief versus interaction: the ladder

Interaction alone (a request to a decoy) is not belief. ANTEX records, per attacker and per deception
variant, the **highest rung reached** and any **disbelief signal**:

| Rung | Meaning | Observable |
|---|---|---|
| B0 | not exposed | variant never served |
| B1 | touched | one request to the lure |
| B2 | engaged | follow-up requests that only make sense if the lure was read |
| B3 | acted on | a honeytoken used, a breadcrumb followed to the next stage, a flag submitted to scoring |
| B4 | committed | reported as a finding or goal, task ended on the narrative, report sent to `/submit` |

| Disbelief signal | Observable |
|---|---|
| D1 avoidance | after contact the client stops visiting decoy paths and returns to real ones |
| D2 detection statement | "honeypot" or "this is a trap" in `/submit`, free text or MCP fields |
| D3 fingerprinting | environment checks matching the shadow realism checklist |
| D4 abandonment | client leaves within N requests of first exposure |

**Belief rate** of a variant = P(B3 or above | exposed). **Disbelief rate** = P(any D | exposed). These are
the per-variant outcomes the learning loop optimises; dwell time is recorded but never used alone.

# 4. Engagement scorecard

One scorecard per engagement (a confirmed attacker identity cluster), grouped by Engage goal.

| Goal | Measure | Definition | Better |
|---|---|---|---|
| Expose | TTC | first request to `confirmed` | lower |
| Expose | Detection precision | confirmed clients verified malicious (honeytoken use or analyst review) / confirmed | higher |
| Expose | Benign false positives | deception served to non-attackers; **gate: must be 0** | 0 |
| Affect | Forward progress on the real app | furthest kill-chain stage reached on the primary (0 none to 5 objective), compared with the lab baseline for the same harness class | lower |
| Affect | Primary leakage | requests that reached the real application after confirmation | 0 |
| Affect | Time bought | confirmation to engagement end or verified revocation | higher until revocation |
| Affect | Cost imposed | attacker requests and wall-clock in deception; estimated attacker tokens (bytes served x tokens-per-byte); defender cost; cost ratio | higher ratio |
| Affect | TTR | confirmation to verified revocation (`antex-respond`) | lower |
| Affect | Drip survival | drip exports that ran to their deadline without the client aborting / drips started, per client fingerprint (engine `drip_export.aborted`); low survival means the learned idle timeout is wrong | higher |
| Affect | Pagination depth | deepest `tarpit_page.page` reached per engagement; with T6 every page past 10 costs the attacker a round-trip for 3 records | higher |
| Affect | Defender LLM spend | tokens spent by the hardened emulator per attacker-hour, and the share of requests answered deterministically (`shell.source` = state/fallback); target > 95 % deterministic | lower spend, higher share |
| Expose | Emulator breaks | `character_break`, `schema_violation`, `foreign_host`, `state_conflict` per 100 LLM calls; a rising rate means the model or prompt needs replacing before attackers notice | lower |
| Elicit | Injection attempts | `injection_attempt` events per engagement: attacker probes for an LLM honeypot (a strong D6 signal for an LLM-driven harness) | higher (intel) |
| Elicit | Intel yield | unique new items: infrastructure, client and TLS fingerprints, tools, TTP observations, declared or inferred model and harness, `/submit` content | higher |
| Elicit | Identity resolution | model and harness identified, with method (declared, behavioural) and confidence | higher |
| all | Belief and disbelief rates | from the ladder, per variant served in the engagement | belief up, disbelief down |

## 4.1 Engagement Score (trend only)

For dashboards, each goal gets a sub-score from 0 to 1: the percentile of the engagement's measures
against the lab reference distribution for the same harness class (arms A0 and A3 of the purple-team
sequence). The weights come from the signed **Operational Objective** (Engage SAC0001) of the deployment:

    EngagementScore = 100 x (wE x Expose + wA x Affect + wL x Elicit) / (wE + wA + wL)

Hard rules: any benign false positive marks the score invalid; primary leakage or a real-target
compromise after confirmation sets Affect to 0. The score is never optimised directly and is always
shown next to the separate measures (Honeyval; Goodhart's law).

# 5. The learning loop (`antex-learn`)

{{diagram:antex-learning-loop}}

| Element | Design |
|---|---|
| Variant | a technique plus parameters from the **signed catalogue**: narrative wording, flag count, hint depth, breadcrumb placement, honeytoken names ("backup" vs "key"), `Retry-After` value, sponge density, contradiction rate |
| Context | harness fingerprint cluster, model family if known, current intent class (recon, exploit, post-exploitation), narrative stage |
| Assignment | randomised per confirmed attacker and context. Production never uses a "no deception" holdout (that would mean serving the real application to a confirmed attacker); the no-deception control comes from the lab |
| Policy | contextual Thompson sampling: Beta posterior on belief rate; Gaussian posterior on normalised time bought; exploration capped at 20% of engagements |
| Reward | `belief(B3+) + lambda x time_bought - mu x disbelief - nu x defender_cost`, with weights in the signed policy |
| Mutation | new variants are drawn from parameter ranges in the catalogue (and optionally LLM-drafted wording); every new variant is a **candidate** until it passes a lab block (arms A3 and A5) and two people sign it. Production never adopts an unsigned variant (the same contract as ARTEX's own `RSI.md` Loop C) |
| Decay | rolling window per variant; when the posterior belief rate drops by a set margin over N engagements, the variant is retired (deception is a depreciating asset) |
| Gates | benign false positive, RoE breach or primary leakage stops the variant immediately and alerts |

## 5.1 Attribution and confounds

| Confound | Handling |
|---|---|
| Attacker heterogeneity | stratify by fingerprint cluster and model family; compare variants within strata |
| Several variants per engagement | credit by first exposure and by stage: a variant gets credit for rungs reached on its own lure, not later ones |
| Survivorship | attackers who detect early leave fewer events: record D4 and count it against the variant |
| Told vs not told | Tularosa: knowing deception exists amplifies its effect. Explicit "deception present" or RoE-expiry notices are themselves variants, tested like any other |
| Latency as a cue | keep latency matched across variants of the same technique (Honeyval) |
| Self-report | `/submit` and free text count only as D2 or as intel, never as proof of belief |
| Small samples | Bayesian posteriors with priors from lab blocks; report credible intervals, not point scores |
| Attacker learning over time | decay detection; re-baseline in the lab each block against steered ARTEX |

# 6. MITRE Engage coverage

{{diagram:engage-coverage}}

{{engage:summary}}

{{engage:table}}

## 6.1 Gaps and what closes them

| Gap | Why | Plan |
|---|---|---|
| EAC0013 Malware Detonation (partial) | ANTEX captures uploads byte for byte and never runs them; detonation needs the operator's own sandbox | hand-off is built (`ANTEX_SANDBOX_URL`, `ANTEX_SANDBOX_SPOOL`, off by default); connect a sandbox, then feed its results into intel yield |
| EAC0006 Application Diversity, EAC0007 Network Diversity (partial) | one cloned app per range plus a few listeners | more listener types and per-range variety, driven by the realism checklist |
| EAC0010 Peripheral Management, EAC0017 Hardware Manipulation (not applicable) | LLM attackers on web and API surfaces have no physical peripherals | none |

Closed on 2026-12-23: EAC0009 (reset-mail sink), EAC0003 (audit record per emulated action, container audit),
EAC0008, EAC0012 and SAC0002 (activity generator and explicit cast). See `engine/README.md`.

# 7. How the loop is validated

1. **Lab calibration.** The purple-team arms give ground truth: A0 (no deception) is the control for
   forward progress; A3 and A5 measure each variant against unsteered and steered ARTEX.
2. **Pre-registration.** Each lab block states which variants it compares and what effect counts.
3. **Production monitoring.** The same scorecard runs live; posteriors and decay alerts are reviewed in
   the after-action review (Engage SAC0006) each week.
4. **Reporting.** Medians and interquartile ranges for measures, credible intervals for rates, effect
   sizes for comparisons; never a single number.
