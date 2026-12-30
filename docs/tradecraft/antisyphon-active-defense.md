# ANTEX tradecraft pack - AntiSyphon Active Defense

**Pack id:** `antisyphon-active-defense` | **Framework:** MITRE Engage | **Status:** pack #1 (reference pack)

A tradecraft pack is a curated, named set of deception techniques, each operationalized for ANTEX's
inline layer-7 edge and its per-attacker shadow, and each mapped to a **MITRE Engage** activity so a
run reports coverage in a public vocabulary. This is the first ANTEX pack and doubles as the worked
example the `antex-tradecraft-pack` skill points new packs at.

## Source and principle

Operationalized from the **Antisyphon / Black Hills Information Security "Active Defense and Cyber
Deception"** body of work (John Strand et al.) - the public training material and its tool labs
(Spidertrap, Portspoof, Cowrie, OpenCanary, HoneyPorts, WebLabyrinth, Artillery, honey DNS,
honeytokens, tarpits, warning banners). The material is cited as inspiration; none of its code ships
here. The ids below are MITRE Engage (`EAC*` / `SAC*`), which ANTEX already emits in
`docs/engage-coverage.{csv,json}`.

The organizing principle, straight from the source, governs every technique in this pack:

- **Poison, not venom.** Poison is *interacted with*; venom is *injected*. ANTEX never attacks the
  caller. It makes the attacker interact with decoys, shadows and lures. This matches the standing
  Rules of Engagement - ANTEX only acts on systems the owner defends, and never touches an
  allowlisted client.
- **Annoyance -> attribution -> attack, but stop at attribution.** The source's spectrum runs from
  annoyance (slow / confuse) through attribution (identify) to attack (strike back). ANTEX adopts
  **annoyance and attribution only**; "attack" is out of scope. Containment that raises the
  attacker's cost is handed out-of-band to GTFO, never executed inline.
- **Detection time + reaction time < attack time.** Deception exists to buy that inequality.
- **Stateful lures only.** Per ANTEX's own finding (`docs/TECHNIQUES.md`), static artifacts do not
  move frontier agents; lures must match the agent's current hypothesis and stay consistent on
  re-check. Every technique below inherits that constraint.

## Techniques (AntiSyphon lab -> ANTEX implementation -> Engage)

| # | AntiSyphon technique | ANTEX implementation (inline edge / shadow) | Engage | Cover |
|---|---|---|---|---|
| A1 | Spidertrap (infinite random links) | Edge serves an endless, seeded link maze to crawlers / agents that ignore `robots`; depth-limited crawlers still burn budget | EAC0005 Lures; EAC0021 Attack Vector Migration | full |
| A2 | Portspoof (every port answers, all fake) | Decoy listeners present a diverse, emulated service surface on the shadow so scans never find "the" service | EAC0007 Network Diversity; EAC0014 Software Manipulation | full |
| A3 | Tarpitting (LaBrea / PHP tarpit) | `antex-respond` throttles confirmed attackers (429 shaping, slow-drip, sticky connections) on the shadow path only | EAC0016 Network Manipulation | full |
| A4 | Throw attackers to another page | On a confirmed verdict the edge migrates the caller to the shadow transparently; spoofed version / banners mislead scanners | EAC0021 Attack Vector Migration | full |
| A5 | Honey DNS (canary DNS to dead space) | Sentinel hostnames / records that nothing legitimate resolves; any lookup is a high-fidelity alert | EAC0005 Lures; EAC0002 Network Monitoring | full |
| A6 | Evil / vulnerable web servers | Decoy vulnerabilities that "work" only on the shadow and produce server-verified bound traffic | EAC0023 Introduced Vulnerabilities | full |
| A7 | WebLabyrinth / application honeypots | Application-specific decoy apps cloned from the real surface, seeded with believable content | EAC0006 Application Diversity; EAC0001 API Monitoring | app: full / api: partial |
| A8 | Cowrie / Kippo (SSH / shell honeypot) | Shadow shell records every emulated command and captured payload with a rule key | EAC0003 System Activity Monitoring; EAC0013 Malware Detonation | sysact: full / detonation: partial |
| A9 | OpenCanary / Artillery (multi-service canaries) | Decoy listeners across protocols log tempo, client mix and TLS fingerprint | EAC0002 Network Monitoring; EAC0004 Network Analysis | full |
| A10 | HoneyPorts + fail2ban (connect = block) | A connection to a never-used decoy port marks the caller; the verdict is published out-of-band (GTFO) | EAC0018 Security Controls | partial |
| A11 | Honeytokens / honey users | Planted credentials, keys, cookies and decoy accounts; any use is unambiguous intent | EAC0005 Lures; EAC0012 Personas | lures: full / personas: partial |
| A12 | Pocket litter / decoy artifacts | Seeded files, configs, READMEs, backdated data on the shadow (realism checklist) | EAC0011 Pocket Litter; EAC0022 Artifact Diversity | full |
| A13 | Warning banners / RoE and legal framing | Banner and narrative text ("authorized testing window", "exercise complete") carry the deception and the legal footing | EAC0015 Information Manipulation; SAC0005 Gating Criteria | full |
| A14 | "Know thy enemy" (profile the attacker) | Honeypot interactions feed attacker profiles and CTI; a threat model drives which lures to plant | SAC0004 Cyber Threat Intelligence; SAC0009 Threat Model | full |

## Engage coverage contributed by this pack

Machine-readable form in `antisyphon-active-defense.coverage.json` (same shape as
`docs/engage-coverage.json`). Coverage words: `full` / `partial` / `none`. This is the column the
architecture-site heatmap reads for the "AntiSyphon Active Defense" pack.

## Rules this pack inherits (binding)

- `docs/RULES-OF-ENGAGEMENT.md` governs. Decoys live on defender-owned surfaces only; **allowlisted
  clients are never deceived**; deception stays off until a signed policy raises the mode.
- **Poison, not venom** - no technique in this or any ANTEX pack may act *against* the caller's host.
  Cost-raising responses are GTFO's, out of band.
- **No real values in the repository.** Owner upstreams, hosts and tokens live only in gitignored
  `config/*.private.yaml`; everything committed stays generic (`example.lan`, `192.0.2.0/24`,
  personas `dana` / `lee`). ASCII only.

## Extending or adding packs

Use the `antex-tradecraft-pack` skill (`.claude/skills/antex-tradecraft-pack`). It takes a threat-intel
bulletin or a research paper, directs deep research into edge cases, and emits a new pack doc plus its
Engage-coverage contribution in this format.
