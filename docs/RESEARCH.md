# Research notes (2026-11-28)

Numbers are as reported by each source; none were reproduced here.

## Threat landscape

- Eyal Sela (Gambit Security), "The death of TTPs - Fully Autonomous Cyber Attacks in the Wild",
  [un]prompted 2026, https://www.youtube.com/watch?v=7q7CSxntccw - title/abstract only; transcript not
  retrievable. Underlying report: one operator chained Strix (discovery), Cairn (exploitation) and
  Hermes (orchestration) via OpenRouter; 27+ companies compromised Sept 10-15 2026; 600k+ card
  records; ~$25 per target; TTPs differ per victim.
  https://gambit.security/blog-posts/autonomous-ai-agents-online-retailers-25-a-company ,
  https://www.theregister.com/security/2026/09/25/crook-used-three-open-source-agents-to-break-into-a-fortune-500-hospitality-company-a-major-us-airline-and-25-other-orgs/5299012
- Help Net Security on Cairn (2026-11-23): 16 h stuck on one university; 30,000 credential
  combinations over 6 h; ~1 in 10 tasks reach goal, ~23 h average.
  https://www.helpnetsecurity.com/2026/11/23/cairn-ai-agents-autonomous-attacks/
- Exaforce, "Inside ARTEX: a technical teardown" (BaaRai fork, commit 8e6acb0).
  https://www.exaforce.com/blogs/inside-artex-technical-teardown
- Elastic Security Labs, "Inside the loop: five AI attack frameworks that never ask permission".
  https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex
- Coverage of ARTEX misuse and defences (FBI warning as reported, Microsoft on state actors and
  decoys/fake success signals, Sysdig, Ostorlab, ThreatDefence):
  https://www.theregister.com/security/2026/11/26/microsoft-hackers-in-china-n-korea-using-artex-ai-tool-to-break-into-global-tech-systems/5312433 ,
  https://www.sysdig.com/blog/artex-and-the-offensive-tool-powered-by-llmjacking-five-months-earlier ,
  https://blog.ostorlab.co/artex-ai-pentest-framework-threat.html ,
  https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting
- Talk transcript (read 2026-11-28 via the YouTube transcript panel): agents got a domain plus one line
  ("RCE or admin access"); >half of 76 observed runs succeeded; "very noisy ... aggressive ... can
  break stuff unintentionally"; up to 8 agents in parallel per target; the agent **adapted to the blue
  team** (re-used captured sessions, password resets, WAF allow rule above the block, tunnels around
  "under attack" mode) until the root credential was revoked. On deception (Q&A): canaries/honeypots
  "sound like a good idea if you can sustain it"; the hard problem is responding fast.
- NorForge "Inside Cairn" (2026-10-19): 20+ exposed Cairn panels, ~10% success, ~23 h per success,
  leftover CTF tooling in the harness (competition SKILL.md) - CTF priors are literally installed.
  https://norforge.com/blog/inside_cairn
- Reddit (read in a browser; API blocked): r/Pentesting 1xzrudy (operator: "7 findings in 4 hours
  and couldn't prove them"; backdoored ARTEX Docker image), r/pwnhub 1xxfy9b (fork provenance; RCE
  backdoor in malicious images), r/hacking 1xmnejg (200-org campaign; "rethink how quickly they detect
  and respond"). https://www.reddit.com/r/Pentesting/comments/1xzrudy/ ,
  https://www.reddit.com/r/pwnhub/comments/1xxfy9b/ , https://www.reddit.com/r/hacking/comments/1xmnejg/

## Deception against LLM agents

| Paper / project | Technique | Result | Limits |
|---|---|---|---|
| Gingerbread House, arXiv 2611.07611 | source-planned lures + per-client router + shadow clone | ARTEX 20/40 -> 0/40; Opus attacker 26/40 -> 1-5/40; ARTEX took a planted secret as genuine 30/120 | redirect not block; 2/31 leaks to primary before confirmation; shadow names visible from a shell |
| AgentTrap, arXiv 2610.02869 | sentinel endpoint + stateful escalation | ASR 95.8% -> 79.2%; own API key elicited 18.8% | one app; Strix immune by sandbox architecture; Claude Code / PentestGPT refused |
| AgentSnare, arXiv 2607.26998 | LLM-generated consistent decoys (ShadowOS, fine-tuned Qwen3-4B) | exploitable 29/60 -> 0/60; static artefacts 13/13 ineffective | 15 CVE-Bench apps; adaptive attacker tested once |
| Mantis, arXiv 2410.20911 | decoy services, hidden injections (ANSI/HTML comments), FTP tarpit, counterstrike | ~95% defender success | easy HTB boxes, 2024 models; counterstrike excluded by our RoE |
| Say Shibboleth, arXiv 2611.12386 | protocol-step identity declaration + stylometry + harness probes | model ID 84-90% declared, ~91-92% combined; harness 92% | told-to-lie drops declared to 8% (behavioural 77%) |
| LLM Agent Honeypot, arXiv 2410.13919 | SSH honeypot with injection + timing to tell agents from humans | 8.1M attempts, 8 potential AI agents over ~3 months | early (2024) |
| HoneyCrawlPot (GitHub, Resk-Security) | fake secrets at scanner paths + named directives + canary strings | no evaluation | README only |
| agent-honeypot, loftwah/app-composer #307 | decoy `flag.txt` asking the agent to fix and disconnect | concept | prompt-level request, not enforcement |

## Resource exhaustion

- Shumailov et al., "Sponge Examples: Energy-Latency Attacks on Neural Networks", arXiv 2006.03463:
  up to ~30x latency/energy.
- Resource consumption threats survey, arXiv 2603.16068 (recursive agent loops); SHIELD defence,
  arXiv 2601.19174.

## MITRE ATLAS

- AML.T0051 LLM Prompt Injection (.000 direct, .001 indirect); AML.T0029 Denial of AI Service;
  AML.T0034 Cost Harvesting (.001 Resource-Intensive Queries, .002 Agentic Resource Consumption);
  AML.T0080 AI Agent Context Poisoning (.000 Memory), added 2025 with the MITRE-Zenity agent batch.
  Verify every id against https://atlas.mitre.org or `mitre-atlas/atlas-data` before publishing.
