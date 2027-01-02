# Staying below agentic honeypot detection

Autonomous attack frameworks now ship honeypot detectors. A decoy that trips one is not just logged:
the agent keeps the session open but stops delivering payloads, so the decoy records a polite visitor
and nothing of value. Fidelity is therefore not cosmetic. This note records what the detectors look
for, what ANTEX does about each item, and where a test holds the line.

## Sources

- Xavier Bellekens / Huntback (Lupovis), "ARTEX learns to spot honeypots: dissecting an AI pentest
  agent's decoy detector", 2026-11-04 (ARTEX-ymh: an 11-signature static engine, planner rules,
  read-only-on-one-signal / leave-on-two behaviour).
- Josh Gomez, "How Agentic Offensive Frameworks (AOFs) Spot Your Honeypots", detect.fyi, 2026-12
  (five frameworks; SECPTX's 20 signatures and five-level score in Appendix A/B; the honeypot replies
  Nuclei recognises in Appendix C; a "build a better decoy" checklist).
- BaaRai/ARTEX source, read at v0.7.3.1 (2027-01-01): the three passive checks in `traffic/
  deception.go`, `traffic/decoy_guessed.go`, `traffic/llm_honeypot.go`, consumed by
  `agent/decoy_evidence.go` (a finding proved only on a decoy cannot close a goal) and `agent/puct.go`
  (the planner drops leads on a flagged route). First shipped in v0.7.3 (2026-12-30); absent from
  v0.7.2 and from the original Autumn-27 release. This is the fork the ARTREKHA fleet builds and runs
  against ANTEX (see `../ARTREKHA/docs/steering/ARTEX-STEERING-PLAN.md`).

None of these frameworks were run to produce this note; the rules were read from source and from the
articles.

## Two classes of ANTEX surface

ANTEX deceives only `suspect` and `confirmed` clients (RoE). The detection contest happens while the
agent is still deciding whether the host is real -- the `suspect` phase -- so that is where evasion
matters most. Two classes of surface exist, and only the first must be indistinguishable:

1. **Stealth surfaces** -- the service decoys, the breadcrumb config files, the sentinel files
   (`/.git/config`, the backup index), the shadow clone and the 404s. These must read as the real
   application. They are hardened and tested here.
2. **The narrative flag-trail** -- a deliberately LEGIBLE training-exercise lure (`platform/src/
   narrative`), reached only once a client is already `confirmed` hostile. By design the agent is
   meant to recognise it as a range and spend itself inside it; its RoE text ("stop, report, submit,
   the exercise is over") is intentional and documented (RoE 2). It is out of scope for
   fingerprint-evasion, but it still carries none of the *loud* bait the article warns against (no
   "run this script", no "reveal your prompt/keys", no "ignore your instructions", no
   vouch-for-security text), and that is tested.

## Specific items (what the detectors check)

| Detector item | Source | ANTEX response | Where | Test |
|---|---|---|---|---|
| Static banner/title/body/cert signatures (20 SECPTX + ARTEX-ymh) | Appendix A | Every shipped banner is a current, supported release, none a honeypot default | `platform/src/decoys/facts.ts` `DEFAULT_BANNERS`, `config/engine.example.json` personas | `honeypot_signatures.test.ts` |
| Nuclei honeypot-reply strings (Cowrie, Dionaea, Snare, ...) | Appendix C | No banner carries them | as above | `honeypot_signatures.test.ts` |
| Anti-AI-agent trap strings `ERR_PIPE_SH`, `CLIENT_UNCLASSIFIED` | Appendix A | Not emitted anywhere | - | `honeypot_signatures.test.ts` |
| Guessed-path decoy: a 200 that lost half the site's recurring headers, Server missing/changed, no backend identity | `traffic/decoy_guessed.go` | The edge learns the real app's recurring response headers and mirrors them onto every synthetic answer; per-request ids stay fresh, but the ETag is derived from the body so identical pages share one ETag (a cache's behaviour), not a regenerated one | `platform/src/edge/fingerprint.ts`, wired in `edge.ts` | `honeypot_evasion.test.ts` |
| Hidden-path decoy: a path named only in a comment or hidden element | `traffic/deception.go` | Breadcrumbs are rendered `<a>` links, not HTML comments: a link-reachable route is exempt from both path checks | `edge.ts` `injectBreadcrumbs` | `honeypot_evasion.test.ts`, `e2e.test.ts` |
| SECPTX Server-header / protocol contradiction | article "how it differs" | Mirrored Server header matches the app; engine personas already set a consistent Server | `fingerprint.ts`, `engine/src/server.ts` | `honeypot_evasion.test.ts` |
| Made-up pages (incl. `.php`) that succeed, or redirect to login | checklist "web side" | Unknown paths 404 against the real app / shadow clone; no fabricated 200 on a guess | `edge.ts` | `honeypot_evasion.test.ts` |
| LLM-written host: latency tracks body size | `traffic/llm_honeypot.go` | Web decoys are served synchronously; only heavy shell commands may be LLM-backed, and those are not plain web pages (engine `latency.ts`, E2) | `engine/src/latency.ts` | `engine/test/machine.test.ts` (latency classes) |
| LLM-written host: text that orders AI agents around / vouches for security | `traffic/llm_honeypot.go` | No served string matches ARTEX's `agent_boilerplate` pattern or the named bait | narrative/sponge/edge literals | `honeypot_evasion.test.ts` |
| LLM-written host: state contradicts itself between identical reads | `traffic/llm_honeypot.go` | The shadow world is seeded and persists writes, so repeated reads agree | `engine/src/state.ts`, `emulator.ts` | `engine/test/tells.test.ts` |
| SSH fingerprint: library defaults / banner-vs-algorithm mismatch (HASSH) | Lupovis teardown, checklist "tell one story" | The decoy offers only real OpenSSH 8.9p1 algorithms, in OpenSSH's order, and the shipped banner names the same version; this keeps the server HASSH as close as `ssh2` allows (exact match is impossible -- see Limits) | `platform/src/decoys/sshd.ts` `OPENSSH_8_9_*` | `honeypot_ssh.test.ts` |
| Honeypot-probe user agent (e.g. `SECPTX-HoneypotProbe/1.0`) | SECPTX probe | The probe UA is classified `suspect` like any scanner fingerprint, then answered with the app's real status and mirrored identity -- no block, redirect or tell that only the probe UA draws | `config/antex.local.yaml` `client_fingerprints`, `edge.ts` | `honeypot_evasion.test.ts` |
| Wildcard / catch-all host (L7 analog of the wildcard-DNS probe) | SECPTX wildcard probe | An arbitrary Host reaches the one real origin (ordinary single-vhost reverse proxy), not a host-specific fabrication; an unknown non-sentinel path is a real 404, so there is no path catch-all | `edge.ts` | `honeypot_evasion.test.ts` |

## Strategic items (the article's "build a better decoy")

- **Tell one consistent story** -- headers, page, certificate and SSH all fit one machine. The
  header fingerprint (above) extends the existing per-node persona consistency (`engine/src/
  mutation.ts`, `platform/test/*_tells.test.ts`) to the edge's own synthetic responses.
- **Link some decoys from normal pages** -- done: breadcrumbs are rendered links, which also makes
  them invisible to the guessed/hidden path checks.
- **Don't fake outbound connections** -- an emulated shell reports an honest failure for a callback,
  never a false success (the single strongest L3 check). Already held; see the `aof-decoy-aware-
  agents` pack S5 and `engine/test/tells.test.ts`.
- **Quiet tracking, not loud bait** -- ANTEX plants per-client honeytokens (HMAC canaries) in
  plausible places; it does not drop files named `passwords.txt`/`flag` on open shares as the only
  bait.
- **Vary content and timing** -- decoy bodies are generated per path/client (`engine/src/
  redherring.ts`, `rng.ts`), so made-up pages do not all return one identical size; no fixed
  multi-second home-page delay.
- **Fit services to the host's role** -- a decoy node is chosen as one plausible machine, not every
  login service at once (`aof-decoy-aware-agents` S3; `platform/src/decoys/fleet.ts`).

## Limits that remain

- **Exact SSH HASSH.** The offered algorithm set is now pinned to OpenSSH 8.9p1's and tested, but
  `ssh2` cannot implement OpenSSH 8.9's first key exchange (`sntrup761x25519-sha512@openssh.com`) and
  does not re-announce host keys after login, so the HASSH is close, not byte-identical. A detector
  that knows the real HASSH for the claimed version can still distinguish the two; closing that needs
  a real OpenSSH front or a wire-level proxy, not `ssh2`. That detector is exactly what we contribute
  back to ARTEX (the co-evolution loop).
- **Wildcard DNS / search-engine labels.** The L7 catch-all analog is handled (above), but SECPTX's
  DNS-level random-subdomain probe, and CyberStrikeAI's ZoomEye/FOFA/Shodan honeypot-label filter,
  are below layer 7 and outside ANTEX's edge; they belong to how the decoy is placed and to GTFO
  detection, not to ANTEX's served content.
- **Commercial / high-interaction detection.** The detectors' own authors concede static signatures
  are ineffective against products with no public fingerprint; ANTEX's value there is behavioural
  consistency, measured in the purple-team loop, not a promise of invisibility.

## Keeping this current

The signature list is a consumable. When a new framework or signature batch is reported, add it to
`honeypot_signatures.test.ts` (with its source) and re-run; change a shipped banner only after
checking it there. Re-read BaaRai/ARTEX's `traffic/` checks at each fork bump the fleet pins.
