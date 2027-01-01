<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/antex-white.png">
    <img alt="ANTEX" src="assets/logo/antex.png" width="120">
  </picture>
</p>

<h1 align="center">ANTEX</h1>

<p align="center"><b>Blue &middot; inline</b> &mdash; layer-7 deception for LLM-driven attackers: real clients get real answers, an adversary gets breadcrumbs, traps and shadow responses.</p>

---

ANTEX is a deception platform that defends systems **you own** against automated, LLM-driven
attack harnesses (ARTEX, Cairn, Strix, PentAGI, HexStrike, CyberStrikeAI and whatever replaces them
next month). It does not try to out-detect a mutating attacker by its TTPs; it attacks the one thing
every one of them shares: **a language model that has to read what your systems say back, believe
it, and decide what to do next.** It is the Blue component of the Morrigan apparatus, built to be run
against the Red `../ARTREKHA` / `../ARTEX` fleet in a purple-team loop.

Status: **implemented, lab-tested** (2026-11-29). tests passing (platform + engine), typecheck clean,
console built. Not yet run against live ARTEX cells (Phase 0 range). See `platform/README.md`.

> Note: `docs/RULES-OF-ENGAGEMENT.md` is binding and should be read before building anything: no
> hack-back, no soliciting or using attacker credentials, deception only for `suspect`/`confirmed`
> clients, defender-owned names only. The numbers below are results **reported by other research
> groups** &mdash; not ANTEX's own results, and not reproduced here (see `docs/RESEARCH.md` for the
> full list and sources): source-planned lures took ARTEX from 20/40 real compromises to 0/40 and got
> it to report a planted secret as genuine in 30/120 runs (Gingerbread House, arXiv 2611.07611);
> LLM-generated consistent decoys took frontier attackers from 29/60 exploitable pairs to 0/60
> (AgentSnare, arXiv 2607.26998); a sentinel endpoint with stateful escalation got agents to hand over
> their own API key in 18.8% of runs (AgentTrap, arXiv 2610.02869).

---

## Key Capabilities

1. **Edge classifier & deception proxy (`platform/src/edge`)**
   - D1-D5 client classifier in front of a reverse proxy: real clients pass through to real answers;
     `suspect`/`confirmed` clients get breadcrumbs, 429 shaping and shadow routing.
   - MCP decoys require a model declaration (D5) to separate agents from humans.
2. **Narrative flag trail (`platform/src/narrative`)**
   - A README, five decoy vulnerabilities, scoring and hints, a completion path, RoE expiry and a
     `/submit` endpoint &mdash; a self-contained story that keeps an attack agent busy and legible.
3. **Token sponge (`platform/src/sponge`)**
   - S1 token-dense documents sized under the agent's context cap, to burn budget and attention.
4. **Service decoys (`platform/src/decoys`)**
   - 16 service decoys: SSH, Redis, FTP, MCP, SMB, RDP, SQL databases and web services.
   - All services of a decoy node show one machine: the same files, accounts, processes, logs and clock.
     What a careful attacker can still notice is listed in `platform/README.md`.
5. **Response coupling (`platform/src/respond`)**
   - Hooks in `off` / `observe` / `act` modes, with verification, so deception can escalate with
     confidence in the classification.
6. **Belief-ladder learning (`platform/src/learn`)**
   - A belief ladder and scorecard with Thompson sampling over signed deception variants.
7. **Governed control plane (`platform/src/control`)**
   - Two-person Ed25519 policy signing, RBAC, a canary registry, ingest, edge sync and ECS export.
     Same auth contract and shared UI as the ARTREKHA console.
8. **Shadow data plane (`engine/`)**
   - Tarpit, drip, a GraphQL surface and a hardened shell emulator behind the deception layer.
9. **Obsidian Command console (`web/`)**
   - React console in the blue Obsidian Command design (ARTREKHA is the red variant).
10. **Feeds to GTFO and ARTREKHA**
   - Sends containment signals and its event record to GTFO (`ANTEX_GTFO_URL`), and survives an outage.
   - Tells ARTREKHA which techniques are in force, as drafts that a person reviews: `docs/INTEL-CYCLE.md`.
     Leave `ANTEX_ARTREKHA_URL` unset for blind tests.

Design docs, in reading order: `docs/PLAN.md` (architecture, components, phases, evaluation against
ARTEX), `docs/TECHNIQUES.md` (technique catalogue with MITRE ATLAS mapping),
`docs/RULES-OF-ENGAGEMENT.md`, `docs/RESEARCH.md`, and `config/antex.example.yaml` (the deception
policy an operator signs).

---

## Quick Start (Local Workstation)

Everything runs from the project venv (`.venv`: a Python venv with Node 26.4.0 installed by nodeenv);
no global Node or packages.

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install nodeenv
.venv\Scripts\python -m nodeenv --python-virtualenv --node=26.4.0 --prebuilt
. .venv\Scripts\Activate.ps1
npm install; npm run build; npm test
.\tools\Start-AntexLab.ps1 -Fresh -Simulate     # console https://127.0.0.1:8950 (dana operator / lee approver)
```

The `tools/range/` Phase 0 range brings up vulnerable apps, ANTEX and scripted clients in containers
for an end-to-end exercise (`tools/README.md`).

---

## Deployment Targets

**ANTEX can front any service** &mdash; the Matrix server in the architecture site is only an example.
It sits inline at layer 7 in front of the application you want to defend.

`deploy/Dockerfile` builds one image; the role is the command (`control` | `edge` | `engine` |
`decoys` | `all`). The control console serves **HTTPS by default**: on first start the entrypoint
(`docker/ensure-tls.sh`) generates a self-signed cert into the data dir and serves HTTPS with it
(session cookies `Secure`). Optional knobs: `ANTEX_TLS_DISABLE=1` (serve plain HTTP behind a reverse
proxy), `ANTEX_TLS_CN`, `ANTEX_TLS_SAN`, or supply your own `ANTEX_TLS_CERT` + `ANTEX_TLS_KEY`. In the
split compose files the `engine`/`edge`/`decoys` reach the console over `https://control:8950`. See
`deploy/.env.example` and `deploy/synology/README.md` section 5.

The `.claude/skills/antex-runbook` skill interviews you and writes the INTERNAL (own lab or internal
host) and EXTERNAL (internet-facing app behind an existing proxy or CDN) deployment runbooks.

ANTEX is evaluated by pointing `../ARTREKHA` cells at an ANTEX range: every ANTEX technique has a
matching ARTEX steering control in `../ARTREKHA/docs/steering/ARTEX-STEERING-PLAN.md`, and each
release of either is measured against the other.

---

## Contributing

Contributions are welcome on GitHub &mdash; open an issue or a pull request. See **[CONTRIB.md](CONTRIB.md)**.

## License

Released under the **[WTFPL](LICENSE)** (Do What The Fuck You Want To Public License, Version 2).
