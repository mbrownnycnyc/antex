# Contributing to ANTEX

ANTEX is a deception platform against LLM-driven attack harnesses: an edge classifier, a shadow data
plane, a flag-trail narrative, decoy listeners, response hooks and a learning loop, with a console in
the blue variant of the Obsidian Command design (ARTREKHA, `../ARTREKHA`, is the red variant). Read
`README.md`, `platform/README.md`, `docs/PLAN.md`, `docs/TECHNIQUES.md` and
`docs/RULES-OF-ENGAGEMENT.md` first.

> **Where to contribute:** this project's public home is **GitHub**. Open an issue or a pull request
> here, against the `main` branch. This guide is written for the GitHub workflow; everything you need
> as a contributor is in this repository.

## Ground rules

1. **`docs/RULES-OF-ENGAGEMENT.md` is binding.** No hack-back. Never solicit, store or use attacker
   credentials. Deception applies only to clients classified `suspect` or `confirmed`: a `normal`
   client must always reach the real application untouched. Decoys and lures use defender-owned names
   only. A change that weakens any of these is rejected, however useful it looks.
2. **Deception is opt-in and signed.** Mode never defaults to `deceive`. A policy goes live only when a
   second person signs the drafter's policy (Ed25519, two-person rule). Respond hooks default to
   `observe`/`off`; `act` is explicit.
3. **No false positives on real users.** Classifier changes must keep the benign corpus at zero
   deceptions (see the benign gate in `platform/test/`). States only move one way
   (normal, suspect, confirmed, blocked).
4. **No secrets in git, ever.** Not in code, fixtures, docs or commit messages. `.gitignore` covers
   `.env*`, keys, `secrets.json`, `setup-token`, `data/`, logs and backups; do not weaken it or commit
   with `-f`. Any fixture that looks like a key must be obviously fake, and every example address must
   be a documentation placeholder (`example.lan`, RFC 5737 ranges such as `192.0.2.0/24`).
5. **Mock data only behind the feature flag.** `ANTEX_FEATURES=mock` is the only way the MOCK/LIVE toggle,
   demo data and the "Explore with demo data" link appear; production shows none of them. Mock lives
   in `web/src/mock.ts` and is loaded only by dynamic `import()`. LIVE reads only from the server and
   shows proper empty states.
6. **ASCII only** in code, logs, scripts and docs (no emoji or typographic punctuation).
7. **Do not modify ARTEX** (`../ARTEX`). ARTREKHA is the evaluation harness for ANTEX; changes to either
   belong in their own repos.

## Toolchain

The server is TypeScript that Node runs directly (type stripping), so it must stay erasable: no
parameter properties, no enums (`erasableSyntaxOnly`). The server has exactly one runtime dependency,
`ssh2` (pinned, for the SSH decoy; `deploy/Dockerfile` installs it from the lockfile). Do not add more
without a reason as strong; the console (`web/`) has its own.

Node runs from a Python venv with Node installed by `nodeenv`; never the global Node, and Python only
inside a venv:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install nodeenv
.venv\Scripts\python -m nodeenv --python-virtualenv --node=26.4.0 --prebuilt
.venv\Scripts\Activate.ps1
npm ci
```

Linux/macOS: `source .venv/bin/activate` instead of `Activate.ps1`.

## Everyday commands

| Task | Command |
|------|---------|
| Typecheck (platform, engine, web) | `npm run typecheck` |
| Tests (platform + engine) | `npm test` |
| Build the console | `npm run build` |
| Local lab with simulated attackers | `pwsh tools/Start-AntexLab.ps1 -Fresh -Simulate` (bash: `tools/start-antex-lab.sh --fresh --simulate`) |
| Lab beside a running console | add `-ControlListen 127.0.0.1:8952 -EdgeListen 127.0.0.1:18088 -PolicyFile <shifted-ports.yaml>` |
| Delete local data (fresh wizard) | `pwsh tools/Reset-AntexData.ps1 -DataDir ./data -Confirm:$false`, then restart (bash: `tools/reset-antex-data.sh --data-dir ./data --yes`); or System > Accounts > Delete all data |
| Screenshots | `tools/shoot_console.py` (Playwright from the venv, `channel="chrome"`) |

Every behaviour change needs a test (`platform/test/`, `engine/test/`; the node test runner). Keep the
suite green. Tests must not depend on the network or on fixed ports other than loopback ones they bind
themselves.

## Console conventions

- Design tokens come from `../ARTREKHA/DESIGN.md` (blue primary here). Take chart colours from the CSS
  tokens; do not hard-code them.
- `web/src/shared/*` is **byte-identical with `../ARTREKHA/web/src/shared/*`**. Change both copies in the
  same change and run `tools/Test-SharedUi.ps1` (or `tools/test-shared-ui.sh`). Differences between
  the products go through props, not forks.
- Drill-downs are hash routes (`web/src/route.ts`): every chart click sets params or navigates, every
  entity mention is a link, Back works, and active filters show as removable chips.
- No horizontal scroll at 390px width.

## Deployment and scripts

- Deployment is by container (a Docker Compose stack under `deploy/`, plus the Dockerfile). The edge
  must listen on `0.0.0.0` inside its container; decoy ports in the wizard must match the compose
  port mappings.
- **Every operator script ships in two forms**: PowerShell 7 (`.ps1`) and bash (`.sh`, LF endings,
  `set -euo pipefail`, `--help`), with the same options and safety checks.
- Anything that deletes data must back it up first, refuse while the service is running, and never kill
  processes for the user.
- Run `deploy/SMOKE-TEST.md` (gates first) for any change to compose, the Dockerfile or the wizard,
  and say in the pull request what you could not run. Keep all example addressing to documentation
  placeholders.

## Pull requests

- Fork the repository (or, if you have write access, work on a topic branch), then open a pull
  request against `main`. `main` is protected; changes land through PRs.
- Keep commits small, with a message that says *why*.
- Commit only what you changed (`git add <paths>`, not `-A` over a dirty tree) and never data, logs,
  backups, keys or `.env` files.
- Add or update tests for every behaviour change and run the full suite green before opening the PR.
- Update docs with the code: `README.md`, `platform/README.md` and `docs/PLAN.md`.
- Say in the PR description what you could not test.
