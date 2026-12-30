---
name: antex-runbook
description: Interview the owner, discover their environment read-only, then write and build the step-by-step PDF runbooks for putting ANTEX in front of an application - RUNBOOK_INTERNAL (own lab or internal host) and RUNBOOK_EXTERNAL (an internet-facing application behind an existing proxy or CDN). Use when someone wants to set up, deploy or roll out ANTEX, protect an application with it, add decoys to a network, or asks for an ANTEX runbook, guide or PDF.
---

# ANTEX deployment runbooks

Produces one or both of these per engagement:

- `RUNBOOK_INTERNAL.md` / `.pdf`: ANTEX in front of an application on the owner's own network,
  tested there first (`observe`, then `deceive` against the owner's own test clients).
- `RUNBOOK_EXTERNAL.md` / `.pdf`: the same ANTEX for an internet-facing application behind the
  existing firewall, proxy or CDN, with change control and a rollback that takes one step.

`docs/RULES-OF-ENGAGEMENT.md` is binding for everything a runbook tells a person to do. The owner
runs every step. You never deploy, never sign a policy, never raise the mode, never probe a decoy
from the workstation, and never read a secret value (not even into a variable): a check that needs
a secret becomes a gate that the owner runs.

## Requirements (any OS)

- Python 3.10+ in a venv: `python -m pip install -r requirements.txt`.
- A Chromium-family browser for the PDF (Edge, Chrome or Chromium; found automatically, or `--browser`).
- For diagrams: Java 11+ and `plantuml.jar` (`PLANTUML_JAR` or `-PlantUml`). Without them the PDF shows
  a placeholder where the diagram belongs.
- `scripts/Build-Runbook.ps1` needs PowerShell 7; `scripts/build-runbook.sh` is its bash twin.

## Workflow

Track the steps in `TASKS.md` (repo convention).

1. **Analyze and discover**, read-only, before you ask anything. Run the `analyze-service-architecture`
   skill (same repository): its report is chapter 1 of the runbook and its blockers come before every
   other phase. Then complete it with `references/discovery.md`.
2. **Interview** (`references/interview.md`): at most four `AskUserQuestion` rounds, then one message
   for the values that are left. Skip every question discovery answered.
3. **Scope check.** If the deployed revision lacks something the runbook needs, stop and offer to ship
   it first (branch and MR, the owner merges). Then one short message with the plan: applications,
   decoys, phases, gates, who drafts and who signs. Wait for the confirmation.
4. **Write** from `references/template-internal.md` or `references/template-external.md` with the
   blocks in `references/building-blocks.md`; every "Always" rule must be visible in the result.
   Default place: `docs/runbooks/<engagement>/` in the repository that owns the host's infrastructure.
   Copy `assets/diagrams/` to `<out>/diagrams/`, replace every `{{NAME}}` and reshape to the real
   topology. `<FILL: what>` marks an unknown; the build refuses to print while one is left.
5. **Screenshots** (optional): start a throwaway lab with `tools/start-antex-lab.sh --fresh` or
   `tools/Start-AntexLab.ps1 -Fresh` on free loopback ports and take the console views with
   `tools/shoot_console.py`. Never point it at a real console. Give the owner the stop command that
   the lab prints.
6. **Build**: `scripts/build-runbook.sh <md>` or `scripts/Build-Runbook.ps1 -Doc <md>`. Sections are
   ANTEX blue; a heading that names ARTREKHA is red, one that names GTFO is purple. `--draft` allows
   placeholders.
7. **Verify**: open `<out>/.qa/<name>/sheet.png` and every page that looks wrong; fix and rebuild.
8. **Report**: paths of the files, gates that can be checked already, values you could not verify,
   throwaway labs to stop.

## Rules

- **Exact or explicit.** Every value, command and expected result is real, or it is `<FILL: ...>`.
- **Gates** carry **Pass condition**, **Fail condition** and **Failure tolerance** (build-enforced).
- **Doable as written.** A step uses only identities the operator already holds at that point.
  Everything a step creates has its exact clean-up, and what to do when the clean-up fails.
- **Observe first.** No runbook raises the mode to `deceive` before the benign gate (G4) passed.
- **ASCII only** in Markdown, code and diagrams.
