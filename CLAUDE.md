# CLAUDE.md (ANTEX)

ANTEX is a deception platform against LLM-driven attack harnesses. Plan: `docs/PLAN.md`,
`docs/TECHNIQUES.md`, `docs/RULES-OF-ENGAGEMENT.md`. Code: `engine/` (shadow data plane),
`platform/` (edge, narrative, sponge, decoys, respond, learn, control; see `platform/README.md`),
`web/` (console, the Obsidian Command design in blue; ARTREKHA is the red variant - see
`../ARTREKHA/DESIGN.md`). Server code is TypeScript run by Node type stripping, with one runtime dependency (`ssh2`, SSH decoy)
(no parameter properties or enums: `erasableSyntaxOnly`).

- Toolchain lives in `.venv` (Python venv + Node 26.4.0 via nodeenv): `. .venv\Scripts\Activate.ps1`,
  then `npm test`, `npm run typecheck`, `npm run build`. Never use the global Node.
- Local lab: `tools\Start-AntexLab.ps1 -Fresh -Simulate`; screenshots: `tools\shoot_console.py`.

- `docs/RULES-OF-ENGAGEMENT.md` is binding: no hack-back, no soliciting or using attacker
  credentials, deception only for `suspect`/`confirmed` clients, defender-owned names only.
- Sibling repos: `../ARTEX` (attacker harness under test, do not modify from here) and
  `../ARTREKHA` (governed ARTEX fleet + ARTEX steering; the evaluation harness for ANTEX).
- Workspace rules: PowerShell 7 only, Python only in a venv, ASCII-only code and logs.
