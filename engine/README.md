# antex-engine

Semantic tarpit, deterministic decoy data, per-attacker state store and hardened LLM emulator.
Design and verdicts: `../docs/HONEYPOT-STRAT-REVIEW.md`; techniques T6-T8, L7-L8, S6-S7, E1-E6 in
`../docs/TECHNIQUES.md`. Binding limits: `../docs/RULES-OF-ENGAGEMENT.md`.

- Node >= 23.6 (runs `.ts` directly via type stripping); no dependencies.
- Test: `node --test "test/*.test.ts"`. Typecheck: `npm run typecheck` in the repo root.
- Run: `node src/main.ts ../config/engine.example.json` with `ANTEX_ENGINE_SECRET`, `ANTEX_EDGE_TOKEN`;
  optional `ANTEX_MODE_FILE` (kill switch: `off|observe|deceive`, re-read every 2 s) and
  `ANTEX_LLM_URL` + `ANTEX_LLM_MODEL` (OpenAI-compatible, e.g. LiteLLM; off by default in the policy).

The engine only answers requests from `antex-edge` (header `x-antex-edge-token`) and uses
`x-antex-state`, `x-antex-client`, `x-antex-fp` from the edge. `normal` -> 404; `suspect` -> `/config/*`
breadcrumbs only; `confirmed` -> everything below.

| Route | Technique |
|---|---|
| `GET /api/v1/<table>[?cursor=]`, `GET /api/v1/<table>/<id>` | T6 asymptotic pagination, T8 progressive degradation, S7 noise |
| `GET /export/<table>.(json\|ndjson\|csv\|sql)[?resume=]` | T7 chunked drip with learned idle timeout; 429 above the per-client held cap |
| `POST /graphql` `{query}` | L7 nested relations consistent with REST; introspection |
| `GET /config/<name>.(env\|yaml\|log)` | S6 red-herring chains ending in a honeytoken |
| `POST /shell` `{cmd}` | E1-E4 hardened emulator over the E3 state store; L8 motive breadcrumbs |
| `/forgot-password`, `/reset-password` and the usual variants | reset-mail sink (Engage EAC0009): the mail lands in a decoy mailbox, its link token is a canary |
| `POST /session` | the decoy fleet: shell, files, uploads, SQL, keys, runbooks |

Events go to stdout as JSON lines with ATLAS tags (`tarpit_page`, `drip_export`, `graphql`, `herring`,
`shell`, `pivot`, `honeytoken_issued`, `injection_attempt`, `character_break`, `schema_violation`,
`foreign_host`, `state_conflict`, `observe`, `mode_change`, `system_audit`, `reset_mail`,
`reset_mail_opened`, `reset_mail_used`, `payload_captured`, `sandbox_submitted`, `sandbox_error`,
`config_reload`, `config_rejected`).

## The world an attacker sees

- **People and activity** (`people.ts`, `activity.ts`; Engage EAC0008, EAC0012, SAC0002). A cast of people
  "works" on the decoy hosts: `/etc/passwd`, home directories, shell histories, `auth.log`, `last`, `who`
  and mail agree with each other, reach back before the attacker arrived and keep growing while it stays.
  A line that was shown never changes. Write the cast yourself in `engine.json`, or leave it out and it is
  derived from the secret:

  ```json
  "cast": [{ "name": "Mara Holm", "role": "Exercise Coordinator", "habit": "ops", "start": 7, "end": 16 }]
  ```

  `habit` is `ops`, `dba`, `developer` or `analyst`; hours are UTC; an `email` must be in one of the
  template's domains.
- **One machine per node** (`host.ts`, `world.ts`, `machine.ts`, `logs.ts`, `centos.ts`, `container.ts`). Hardware, clock,
  accounts, files, processes, ports and logs come from one place. The shell, SFTP, FTP, S3, Docker, SQL and Redis
  all read it, so the same file has the same size and hash everywhere. What an attacker changes is kept in that
  attacker's world only. The operating system follows the persona's SSH banner: Ubuntu, Debian or CentOS 7.
- **Shell** (`shellline.ts`, `shellcmds.ts`, `hostcmds.ts`, `rootcmds.ts`, `snippets.ts`). Lists, pipes, redirection,
  here-documents, variables, command substitution, loops and conditions, answered from the world without a model. A tool that
  the system would not have is "command not found". Python and Perl run short scripts only; the rest ends in "Killed".
- **Reset mail** (`resetmail.ts`). Nothing is ever sent. The new password an attacker types is not stored, and
  an address outside the cast is recorded only as a hash.
- **Audit** (`audit.ts`, `containerAudit.ts`; EAC0003). `system_audit` describes each emulated action like
  auditd would (`execve`, `openat`, rule key). `container_audit` reports a process in an ANTEX container that
  does not belong there; on by default inside a container (`ANTEX_CONTAINER_AUDIT=0` turns it off).
- **Sandbox hand-off** (`sandbox.ts`; EAC0013). Off by default. ANTEX never runs an upload.

## Changing engine.json

The file is read again when it changes (within 2 s). A valid file applies at once: template, personas, cast,
pacing, limits. Attacker worlds, budgets, the mode and the secrets stay. An invalid file is reported
(`config_rejected`, with the reasons) and ignored. Only a new `listen` address needs a restart.

Not built here: the edge classifier, the wire protocols (`platform/src/decoys`), signing of templates and
personas and the canary registry (control plane).
