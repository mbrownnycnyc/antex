# ANTEX diagrams (HTML + SVG)

Open the `.html` files in a browser. They use the design system of
[cathrynlavery/diagram-design](https://github.com/cathrynlavery/diagram-design) (MIT, default tokens);
the shared drawing kit is `diagramkit.py` (byte-identical with ARTREKHA's copy in
`../../../ARTREKHA/docs/fleet/diagrams/`).

| File | Status | Shows |
|------|--------|-------|
| `antex-architecture.html` | **As built (2026-11-29)** | Data flows between control, edge, engine and decoys: requests, events, policy sync, config reads. Start here. |
| `antex-c4-container.html` | **As built** | The same topology as deployed on a Synology NAS: the four compose services, ports, read-only mounts, the data volume. |
| `antex-c4-component.html` | **As built** | Inside the edge process: listener, classifier, router, policy sync, narrative, event emitter. |
| `antex-c4-context.html` | Planning stage, still holds | ANTEX with the people and systems around it. |
| `antex-client-states.html` | Planning stage, still holds | The one-way client states (normal, suspect, confirmed, blocked) and their signals. |
| `antex-flag-trail.html` | Planning stage, still holds | The flag-trail narrative. |
| `antex-learning-loop.html` | Planning stage, still holds | Belief ladder, scorecard and the bandit over signed variants. |
| `engage-coverage.html` | Computed | MITRE Engage coverage. |

Rebuild the three as-built diagrams (Python in a venv; the script prints its geometry check and exits
non-zero on an error):

```powershell
Set-Location docs\diagrams
..\..\.venv\Scripts\python.exe -I build_diagrams.py
```

## What changed from the planning-stage drawings

The first versions were drawn before the code existed. The as-built diagrams differ in these ways:

- **One image, four roles.** `control`, `edge`, `engine` and `decoys` are the same TypeScript image started
  with a different role (`platform/src/main.ts`). The plan showed Go services and Cowrie.
- **Respond and learn live in the control plane**, not in separate `antex-respond` and `antex-learn`
  containers. Response hooks call operator URLs from the control plane; the learner's posteriors reach the edge
  through the policy sync.
- **Narrative and sponge run inside the edge process.** The engine is the shadow data plane (tarpit, drip,
  GraphQL, shell responses); there is no per-attacker container.
- **Roles authenticate to control with a shared ingest token** (`/api/ingest`, `/api/edge/sync`,
  `/api/canary/hit`) and read `secrets.json` and the wizard's config from a shared data volume, mounted
  read-only for everything except control.
- **The edge sees HTTP only.** No TLS or JA4 inside it; terminate TLS in front.
- **Deployment** is the Container Manager project in `deploy/synology/` (not drawn at planning time).

## Validation

The diagram-design validators (`self_check.py`, `verify_geometry.py`) were not available when these were
built. `diagramkit.py` runs its own check instead: labels on nodes, labels, or arrow lines; arrows through
node boxes; diagonal arrows; node text that may not fit; arrow crossings (warnings). All three as-built
diagrams pass with no errors or crossings. Re-run the diagram-design validators when you have a checkout.
