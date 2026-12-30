# Discovery (read-only)

| What | How | Use |
|---|---|---|
| ANTEX health | `GET <console>/api/health` (`signed_policy`, `mode`) | expected result of G1 and G5 |
| Setup state | `GET <console>/api/auth/status` (`wizard`, `features.mock`) | the wizard phase is needed or not; `mock` must be false |
| Deployed revision | the image tag or pin in the deployment repository against `git log` | every feature in the runbook exists there |
| Roles | compose file or service definition | `ANTEX_ENGINE_URL` is set for `edge` **and** `decoys`; `ANTEX_CONTROL_URL` uses https when the console does |
| Trusted proxy | `ANTEX_TRUST_XFF` or `setup.json` | the proxy's address as ANTEX sees it |
| Application | its proxy configuration and its own docs | upstream URL, health path, WebSockets, body sizes, timeouts |
| Free ports | the host's service definitions | decoy ports that do not collide |
| Domains | the owner's DNS zone files or IaC | `owned_domains`; decoy names stay inside them |
| Monitors and API clients | monitoring configuration, access-log summary | allowlist and benign gate |
| SIEM | log shipper configuration | where events go |

Ask the owner to run anything that needs a login. Do not send requests to decoys or sentinel paths from
the workstation: that marks its address as an attacker. Do not copy access logs into the runbook.
