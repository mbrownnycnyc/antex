# First-run smoke test on the Synology NAS (ANTEX)

Run this once on the NAS after the first `docker compose up`. These are the checks that could not
run on the development workstation (no Docker engine there, and bash was never executed there).
Every step says what you should see; stop at the first mismatch and keep the output.

Shell: SSH into DSM as an admin user, then `sudo -i` (bash). PowerShell forms are given where a
Windows client is used.

## Gates: run these first (about 5 minutes)

| Gate | Command | Pass | If it fails |
|------|---------|------|-------------|
| G1 engine | `docker version --format '{{.Server.Version}}'` and `docker compose version` | Engine 24+, Compose 2.x. | Update Container Manager or install the compose plugin. |
| G2 ports | `ss -ltn \| grep -E ':(8950\|8088\|6379\|2121\|2222\|8931) '` (empty is good) | Empty. | Set the clashing port in `.env` (`ANTEX_CONSOLE_PORT`, `ANTEX_EDGE_PORT`, `ANTEX_DECOY_*_PORT`), and use the same decoy ports in the wizard. A NAS that already runs Redis/FTP/SSH on those ports needs different decoy ports. |
| G3 outbound | `docker pull node:24-bookworm-slim` | Pulls. | The image build needs Docker Hub access. |

Things to know before you start:
- ANTEX fronts an application you already run: the wizard asks for its upstream URL (for example `http://<nas-ip>:<app-port>`). The edge must reach it from inside the container network, so use the NAS LAN IP, not `127.0.0.1`.
- The edge listens on `0.0.0.0:8080` inside the container (published as `ANTEX_EDGE_PORT`, default 8088). Keep that address in the wizard.
- Deception stays off until a second person signs the policy; the wizard starts in `observe`.
- Everything lives under `/volume1/docker/antex/data` (accounts, signed policy, secrets, events). Hyper Backup that folder.

## Step-by-step

| # | Do | Expect |
|---|----|--------|
| 1 | `mkdir -p /volume1/docker/antex/data && chown 1000:1000 /volume1/docker/antex/data` | Directory exists, owned by 1000:1000 (or the ANTEX_UID/GID you set). |
| 2 | Copy the repo to `/volume1/docker/antex/src`, then `cd /volume1/docker/antex/src/deploy/synology && cp .env.example .env` | `.env` present; edit ports only if 8950/8088/2121/2222/6379 clash. |
| 3 | `docker compose config -q && echo CONFIG_OK` | `CONFIG_OK` (validates interpolation against your `.env`). |
| 4 | `docker compose build` | Image `antex:0.2` builds; no errors. Note the build time. |
| 5 | `docker compose up -d && docker compose ps` | `control` becomes `healthy` within ~60 s; `engine`, `edge`, `decoys` may restart until the wizard writes a policy (expected). |
| 6 | `docker compose logs control \| grep 'ANTEX setup token'` | Exactly one line `ANTEX setup token: <token>`. Also in `/volume1/docker/antex/data/setup-token`. |
| 7 | Browser: `http://<nas-ip>:8950` | The setup wizard (not a login card, no MOCK toggle). Enter the token; complete admin, engagement + RoE, origin, decoys, approver, review. |
| 8 | Sign in as the approver, System > Policy, sign the draft | Policy shows VERIFIED; header mode OBSERVE. |
| 9 | `docker compose ps` | All four services `healthy` / running; `docker compose logs edge \| tail` shows `edge[...] listening`. |
| 10 | `curl -s http://<nas-ip>:8088/ -o /dev/null -w '%{http_code}\n'` (PowerShell: `(Invoke-WebRequest http://<nas-ip>:8088/ -SkipHttpErrorCheck).StatusCode`) | The protected origin's normal response code: a normal client is proxied, not deceived. |
| 11 | `docker compose restart && sleep 20 && docker compose ps` | No wizard on reload, accounts and VERIFIED policy persist. |
| 12 | `bash tools/reset-antex-data.sh --help` then `bash tools/reset-antex-data.sh --data-dir /volume1/docker/antex/data --what-if` | Help prints; what-if prints the planned request and changes nothing (the script never deletes files or stops processes; the console applies requests at start). |
| 13 | Optional TLS: put `cert.pem` + `key.pem` in `/volume1/docker/antex/certs`, uncomment the certs mount and `ANTEX_TLS_*` in the compose file, `docker compose up -d` | `https://<nas-ip>:8950` serves the console; healthcheck stays healthy. |

Report back: the output of any failed step plus `docker compose logs --tail 80 <service>`.
