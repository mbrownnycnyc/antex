# ANTEX on a Synology NAS (Docker / Container Manager)

Target: DSM 7.2, Container Manager. One image (`deploy/Dockerfile`), four containers: `control`
(console + API + setup wizard), `engine`, `edge`, `decoys`. All state lives in one folder, the data root.

> **Infrastructure as code:** to stand the same four-role stack up declaratively (image ref, ports, TLS
> knobs, secrets, named-volume vs bind data) with clean create/destroy, use the Terraform/OpenTofu module
> at [`../iac/terraform/docker`](../iac/terraform/README.md) instead of the manual Container Manager steps
> below.

## 1. Prepare the NAS

1. Install Container Manager from Package Center.
2. Create the data root and give it to the container user (default uid/gid 1000):
   - File Station: create `/volume1/docker/antex/data` (a different path is fine, see `ANTEX_DATA_ROOT`).
   - SSH (or Task Scheduler > User-defined script, run as root): `chown -R 1000:1000 /volume1/docker/antex/data`.
   - If you prefer your own user, set `ANTEX_UID` / `ANTEX_GID` in `.env` instead (`id <user>` shows them).
3. Ports: the defaults avoid DSM's 80, 443, 5000 and 5001. Console `8950`, edge `8088`, decoys
   `6379` (redis), `2121` (ftp), `2222` (ssh), `8931` (mcp). Change any of them in `.env`.
   The console must stay on your LAN; never forward 8950 from the internet.

## 2. Get the image onto the NAS

Either build on the NAS or build on a workstation and load it.

- On the NAS: copy the whole ANTEX folder (without `node_modules`, `.venv`, `data`) to
  `/volume1/docker/antex/src`. The compose file builds from it (`build: ../..`).
- From a workstation with Docker: `docker build -f deploy/Dockerfile -t antex:0.2 .`, then
  `docker save antex:0.2 | gzip > antex-0.2.tar.gz`, copy it to the NAS and import it in Container Manager
  > Image > Add > From file (or `docker load -i`). Compose then uses the existing `antex:0.2` image.

## 3. Create the project (Container Manager > Project > Create)

1. Project name `antex`; path `/volume1/docker/antex/src/deploy/synology` (or wherever you put the
   two files); source: *Use existing docker-compose.yml*.
2. Optional: copy `.env.example` to `.env` in that folder first and edit it.
3. Next, Next, Done. The project builds/starts `control`, then `engine`, `edge`, `decoys` once control is healthy.
4. `ANTEX_FEATURES` is intentionally not set: production has no mock/demo mode.

Command-line equivalent: `docker compose -f deploy/synology/docker-compose.yml up -d --build`.

## 4. First run: the setup wizard and the setup token

Containers never see a loopback client, so the wizard asks for a one-time setup token.

1. Container Manager > Container > `antex-control-1` > Log. Find the line:
   `ANTEX setup token: <token>` (also stored in `<data root>/setup-token`, mode 0600).
2. Open `https://<nas-ip>:8950` (the console serves HTTPS by default with a self-signed certificate, so
   the browser warns once - accept it; see section 5 for a real certificate). Paste the token, then
   follow the steps: first admin, engagement
   (name, owned domains, rules-of-engagement acknowledgement), protected origin, decoys, approver
   account, review.
3. In the wizard use edge listen `0.0.0.0:8080` (the compose maps it to host port 8088) and decoy hosts
   `0.0.0.0` with the default container ports above.
4. Finish saves the generated policy as a DRAFT in mode `observe`. The token is deleted and every
   `/api/setup/*` route answers 410 from then on.
5. Sign in as the approver, open System > Policy and sign the draft. The edge, decoys and engine
   pick the signed policy up within seconds (edge listeners and decoys start after the first signature).
   Raising the mode to `deceive` is a separate approver action.

The wizard also writes `engine.json` and `setup.json` into the data root; the engine
follows changes of `engine.json` by itself; restart `edge` if you change the trusted proxies.

Starting over (delete all data): System > Accounts > **Delete all data** (admin, password, type ANTEX). The
console stores a request and restarts; at start it backs everything up to `<data>/backups/<time>/` (verified),
deletes the data but keeps `keys/`, `secrets.json` and TLS files, and opens the setup wizard. Backups can be
restored from the same panel. Without the console: `tools/reset-antex-data.sh --data-dir /volume1/docker/antex/data`
(or `tools\Reset-AntexData.ps1`) writes the same request; restart the control container to apply it. `--list`,
`--restore <backup>` and `--cancel` do the rest. The scripts never delete files or stop processes themselves.

## 4a. Where ANTEX is reachable (Surfaces > Decoys > Reachable at)

Inside Docker a container only sees its own 172.x address, never the NAS's LAN IP, so ANTEX needs to be told the
address your network uses. The console then lists, for the console, each inline edge app and every decoy
service, the exact `IP:port` a client connects to (the published host port, not the port inside the container),
and test-connects to each one from the control plane (`OPEN` / `NO ANSWER`). Adjacent decoy nodes answer on their
own LAN IPs and need nothing here.

Set it in any of these places (the first one set wins):

1. **The console**: Surfaces > Decoys > Reachable at, field "LAN address of this host" (operator role).
2. **The setup wizard**: the Decoys step, prefilled with the address your browser used.
3. **`.env`**: `ANTEX_ADVERTISE_HOST=192.0.2.130`, then `docker compose up -d`.

With none of them set, the screen says so and shows the host your browser reached the console on.
`ANTEX_PORT_MAP` (per service, `inside:host`) is filled in by the compose file from `ANTEX_CONSOLE_PORT`,
`ANTEX_EDGE_PORT` and `ANTEX_DECOY_*_PORT`: change the ports in `.env`, not the map.

All charts in the console are drawn in your browser's time zone.

## 5. Health and logs

Every container has a healthcheck (control `/api/health`, engine `/healthz`, edge and decoys a liveness
file). Logs rotate (10 MB x 5 per container). The event log in the data root rotates to `events.jsonl.1` at 64 MB.

### HTTPS for the console

The console serves **HTTPS by default**. On first start the control container's entrypoint
(`docker/ensure-tls.sh`) generates a self-signed certificate into the data root
(`<data>/tls/console.crt` + `console.key`, TLS 1.2+, key mode 0600) and serves HTTPS with it; the
session cookie is always `Secure`. The certificate is valid for `localhost`, `127.0.0.1` and the
compose service name `control`, so the `engine`, `edge` and `decoys` containers reach the console over
`https://control:8950` and trust that certificate from the shared read-only data volume
(`NODE_EXTRA_CA_CERTS=/data/tls/console.crt`, already set in the compose file). Healthchecks keep working
(they retry over https on loopback). Browsers warn once about the self-signed certificate.

To avoid the browser name-mismatch warning, add your NAS name/address to the certificate's SAN in `.env`
(keep `DNS:control` so the split roles still verify it), then restart `control` after deleting the old
`<data>/tls/console.*`:

```
ANTEX_TLS_SAN=DNS:control,DNS:nas.example.lan,IP:192.0.2.130
```

**Option A - bring your own certificate** (recommended for anything beyond a lab). DSM's own certificates
(Control Panel > Security > Certificate > Action > Export) are stored under
`/usr/syno/etc/certificate/_archive/<id>/` (`fullchain.pem`, `privkey.pem`; the active one is named in
`/usr/syno/etc/certificate/_archive/DEFAULT`). Copy them (do not mount the DSM folder) to
`/volume1/docker/antex/certs` and make the key readable by the container user:
`chown 1000:1000 privkey.pem; chmod 600 privkey.pem`. Re-copy after DSM renews it and restart `control`.

1. In `docker-compose.yml` uncomment the `/certs` mount and the two `ANTEX_TLS_CERT`/`ANTEX_TLS_KEY` lines
   of `control` (these override the auto-generated certificate).
2. The other roles reach the console by the name `control`; the DSM certificate will not list that name, so
   either add `control` to the certificate's SAN, or keep the auto-generated certificate for inter-service
   traffic and put the DSM certificate only in front of the console with a reverse proxy (Option B).
3. Restart the project and open `https://<nas-ip>:8950`.

**Option B - DSM reverse proxy** (terminate TLS at DSM, leave the console on its default). Control Panel >
Login Portal > Advanced > Reverse Proxy, forward to `https://<nas>:8950` (the console is HTTPS). The
session cookie is already `Secure`. If you instead disable the console's own TLS (see below) and forward to
`http://<nas>:8950`, the cookie gets `Secure` from the proxy's `X-Forwarded-Proto: https`, or set
`ANTEX_COOKIE_SECURE=1` on `control`.

**Opt out (plain HTTP).** Set `ANTEX_TLS_DISABLE=1` on `control` (uncomment it in the compose file) AND
change the `engine`, `edge` and `decoys` `ANTEX_CONTROL_URL` back to `http://control:8950` and drop their
`NODE_EXTRA_CA_CERTS`. With a mismatch (console on http, roles on https or vice versa) the roles log
`ingest failed: fetch failed` and never receive a policy.

## 6. Upgrades and rollback

1. Back up the data root (below).
2. New code: replace the `src` folder (or load the new image tagged e.g. `antex:0.3` and set
   `ANTEX_VERSION=0.3`), then Project > Action > Build, then Start (or `docker compose up -d --build`).
3. State is in the data root, so a rebuilt container loses nothing. Sessions end on restart (sign in again).
4. Rollback: set the previous `ANTEX_VERSION` / restore the previous source, and restore the data root
   backup if a state migration misbehaved.

## 7. Backup

- Hyper Backup: add `/volume1/docker/antex/data` (the whole data root) to a backup task; daily is plenty.
  It holds `control-state.json` (drafts, approvals), `users.json` (scrypt hashes), `keys/policy-signing.pem`
  (the policy signing key, 0600), `secrets.json`, `events.jsonl`. Treat the backup as secret.
- Restore: stop the project, restore the folder, fix ownership (`chown -R 1000:1000`), start.
- Losing `keys/` means previously signed policies no longer verify: draft and sign again.

## First-run smoke test

After the first `docker compose up`, walk [SMOKE-TEST.md](SMOKE-TEST.md) on the NAS: it lists the checks that could not run on the development workstation (Docker build/run and the bash scripts).
