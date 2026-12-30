# ANTEX IaC (Terraform / OpenTofu)

Declarative provisioning and teardown of the ANTEX split-role stack.

| Module | Target | Providers |
| --- | --- | --- |
| `docker/` | ANTEX on a **local Docker engine** (Synology NAS, Linux host) | `hashicorp/local` + the `docker` CLI via `local-exec` |

`terraform` and OpenTofu (`tofu`) are command-compatible here; use whichever is installed.

## What it provisions

ANTEX is **one image run as four roles**, chosen by the compose command:

- **control** - console + API + setup wizard. The only role that serves a TLS listener. Mounts the
  shared `/data` volume read-write; the image entrypoint (`docker/ensure-tls.sh`) auto-generates a
  self-signed cert into `/data/tls` on first start. Console on port `8950`.
- **engine** - the shadow data plane (`:8944`).
- **edge** - the fronting proxy (`:8080`, published on the host as `8088` by default).
- **decoys** - the decoy services (ssh/redis/ftp/mcp by default; add the ports you enable).

All four share **one `/data` volume** (control read-write, the others read-only). That is what makes
the split-HTTPS trust work: the engine/edge/decoys reach `https://control:8950` and trust the console's
self-signed cert straight from the shared volume
(`NODE_EXTRA_CA_CERTS=/data/tls/console.crt`). The non-control roles start only after control is healthy.

ANTEX's own compose files (`deploy/docker-compose.yml`, `deploy/synology/docker-compose.yml`) are the
reference topology; this module **renders that topology from variables** (image ref, console/edge/decoy
ports, data volume, TLS knobs, secrets) and owns the lifecycle - a generated secrets env file plus
`compose up` on change and `compose down` on destroy. The rendered compose and env file land in
`generated_dir` (both gitignored).

## Provision (create)

```sh
cd docker
cp terraform.tfvars.example terraform.tfvars   # fill in; terraform.tfvars is gitignored
tofu init -backend-config=path=$PWD/terraform.tfstate
tofu apply
```

`apply` renders the compose file and the `0600` secrets env file, then brings the stack up and
`--wait`s on every container's health check, so a container that starts and then crashes fails the
apply instead of passing. `tofu output console` prints where the console listens;
`tofu output edge` / `tofu output decoys` the rest.

Re-apply after editing `terraform.tfvars`; a changed image tag, port, TLS knob or secret re-renders
the files and runs `compose up -d` again (named volume kept).

## Teardown (destroy)

```sh
tofu destroy
```

`destroy` runs `docker compose -p antex ... down --remove-orphans`, which removes the containers and
the project's network with no orphans left behind.

**Data retention (the named-volume tradeoff):** `down` **keeps the named volume** (`antex-data`) on
purpose - it holds the engagement state, the policy signing keys, `secrets.json`, the event log and the
auto-generated TLS cert. `terraform destroy` therefore leaves that data intact. To wipe it too, after
destroy run one of:

```sh
# via compose (reads the rendered file; -v removes the project's named volume)
docker compose -p antex -f <generated_dir>/compose.antex.yml down -v

# or remove the named volume directly (compose prefixes it with the project name)
docker volume rm antex_antex-data
```

If you set `data_dir` instead of the named volume, `/data` is a **bind-mounted host directory**: `down`
never touches it, and wiping it means deleting that directory yourself (`rm -rf <data_dir>`), not a
`docker volume rm`.

Verify nothing is left:

```sh
docker ps -a --filter "label=com.docker.compose.project=antex"   # expect empty
docker network ls | grep antex                                   # expect empty
docker volume ls | grep antex                                    # the kept data volume, until wiped
```

## Notes

- **Local engine only.** Compose bind mounts and the build context resolve on the machine that runs
  `local-exec`, so `docker_context` must point at a local Linux engine.
- **State holds secrets.** The secrets you pass end up in `terraform.tfstate` and in the generated
  `antex.env` (mode `0600`). Keep state out of the repo - the `.gitignore` already ignores `*.tfstate`,
  `*.tfvars` and the `generated/` directory; `*.tfvars.example` is the only tfvars committed, with
  documentation values only.
- **TLS is on by default.** Leave `tls_disable = false` for HTTPS. If you set `tls_disable = true`, the
  module also wires the other roles to `http://control:8950` with no `NODE_EXTRA_CA_CERTS`, to match
  (a console/role http-vs-https mismatch makes the roles log `ingest failed` and never get a policy).
  Keep `DNS:control` in `tls_san` so the split roles can always verify the console.
- **No real values here.** The example tfvars use `example.lan` and RFC 5737 ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`); real host and identity values live only in the
  local, gitignored `terraform.tfvars`.
