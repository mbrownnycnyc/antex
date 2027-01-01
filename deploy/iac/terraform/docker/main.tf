# ANTEX split-role stack on a local Docker engine.
#
# ANTEX ships one image run as four roles (control / engine / edge / decoys), described by
# deploy/docker-compose.yml (named-volume dev) and deploy/synology/docker-compose.yml (bind-mount
# NAS). Neither is a single parametrised, named-volume production compose, so this module RENDERS
# that topology from the variables (local.compose) and owns everything around it: a generated
# secrets env file and the lifecycle of the compose project (up on change, down on destroy). The
# rendered compose mirrors the dev file's roles, split-HTTPS wiring, healthchecks and hardening.
#
# local-exec runs under var.shell: PowerShell 7 (Windows/Linux) or POSIX sh/bash (a Linux host, a
# NAS). Single-quote escaping and the exit-code tail differ per shell.
locals {
  posix_shell = length(regexall("(?i)(pwsh|powershell)", var.shell[0])) == 0
  sq_esc      = local.posix_shell ? "'\\''" : "''"
  exit_tail   = local.posix_shell ? "" : "; exit $LASTEXITCODE"

  # Build context: explicit antex_src, else the repo root four levels up from this module.
  antex_src    = var.antex_src != "" ? var.antex_src : abspath("${path.module}/../../../..")
  compose_path = "${var.generated_dir}/compose.antex.yml"
  env_path     = "${var.generated_dir}/antex.env"

  q_compose = "'${replace(local.compose_path, "'", local.sq_esc)}'"

  # Data mount: a plain name is a named volume (kept on destroy); an absolute path is a bind mount.
  use_named_volume = var.data_dir == ""
  data_source      = local.use_named_volume ? var.data_volume : var.data_dir

  # Split-HTTPS: when TLS is on, the non-control roles reach the console over https and trust the
  # console cert from the shared read-only volume. Disabling TLS switches them to http with no CA.
  control_url  = var.tls_disable ? "http://control:8950" : "https://control:8950"
  use_byo_cert = var.tls_cert_file != "" && var.tls_key_file != "" && var.certs_dir != ""

  # Shared secrets -> the 0600 env file, loaded by every role via env_file.
  secret_env = merge({
    ANTEX_SECRET       = var.secrets.antex_secret
    ANTEX_EDGE_TOKEN   = var.secrets.antex_edge_token
    ANTEX_INGEST_TOKEN = var.secrets.antex_ingest_token
    }, var.bootstrap_users != "" ? {
    ANTEX_BOOTSTRAP_USERS = var.bootstrap_users
    } : {}, var.policy_pubkey != "" ? {
    ANTEX_POLICY_PUBKEY = var.policy_pubkey
    } : {}, var.gtfo_url != "" ? {
    ANTEX_GTFO_TOKEN = var.gtfo_token
  } : {})

  # Fields shared by every role (merged into each service below).
  common_service = merge({
    image        = "${var.image}:${var.image_tag}"
    restart      = "unless-stopped"
    read_only    = true
    tmpfs        = ["/tmp"]
    security_opt = ["no-new-privileges:true"]
    cap_drop     = ["ALL"]
    env_file     = [local.env_path]
    logging      = { driver = "json-file", options = { "max-size" = "10m", "max-file" = "5" } }
    }, var.build_image ? {
    build = { context = local.antex_src, dockerfile = "deploy/Dockerfile" }
    } : {}, var.run_as != "" ? {
    user = var.run_as
  } : {})

  # Common non-secret environment for every role.
  base_env = merge({ ANTEX_FEATURES = var.features }, var.advertise_host != "" ? {
    ANTEX_ADVERTISE_HOST = var.advertise_host
  } : {})

  # NODE_EXTRA_CA_CERTS only when the console serves HTTPS (the shared-volume cert path).
  ca_env = var.tls_disable ? {} : { NODE_EXTRA_CA_CERTS = "/data/tls/console.crt" }

  control_env = merge(local.base_env, {
    ANTEX_CONTROL_LISTEN = "0.0.0.0:8950"
    ANTEX_TLS_CN         = var.tls_cn
    ANTEX_TLS_SAN        = var.tls_san
    }, var.tls_disable ? {
    ANTEX_TLS_DISABLE = "1"
    } : {}, local.use_byo_cert ? {
    ANTEX_TLS_CERT = var.tls_cert_file
    ANTEX_TLS_KEY  = var.tls_key_file
    } : {}, var.advertise_host != "" ? {
    ANTEX_PORT_MAP = "8950:${var.console_port}"
    } : {}, var.gtfo_url != "" ? {
    ANTEX_GTFO_URL = var.gtfo_url
    } : {}, var.gtfo_ca_file != "" ? {
    NODE_EXTRA_CA_CERTS = var.gtfo_ca_file
  } : {})

  engine_env = merge(local.base_env, local.ca_env, {
    ANTEX_CONTROL_URL   = local.control_url
    ANTEX_ENGINE_LISTEN = "0.0.0.0:8944"
  })

  edge_env = merge(local.base_env, local.ca_env, {
    ANTEX_CONTROL_URL = local.control_url
    ANTEX_ENGINE_URL  = "http://engine:8944"
    }, var.advertise_host != "" ? {
    ANTEX_PORT_MAP = "8080:${var.edge_port}"
  } : {})

  decoys_env = merge(local.base_env, local.ca_env, {
    ANTEX_CONTROL_URL = local.control_url
    ANTEX_ENGINE_URL  = "http://engine:8944"
    }, var.advertise_host != "" ? {
    ANTEX_PORT_MAP = join(",", [for cp in sort(keys(var.decoy_ports)) : "${cp}:${var.decoy_ports[cp]}"])
  } : {})

  # Container volume mounts: control RW, the other roles read-only; optional read-only certs on control.
  control_volumes = concat(
    ["${local.data_source}:/data"],
    local.use_byo_cert ? ["${var.certs_dir}:/certs:ro"] : [],
  )
  ro_volumes = ["${local.data_source}:/data:ro"]

  healthy_dep = { control = { condition = "service_healthy" } }

  services = {
    control = merge(local.common_service, {
      command     = ["control"]
      environment = local.control_env
      volumes     = local.control_volumes
      ports       = ["${var.console_bind_address}:${var.console_port}:8950"]
      healthcheck = {
        test         = ["CMD", "node", "platform/src/healthcheck.ts", "http://127.0.0.1:8950/api/health"]
        interval     = "30s"
        timeout      = "6s"
        retries      = 3
        start_period = "40s"
      }
    })

    engine = merge(local.common_service, {
      command     = ["engine"]
      environment = local.engine_env
      volumes     = local.ro_volumes
      depends_on  = local.healthy_dep
      healthcheck = {
        test         = ["CMD", "node", "platform/src/healthcheck.ts", "http://127.0.0.1:8944/healthz"]
        interval     = "30s"
        timeout      = "6s"
        retries      = 3
        start_period = "60s"
      }
    })

    edge = merge(local.common_service, {
      command     = ["edge"]
      environment = local.edge_env
      volumes     = local.ro_volumes
      ports       = ["${var.edge_port}:8080"]
      depends_on  = local.healthy_dep
      healthcheck = {
        test         = ["CMD", "node", "platform/src/healthcheck.ts", "alive"]
        interval     = "30s"
        timeout      = "6s"
        retries      = 3
        start_period = "60s"
      }
    })

    decoys = merge(local.common_service, {
      command     = ["decoys"]
      environment = local.decoys_env
      volumes     = local.ro_volumes
      ports       = [for cp in sort(keys(var.decoy_ports)) : "${var.decoy_ports[cp]}:${cp}"]
      depends_on  = local.healthy_dep
      healthcheck = {
        test         = ["CMD", "node", "platform/src/healthcheck.ts", "alive"]
        interval     = "30s"
        timeout      = "6s"
        retries      = 3
        start_period = "60s"
      }
    })
  }

  compose = merge({
    name     = var.project_name
    services = local.services
    }, local.use_named_volume ? {
    volumes = { (var.data_volume) = {} }
  } : {})

  compose_yaml = yamlencode(local.compose)
}

# Rendered compose file (topology; no secrets - those live in the env file below).
resource "local_file" "compose" {
  filename        = local.compose_path
  file_permission = "0644"
  content         = join("\n", ["# Generated by Terraform (ANTEX). Edit the module/tfvars, not this file.", local.compose_yaml])
}

# Secrets env file loaded by every role. Contains secrets -> mode 0600.
resource "local_sensitive_file" "env" {
  filename        = local.env_path
  file_permission = "0600"
  content         = join("\n", concat(["# Generated by Terraform (ANTEX). Contains secrets."], [for k in sort(keys(local.secret_env)) : "${k}=${local.secret_env[k]}"], [""]))
}

# ---- lifecycle ----------------------------------------------------------------------------

# Identity of the compose project; destroying it runs `compose down` (the named volume is kept).
resource "terraform_data" "project" {
  input = {
    shell = var.shell
    ctx   = var.docker_context
    down  = "docker compose -p ${var.project_name} -f ${local.q_compose} down --remove-orphans${local.exit_tail}"
  }

  provisioner "local-exec" {
    when        = destroy
    interpreter = self.input.shell
    command     = self.input.down
    environment = { DOCKER_CONTEXT = self.input.ctx }
  }
}

resource "terraform_data" "up" {
  triggers_replace = [sha256(join("|", [
    local_sensitive_file.env.content_sha256,
    local_file.compose.content_sha256,
    var.docker_context,
    tostring(var.build_image),
  ]))]
  depends_on = [terraform_data.project, local_file.compose, local_sensitive_file.env]

  # Replacing the project runs its destroy-time `compose down`: the stack must come up again after it.
  lifecycle {
    replace_triggered_by = [terraform_data.project]
  }

  # --wait fails the apply if a container starts and then goes unhealthy, instead of passing.
  provisioner "local-exec" {
    interpreter = var.shell
    command     = "docker compose -p ${var.project_name} -f ${local.q_compose} up -d ${var.build_image ? "--build " : ""}--wait --wait-timeout 900${local.exit_tail}"
    environment = { DOCKER_CONTEXT = var.docker_context }
  }
}
