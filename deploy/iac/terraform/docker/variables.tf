variable "antex_src" {
  description = "Absolute path to the ANTEX source tree (the Docker build context; deploy/Dockerfile is relative to it)."
  type        = string
  default     = ""
}

variable "generated_dir" {
  description = "Where Terraform writes the rendered compose file and the secrets env file (the env file holds secrets, mode 0600)."
  type        = string
}

variable "docker_context" {
  description = "Docker context to deploy to. Must point at a LOCAL Linux engine: compose bind mounts and build contexts resolve on this machine."
  type        = string
  default     = "default"
}

variable "shell" {
  description = "Interpreter for local-exec. PowerShell 7 works on Windows and Linux; on a Linux host or the NAS use [\"sh\",\"-c\"]."
  type        = list(string)
  default     = ["pwsh", "-NoProfile", "-NonInteractive", "-Command"]
}

variable "project_name" {
  description = "Docker Compose project name for the ANTEX stack."
  type        = string
  default     = "antex"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9_-]{0,62}$", var.project_name))
    error_message = "project_name must be lowercase alphanumeric, dashes or underscores (compose project naming)."
  }
}

# ---- image ---------------------------------------------------------------------------------

variable "image" {
  description = "ANTEX image repository (one image; the role is chosen by the compose command)."
  type        = string
  default     = "antex"
}

variable "image_tag" {
  description = "ANTEX image tag."
  type        = string
  default     = "0.2"

  validation {
    condition     = length(var.image_tag) > 0
    error_message = "image_tag must not be empty."
  }
}

variable "build_image" {
  description = "Build the image from antex_src/deploy/Dockerfile on apply (true), or use an image already present on the engine (false)."
  type        = bool
  default     = true
}

# ---- data volume ---------------------------------------------------------------------------

variable "data_volume" {
  description = "Named Docker volume mounted at /data (shared by all roles: control RW, others read-only). Holds the engagement state, signing keys, secrets.json and the auto-generated TLS cert. Used when data_dir is empty."
  type        = string
  default     = "antex-data"
}

variable "data_dir" {
  description = "Optional absolute host path to bind-mount at /data instead of the named volume. Empty = use the named volume (data_volume). When set, the host owns the data and `terraform destroy` leaves it on disk."
  type        = string
  default     = ""
}

variable "run_as" {
  description = "Optional \"uid:gid\" the containers run as (1000:1000 is the image's node user). Empty = the image default. Set it when bind-mounting data_dir so the host directory is writable by the container user."
  type        = string
  default     = ""

  validation {
    condition     = var.run_as == "" || can(regex("^[0-9]+:[0-9]+$", var.run_as))
    error_message = "run_as must be empty or \"uid:gid\" (e.g. 1000:1000)."
  }
}

# ---- ports ---------------------------------------------------------------------------------

variable "console_bind_address" {
  description = "Host address the control console (port 8950) publishes on. Keep it on the management network; never expose 8950 to the internet."
  type        = string
  default     = "127.0.0.1"
}

variable "console_port" {
  description = "Host port for the control console + API (container listens on 8950)."
  type        = number
  default     = 8950

  validation {
    condition     = var.console_port >= 1 && var.console_port <= 65535
    error_message = "console_port must be a TCP port (1-65535)."
  }
}

variable "edge_port" {
  description = "Host port for the edge (container listens on 8080; the wizard's edge listen address must be 0.0.0.0:8080)."
  type        = number
  default     = 8088

  validation {
    condition     = var.edge_port >= 1 && var.edge_port <= 65535
    error_message = "edge_port must be a TCP port (1-65535)."
  }
}

variable "decoy_ports" {
  description = "Published decoy ports as container_port => host_port. Defaults to the wizard's first four (ssh, redis, ftp, mcp). Add entries for every decoy kind you enable; a published port with nothing behind it answers and then drops, which scanners notice."
  type        = map(number)
  default = {
    "2222" = 2222 # ssh
    "6379" = 6379 # redis
    "2121" = 2121 # ftp
    "8931" = 8931 # mcp
  }
}

# ---- behaviour -----------------------------------------------------------------------------

variable "features" {
  description = "ANTEX_FEATURES value. Leave empty for production (no mock/demo mode); the dev compose sets \"mock\" to enable the demo login."
  type        = string
  default     = ""
}

variable "advertise_host" {
  description = "Optional LAN address of this host (Surfaces > Decoys > Reachable at). Empty = the console asks for it / infers it. When set, ANTEX_ADVERTISE_HOST and the per-service ANTEX_PORT_MAP are filled in from the ports above."
  type        = string
  default     = ""
}

# ---- TLS -----------------------------------------------------------------------------------
# The control console serves HTTPS by DEFAULT: the image entrypoint (docker/ensure-tls.sh)
# auto-generates a self-signed cert into <data>/tls on first start. The engine/edge/decoys
# reach https://control:8950 and trust that cert from the shared read-only volume via
# NODE_EXTRA_CA_CERTS=/data/tls/console.crt.

variable "tls_disable" {
  description = "Serve plain HTTP instead of HTTPS (ANTEX_TLS_DISABLE=1, e.g. behind a reverse proxy). When true the other roles are wired to http://control:8950 with no NODE_EXTRA_CA_CERTS, to match."
  type        = bool
  default     = false
}

variable "tls_cn" {
  description = "Self-signed certificate common name (ANTEX_TLS_CN)."
  type        = string
  default     = "antex"
}

variable "tls_san" {
  description = "Extra subjectAltName entries for the self-signed cert (ANTEX_TLS_SAN), appended to the built-in DNS:localhost,IP:127.0.0.1. MUST keep DNS:control so the split roles can verify the console. Add your host, e.g. DNS:control,DNS:antex.example.lan,IP:192.0.2.10."
  type        = string
  default     = "DNS:control"

  validation {
    condition     = can(regex("DNS:control(,|$)", var.tls_san))
    error_message = "tls_san must include DNS:control so the engine/edge/decoys can verify the console."
  }
}

variable "tls_cert_file" {
  description = "Optional path INSIDE the container to an operator-provided TLS cert (overrides the auto-generated one). Set together with tls_key_file and certs_dir."
  type        = string
  default     = ""
}

variable "tls_key_file" {
  description = "Optional path INSIDE the container to the operator-provided TLS private key (PEM). Set together with tls_cert_file and certs_dir."
  type        = string
  default     = ""
}

variable "certs_dir" {
  description = "Optional absolute host path bind-mounted read-only at /certs on control, holding the operator-provided cert/key referenced by tls_cert_file / tls_key_file."
  type        = string
  default     = ""
}

# ---- secrets ------------------------------------------------------------------------------

variable "secrets" {
  description = "ANTEX shared secrets, applied to every role (the same ANTEX_SECRET derives honeytokens and flags). On a fresh data volume the control role can also generate these itself; set them to pin known values across rebuilds."
  sensitive   = true
  type = object({
    antex_secret       = string # ANTEX_SECRET       (>= 16 chars)
    antex_edge_token   = string # ANTEX_EDGE_TOKEN   (>= 16 chars)
    antex_ingest_token = string # ANTEX_INGEST_TOKEN (>= 16 chars)
  })
}

variable "bootstrap_users" {
  description = "Optional ANTEX_BOOTSTRAP_USERS (user:role:password,...). Empty = the console asks for the first admin on first run. Holds passwords, so it is written to the 0600 secrets env file."
  type        = string
  default     = ""
  sensitive   = true
}

variable "policy_pubkey" {
  description = "Optional ANTEX_POLICY_PUBKEY: PEM of the control plane's policy signing public key, pinned on the edges."
  type        = string
  default     = ""
}

# ---- GTFO (optional) -----------------------------------------------------------------------------

variable "gtfo_url" {
  description = "GTFO's address (ANTEX_GTFO_URL). Containment signals and ANTEX's event record go there. Empty = ANTEX runs alone."
  type        = string
  default     = ""
}

variable "gtfo_token" {
  description = "GTFO's ingest token (ANTEX_GTFO_TOKEN, the value of GTFO_INGEST_TOKEN there)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "gtfo_ca_file" {
  description = "Path inside the control container of GTFO's certificate, when it is self-signed (for example /data/tls/gtfo.crt)."
  type        = string
  default     = ""
}
