output "console" {
  description = "Where the ANTEX control console + API listens on the Docker host (HTTPS by default; keep it on the management network)."
  value       = "${var.tls_disable ? "http" : "https"}://${var.console_bind_address == "0.0.0.0" ? "127.0.0.1" : var.console_bind_address}:${var.console_port}"
}

output "edge" {
  description = "Where the ANTEX edge listens on the Docker host."
  value       = "http://127.0.0.1:${var.edge_port}"
}

output "decoys" {
  description = "Published decoy host ports (container_port => host_port)."
  value       = var.decoy_ports
}

output "project" {
  description = "Docker Compose project name (use with `docker compose -p` for manual commands)."
  value       = var.project_name
}

output "data" {
  description = "Where /data lives: the named volume (kept on destroy) or the bind-mounted host directory."
  value = local.use_named_volume ? {
    kind   = "named_volume"
    source = var.data_volume
    } : {
    kind   = "bind"
    source = var.data_dir
  }
}
