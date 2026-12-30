#!/usr/bin/env bash
# suricata-feed.sh -- Tail Suricata's eve.json and POST network-layer signals to ANTEX.
# Requires: jq, curl, Suricata writing eve.json with tls/flow/alert event types.
#
# Usage: ANTEX_URL=https://antex:9443 ANTEX_TOKEN=<ingest-token> ./suricata-feed.sh [eve.json]
#
# This script bridges Suricata's network-layer detection with ANTEX's classifier,
# producing signals for tools that are invisible at the HTTP layer: Go TLS fingerprints
# (nuclei, httpx, ffuf, gobuster, chisel, frpc, sliver), Sliver JARM/mTLS certs,
# impacket SMB dialect, and raw TCP tunnels (socat, frpc heartbeats).

set -euo pipefail

ANTEX_URL="${ANTEX_URL:?Set ANTEX_URL to the control plane address}"
ANTEX_TOKEN="${ANTEX_TOKEN:?Set ANTEX_TOKEN to the machine ingest token}"
EVE_JSON="${1:-/var/log/suricata/eve.json}"
BATCH_SIZE=50
BATCH_INTERVAL=5

signals=()

post_batch() {
  if [ ${#signals[@]} -eq 0 ]; then return; fi
  local payload
  payload=$(printf '%s\n' "${signals[@]}" | jq -s '{ signals: . }')
  curl -sf -X POST "${ANTEX_URL}/api/edge/network-signals" \
    -H "Authorization: Bearer ${ANTEX_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "$payload" >/dev/null 2>&1 || true
  signals=()
}

# TLS events: detect Go fingerprint (no GREASE in JA3) and Sliver JARM
process_tls() {
  local src_ip="$1" ja3_string="$2" ja3_hash="$3" subject="$4" jarm="$5"

  # Go TLS: JA3 string without GREASE values (2570,6682,10794,14906,19018,23130,...)
  if [ -n "$ja3_string" ]; then
    local ciphers
    ciphers=$(echo "$ja3_string" | cut -d, -f2)
    local has_grease=false
    for g in 2570 6682 10794 14906 19018 23130 27242 31354 35466 39578 43690 47802 51914 56026 60138 64250; do
      if echo "$ciphers" | grep -qw "$g"; then has_grease=true; break; fi
    done
    if [ "$has_grease" = false ] && [ -n "$ciphers" ]; then
      signals+=("$(jq -nc --arg c "$src_ip" --arg d "JA3 no GREASE: $ja3_hash" \
        '{client: $c, layer: "tls", signal: "go_tls_fingerprint", detail: $d}')")
    fi
  fi

  # Sliver mTLS: self-signed cert with CN=localhost
  if echo "$subject" | grep -qi "CN=localhost"; then
    signals+=("$(jq -nc --arg c "$src_ip" --arg d "CN=localhost self-signed cert" \
      '{client: $c, layer: "tls", signal: "sliver_mtls_cert", detail: $d}')")
  fi

  # Sliver JARM prefixes and mTLS port 8888 suffix
  if [ -n "$jarm" ]; then
    local jarm_matched=false
    for prefix in 3fd3fd 21d21d 29d29d; do
      if [[ "$jarm" == "$prefix"* ]]; then
        signals+=("$(jq -nc --arg c "$src_ip" --arg d "JARM prefix $prefix" \
          '{client: $c, layer: "tls", signal: "sliver_jarm", detail: $d}')")
        jarm_matched=true
        break
      fi
    done
    if [ "$jarm_matched" = false ]; then
      for suffix in 4c1b01; do
        if [[ "$jarm" == *"$suffix" ]]; then
          signals+=("$(jq -nc --arg c "$src_ip" --arg d "JARM suffix $suffix" \
            '{client: $c, layer: "tls", signal: "sliver_jarm", detail: $d}')")
          break
        fi
      done
    fi
  fi
}

# DNS events: detect interactsh OOB lookups and Sliver TXT C2 subdomains
process_dns() {
  local src_ip="$1" rrname="$2" rrtype="$3"
  if echo "$rrname" | grep -qiE '\.oast\.(pro|live|site|online|fun|me)$'; then
    signals+=("$(jq -nc --arg c "$src_ip" --arg d "DNS OOB: $rrname" \
      '{client: $c, layer: "dns", signal: "interactsh_resolution", detail: $d}')")
  fi
  if [ "$rrtype" = "TXT" ] && [ -n "$rrname" ]; then
    local left_label
    left_label=$(echo "$rrname" | cut -d. -f1)
    if [ ${#left_label} -ge 32 ] && echo "$left_label" | grep -qE '^[A-Za-z0-9+/=_-]+$'; then
      signals+=("$(jq -nc --arg c "$src_ip" --arg d "TXT C2 query: $rrname" \
        '{client: $c, layer: "dns", signal: "dns_c2_txt", detail: $d}')")
    fi
  fi
}

# SMB events: detect impacket dialect negotiation
process_smb() {
  local src_ip="$1" command="$2" dialect="$3"
  if echo "$dialect" | grep -qi "impacket\|python"; then
    signals+=("$(jq -nc --arg c "$src_ip" --arg d "SMB dialect: $dialect" \
      '{client: $c, layer: "smb", signal: "python_smb_dialect", detail: $d}')")
  fi
  if [ "$command" = "SessionSetup" ] || echo "$command" | grep -qi "TreeConnect.*ADMIN"; then
    signals+=("$(jq -nc --arg c "$src_ip" --arg d "SMB $command" \
      '{client: $c, layer: "smb", signal: "psexec_service", detail: $d}')")
  fi
}

# Kerberos events: detect kerbrute enumeration / password spraying bursts
process_krb5() {
  local src_ip="$1" err_code="$2" cname="$3"
  if [ "$err_code" = "6" ] || [ "$err_code" = "24" ]; then
    signals+=("$(jq -nc --arg c "$src_ip" --arg d "KRB5 error=$err_code cname=$cname" \
      '{client: $c, layer: "krb5", signal: "krb5_enum_burst", detail: $d}')")
  fi
}

# Flow events: detect long-lived tunnels (frpc, ligolo-ng, chisel, socat) and WinRM bursts
process_flow() {
  local src_ip="$1" dest_port="$2" duration="$3" bytes_toserver="$4" bytes_toclient="$5"

  # frpc default ports
  if [ "$dest_port" = "7000" ] || [ "$dest_port" = "7500" ]; then
    signals+=("$(jq -nc --arg c "$src_ip" --arg d "port $dest_port" \
      '{client: $c, layer: "tcp", signal: "frp_default_ports", detail: $d}')")
  fi

  # ligolo-ng default reverse TLS port
  if [ "$dest_port" = "11601" ]; then
    signals+=("$(jq -nc --arg c "$src_ip" --arg d "port $dest_port" \
      '{client: $c, layer: "tcp", signal: "ligolo_default_port", detail: $d}')")
  fi

  # WinRM port activity
  if { [ "$dest_port" = "5985" ] || [ "$dest_port" = "5986" ]; } && [ "$bytes_toserver" -gt 512 ]; then
    signals+=("$(jq -nc --arg c "$src_ip" --arg d "WinRM flow port=$dest_port to=$bytes_toserver" \
      '{client: $c, layer: "tcp", signal: "winrm_auth_burst", detail: $d}')")
  fi

  # Long-lived bidirectional streams (>300s, >1KB each direction): tunnel heuristic
  if [ "$(echo "$duration > 300" | bc -l 2>/dev/null || echo 0)" = "1" ] && \
     [ "$bytes_toserver" -gt 1024 ] && [ "$bytes_toclient" -gt 1024 ]; then
    signals+=("$(jq -nc --arg c "$src_ip" --arg d "duration=${duration}s to=$bytes_toserver from=$bytes_toclient port=$dest_port" \
      '{client: $c, layer: "tcp", signal: "bidirectional_stream", detail: $d}')")
  fi
}

echo "antex-suricata-feed: tailing $EVE_JSON -> $ANTEX_URL/api/edge/network-signals"

last_flush=$(date +%s)
while IFS= read -r -t "$BATCH_INTERVAL" line || [ $? -gt 128 ]; do
  if [ -n "${line:-}" ]; then
    event_type=$(echo "$line" | jq -r '.event_type // empty' 2>/dev/null) || event_type=""
    src_ip=$(echo "$line" | jq -r '.src_ip // empty' 2>/dev/null) || src_ip=""
    if [ -n "$src_ip" ]; then
      case "$event_type" in
        tls)
          ja3_string=$(echo "$line" | jq -r '.tls.ja3.string // empty' 2>/dev/null) || ja3_string=""
          ja3_hash=$(echo "$line" | jq -r '.tls.ja3.hash // empty' 2>/dev/null) || ja3_hash=""
          subject=$(echo "$line" | jq -r '.tls.subject // empty' 2>/dev/null) || subject=""
          jarm=$(echo "$line" | jq -r '.tls.jarm // empty' 2>/dev/null) || jarm=""
          process_tls "$src_ip" "$ja3_string" "$ja3_hash" "$subject" "$jarm"
          ;;
        dns)
          rrname=$(echo "$line" | jq -r '.dns.rrname // empty' 2>/dev/null) || rrname=""
          rrtype=$(echo "$line" | jq -r '.dns.rrtype // empty' 2>/dev/null) || rrtype=""
          process_dns "$src_ip" "$rrname" "$rrtype"
          ;;
        smb)
          command=$(echo "$line" | jq -r '.smb.command // empty' 2>/dev/null) || command=""
          dialect=$(echo "$line" | jq -r '.smb.dialect // empty' 2>/dev/null) || dialect=""
          process_smb "$src_ip" "$command" "$dialect"
          ;;
        krb5)
          err_code=$(echo "$line" | jq -r '.krb5.error_code // 0' 2>/dev/null) || err_code=0
          cname=$(echo "$line" | jq -r '.krb5.cname // empty' 2>/dev/null) || cname=""
          process_krb5 "$src_ip" "$err_code" "$cname"
          ;;
        flow)
          dest_port=$(echo "$line" | jq -r '.dest_port // empty' 2>/dev/null) || dest_port=""
          duration=$(echo "$line" | jq -r '.flow.age // 0' 2>/dev/null) || duration=0
          bytes_ts=$(echo "$line" | jq -r '.flow.bytes_toserver // 0' 2>/dev/null) || bytes_ts=0
          bytes_tc=$(echo "$line" | jq -r '.flow.bytes_toclient // 0' 2>/dev/null) || bytes_tc=0
          process_flow "$src_ip" "$dest_port" "$duration" "$bytes_ts" "$bytes_tc"
          ;;
      esac
    fi
  fi

  now=$(date +%s)
  if [ ${#signals[@]} -ge "$BATCH_SIZE" ] || [ $((now - last_flush)) -ge "$BATCH_INTERVAL" ]; then
    post_batch
    last_flush=$now
  fi
  line=""
done < <(tail -n0 -F "$EVE_JSON" 2>/dev/null)
post_batch
