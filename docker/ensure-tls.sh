#!/bin/sh
# ANTEX control-console TLS bootstrap -- the image entrypoint.
#
# ANTEX serves HTTPS by DEFAULT: if the operator supplies no certificate and does not
# opt out, the control console generates a self-signed certificate the first time it
# starts and serves HTTPS with it. Only the control console needs TLS; the edge, engine
# and decoy roles have no console and pass straight through untouched.
#
# Resolution order (per AOFD Phase 2 spec section A):
#   1. ANTEX_TLS_DISABLE=1            -> do nothing; the app serves plain HTTP
#                                        (for behind-a-reverse-proxy setups).
#   2. ANTEX_TLS_CERT + ANTEX_TLS_KEY -> use them as-is (operator/CA-provided).
#   3. otherwise                      -> ensure <data>/tls/console.crt + console.key exist
#                                        (generate with openssl if missing), then export
#                                        ANTEX_TLS_CERT / ANTEX_TLS_KEY pointing at them.
# Finally: exec the control plane (node platform/src/main.ts <role> ...).
#
# Knobs (all optional):
#   ANTEX_TLS_DISABLE=1   serve plain HTTP (opt out of auto-generated TLS)
#   ANTEX_TLS_CN=<name>   certificate common name (default: antex)
#   ANTEX_TLS_SAN=<list>  extra subjectAltName entries, comma-separated, appended to the
#                         built-in DNS:localhost,IP:127.0.0.1
#                         (e.g. DNS:antex.example.lan,IP:192.0.2.10)
set -eu

role="${1:-all}"

# Only the control console serves a TLS listener. "all" runs the console in-process too.
case "$role" in
  control|all) tls_role=1 ;;
  *)           tls_role=0 ;;
esac

if [ "$tls_role" = "1" ]; then
  if [ "${ANTEX_TLS_DISABLE:-}" = "1" ]; then
    echo "antex[ensure-tls] ANTEX_TLS_DISABLE=1: console serves plain HTTP" >&2
  elif [ -n "${ANTEX_TLS_CERT:-}" ] && [ -n "${ANTEX_TLS_KEY:-}" ]; then
    echo "antex[ensure-tls] using operator-provided ANTEX_TLS_CERT / ANTEX_TLS_KEY" >&2
  else
    data_dir="${ANTEX_DATA_DIR:-/data}"
    tls_dir="$data_dir/tls"
    crt="$tls_dir/console.crt"
    key="$tls_dir/console.key"
    # Regenerate if either file is missing (a sealed/pre-placed pair at these paths is left as-is).
    if [ ! -f "$crt" ] || [ ! -f "$key" ]; then
      if ! command -v openssl >/dev/null 2>&1; then
        echo "antex[ensure-tls] openssl not found: cannot auto-generate a certificate." >&2
        echo "antex[ensure-tls] set ANTEX_TLS_DISABLE=1 for plain HTTP, or supply ANTEX_TLS_CERT/ANTEX_TLS_KEY." >&2
        exit 2
      fi
      mkdir -p "$tls_dir"
      cn="${ANTEX_TLS_CN:-antex}"
      san="DNS:localhost,IP:127.0.0.1"
      if [ -n "${ANTEX_TLS_SAN:-}" ]; then
        san="$san,$ANTEX_TLS_SAN"
      fi
      echo "antex[ensure-tls] generating self-signed console certificate at $crt (CN=$cn, SAN=$san)" >&2
      tmpkey="$key.tmp.$$"
      tmpcrt="$crt.tmp.$$"
      # The private key must never be briefly world-readable while it is written.
      old_umask="$(umask)"
      umask 077
      ok=0
      # EC P-256 preferred; fall back to RSA-2048 if this openssl build lacks it. ~825 days.
      if openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
           -keyout "$tmpkey" -out "$tmpcrt" -days 825 \
           -subj "/CN=$cn" -addext "subjectAltName=$san" >/dev/null 2>&1; then
        ok=1
      elif openssl req -x509 -newkey rsa:2048 -nodes \
           -keyout "$tmpkey" -out "$tmpcrt" -days 825 \
           -subj "/CN=$cn" -addext "subjectAltName=$san" >/dev/null 2>&1; then
        ok=1
      fi
      if [ "$ok" != "1" ]; then
        rm -f "$tmpkey" "$tmpcrt"
        umask "$old_umask"
        echo "antex[ensure-tls] openssl could not generate a certificate." >&2
        echo "antex[ensure-tls] set ANTEX_TLS_DISABLE=1 for plain HTTP, or supply ANTEX_TLS_CERT/ANTEX_TLS_KEY." >&2
        exit 2
      fi
      chmod 600 "$tmpkey"
      chmod 644 "$tmpcrt"
      # Move into place last so a reader never sees a half-written pair.
      mv "$tmpkey" "$key"
      mv "$tmpcrt" "$crt"
      umask "$old_umask"
    fi
    export ANTEX_TLS_CERT="$crt"
    export ANTEX_TLS_KEY="$key"
    echo "antex[ensure-tls] console serves HTTPS with $crt" >&2
  fi
fi

exec node platform/src/main.ts "$@"
