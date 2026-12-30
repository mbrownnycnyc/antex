#!/usr/bin/env bash
# Bash twin of Start-AntexLab.ps1 (same env vars, flags and behaviour).
# Works on Linux incl. Synology DSM 7.2. Needs: node (venv or PATH), curl or wget.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: start-antex-lab.sh [options]

Start a local ANTEX lab in the background (role all: control + console, edge,
engine, decoys, demo origin), sign the lab policy with two different users, and
optionally drive simulated traffic through it. Lab accounts are lab-only.

Node: ANTEX/.venv/bin/node if present and executable, else node on PATH.
Files:  <data-dir>/lab.log, <data-dir>/lab.log.err, <data-dir>/lab.pid
Stop:   kill "$(cat <data-dir>/lab.pid)"   (this script never kills anything)

Options:
  --data-dir DIR            Lab data dir (default: <repo>/data/lab)
  --edge-listen HOST:PORT   Edge listen address (default 127.0.0.1:8088)
  --admin-password PW       default lab-admin-pass-01
  --operator-password PW    default lab-dana-pass-01
  --approver-password PW    default lab-lee-pass-001
  --fresh                   Delete the data dir first
  --simulate                Drive simulated traffic after start (foreground)
  --mock                    Set ANTEX_FEATURES=mock ("Explore with demo data")
  --control-listen H:P      Control plane + console (default 127.0.0.1:8950)
  --policy-file PATH        Lab policy to draft and sign (default config/antex.local.yaml)
  --mcp-url URL             MCP decoy URL for --simulate (default http://127.0.0.1:8931/mcp)
  --help, -h                Show this help
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd -- "$script_dir/.." && pwd)

data_dir="$repo_root/data/lab"
edge_listen='127.0.0.1:8088'
admin_password='lab-admin-pass-01'
operator_password='lab-dana-pass-01'
approver_password='lab-lee-pass-001'
fresh=0
simulate=0
mock=0
control_listen='127.0.0.1:8950'
policy_file_opt=''
mcp_url='http://127.0.0.1:8931/mcp'

need_value() { [ "$2" -ge 2 ] || die "$1 needs a value"; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --data-dir) need_value "$1" "$#"; data_dir="$2"; shift 2 ;;
    --data-dir=*) data_dir="${1#*=}"; shift ;;
    --edge-listen) need_value "$1" "$#"; edge_listen="$2"; shift 2 ;;
    --edge-listen=*) edge_listen="${1#*=}"; shift ;;
    --admin-password) need_value "$1" "$#"; admin_password="$2"; shift 2 ;;
    --admin-password=*) admin_password="${1#*=}"; shift ;;
    --operator-password) need_value "$1" "$#"; operator_password="$2"; shift 2 ;;
    --operator-password=*) operator_password="${1#*=}"; shift ;;
    --approver-password) need_value "$1" "$#"; approver_password="$2"; shift 2 ;;
    --approver-password=*) approver_password="${1#*=}"; shift ;;
    --fresh) fresh=1; shift ;;
    --simulate) simulate=1; shift ;;
    --mock) mock=1; shift ;;
    --control-listen) need_value "$1" "$#"; control_listen="$2"; shift 2 ;;
    --policy-file) need_value "$1" "$#"; policy_file_opt="$2"; shift 2 ;;
    --mcp-url) need_value "$1" "$#"; mcp_url="$2"; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

if [ -x "$repo_root/.venv/bin/node" ]; then
  node_bin="$repo_root/.venv/bin/node"
elif command -v node >/dev/null 2>&1; then
  node_bin=$(command -v node)
else
  die "node not found: neither $repo_root/.venv/bin/node nor node on PATH. Create the venv: python3 -m venv .venv; .venv/bin/python -m pip install nodeenv; .venv/bin/python -m nodeenv --python-virtualenv --node=26.4.0 --prebuilt"
fi

command -v curl >/dev/null 2>&1 || die "curl is required for the lab sign-in steps"

# Refuse to start a second lab while the recorded one is alive; never kill it.
case "$data_dir" in /*) ;; *) data_dir="$PWD/$data_dir" ;; esac
old_pid_file="$data_dir/lab.pid"
if [ -f "$old_pid_file" ]; then
  old_pid=$(tr -cd '0-9' < "$old_pid_file" || true)
  if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
    die "an ANTEX lab is already running (PID $old_pid, $old_pid_file). Stop it yourself (kill $old_pid), then run again."
  fi
fi

if [ "$fresh" = 1 ] && [ -d "$data_dir" ]; then
  fresh_full=$(cd -- "$data_dir" && pwd -P)
  home_trim="${HOME:-}"; home_trim="${home_trim%/}"
  if [ "${#fresh_full}" -lt 8 ] || [ "$fresh_full" = "$home_trim" ]; then
    die "refusing to delete a root-like path: $fresh_full"
  fi
  rm -rf -- "$fresh_full"
fi
mkdir -p -- "$data_dir"
data_dir=$(cd -- "$data_dir" && pwd -P)

if [ ! -f "$repo_root/web/dist/index.html" ]; then
  echo 'WARNING: Console not built: run npm run build from the venv first (the API still works).' >&2
fi

export ANTEX_DATA_DIR="$data_dir"
export ANTEX_TRUST_XFF='127.0.0.1'
export ANTEX_LISTEN_SHOP="$edge_listen"
export ANTEX_CONTROL_LISTEN="$control_listen"
export ANTEX_CONTROL_URL="http://$control_listen"
export ANTEX_BOOTSTRAP_USERS="admin:admin:$admin_password,dana:operator:$operator_password,lee:approver:$approver_password"
if [ "$mock" = 1 ]; then
  export ANTEX_FEATURES=mock
else
  unset ANTEX_FEATURES
fi

log_file="$data_dir/lab.log"
pid_file="$data_dir/lab.pid"
cd -- "$repo_root"
nohup "$node_bin" platform/src/main.ts all > "$log_file" 2> "$log_file.err" < /dev/null &
lab_pid=$!
disown "$lab_pid" 2>/dev/null || true
printf '%s\n' "$lab_pid" > "$pid_file"
echo "ANTEX lab PID $lab_pid, log $log_file (pid file $pid_file)"

nap() { sleep 0.25 2>/dev/null || sleep 1; }

base="http://$control_listen"
ready=0
i=0
while [ "$i" -lt 40 ] && [ "$ready" = 0 ]; do
  nap
  if curl -fsS "$base/api/health" >/dev/null 2>&1; then ready=1; fi
  i=$((i + 1))
done
[ "$ready" = 1 ] || die "control plane did not start; see $log_file and $log_file.err"

work_dir=$(mktemp -d)
trap 'rm -rf -- "$work_dir"' EXIT
chmod 700 "$work_dir"

# Evaluate a fixed JS expression over JSON on stdin (o = parsed object); prints strings/JSON.
jx() {
  JX="$1" "$node_bin" -e 'let s="";process.stdin.on("data",function(d){s+=d}).on("end",function(){const o=JSON.parse(s||"null");const v=new Function("o","return ("+process.env.JX+")")(o);if(v!==undefined&&v!==null){process.stdout.write(typeof v==="string"?v:JSON.stringify(v));}});'
}

json_escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }

login() {  # login USER PASSWORD JARFILE
  local body
  body=$(printf '{"username":"%s","password":"%s"}' "$(json_escape "$1")" "$(json_escape "$2")")
  curl -fsS -c "$3" -H 'Content-Type: application/json' --data-binary "$body" "$base/api/auth/login" >/dev/null \
    || die "login failed for $1"
}

operator_jar="$work_dir/operator.jar"
approver_jar="$work_dir/approver.jar"
login dana "$operator_password" "$operator_jar"
login lee "$approver_password" "$approver_jar"

policy_view=$(curl -fsS -b "$approver_jar" "$base/api/policy")
active=$(printf '%s' "$policy_view" | jx '(o && o.active) ? "1" : ""')
if [ -z "$active" ]; then
  policy_file="${policy_file_opt:-$repo_root/config/antex.local.yaml}"
  [ -f "$policy_file" ] || die "policy file not found: $policy_file"
  draft_info=$(POLICY_FILE="$policy_file" "$node_bin" -e 'process.stdout.write(JSON.stringify({text:require("fs").readFileSync(process.env.POLICY_FILE,"utf8")}))' \
    | curl -fsS -b "$operator_jar" -H 'Content-Type: application/json' --data-binary @- "$base/api/policy/drafts")
  draft_errors=$(printf '%s' "$draft_info" | jx '(o.errors || []).join("; ")')
  [ -z "$draft_errors" ] || die "policy invalid: $draft_errors"
  draft_hash=$(printf '%s' "$draft_info" | jx 'o.hash')
  sign_info=$(curl -fsS -b "$approver_jar" -X POST -H 'Content-Type: application/json' --data-binary '{}' "$base/api/policy/drafts/$draft_hash/sign")
  short_hash=$(printf '%s' "$draft_info" | jx 'o.hash.slice(0,12)')
  drafter=$(printf '%s' "$sign_info" | jx 'o.drafter')
  approver=$(printf '%s' "$sign_info" | jx 'o.approver')
  echo "policy $short_hash drafted by $drafter, signed by $approver"
fi

i=0
while [ "$i" -lt 40 ]; do
  if grep -q 'edge\[shop\]' "$log_file" 2>/dev/null; then break; fi
  nap
  i=$((i + 1))
done

if [ "$simulate" = 1 ]; then
  "$node_bin" "$repo_root/platform/src/demo/simulate.ts" "http://$edge_listen" "$mcp_url" \
    || echo 'WARNING: simulate exited with a non-zero status.' >&2
fi

token_line=$(grep -h 'setup token' "$log_file" "$log_file.err" 2>/dev/null | head -n 1 || true)
if [ -n "$token_line" ]; then
  echo "$token_line"
else
  echo 'Setup token: none logged (lab accounts are bootstrapped; no wizard needed).'
fi
echo "Console: $base  (admin / dana operator / lee approver)"
echo "Edge:    http://$edge_listen  ->  demo origin http://127.0.0.1:8081"
echo "Stop:    kill $lab_pid   (or: kill \"\$(cat $pid_file)\")"
