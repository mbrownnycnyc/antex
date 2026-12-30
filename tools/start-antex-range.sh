#!/usr/bin/env bash
# Bash twin of Start-AntexRange.ps1: finds Node and runs tools/range/range.ts with the same arguments.
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd -- "$script_dir/.." && pwd)

case "${1:---help}" in
  -h|--help|help)
    cat <<'EOF'
Usage: start-antex-range.sh up|run|down [options]

Phase 0 range: vulnerable training apps, ANTEX in front of them (split roles) and scripted clients, all in
containers on one internal network: no internet access, no published ports. Needs podman or docker and
Node 23.6 or later (.venv/bin/node if present, else node on PATH).

  up      start the range and sign its policy
  run     measure edge overhead, benign corpus, scripted attacks and decoys (observe, then deceive), write
          the result to data/range/<time>.json, remove the range
  down    remove the range's own containers, network and volume

Options: --engine podman|docker  --image NAME  --build  --apps a,b,c  --out FILE  --prefix NAME
         --subnet X.Y.Z.0/24  --keep
EOF
    exit 0 ;;
esac

if [ -x "$repo_root/.venv/bin/node" ]; then node_bin="$repo_root/.venv/bin/node"
elif command -v node >/dev/null 2>&1; then node_bin=$(command -v node)
else printf 'ERROR: node not found (neither %s nor PATH)\n' "$repo_root/.venv/bin/node" >&2; exit 1
fi
exec "$node_bin" "$repo_root/tools/range/range.ts" "$@"
