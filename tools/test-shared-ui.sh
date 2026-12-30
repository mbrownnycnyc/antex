#!/usr/bin/env bash
# Bash twin of Test-SharedUi.ps1 (same checks, same exit codes).
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: test-shared-ui.sh [--sync]

Check that the Obsidian Command shared UI (web/src/shared/*) is identical in
ANTEX and ARTREKHA, and that both consoles define the same design tokens.
Exit 1 on any drift.

  --sync     Copy ANTEX's shared files over ARTREKHA's, then check.
  --help     Show this help.
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

sync=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --sync) sync=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
antex_root=$(cd -- "$script_dir/.." && pwd)
antex_shared="$antex_root/web/src/shared"
artrekha_root="$antex_root/../ARTREKHA"
artrekha_shared="$artrekha_root/web/src/shared"
[ -d "$artrekha_shared" ] || die "ARTREKHA shared UI folder not found: $artrekha_shared"
[ -d "$antex_shared" ] || die "ANTEX shared UI folder not found: $antex_shared"

if [ "$sync" = 1 ]; then
  for shared_file in "$antex_shared"/*; do
    [ -f "$shared_file" ] || continue
    cp -f -- "$shared_file" "$artrekha_shared"/
  done
fi

problems=()
for shared_file in "$antex_shared"/*; do
  [ -f "$shared_file" ] || continue
  base_name=$(basename -- "$shared_file")
  other_file="$artrekha_shared/$base_name"
  if [ ! -e "$other_file" ]; then
    problems+=("missing in ARTREKHA: $base_name")
    continue
  fi
  if ! cmp -s -- "$shared_file" "$other_file"; then
    problems+=("differs: $base_name")
  fi
done

# Both consoles must define every token the shared layer uses.
shared_css="$antex_shared/shared.css"
[ -f "$shared_css" ] || die "missing $shared_css"
used_tokens=$(grep -o 'var(--[a-z0-9-][a-z0-9-]*)' "$shared_css" | sed -e 's/^var(//' -e 's/)$//' | sort -u || true)
token_count=$(printf '%s' "$used_tokens" | awk 'NF { n++ } END { print n + 0 }')

check_console() {  # check_console NAME STYLES_CSS
  local console_name="$1" css_file="$2" token_name
  [ -f "$css_file" ] || die "missing $css_file"
  while IFS= read -r token_name; do
    [ -n "$token_name" ] || continue
    if ! grep -qF -- "$token_name:" "$css_file"; then
      problems+=("$console_name does not define $token_name")
    fi
  done <<EOF
$used_tokens
EOF
}
check_console ANTEX "$antex_root/web/src/styles.css"
check_console ARTREKHA "$artrekha_root/web/src/styles.css"

if [ "${#problems[@]}" -gt 0 ]; then
  for problem in "${problems[@]}"; do
    echo "DRIFT: $problem"
  done
  exit 1
fi
echo "Shared UI identical in ANTEX and ARTREKHA; $token_count tokens defined in both."
