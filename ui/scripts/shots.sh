#!/usr/bin/env bash
# Takes screenshots of the pages with the real data of the machine, in an isolated session (sandbox.sh).
#
#   ui/scripts/shots.sh <folder> [page...]
#
# SHOTS_SIZE=700x600 is the size of the window. Everything else works as in sandbox.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [[ "${1:-}" != "--inside" ]]; then
  OUT="$1"
  shift
  [[ $# -gt 0 ]] || set -- home
  export SANDBOX_REAL="${SANDBOX_REAL-1}"
  exec "${ROOT}/ui/scripts/sandbox.sh" "${OUT}" env LANGUAGE="${LANGUAGE:-}" SHOTS_SIZE="${SHOTS_SIZE:-}" \
    /tmp/app/ui/scripts/shots.sh --inside "$@"
fi
shift
running=()
for page in "$@"; do
  timeout 40 /tmp/app/ui/build/bin/aegis-ui --screenshot "/tmp/out/${page//\//-}.png" ${SHOTS_SIZE:+--size "${SHOTS_SIZE}"} --page "${page}" \
    2>"/tmp/out/${page//\//-}.log" &
  running+=($!)
done
status=0
for pid in "${running[@]}"; do
  wait "${pid}" || status=1
done
exit "${status}"
