#!/usr/bin/env bash
# The CLI and the window run the same live checks in a disposable profile.
set -euo pipefail
# Older versions of aegisctl delegate back to this script.
if [[ -n ${AEGIS_SELF_TEST_WRAPPER:-} ]]; then
  echo "Update aegisctl to run the detection tests." >&2
  exit 1
fi
export AEGIS_SELF_TEST_WRAPPER=1
exec "${AEGISCTL:-$HOME/.local/bin/aegisctl}" edr self-test
