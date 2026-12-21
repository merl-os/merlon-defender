#!/usr/bin/env bash
# The CLI and GTK run the same live checks in a disposable profile.
set -euo pipefail
# Older versions of aegisctl delegate back to this script.
if [[ -n ${AEGIS_SELF_TEST_WRAPPER:-} ]]; then
  echo "Actualiza aegisctl para ejecutar las pruebas de detección." >&2
  exit 1
fi
export AEGIS_SELF_TEST_WRAPPER=1
exec "${AEGISCTL:-$HOME/.local/bin/aegisctl}" edr self-test
