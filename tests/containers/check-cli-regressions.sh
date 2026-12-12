#!/usr/bin/env bash
# Run only against the CI runner's disposable settings.
set -euo pipefail

bin="${1:-target/release/aegisctl}"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
export HOME="$scratch"
export XDG_STATE_HOME="$scratch/state"
mkdir -p "$HOME/.config/aegis"
config="$HOME/.config/aegis/aegis.toml"

cp aegis.toml.example "$config"
"$bin" config check --json > "$scratch/valid.json"
printf '%s\n' 'refresh_interval_secs = "invalid-test-value"' > "$config"
code=0
"$bin" config check --json > "$scratch/invalid.json" || code=$?
test "$code" -eq 1

python3 - "$scratch" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
valid = json.loads((root / "valid.json").read_text())
assert not valid["diagnostics"]
assert str(root / ".config/aegis/aegis.toml") in valid["applied"]
invalid = (root / "invalid.json").read_text()
assert "invalid-test-value" not in invalid
assert "refresh_interval_secs" in json.loads(invalid)["diagnostics"][0]["message"]
PY

cp aegis.toml.example "$config"
printf 'original\n' > "$scratch/report.md"
code=0
"$bin" audit --shield missing --output "$scratch/report.md" 2> "$scratch/error" || code=$?
test "$code" -eq 64
grep -qx original "$scratch/report.md"
