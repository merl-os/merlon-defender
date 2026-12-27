#!/usr/bin/env bash
# Builds the interface and leaves it in target/release with the rest of the programs, where the
# installer takes it from. What it needs is in .devcontainer/Containerfile.
set -euo pipefail
cd "$(dirname "$0")/../.."
cmake -G Ninja -S ui -B ui/build -DCMAKE_BUILD_TYPE=RelWithDebInfo >/dev/null
cmake --build ui/build
install -Dsm 755 ui/build/bin/aegis-ui target/release/aegis-ui
rm -rf target/release/locale
cp -r ui/build/locale target/release/locale
