#!/usr/bin/env bash
# Launch or run builds inside the isolated Aegis Devcontainer (Podman).
# Security properties vs toolbox:
#   - Mounts ONLY this repository (/workspace) — NEVER mounts $HOME, ~/.var/app, ~/Vaults, or ~/.ssh
#   - Drops all Linux capabilities (--cap-drop=ALL) + no-new-privileges
#   - No host D-Bus session socket, no XDG_RUNTIME_DIR, no host PID namespace
#   - Supports `--offline` (`--network=none`) for zero-network compilation & testing!
#
# Usage:
#   ./scripts/dev-container.sh build              # Build container image (needs network once)
#   ./scripts/dev-container.sh shell              # Open isolated shell inside /workspace
#   ./scripts/dev-container.sh test [--offline]   # Run the tests of the engine and of the interface
#   ./scripts/dev-container.sh release [--offline]# Build everything into target/release
#   ./scripts/dev-container.sh rpm [--offline]    # Build the system packages into target/rpm
#   ./scripts/dev-container.sh ui [--offline]     # Build only the interface (ui/) into target/release
#   ./scripts/dev-container.sh exec [--offline] -- <cmd...>

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_NAME="localhost/aegis-devcontainer:f45-qt-layershell"
CARGO_VOL="aegis-qt-cargo-cache"

CMD="${1:-help}"
shift || true

OFFLINE=0
ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --offline) OFFLINE=1; shift ;;
    --) shift; ARGS+=("$@"); break ;;
    *) ARGS+=("$1"); shift ;;
  esac
done

ensure_volume() {
  podman volume inspect "${CARGO_VOL}" >/dev/null 2>&1 || podman volume create "${CARGO_VOL}" >/dev/null
}

run_in_container() {
  local interactive="$1"
  shift
  ensure_volume

  local net_args=()
  if [[ "${OFFLINE}" -eq 1 ]]; then
    net_args=(--network=none -e CARGO_NET_OFFLINE=true)
  fi

  local tty_args=()
  if [[ "${interactive}" -eq 1 ]]; then
    tty_args=(-it)
  fi

  podman run --rm \
    "${tty_args[@]}" \
    "${net_args[@]}" \
    --userns=keep-id \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --tmpfs /tmp:rw,nosuid,nodev,size=2g \
    -e HOME=/tmp/dev-home \
    -e CARGO_HOME=/var/cache/cargo \
    -v "${REPO_ROOT}:/workspace:Z" \
    -v "${CARGO_VOL}:/var/cache/cargo:Z" \
    -w /workspace \
    "${IMAGE_NAME}" \
    bash -c 'mkdir -p /tmp/dev-home && exec "$@"' -- "$@"
}

case "${CMD}" in
  build)
    echo "[aegis-devcontainer] Building ${IMAGE_NAME} from .devcontainer/Containerfile..."
    podman build -t "${IMAGE_NAME}" -f "${REPO_ROOT}/.devcontainer/Containerfile" "${REPO_ROOT}/.devcontainer"
    echo "[aegis-devcontainer] Ready! Run \`./scripts/dev-container.sh test\` or \`./scripts/dev-container.sh shell\`."
    ;;
  shell)
    run_in_container 1 /bin/bash
    ;;
  test)
    run_in_container 0 bash -c 'cargo test --workspace && ui/scripts/build.sh && ctest --test-dir ui/build --output-on-failure -j4'
    ;;
  release)
    run_in_container 0 bash -c 'cargo build --workspace --release && ui/scripts/build.sh'
    ;;
  ui)
    run_in_container 0 ui/scripts/build.sh
    ;;
  rpm)
    podman image exists "${IMAGE_NAME}" || "$0" build
    run_in_container 0 bash -c 'cargo build --locked --workspace --release && ui/scripts/build.sh && scripts/package.sh'
    ;;
  exec)
    run_in_container 0 "${ARGS[@]}"
    ;;
  *)
    cat <<EOF
Aegis Isolated Devcontainer (Podman)
  ./scripts/dev-container.sh build                 Build container image
  ./scripts/dev-container.sh shell [--offline]     Interactive isolated shell (no \$HOME, no D-Bus)
  ./scripts/dev-container.sh test [--offline]      Run the tests of the engine and of the interface
  ./scripts/dev-container.sh release [--offline]   Build everything into target/release
  ./scripts/dev-container.sh rpm [--offline]       Build the system packages into target/rpm
  ./scripts/dev-container.sh ui [--offline]        Build only the interface (ui/) into target/release
  ./scripts/dev-container.sh exec [--offline] -- <cmd>
EOF
    ;;
esac
