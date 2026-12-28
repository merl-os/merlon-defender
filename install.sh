#!/usr/bin/env bash
# Aegis Security Center: official multi-distribution installer
# Works on Fedora Kinoite/Silverblue, Fedora Workstation, Ubuntu, CachyOS and Bluefin Dakota.
#
# Quick usage:
#   ./install.sh                           # Interactive assistant
#   ./install.sh --profile recommended -y  # Recommended installation, without asking
#   ./install.sh --profile full -y         # Installation and full hardening of the distribution
#   ./install.sh --profile user -y         # User space only (no root)
#   ./install.sh --dry-run                 # Preview, without changing anything
#   ./install.sh --uninstall               # Clean removal (keeps the encrypted vaults)

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

BOLD='\033[1m'
DIM='\033[2m'
GREEN='\033[32m'
YELLOW='\033[33m'
RED='\033[31m'
CYAN='\033[36m'
RESET='\033[0m'

PROFILE=""
UNINSTALL=0
DRY_RUN=0
ASSUME_YES=0
REBUILD=0
USE_PKEXEC=0
SKIP_DOLPHIN=0
SKIP_PACKAGES=0
PURGE_CONFIG=0
WITH_SYSTEM=0
VERBOSE=0
QUIET=0
CLIPBOARD_SECS=30
BT_AUTO_OFF_MINS=10
BIN_DIR="${HOME}/.local/bin"

log_phase() {
  [[ "${QUIET}" -eq 1 ]] && return 0
  echo -e "${BOLD}${CYAN}==>${RESET} ${BOLD}$1${RESET}"
}

log_verbose() {
  [[ "${VERBOSE}" -eq 1 ]] || return 0
  echo -e "    ${DIM}[verbose] $1${RESET}"
}

usage() {
  cat <<EOF
Aegis Security Center — official installer

Usage:
  ./install.sh [options]

Options:
  --profile <user|recommended|full>  Installation profile (asks nothing if you pass --yes)
  -v, --verbose                      Detailed output, file by file and command by command
  -q, --quiet                        Minimal output (only errors and the final result)
  -y, --yes                          Do not ask for confirmation
  --dry-run                          Show everything that would be done without changing the system
  --rebuild                          Force a release build before installing
  --bin-dir <path>                   Target folder for the binaries (default: ~/.local/bin)
  --clipboard <seconds>              Clear the clipboard automatically (default: 30; 0 turns it off)
  --bluetooth-auto-off <minutes>     Turn off idle Bluetooth (default: 10; 0 turns it off)
  --skip-dolphin-menus               Do not install the KDE Dolphin menus
  --skip-packages                    In the full profile, do not install packages of the OS
  --pkexec                           Use Polkit (pkexec) instead of sudo
  --uninstall                        Uninstall Aegis (never deletes vaults or the oo7 wallet)
  --with-system                      With --uninstall, also remove sysctl and MAC randomization
  --purge-config                     With --uninstall, also remove ~/.config/aegis
  -h, --help                         Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      PROFILE="${2:-}"
      shift 2
      ;;
    -v|--verbose)
      VERBOSE=1
      shift
      ;;
    -q|--quiet)
      QUIET=1
      shift
      ;;
    -y|--yes)
      ASSUME_YES=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --rebuild)
      REBUILD=1
      shift
      ;;
    --bin-dir)
      BIN_DIR="${2:-}"
      shift 2
      ;;
    --clipboard)
      CLIPBOARD_SECS="${2:-30}"
      shift 2
      ;;
    --bluetooth-auto-off)
      BT_AUTO_OFF_MINS="${2:-10}"
      shift 2
      ;;
    --skip-dolphin-menus)
      SKIP_DOLPHIN=1
      shift
      ;;
    --skip-packages)
      SKIP_PACKAGES=1
      shift
      ;;
    --pkexec)
      USE_PKEXEC=1
      shift
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    --with-system)
      WITH_SYSTEM=1
      shift
      ;;
    --purge-config)
      PURGE_CONFIG=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo -e "${RED}Unknown option:${RESET} $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -eq 0 ]]; then
  echo -e "${RED}[ERR]${RESET} Do not run ./install.sh directly as root." >&2
  echo "      Run it as your normal user; Aegis asks for authorisation for each system operation." >&2
  exit 1
fi

OS_PRETTY="Linux"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  source /etc/os-release
  OS_PRETTY="${PRETTY_NAME:-Linux}"
fi
DESKTOP="${XDG_CURRENT_DESKTOP:-unknown}"
KERNEL_VER="$(uname -r)"
LANDLOCK_ACTIVE="no"
if [[ -x "${SCRIPT_DIR}/target/release/aegis-run" ]] && "${SCRIPT_DIR}/target/release/aegis-run" --info 2>/dev/null | grep -qE "activ[eo]"; then
  LL_VER="$("${SCRIPT_DIR}/target/release/aegis-run" --info 2>/dev/null | awk '/Kernel Landlock ABI/ {print $5}')"
  LANDLOCK_ACTIVE="yes (ABI ${LL_VER:-active})"
elif [[ -r /sys/kernel/security/lsm ]] && grep -qw landlock /sys/kernel/security/lsm; then
  LANDLOCK_ACTIVE="yes (LSM active)"
fi

echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}${CYAN}║               AEGIS SECURITY CENTER — INSTALLER              ║${RESET}"
echo -e "${BOLD}${CYAN}╚══════════════════════════════════════════════════════════════╝${RESET}"
echo -e "  System      : ${BOLD}${OS_PRETTY}${RESET}"
echo -e "  Kernel      : ${KERNEL_VER} · Landlock: ${LANDLOCK_ACTIVE}"
echo -e "  Desktop     : ${DESKTOP}"
echo -e "  Target      : ${BIN_DIR}"
echo

# Find the folder with prebuilt binaries, or build them automatically
log_phase "[Step 1/3] Checking the Aegis binaries..."
SOURCE_BIN_DIR=""
if [[ "${REBUILD}" -eq 0 ]]; then
  if [[ -x "${SCRIPT_DIR}/target/release/aegisctl" ]]; then
    SOURCE_BIN_DIR="${SCRIPT_DIR}/target/release"
    log_verbose "Found prebuilt release binaries in ${SOURCE_BIN_DIR}"
  elif [[ -x "${SCRIPT_DIR}/bin/aegisctl" ]]; then
    SOURCE_BIN_DIR="${SCRIPT_DIR}/bin"
    log_verbose "Found prebuilt binaries in ${SOURCE_BIN_DIR}"
  fi
fi

build_aegis() {
  echo -e "    Building Aegis Security Center in release mode (this may take a while)..."
  if [[ -x "${SCRIPT_DIR}/scripts/dev-container.sh" ]] && command -v podman >/dev/null 2>&1; then
    if podman image exists localhost/aegis-devcontainer:f45-qt-layershell 2>/dev/null; then
      echo -e "    ${DIM}Using the isolated Podman dev container (without access to \$HOME)...${RESET}"
      log_verbose "\$ ${SCRIPT_DIR}/scripts/dev-container.sh release --offline"
      if "${SCRIPT_DIR}/scripts/dev-container.sh" release --offline; then
        SOURCE_BIN_DIR="${SCRIPT_DIR}/target/release"
        return 0
      fi
      echo -e "    ${YELLOW}Trying the build again in the dev container, with network...${RESET}"
      "${SCRIPT_DIR}/scripts/dev-container.sh" release
      SOURCE_BIN_DIR="${SCRIPT_DIR}/target/release"
      return 0
    fi
  fi

  if command -v cargo >/dev/null 2>&1; then
    echo -e "    ${DIM}Building with the local cargo...${RESET}"
    log_verbose "\$ cargo build --release --workspace"
    (cd "${SCRIPT_DIR}" && cargo build --release --workspace)
    if command -v cmake >/dev/null 2>&1; then
      "${SCRIPT_DIR}/ui/scripts/build.sh"
    fi
    SOURCE_BIN_DIR="${SCRIPT_DIR}/target/release"
    return 0
  fi

  echo -e "${RED}[ERR]${RESET} There are no prebuilt binaries, and neither \`cargo\` nor the Podman dev container was found." >&2
  echo "      Install Rust (rustup) or build the dev container with ./scripts/dev-container.sh build." >&2
  exit 1
}

if [[ "${UNINSTALL}" -eq 0 && -z "${SOURCE_BIN_DIR}" ]]; then
  build_aegis
elif [[ "${UNINSTALL}" -eq 0 && "${QUIET}" -eq 0 ]]; then
  echo -e "    ${GREEN}[OK]${RESET} Using the binaries built in ${DIM}${SOURCE_BIN_DIR}${RESET}"
fi
if [[ "${UNINSTALL}" -eq 0 && ! -x "${SOURCE_BIN_DIR}/aegis-ui" ]]; then
  echo -e "    ${YELLOW}The window of Security is not built, so it will not be installed.${RESET}"
  echo "    Build it with ./scripts/dev-container.sh release, which has everything it needs."
fi
echo

# Interactive menu when neither a profile nor --uninstall was given
if [[ "${UNINSTALL}" -eq 0 && -z "${PROFILE}" ]]; then
  if [[ -t 0 && "${ASSUME_YES}" -eq 0 ]]; then
    echo -e "${BOLD}Choose the installation mode:${RESET}"
    echo -e "  ${BOLD}1)${RESET} ${GREEN}Recommended${RESET} (default)"
    echo -e "     ${DIM}Apps + aegis-run (Landlock) + aegis-watchd + KDE Dolphin menus + privacy (30s/10m)${RESET}"
    echo -e "     ${DIM}+ kernel sysctl hardening + Wi-Fi MAC randomization (needs the aegis-admin package).${RESET}"
    echo -e "  ${BOLD}2)${RESET} ${CYAN}Full (a new distribution from scratch)${RESET}"
    echo -e "     ${DIM}All of the above + Blocky DoH/DoT, Chrony NTS, WARP, drop/deny firewall, OpenSnitch and Flatpak.${RESET}"
    echo -e "  ${BOLD}3)${RESET} User only ${DIM}(no administrator password; does not touch /etc)${RESET}"
    echo -e "  ${BOLD}4)${RESET} Preview (--dry-run of the Recommended profile, without changing anything)"
    echo -e "  ${BOLD}5)${RESET} Uninstall Aegis"
    echo
    read -r -p "Choice [1]: " CHOICE
    CHOICE="${CHOICE:-1}"
    case "${CHOICE}" in
      1) PROFILE="recommended" ;;
      2) PROFILE="full" ;;
      3) PROFILE="user" ;;
      4) PROFILE="recommended"; DRY_RUN=1 ;;
      5) UNINSTALL=1 ;;
      *)
        echo -e "${RED}Invalid choice.${RESET}" >&2
        exit 1
        ;;
    esac
  else
    PROFILE="recommended"
  fi
fi

# Find the aegisctl executable that drives the installation or removal
AEGISCTL_BIN=""
if [[ -n "${SOURCE_BIN_DIR}" && -x "${SOURCE_BIN_DIR}/aegisctl" ]]; then
  AEGISCTL_BIN="${SOURCE_BIN_DIR}/aegisctl"
elif [[ -x "${BIN_DIR}/aegisctl" ]]; then
  AEGISCTL_BIN="${BIN_DIR}/aegisctl"
elif command -v aegisctl >/dev/null 2>&1; then
  AEGISCTL_BIN="$(command -v aegisctl)"
else
  build_aegis
  AEGISCTL_BIN="${SOURCE_BIN_DIR}/aegisctl"
fi

if [[ "${UNINSTALL}" -eq 1 ]]; then
  ARGS=(uninstall --bin-dir "${BIN_DIR}")
  [[ "${DRY_RUN}" -eq 1 ]] && ARGS+=(--dry-run)
  [[ "${USE_PKEXEC}" -eq 1 ]] && ARGS+=(--pkexec)
  [[ "${WITH_SYSTEM}" -eq 1 ]] && ARGS+=(--with-system)
  [[ "${PURGE_CONFIG}" -eq 1 ]] && ARGS+=(--purge-config)
  [[ "${VERBOSE}" -eq 1 ]] && ARGS+=(--verbose)
  [[ "${QUIET}" -eq 1 ]] && ARGS+=(--quiet)

  if [[ "${ASSUME_YES}" -eq 0 && "${DRY_RUN}" -eq 0 && -t 0 ]]; then
    echo -e "${YELLOW}The binaries, launchers, watchdog and Dolphin menus will be uninstalled.${RESET}"
    echo -e "${DIM}(Your encrypted vaults in ~/Vaults and the oo7 master wallet will NOT be touched).${RESET}"
    read -r -p "Continue? [y/N]: " CONF
    if [[ ! "${CONF}" =~ ^[sSyY]$ ]]; then
      echo "Cancelled."
      exit 0
    fi
  fi

  log_phase "[Step 2/2] Uninstalling Aegis..."
  log_verbose "\$ ${AEGISCTL_BIN} ${ARGS[*]}"
  "${AEGISCTL_BIN}" "${ARGS[@]}"
  exit 0
fi

# Friendly confirmation in interactive mode
if [[ "${ASSUME_YES}" -eq 0 && "${DRY_RUN}" -eq 0 && -t 0 ]]; then
  echo
  echo -e "Aegis will be installed with the ${BOLD}${PROFILE}${RESET} profile from ${DIM}${SOURCE_BIN_DIR}${RESET}:"
  echo -e "  • Binaries and launchers in ${BIN_DIR} and ~/.local/share/applications"
  echo -e "  • User service aegis-watchd.service"
  [[ "${SKIP_DOLPHIN}" -eq 0 ]] && echo -e "  • KDE Dolphin menus (Landlock + isolated viewer + vaults)"
  echo -e "  • Privacy: clear the clipboard=${CLIPBOARD_SECS}s, turn off Bluetooth=${BT_AUTO_OFF_MINS}m"
  if [[ "${PROFILE}" == "recommended" || "${PROFILE}" == "full" ]]; then
    echo -e "  • sysctl hardening (/etc/sysctl.d/99-aegis-hardening.conf) + Wi-Fi MAC randomization"
  fi
  if [[ "${PROFILE}" == "full" ]]; then
    echo -e "  • Full provisioning of the distribution (Blocky DNS, WARP, firewall, OpenSnitch, Chrony NTS)"
  fi
  echo -e "  ${DIM}(Tip: use \`./install.sh --verbose\` to see each file and command in detail)${RESET}"
  echo
  read -r -p "Proceed with the installation? [Y/n]: " CONF
  CONF="${CONF:-Y}"
  if [[ ! "${CONF}" =~ ^[sSyY]$ ]]; then
    echo "Installation cancelled."
    exit 0
  fi
fi

ARGS=(
  install
  --profile "${PROFILE}"
  --from-dir "${SOURCE_BIN_DIR}"
  --bin-dir "${BIN_DIR}"
  --clipboard "${CLIPBOARD_SECS}"
  --bluetooth-auto-off "${BT_AUTO_OFF_MINS}"
)
[[ "${DRY_RUN}" -eq 1 ]] && ARGS+=(--dry-run)
[[ "${USE_PKEXEC}" -eq 1 ]] && ARGS+=(--pkexec)
[[ "${SKIP_DOLPHIN}" -eq 1 ]] && ARGS+=(--skip-dolphin-menus)
[[ "${SKIP_PACKAGES}" -eq 1 ]] && ARGS+=(--skip-packages)
[[ "${VERBOSE}" -eq 1 ]] && ARGS+=(--verbose)
[[ "${QUIET}" -eq 1 ]] && ARGS+=(--quiet)

echo
log_phase "[Step 2/3] Installing (profile: ${PROFILE})..."
log_verbose "\$ ${AEGISCTL_BIN} ${ARGS[*]}"
"${AEGISCTL_BIN}" "${ARGS[@]}"

if [[ "${DRY_RUN}" -eq 0 ]]; then
  echo
  log_phase "[Step 3/3] Checking the final state of the system..."
  if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    echo -e "${YELLOW}[NOTE]${RESET} Add ${BOLD}${BIN_DIR}${RESET} to your PATH to use \`aegisctl\` and \`aegis-run\` from any terminal:"
    echo "        export PATH=\"${BIN_DIR}:\$PATH\""
  fi
  echo
  "${BIN_DIR}/aegis-run" --info 2>/dev/null || true
  echo
  "${BIN_DIR}/aegisctl" harden status 2>/dev/null || true
  echo
  "${BIN_DIR}/aegisctl" privacy status 2>/dev/null || true
  echo
  echo -e "${BOLD}${GREEN}✓ Aegis Security Center has been installed.${RESET}"
else
  echo
  log_phase "[Step 3/3] Preview finished (no file has been changed)."
fi
