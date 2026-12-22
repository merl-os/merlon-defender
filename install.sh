#!/usr/bin/env bash
# Aegis Security Center — Instalador oficial multi-distribución
# Compatible con Fedora Kinoite/Silverblue, Fedora Workstation, Ubuntu, CachyOS y Bluefin Dakota.
#
# Uso rápido:
#   ./install.sh                           # Asistente interactivo
#   ./install.sh --profile recommended -y  # Instalación recomendada sin preguntar
#   ./install.sh --profile full -y         # Instalación + hardening completo de distribución
#   ./install.sh --profile user -y         # Solo espacio de usuario (sin root)
#   ./install.sh --dry-run                 # Vista previa sin modificar nada
#   ./install.sh --uninstall               # Desinstalación limpia (conserva bóvedas cifradas)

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
Aegis Security Center — Instalador oficial

Uso:
  ./install.sh [opciones]

Opciones:
  --profile <user|recommended|full>  Perfil de instalación (sin interacción si pasas --yes)
  -v, --verbose                      Salida detallada archivo por archivo y comando por comando
  -q, --quiet                        Salida mínima (solo errores y resultado final)
  -y, --yes                          No pedir confirmación interactiva
  --dry-run                          Mostrar todo lo que se haría sin modificar el sistema
  --rebuild                          Forzar recompilación release antes de instalar
  --bin-dir <ruta>                   Directorio destino de binarios (por defecto: ~/.local/bin)
  --clipboard <segundos>             Auto-limpieza de portapapeles (por defecto: 30; 0 desactiva)
  --bluetooth-auto-off <minutos>     Auto-apagado Bluetooth inactivo (por defecto: 10; 0 desactiva)
  --skip-dolphin-menus               No instalar menús contextuales de KDE Dolphin
  --skip-packages                    En perfil full, omitir instalación de paquetes del SO
  --pkexec                           Usar Polkit (pkexec) en lugar de sudo
  --uninstall                        Desinstalar Aegis (nunca borra bóvedas ni cartera oo7)
  --with-system                      Con --uninstall, retirar también sysctl y MAC randomization
  --purge-config                     Con --uninstall, retirar también ~/.config/aegis
  -h, --help                         Mostrar esta ayuda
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
      echo -e "${RED}Opción desconocida:${RESET} $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -eq 0 ]]; then
  echo -e "${RED}[ERR]${RESET} No ejecutes ./install.sh directamente como root." >&2
  echo "      Ejecútalo con tu usuario normal; Aegis pedirá autorización para cada operación de sistema." >&2
  exit 1
fi

OS_PRETTY="Linux"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  source /etc/os-release
  OS_PRETTY="${PRETTY_NAME:-Linux}"
fi
DESKTOP="${XDG_CURRENT_DESKTOP:-desconocido}"
KERNEL_VER="$(uname -r)"
LANDLOCK_ACTIVE="no"
if [[ -x "${SCRIPT_DIR}/target/release/aegis-run" ]] && "${SCRIPT_DIR}/target/release/aegis-run" --info 2>/dev/null | grep -q "activo"; then
  LL_VER="$("${SCRIPT_DIR}/target/release/aegis-run" --info 2>/dev/null | awk '/Kernel Landlock ABI/ {print $5}')"
  LANDLOCK_ACTIVE="sí (ABI ${LL_VER:-activo})"
elif [[ -r /sys/kernel/security/lsm ]] && grep -qw landlock /sys/kernel/security/lsm; then
  LANDLOCK_ACTIVE="sí (LSM activo)"
fi

echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}${CYAN}║               AEGIS SECURITY CENTER — INSTALADOR             ║${RESET}"
echo -e "${BOLD}${CYAN}╚══════════════════════════════════════════════════════════════╝${RESET}"
echo -e "  Sistema     : ${BOLD}${OS_PRETTY}${RESET}"
echo -e "  Kernel      : ${KERNEL_VER} · Landlock: ${LANDLOCK_ACTIVE}"
echo -e "  Escritorio  : ${DESKTOP}"
echo -e "  Destino     : ${BIN_DIR}"
echo

# Detectar directorio de binarios precompilados o compilar automáticamente
log_phase "[Paso 1/3] Comprobando binarios de Aegis..."
SOURCE_BIN_DIR=""
if [[ "${REBUILD}" -eq 0 ]]; then
  if [[ -x "${SCRIPT_DIR}/target/release/aegisctl" ]]; then
    SOURCE_BIN_DIR="${SCRIPT_DIR}/target/release"
    log_verbose "Encontrados binarios release precompilados en ${SOURCE_BIN_DIR}"
  elif [[ -x "${SCRIPT_DIR}/bin/aegisctl" ]]; then
    SOURCE_BIN_DIR="${SCRIPT_DIR}/bin"
    log_verbose "Encontrados binarios precompilados en ${SOURCE_BIN_DIR}"
  fi
fi

build_aegis() {
  echo -e "    Compilando Aegis Security Center en modo release (esto puede tardar unos segundos)..."
  if [[ -x "${SCRIPT_DIR}/scripts/dev-container.sh" ]] && command -v podman >/dev/null 2>&1; then
    if podman image exists localhost/aegis-devcontainer:f45 2>/dev/null; then
      echo -e "    ${DIM}Usando Devcontainer aislado Podman (sin acceso a \$HOME)...${RESET}"
      log_verbose "\$ ${SCRIPT_DIR}/scripts/dev-container.sh release --offline"
      if "${SCRIPT_DIR}/scripts/dev-container.sh" release --offline; then
        SOURCE_BIN_DIR="${SCRIPT_DIR}/target/release"
        return 0
      fi
      echo -e "    ${YELLOW}Reintentando compilación en Devcontainer con red...${RESET}"
      "${SCRIPT_DIR}/scripts/dev-container.sh" release
      SOURCE_BIN_DIR="${SCRIPT_DIR}/target/release"
      return 0
    fi
  fi

  if command -v cargo >/dev/null 2>&1; then
    echo -e "    ${DIM}Compilando con cargo local...${RESET}"
    log_verbose "\$ cargo build --release --workspace"
    (cd "${SCRIPT_DIR}" && cargo build --release --workspace)
    SOURCE_BIN_DIR="${SCRIPT_DIR}/target/release"
    return 0
  fi

  echo -e "${RED}[ERR]${RESET} No hay binarios precompilados ni se encontró \`cargo\` o Devcontainer Podman." >&2
  echo "      Instala Rust (rustup) o construye el Devcontainer con ./scripts/dev-container.sh build." >&2
  exit 1
}

if [[ "${UNINSTALL}" -eq 0 && -z "${SOURCE_BIN_DIR}" ]]; then
  build_aegis
elif [[ "${UNINSTALL}" -eq 0 && "${QUIET}" -eq 0 ]]; then
  echo -e "    ${GREEN}[OK]${RESET} Usando binarios compilados en ${DIM}${SOURCE_BIN_DIR}${RESET}"
fi
echo

# Menú interactivo cuando no se especificó perfil ni --uninstall
if [[ "${UNINSTALL}" -eq 0 && -z "${PROFILE}" ]]; then
  if [[ -t 0 && "${ASSUME_YES}" -eq 0 ]]; then
    echo -e "${BOLD}Elige el modo de instalación:${RESET}"
    echo -e "  ${BOLD}1)${RESET} ${GREEN}Recomendado${RESET} (por defecto)"
    echo -e "     ${DIM}Apps + aegis-run (Landlock) + aegis-watchd + menús KDE Dolphin + privacidad (30s/10m)${RESET}"
    echo -e "     ${DIM}+ hardening sysctl del kernel + MAC randomization Wi-Fi (requiere el paquete aegis-admin).${RESET}"
    echo -e "  ${BOLD}2)${RESET} ${CYAN}Completo (nueva distribución desde cero)${RESET}"
    echo -e "     ${DIM}Todo lo anterior + Blocky DoH/DoT, Chrony NTS, WARP, firewall drop/deny, OpenSnitch y Flatpak.${RESET}"
    echo -e "  ${BOLD}3)${RESET} Solo usuario ${DIM}(sin contraseña de administrador; no toca /etc)${RESET}"
    echo -e "  ${BOLD}4)${RESET} Vista previa (--dry-run del perfil Recomendado sin modificar nada)"
    echo -e "  ${BOLD}5)${RESET} Desinstalar Aegis"
    echo
    read -r -p "Selección [1]: " CHOICE
    CHOICE="${CHOICE:-1}"
    case "${CHOICE}" in
      1) PROFILE="recommended" ;;
      2) PROFILE="full" ;;
      3) PROFILE="user" ;;
      4) PROFILE="recommended"; DRY_RUN=1 ;;
      5) UNINSTALL=1 ;;
      *)
        echo -e "${RED}Opción inválida.${RESET}" >&2
        exit 1
        ;;
    esac
  else
    PROFILE="recommended"
  fi
fi

# Localizar ejecutable aegisctl para orquestar la instalación/desinstalación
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
    echo -e "${YELLOW}Se desinstalarán los binarios, lanzadores, watchdog y menús de Dolphin.${RESET}"
    echo -e "${DIM}(Tus bóvedas cifradas ~/Vaults y cartera maestra oo7 NO se tocarán).${RESET}"
    read -r -p "¿Continuar? [s/N]: " CONF
    if [[ ! "${CONF}" =~ ^[sSyY]$ ]]; then
      echo "Cancelado."
      exit 0
    fi
  fi

  log_phase "[Paso 2/2] Ejecutando desinstalación de Aegis..."
  log_verbose "\$ ${AEGISCTL_BIN} ${ARGS[*]}"
  "${AEGISCTL_BIN}" "${ARGS[@]}"
  exit 0
fi

# Confirmación amigable en modo interactivo
if [[ "${ASSUME_YES}" -eq 0 && "${DRY_RUN}" -eq 0 && -t 0 ]]; then
  echo
  echo -e "Se instalará Aegis con perfil ${BOLD}${PROFILE}${RESET} desde ${DIM}${SOURCE_BIN_DIR}${RESET}:"
  echo -e "  • Binarios y lanzadores en ${BIN_DIR} y ~/.local/share/applications"
  echo -e "  • Servicio de usuario aegis-watchd.service"
  [[ "${SKIP_DOLPHIN}" -eq 0 ]] && echo -e "  • Menús contextuales de KDE Dolphin (Landlock + Visor aislado + Bóvedas)"
  echo -e "  • Privacidad: auto-limpieza portapapeles=${CLIPBOARD_SECS}s, auto-apagado Bluetooth=${BT_AUTO_OFF_MINS}m"
  if [[ "${PROFILE}" == "recommended" || "${PROFILE}" == "full" ]]; then
    echo -e "  • Hardening sysctl (/etc/sysctl.d/99-aegis-hardening.conf) + MAC randomization Wi-Fi"
  fi
  if [[ "${PROFILE}" == "full" ]]; then
    echo -e "  • Aprovisionamiento completo de distro (Blocky DNS, WARP, Firewall, OpenSnitch, Chrony NTS)"
  fi
  echo -e "  ${DIM}(Consejo: usa \`./install.sh --verbose\` para ver cada fichero y comando en detalle)${RESET}"
  echo
  read -r -p "¿Proceder con la instalación? [S/n]: " CONF
  CONF="${CONF:-S}"
  if [[ ! "${CONF}" =~ ^[sSyY]$ ]]; then
    echo "Instalación cancelada."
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
log_phase "[Paso 2/3] Aplicando instalación (perfil: ${PROFILE})..."
log_verbose "\$ ${AEGISCTL_BIN} ${ARGS[*]}"
"${AEGISCTL_BIN}" "${ARGS[@]}"

if [[ "${DRY_RUN}" -eq 0 ]]; then
  echo
  log_phase "[Paso 3/3] Verificación del estado final del sistema..."
  if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    echo -e "${YELLOW}[AVISO]${RESET} Añade ${BOLD}${BIN_DIR}${RESET} a tu PATH para usar \`aegisctl\` y \`aegis-run\` desde cualquier terminal:"
    echo "        export PATH=\"${BIN_DIR}:\$PATH\""
  fi
  echo
  "${BIN_DIR}/aegis-run" --info 2>/dev/null || true
  echo
  "${BIN_DIR}/aegisctl" harden status 2>/dev/null || true
  echo
  "${BIN_DIR}/aegisctl" privacy status 2>/dev/null || true
  echo
  echo -e "${BOLD}${GREEN}✓ Aegis Security Center instalado correctamente.${RESET}"
else
  echo
  log_phase "[Paso 3/3] Vista previa completada (no se ha modificado ningún archivo)."
fi
