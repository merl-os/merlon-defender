#!/usr/bin/env bash
# Runs a command in a throwaway Plasma session: virtual KWin, private D-Bus, no network, and an
# in-memory $HOME that only holds a copy of the user's theme. It has its own list of processes, so
# nothing ended inside can belong to the machine.
#
#   ui/scripts/sandbox.sh <output folder> <command...>
#
# SANDBOX_REAL=1 shows the real processes and services. Only to look (screenshots, measurements):
# with it, the buttons would change the real system.
# SANDBOX_AERRO=Light (or Dark) uses the Aerro theme of ../merlon-theme, once built there.
# SANDBOX_COLORS=BreezeLight replaces the user's colour scheme with another installed one.
# SANDBOX_SCALE=1.7 changes the screen scale.
# SANDBOX_APPS="kcalc kwrite" opens those programs first, so that there are windows; with kded6, a tray.
# Inside, the repository is at /tmp/app (read only) and the output folder at /tmp/out.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [[ "${1:-}" != "--inside" ]]; then
  OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
  shift
  theme=()
  for file in kdeglobals kwinrc plasmarc kcminputrc kxkbrc plasma-localerc kdedefaults; do
    [[ -e "${HOME}/.config/${file}" ]] && theme+=(--ro-bind "${HOME}/.config/${file}" "/tmp/theme/${file}")
  done
  # The colour schemes and icons in the user's folder.
  for folder in icons color-schemes; do
    [[ -d "${HOME}/.local/share/${folder}" ]] && theme+=(--ro-bind "${HOME}/.local/share/${folder}" "/var/home/sandbox/.local/share/${folder}")
  done
  if [[ -n "${SANDBOX_AERRO:-}" ]]; then
    aerro="${ROOT}/../merlon-theme"
    theme+=(--ro-bind "${aerro}/build/root/usr/share/union/styles/aerro" /var/home/sandbox/.local/share/union/styles/aerro
      --ro-bind "${aerro}/colors/Aerro${SANDBOX_AERRO}.colors" /tmp/aerro.colors)
  fi
  # KWin does not start without a GPU; NVIDIA ones also use nodes of their own.
  gpu=()
  for device in /dev/dri /dev/nvidia*; do
    [[ -e "${device}" ]] && gpu+=(--dev-bind "${device}" "${device}")
  done
  if [[ -n "${SANDBOX_REAL:-}" ]]; then
    # The .desktop files of the user and of Flatpak give their programs a name and an icon.
    processes=(--ro-bind /proc /proc --ro-bind "/run/user/${UID}/bus" /tmp/real-bus --ro-bind /run/dbus /run/dbus)
    for folder in .local/share/applications .local/share/flatpak; do
      [[ -d "${HOME}/${folder}" ]] && processes+=(--ro-bind "${HOME}/${folder}" "/var/home/sandbox/${folder}")
    done
    # The log and the settings of Security, to be copied: what is changed in there never gets to the real ones.
    for folder in .local/state/aegis .config/aegis; do
      [[ -d "${HOME}/${folder}" ]] && processes+=(--ro-bind "${HOME}/${folder}" "/tmp/real/${folder}")
    done
  else
    processes=(--unshare-pid --unshare-net --proc /proc --tmpfs /run/dbus)
  fi
  exec bwrap --ro-bind / / --dev /dev "${gpu[@]}" \
    --tmpfs /tmp --tmpfs /run/user --dir "/run/user/${UID}" \
    --tmpfs /var/home --dir /var/home/sandbox "${processes[@]}" \
    "${theme[@]}" --ro-bind "${ROOT}" /tmp/app --bind "${OUT}" /tmp/out \
    --unshare-ipc --die-with-parent --new-session \
    --clearenv --setenv PATH /usr/bin --setenv LANG "${LANG:-C.UTF-8}" \
    --setenv SANDBOX_COLORS "${SANDBOX_COLORS:-}" --setenv SANDBOX_AERRO "${SANDBOX_AERRO:-}" --setenv SANDBOX_REAL "${SANDBOX_REAL:-}" \
    --setenv SANDBOX_SCALE "${SANDBOX_SCALE:-1}" --setenv SANDBOX_APPS "${SANDBOX_APPS:-}" \
    --setenv XDG_CONFIG_DIRS "/var/home/sandbox/.config/kdedefaults:/etc/xdg:/usr/share/kde-settings/kde-profile/default/xdg" \
    --setenv XDG_DATA_DIRS "/var/home/sandbox/.local/share/flatpak/exports/share:/var/lib/flatpak/exports/share:/usr/local/share:/usr/share" \
    --setenv HOME /var/home/sandbox --setenv XDG_RUNTIME_DIR "/run/user/${UID}" \
    --chdir /tmp/out /tmp/app/ui/scripts/sandbox.sh --inside "$@"
fi
shift

# Crashes in here must not reach the crash handler of the real desktop.
ulimit -c 0
export KDE_DEBUG=1

chmod 700 "${XDG_RUNTIME_DIR}"
mkdir -p "${HOME}/.config"
[[ -d /tmp/theme ]] && cp -r /tmp/theme/. "${HOME}/.config/"
if [[ -n "${SANDBOX_COLORS}" ]]; then
  rm -rf "${HOME}/.config/kdedefaults" "${HOME}/.config/kdeglobals"
  icons=breeze
  [[ "${SANDBOX_COLORS}" == *Dark* ]] && icons=breeze-dark
  { cat "/usr/share/color-schemes/${SANDBOX_COLORS}.colors" && printf '\n[Icons]\nTheme=%s\n' "${icons}"; } >"${HOME}/.config/kdeglobals"
fi

if [[ -n "${SANDBOX_AERRO}" ]]; then
  rm -rf "${HOME}/.config/kdedefaults" "${HOME}/.config/kdeglobals"
  { cat /tmp/aerro.colors && printf '\n[Icons]\nTheme=breeze\n[KDE]\nwidgetStyle=Union\nunionStyle=aerro\n'; } >"${HOME}/.config/kdeglobals"
fi

export XDG_CURRENT_DESKTOP=KDE XDG_SESSION_TYPE=wayland KDE_FULL_SESSION=true KDE_SESSION_VERSION=6
# Software OpenGL and not QT_QUICK_BACKEND=software: the latter does not tint Kirigami icons.
export QT_FORCE_STDERR_LOGGING=1 LIBGL_ALWAYS_SOFTWARE=1
export WAYLAND_DISPLAY=wayland-sandbox QT_QPA_PLATFORM=wayland
# The list of windows is only given to installed programs that ask for it; this one is not installed.
export KWIN_WAYLAND_NO_PERMISSION_CHECKS=1
DBUS_SESSION_BUS_ADDRESS="$(/tmp/app/ui/build/tools/dbus-daemon --session --fork --print-address --address="unix:path=${XDG_RUNTIME_DIR}/bus")"
export DBUS_SESSION_BUS_ADDRESS

env -u WAYLAND_DISPLAY -u QT_QPA_PLATFORM -u LIBGL_ALWAYS_SOFTWARE \
  kwin_wayland --virtual --width 2400 --height 1600 --no-lockscreen --socket "${WAYLAND_DISPLAY}" >/tmp/kwin.log 2>&1 &
for _ in {1..100}; do
  [[ -S "${XDG_RUNTIME_DIR}/${WAYLAND_DISPLAY}" ]] && break
  sleep 0.1
done
if [[ ! -S "${XDG_RUNTIME_DIR}/${WAYLAND_DISPLAY}" ]]; then
  cat /tmp/kwin.log >&2
  exit 1
fi
if [[ "${SANDBOX_SCALE}" != 1 ]]; then
  KSCREEN_BACKEND_INPROCESS=1 kscreen-doctor "output.1.scale.${SANDBOX_SCALE}" >/tmp/kscreen.log 2>&1 || cat /tmp/kscreen.log >&2
fi
for app in ${SANDBOX_APPS}; do
  "${app}" >/dev/null 2>&1 &
done
[[ -z "${SANDBOX_APPS}" ]] || sleep 2
if [[ -n "${SANDBOX_REAL}" ]]; then
  # Only for the command: KWin and the rest keep the private bus.
  export DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/real-bus
fi
if [[ -d /tmp/real ]]; then
  cp -r /tmp/real/. "${HOME}/"
fi
status=0
"$@" || status=$?
# What was opened here, and nothing else. With the real list of processes they would not go away by themselves:
# those started by D-Bus are not children of this script, but they see its folders and nobody else does.
jobs -p | xargs -r kill 2>/dev/null || true
if [[ -n "${SANDBOX_REAL}" ]]; then
  here="$(readlink /proc/self/ns/mnt)"
  for process in /proc/[0-9]*; do
    pid="${process#/proc/}"
    if [[ "${pid}" != "$$" && "$(readlink "${process}/ns/mnt" 2>/dev/null)" == "${here}" ]]; then
      kill "${pid}" 2>/dev/null || true
    fi
  done
fi
exit "${status}"
