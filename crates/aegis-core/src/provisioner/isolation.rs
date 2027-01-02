use super::files::{write_if_missing, write_managed};
use super::{Commands, ExecutedStep, ProvisionOptions};
use crate::config::AegisConfig;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::l10n::tr;
use anyhow::Result;
use std::path::Path;

pub(super) fn step_isolation_vaults(
    cfg: &AegisConfig,
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
    phase: super::Phase,
) -> Result<ExecutedStep> {
    let mut changed = false;
    let mut commands = Commands::new(env);
    if phase.user() {
        let home = env.home_dir();

        changed |= install_game_sandbox(env, opts.dry_run)?;
        changed |= write_if_missing(
            env,
            &home.join(".local/bin/lanzar-con-boveda"),
            &vault_launcher_script(),
            0o755,
            opts.dry_run,
        )?;
        let legacy = !env.path_exists(&home.join(".config/systemd/user/aegis-watchd.service"));
        if legacy {
            changed |= write_if_missing(
                env,
                &home.join(".local/bin/vault-autolockd"),
                VAULT_AUTOLOCKD_SCRIPT,
                0o755,
                opts.dry_run,
            )?;
            changed |= write_managed(
                env,
                &home.join(".config/systemd/user/vault-autolockd.service"),
                &render_vault_autolockd_service(&home),
                0o644,
                opts.dry_run,
            )?;
        }
        // Only write Chromium Wayland flags when Chromium's Flatpak dir is NOT a locked encrypted vault
        let chromium_vault_enc =
            home.join(".local/share/plasma-vault/flatpak-org.chromium.Chromium.enc");
        let chromium_app_dir = home.join(".var/app/org.chromium.Chromium");
        let chromium_vault_locked = env.path_exists(&chromium_vault_enc)
            && !crate::vault_manager::is_path_mounted_with_env(&chromium_app_dir, env);
        if !chromium_vault_locked {
            changed |= write_managed(
                env,
                &chromium_app_dir.join("config/chromium-flags.conf"),
                "--ozone-platform=wayland\n--force-webrtc-ip-handling-policy=disable_non_proxied_udp\n",
                0o644,
                opts.dry_run,
            )?;
        }

        // Hardened Flatpak overrides
        if !opts.dry_run {
            commands.run("systemctl", &["--user", "daemon-reload"]);
            if legacy {
                commands.run(
                    "systemctl",
                    &["--user", "enable", "--now", "vault-autolockd.service"],
                );
            }
        }
        if !opts.dry_run && (opts.container_mode || env.command_exists("flatpak")) {
            for app_id in &cfg.hardened_browser_flatpaks {
                commands.run(
                    "flatpak",
                    &[
                        "override",
                        "--user",
                        "--nosocket=x11",
                        "--nosocket=fallback-x11",
                        "--nosocket=cups",
                        "--nodevice=all",
                        "--device=dri",
                        "--nofilesystem=home",
                        "--nofilesystem=host",
                        "--filesystem=xdg-download",
                        app_id,
                    ],
                );
            }
            for app_id in &cfg.hardened_app_flatpaks {
                commands.run(
                    "flatpak",
                    &[
                        "override",
                        "--user",
                        "--nofilesystem=host",
                        "--filesystem=xdg-download",
                        app_id,
                    ],
                );
            }
        }
    }
    if phase.system() {
        // Browser WebRTC anti-leak policies & Chromium Flatpak flags
        for (path, policy) in BROWSER_POLICIES {
            changed |= write_managed(env, Path::new(path), policy, 0o644, opts.dry_run)?;
        }
        // Write /etc/aegis/aegis.toml with distro defaults
        let mut distro_cfg = cfg.clone();
        distro_cfg.distro_name = format!("Aegis Security Center ({})", profile.kind.label());
        let toml_text = toml::to_string_pretty(&distro_cfg)?;
        changed |= write_managed(
            env,
            Path::new("/etc/aegis/aegis.toml"),
            &toml_text,
            0o644,
            opts.dry_run,
        )?;
    }
    Ok(ExecutedStep {
        id: "isolation-vaults".into(),
        module: "isolation".into(),
        description: match phase {
            super::Phase::User => tr("Set up the user and Flatpak helpers"),
            super::Phase::System => {
                tr("Set up the browser policies and the system settings of Aegis")
            }
            super::Phase::Both => tr("Set up application isolation and the system policies"),
        }
        .into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
        failures: commands.failures,
    })
}

pub(crate) fn install_game_sandbox(env: &dyn SystemEnv, dry_run: bool) -> Result<bool> {
    let path = env.home_dir().join(".local/bin/juego-aislado");
    write_game_sandbox_to(&path, env, dry_run)
}

pub(crate) fn write_game_sandbox_to(
    path: &Path,
    env: &dyn SystemEnv,
    dry_run: bool,
) -> Result<bool> {
    write_if_missing(env, path, JUEGO_AISLADO_SCRIPT, 0o755, dry_run)
}

pub(crate) const BROWSER_POLICIES: [(&str, &str); 2] = [
    (
        "/etc/chromium/policies/managed/10-privacy-webrtc.json",
        CHROMIUM_WEBRTC_POLICY,
    ),
    ("/etc/firefox/policies/policies.json", FIREFOX_WEBRTC_POLICY),
];

fn render_vault_autolockd_service(home: &Path) -> String {
    format!(
        "[Unit]
Description=Monitor and automatic closing of KDE Plasma Vaults
After=graphical-session.target

[Service]
Type=simple
ExecStart={}/.local/bin/vault-autolockd
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
",
        home.display()
    )
}

const CHROMIUM_WEBRTC_POLICY: &str = "{\n  \"WebRtcIPHandling\": \"disable_non_proxied_udp\",\n  \"MetricsReportingEnabled\": false,\n  \"SafeBrowsingExtendedReportingEnabled\": false,\n  \"UrlKeyedAnonymizedDataCollectionEnabled\": false\n}\n";

const FIREFOX_WEBRTC_POLICY: &str = "{\n  \"policies\": {\n    \"DisableTelemetry\": true,\n    \"DisableFirefoxStudies\": true,\n    \"DNSOverHTTPS\": {\"Enabled\": false, \"Locked\": false},\n    \"Preferences\": {\n      \"media.peerconnection.ice.default_address_only\": {\"Value\": true, \"Status\": \"default\"}\n    }\n  }\n}\n";

pub(crate) const JUEGO_AISLADO_SCRIPT: &str = r#"#!/usr/bin/env bash
set -euo pipefail
OFFLINE=0
if [[ "${1:-}" == "--offline" ]]; then
  OFFLINE=1
  shift
fi
if [[ $# -lt 2 ]]; then
  echo "Uso: $(basename "$0") [--offline] <nombre_sandbox> <comando...>" >&2
  exit 1
fi
SANDBOX_NAME="$1"
shift
GAME_HOME="${HOME}/Juegos-Sandbox/${SANDBOX_NAME}"
mkdir -p "${GAME_HOME}"
BWRAP_ARGS=(
  --ro-bind /usr /usr
  --ro-bind /etc /etc
  --dev-bind /dev /dev
  --proc /proc
  --ro-bind /sys /sys
  --tmpfs /tmp
  --tmpfs /run
  --dir "${XDG_RUNTIME_DIR}"
  --bind "${GAME_HOME}" "${HOME}"
  --setenv HOME "${HOME}"
  --unshare-pid
  --die-with-parent
)
for d in /lib /lib64 /bin /sbin; do
  [[ -e "$d" ]] && BWRAP_ARGS+=(--ro-bind "$d" "$d")
done
for sock in "${WAYLAND_DISPLAY:-wayland-0}" pipewire-0 pulse; do
  [[ -n "${XDG_RUNTIME_DIR:-}" && -e "${XDG_RUNTIME_DIR}/${sock}" ]] && BWRAP_ARGS+=(--bind "${XDG_RUNTIME_DIR}/${sock}" "${XDG_RUNTIME_DIR}/${sock}")
done
[[ -d /tmp/.X11-unix ]] && BWRAP_ARGS+=(--ro-bind /tmp/.X11-unix /tmp/.X11-unix)
[[ "${OFFLINE}" -eq 1 ]] && BWRAP_ARGS+=(--unshare-net)
exec bwrap "${BWRAP_ARGS[@]}" "$@"
"#;

/// The launcher, with its messages in the language of whoever installs it.
fn vault_launcher_script() -> String {
    [
        ("@NOT_FOUND@", tr("Vault not found")),
        (
            "@NOT_FOUND_TEXT@",
            tr("The vault “{name}” was not found in Plasma Vault."),
        ),
        ("@UNLOCK@", tr("Unlock vault “{name}”")),
        ("@PASSWORD@", tr("Enter the password of “{name}”:")),
    ]
    .into_iter()
    .fold(VAULT_LAUNCHER_SCRIPT.to_owned(), |script, (key, text)| {
        script.replace(key, &format!("'{}'", text.replace('\'', r"'\''")))
    })
}

const VAULT_LAUNCHER_SCRIPT: &str = r##"#!/usr/bin/env bash
# Wrapper of Aegis for desktop launchers and Universal Flatpak Vaulting:
# if the vault (classic ~/Vaults/<Name> or direct ~/.var/app/<app_id>) is not mounted,
# it asks to unlock it (KDE Plasma Vault D-Bus or gocryptfs + kdialog/zenity) and only
# starts the application when the FUSE mount point is active.
set -euo pipefail

NOT_FOUND=@NOT_FOUND@
NOT_FOUND_TEXT=@NOT_FOUND_TEXT@
UNLOCK=@UNLOCK@
PASSWORD=@PASSWORD@

VAULT_NAME="${VAULT_NAME:-Privado}"
VAULT_DEVICE="${VAULT_DEVICE:-}"
VAULT_MOUNT="${VAULT_MOUNT:-}"
VAULT_RC="${HOME}/.config/plasmavaultrc"
AEGIS_WALLET_INDEX="${HOME}/.local/share/aegis/wallet-index.json"
AEGIS_WALLET_FILE="${HOME}/.local/share/aegis/keyrings/v1/aegis-vaults.keyring"

if [[ $# -lt 1 ]]; then
  echo "Usage: $(basename "$0") <command> [arguments...]" >&2
  exit 1
fi

resolve_from_rc() {
  if [[ -f "${VAULT_RC}" ]] && command -v python3 >/dev/null 2>&1; then
    python3 - "${VAULT_RC}" "${VAULT_NAME}" "${VAULT_DEVICE}" "${VAULT_MOUNT}" <<'PY'
import sys, os
rc_path, vname, vdev, vmount = sys.argv[1:5]
section = None
entries = {}
with open(rc_path, "r", encoding="utf-8", errors="ignore") as f:
    for raw in f:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            entries.setdefault(section, {})
        elif "=" in line and section is not None:
            k, v = line.split("=", 1)
            entries[section][k.strip()] = v.strip()

for sec, kv in entries.items():
    if sec == "EncryptedDevices":
        continue
    mp = os.path.expanduser(kv.get("mountPoint", ""))
    name = kv.get("name", "")
    if (vdev and sec == vdev) or (vmount and mp == vmount) or (
        vname and (name == vname or mp.endswith(f"/Vaults/{vname}") or mp.endswith(f"/.var/app/{vname}"))
    ):
        print(f"{sec}\t{mp}")
        sys.exit(0)
PY
  fi
}

if [[ -z "${VAULT_DEVICE}" || -z "${VAULT_MOUNT}" ]]; then
  RESOLVED="$(resolve_from_rc || true)"
  if [[ -n "${RESOLVED}" ]]; then
    IFS=$'\t' read -r RES_DEV RES_MP <<< "${RESOLVED}"
    [[ -z "${VAULT_DEVICE}" ]] && VAULT_DEVICE="${RES_DEV}"
    [[ -z "${VAULT_MOUNT}" ]] && VAULT_MOUNT="${RES_MP}"
  fi
fi

VAULT_DIR="${VAULT_MOUNT:-${HOME}/Vaults/${VAULT_NAME}}"
if [[ -z "${VAULT_DEVICE}" ]]; then
  if [[ -d "${HOME}/.local/share/plasma-vault/flatpak-${VAULT_NAME}.enc" ]]; then
    VAULT_DEVICE="${HOME}/.local/share/plasma-vault/flatpak-${VAULT_NAME}.enc"
  elif [[ -d "${HOME}/.local/share/plasma-vault/${VAULT_NAME}.enc" ]]; then
    VAULT_DEVICE="${HOME}/.local/share/plasma-vault/${VAULT_NAME}.enc"
  fi
fi

mkdir -p "${VAULT_DIR}"

if mountpoint -q "${VAULT_DIR}"; then
  exec "$@"
fi

AEGISCTL=""
if [[ -x "${HOME}/.local/bin/aegisctl" ]]; then
  AEGISCTL="${HOME}/.local/bin/aegisctl"
elif command -v aegisctl >/dev/null 2>&1; then
  AEGISCTL="$(command -v aegisctl)"
fi
if [[ -n "${AEGISCTL}" && -f "${AEGIS_WALLET_FILE}" && -f "${AEGIS_WALLET_INDEX}" ]]; then
  if grep -Fq "\"${VAULT_NAME}\"" "${AEGIS_WALLET_INDEX}"; then
    if "${AEGISCTL}" vault open "${VAULT_NAME}" >/dev/null 2>&1 && mountpoint -q "${VAULT_DIR}"; then
      exec "$@"
    fi
    exit 1
  fi
fi

if [[ -z "${VAULT_DEVICE}" ]]; then
  if command -v kdialog >/dev/null 2>&1; then
    kdialog --title "${NOT_FOUND}" --sorry "${NOT_FOUND_TEXT/"{name}"/"${VAULT_NAME}"}"
  fi
  exit 1
fi

# 1) Try the native unlock through the D-Bus of KDE Plasma Vault if kded6 is active
if busctl --user call org.kde.kded6 /modules/plasmavault org.kde.plasmavault openVault s "${VAULT_DEVICE}" >/dev/null 2>&1; then
  for _ in $(seq 1 300); do
    if mountpoint -q "${VAULT_DIR}"; then
      exec "$@"
    fi
    sleep 0.3
  done
  exit 1
fi

# 2) Universal fallback (GNOME / Hyprland / non-KDE): dialog + direct gocryptfs
UNLOCK="${UNLOCK/"{name}"/"${VAULT_NAME}"}"
PASS=""
if command -v kdialog >/dev/null 2>&1; then
  PASS="$(kdialog --title "${UNLOCK}" --password "${PASSWORD/"{name}"/"${VAULT_NAME}"}" || true)"
elif command -v zenity >/dev/null 2>&1; then
  PASS="$(zenity --password --title="${UNLOCK}" || true)"
fi

if [[ -n "${PASS}" ]] && command -v gocryptfs >/dev/null 2>&1; then
  printf '%s\n' "${PASS}" | gocryptfs -q -nonempty "${VAULT_DEVICE}" "${VAULT_DIR}"
  if mountpoint -q "${VAULT_DIR}"; then
    exec "$@"
  fi
fi

exit 1
"##;

const VAULT_AUTOLOCKD_SCRIPT: &str = r#"#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
STATE = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")) / "vault-monitor.json"
if "--status" in sys.argv:
    print(STATE.read_text() if STATE.exists() else json.dumps({"open_count": 0, "total_apps": 0, "autolock_enabled": True, "vaults": []}))
"#;
