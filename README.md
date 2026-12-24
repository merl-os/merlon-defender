# Aegis Security Center

Modular Linux security monitoring, audit, and control suite built in **Rust** (`aegis-core` + `aegisctl` CLI + `aegis-run` Landlock sandbox + `aegis-watchd` watchdog/tray + **`aegis-gtk`** native GTK4/Libadwaita desktop app).

Designed to be distro-agnostic and UI-agnostic (so future frontends such as Qt can plug into `aegis-core`) via layered TOML configuration (`/etc/aegis/aegis.toml` → `~/.config/aegis/aegis.toml`).

## Workspace Layout

- `crates/aegis-core`: Shared modular engine
  - `Shield` trait (`network-dns`, `firewalls`, `hardware-firmware`, `vaults`, `isolation`, `system-updates`)
  - Multi-distro profile engine (`distro.rs`): supports **Fedora Kinoite** (`rpm-ostree` + `firewalld` + SELinux), **Fedora Workstation** (`dnf`/`dnf5` + `firewalld` + SELinux), **Ubuntu** (`apt` + `ufw` + AppArmor + `/etc/chrony/chrony.conf`), **CachyOS** (`pacman` + `ufw` + `sdboot-manage`/Limine/GRUB), and **Bluefin Dakota** (`bootc`/`composefs` image-mode + `nftables` + `/etc/aegis/bootc/` staging without `dnf`/`rpm-ostree`)
  - Layered config (`AegisConfig`), `SystemEnv`/`ChrootFsEnv` sysroot & container abstraction (`--root`, `--container-mode`), and platform auto-detection
  - Clean-slate provisioning engine (`provisioner.rs`) + declarative installer (`installer.rs` / `install.sh`)
  - Native Linux Landlock sandbox (`landlock_sandbox.rs`), KDE Dolphin ServiceMenus (`desktop_menus.rs`), kernel `sysctl` / IPv6 / MAC hardening (`hardening.rs`), privacy controls (`privacy.rs`), layered EDR (`edr.rs`), native Rust vault monitor (`vault_monitor.rs`), `oo7` Master Wallet (`wallet.rs`), and boot/maintenance coordination (`watch_guard.rs`)
- `crates/aegisctl`: Command-line tool (`status`, `audit`, `actions`, `action`, `bootstrap`, `install`, `uninstall`, `dns`, `vpn`, `opensnitch`, `edr`, `services`, `vault`, `wallet`, `harden`, `privacy`, `desktop-menus`, `open-isolated`, `bios`, `activity`, `plan`, `watch`).
- `crates/aegis-run`: Zero-dependency Linux Landlock CLI sandbox (`strict`, `dev`, `media` profiles, `--audit`, `--dry-run`, `--info`).
- `crates/aegis-watchd`: Lightweight background user watchdog (`aegis-watchd.service`) with native KDE Plasma System Tray icon (`StatusNotifierItem` + `DBusMenu`), clickable desktop notifications, integrated Rust Vault Monitor & Auto-Lock, boot warm-up grace, maintenance-window debouncing, persistence FIM, clipboard auto-clear, and Bluetooth auto-off.
- `crates/aegis-gtk`: Default native **GTK4 + Libadwaita** single-instance Control Center (`io.aegis.ControlCenter`) following the desktop Light/Dark scheme via XDG Portal, with Spanish UI, native `AdwAlertDialog` prompts, `--page <section>` routing, and `--toggle` minimize/restore for tray clicks.

## Instalación rápida (1 comando)

Para instalar Aegis sobre tu distribución Linux actual (Fedora Kinoite/Silverblue, Fedora Workstation, Ubuntu, CachyOS o Bluefin Dakota):

```bash
# Asistente interactivo (compila en Devcontainer aislado si faltan binarios)
./install.sh

# O directamente sin interacción:
./install.sh --profile recommended --yes   # Apps + aegis-run + watchd + Dolphin + privacidad + sysctl + MAC random
./install.sh --profile full --yes          # Todo lo anterior + aprovisionamiento completo (Blocky, WARP, OpenSnitch, firewall)
./install.sh --profile user --yes          # Solo espacio de usuario (sin root)
./install.sh --dry-run                     # Vista previa sin modificar nada
./install.sh --uninstall                   # Desinstalación limpia (conserva bóvedas y cartera oo7)
```

Los perfiles `recommended` y `full` requieren el [paquete de administración de Aegis](docs/ADMINISTRATION.md). El perfil `user` instala las herramientas de escritorio sin privilegios. Consulta también cómo [guardar y recuperar las claves de tus bóvedas](docs/DESKTOP_WALLET.md).


`aegis-run` requiere Landlock ABI 10 o superior. Comprueba la compatibilidad con `aegis-run --info`. Consulta los [perfiles de aislamiento, las fases de instalación y los límites de la reversión](docs/FEATURES.md).

## Building (Isolated Devcontainer)

```bash
./scripts/dev-container.sh test --offline
./scripts/dev-container.sh release --offline
./install.sh --profile recommended --yes
```

## Integration Tests & Container Matrix

```bash
# Rust from-zero multi-distro simulation + regression suite (all 5 distros)
toolbox run -c aegis-dev bash -c "cd ~/Proyectos/merlon/merlon-defender && cargo test --workspace"

# Ephemeral container lifecycle tests (auto-detects podman/docker; supports --engine and --base-image)
~/Proyectos/merlon/merlon-defender/tests/containers/run-distro-container-test.sh --distro kinoite
~/Proyectos/merlon/merlon-defender/tests/containers/run-distro-container-test.sh --matrix
# Select Docker / custom base image (as used in GitHub Actions `.github/workflows/ci.yml`)
~/Proyectos/merlon/merlon-defender/tests/containers/run-distro-container-test.sh --engine docker --distro ubuntu --base-image docker.io/library/ubuntu:24.04
# Optional online native-image mode (Fedora, Ubuntu 24.04, Arch/CachyOS, Bluefin Dakota)
~/Proyectos/merlon/merlon-defender/tests/containers/run-distro-container-test.sh --matrix --native-image
```

## GitHub Actions CI

`.github/workflows/ci.yml` runs on `push` (`main`, `master`, `v*`), `pull_request`, and `workflow_dispatch`:
- `build-and-test`: compiles the full workspace (`--locked`), runs the 8 Rust integration/regression tests, smoke-tests `aegisctl`, and uploads `aegisctl` as an artifact.
- `container-matrix`: runs `tests/containers/run-distro-container-test.sh --engine docker` against all 5 distro profiles (`kinoite`, `fedora`, `ubuntu`, `cachyos`, `bluefin`).

## Quick Usage

```bash
aegisctl status
aegisctl audit
aegisctl audit --markdown --output report.md
aegisctl bootstrap --dry-run
aegisctl activity
aegisctl bios
aegisctl plan
aegisctl actions
aegisctl action blocky-pause-5m
aegis-gtk
```

## Integridad del arranque y navegadores

Consulta la [guía de referencia, detección y comparación antes y después de migrar](docs/boot-browser.md).
