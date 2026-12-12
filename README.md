# Aegis Security Center

Modular Linux security monitoring, audit, and control suite built in **Rust** (`aegis-core` + `aegisctl` CLI + `aegis-ui` desktop app powered by Zed's **GPUI**).

Designed to be distro-agnostic and embeddable as the security control center for a custom Linux distribution via layered TOML configuration (`/etc/aegis/aegis.toml` → `~/.config/aegis/aegis.toml`).

## Workspace Layout

- `crates/aegis-core`: Shared modular engine
  - `Shield` trait (`network-dns`, `firewalls`, `hardware-firmware`, `vaults`, `isolation`, `system-updates`)
  - Multi-distro profile engine (`distro.rs`): supports **Fedora Kinoite** (`rpm-ostree` + `firewalld` + SELinux), **Fedora Workstation** (`dnf`/`dnf5` + `firewalld` + SELinux), **Ubuntu** (`apt` + `ufw` + AppArmor + `/etc/chrony/chrony.conf`), **CachyOS** (`pacman` + `ufw` + `sdboot-manage`/Limine/GRUB), and **Bluefin Dakota** (`bootc`/`composefs` image-mode + `nftables` + `/etc/aegis/bootc/` staging without `dnf`/`rpm-ostree`)
  - Layered config (`AegisConfig`), `SystemEnv`/`ChrootFsEnv` sysroot & container abstraction (`--root`, `--container-mode`), and platform auto-detection
  - Clean-slate provisioning engine (`provisioner.rs`): 9-step bootstrap (`packages`, `blocky`, `chrony-nts`, `warp`, `inbound-firewall`, `opensnitch`, `kernel-hardening`, `auto-updates`, `isolation-vaults`) plus `--rollback`
  - Live activity collector (Blocky blocked DNS, OpenSnitch events, Plasma Vault open file handles)
  - BIOS/UEFI inspector (`DMI`, `Secure Boot`, `/sys/class/firmware-attributes/` for HP/Dell/Lenovo, and `fwupd` HSI)
  - Markdown & JSON report exporter
  - v2 declarative provisioning blueprint (`provision.rs`)
- `crates/aegisctl`: Command-line tool (`status`, `audit`, `actions`, `action`, `bootstrap`, `dns`, `vpn`, `opensnitch`, `services`, `vault`, `wallet`, `bios`, `activity`, `plan`, `watch`) with exit codes `0` (OK), `1` (Warn), `2` (Critical). Supports `--root <sysroot>` and `--container-mode` for offline sysroot inspection and ephemeral container provisioning.
- `crates/aegis-watchd`: Lightweight background user watchdog (`aegis-watchd.service`) that sends deduplicated desktop notifications for staged OS updates (`rpm-ostree`), Flatpak background updates, NVIDIA host↔Flatpak GL runtime mismatches (with proactive auto-sync), Blocky container updates, and live shield degradations/recoveries.
- `crates/aegis-ui-kit`: Shared GNOME Libadwaita Dark GPUI theme, standalone shell (`StandaloneToolShell<V>`), and reusable embeddable views (`DnsView`, `VpnView`, `OpenSnitchView`, `ServicesView`, `VaultsView`, `FirmwareView`) ready to embed inside a custom distro Control Panel.
- `crates/aegis-ui`: Unified Aegis Control Center (GPUI, Libadwaita Dark theme) embedding Overview, 6 Shields, Live Activity, DNS & Blocky, VPN & Exceptions, OpenSnitch Firewall, Vaults & Flatpaks, Services & Daemons, BIOS & Firmware, and Provision Plan inside one window (supports `--page <section>`).
- `crates/aegis-gtk`: Native GTK4 + Libadwaita (`gtk4-rs` / `libadwaita`) single-instance Control Center following the desktop Light/Dark scheme via XDG Portal, with Spanish UI, native `AdwAlertDialog` prompts, and `--page <section>` routing.
- `crates/aegis-dns`: Standalone DNS & Blocky manager (enable/disable Blocky cleanly, DoH/DoT/Direct DoT/DHCP modes, curated encrypted DNS providers, HaGeZi filtering levels, and log privacy).
- `crates/aegis-vpn`: Standalone Global VPN & Split-Tunnel Exceptions manager (connect/disconnect WARP/WireGuard, boot policy, 1-click Flatpak `vpnbypass.slice` exceptions, native `.desktop` `sin-warp` wrappers, and persistent nftables IPv4/CIDR bypasses).
- `crates/aegis-opensnitch`: Standalone OpenSnitch outbound application firewall manager (enable/disable daemon & boot startup, launch UI, default action/duration, eBPF/nftables & security toggles, WARP exclusion safety check, and saved rules review/deletion).
- `crates/aegis-services`: Standalone Windows `services.msc`-style systemd Services & Boot Daemons manager.
- `crates/aegis-vaults`: Standalone Encrypted Vaults & Universal Flatpak Vaulting manager (with `oo7` Master Wallet & dismissible sensitive-app recommendations).
- `crates/aegis-firmware`: Standalone BIOS / UEFI / Secure Boot / `fwupd` HSI hardware security inspector.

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

## Building (Isolated Devcontainer)

```bash
./scripts/dev-container.sh test --offline
./scripts/dev-container.sh release --offline
./install.sh --profile recommended --yes
```

## Integration Tests & Container Matrix

```bash
# Rust from-zero multi-distro simulation + regression suite (all 5 distros)
toolbox run -c aegis-dev bash -c "cd ~/Proyectos/aegis && cargo test --workspace"

# Ephemeral container lifecycle tests (auto-detects podman/docker; supports --engine and --base-image)
~/Proyectos/aegis/tests/containers/run-distro-container-test.sh --distro kinoite
~/Proyectos/aegis/tests/containers/run-distro-container-test.sh --matrix
# Select Docker / custom base image (as used in GitHub Actions `.github/workflows/ci.yml`)
~/Proyectos/aegis/tests/containers/run-distro-container-test.sh --engine docker --distro ubuntu --base-image docker.io/library/ubuntu:24.04
# Optional online native-image mode (Fedora, Ubuntu 24.04, Arch/CachyOS, Bluefin Dakota)
~/Proyectos/aegis/tests/containers/run-distro-container-test.sh --matrix --native-image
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
aegis-ui
```
