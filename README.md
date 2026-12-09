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
- `crates/aegisctl`: Command-line tool (`status`, `audit`, `actions`, `action`, `bootstrap`, `vault`, `bios`, `activity`, `plan`, `watch`) with exit codes `0` (OK), `1` (Warn), `2` (Critical). Supports `--root <sysroot>` and `--container-mode` for offline sysroot inspection and ephemeral container provisioning.
- `crates/aegis-watchd`: Lightweight background user watchdog (`aegis-watchd.service`) that sends deduplicated desktop notifications for staged OS updates (`rpm-ostree`), Flatpak background updates, NVIDIA host↔Flatpak GL runtime mismatches (with proactive auto-sync), Blocky container updates, and live shield degradations/recoveries.
- `crates/aegis-ui`: Native Wayland GPU-accelerated GUI in **GPUI** (Zed dark theme) with sidebar navigation, 0–100 score dashboard, shield drill-downs, Vault Manager (Telegram/WhatsApp/Steam/custom), live activity feed with filters, BIOS/HSI view, v2 provisioning plan, report export, and Polkit (`pkexec`) quick actions.

## Building (Fedora Atomic / Toolbox)

```bash
toolbox run -c aegis-dev bash -c "cd ~/Proyectos/aegis && cargo build --workspace --release"
install -m 0755 ~/Proyectos/aegis/target/release/aegisctl ~/.local/bin/aegisctl
install -m 0755 ~/Proyectos/aegis/target/release/aegis-ui ~/.local/bin/aegis-ui
install -m 0755 ~/Proyectos/aegis/target/release/aegis-watchd ~/.local/bin/aegis-watchd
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
