# Merlon Security

[![CI](https://github.com/merl-os/merlon-defender/actions/workflows/ci.yml/badge.svg)](https://github.com/merl-os/merlon-defender/actions/workflows/ci.yml)

The security centre of [MerlOS](https://github.com/merl-os/merlon-os), which also works on other Linux distributions. It checks
how the computer is protected, isolates programs, encrypts the data of each app and watches for threats. The engine is
written in Rust, and the interface in C++ with Qt and Kirigami, so that it follows the global theme of Plasma.

![The overview page](docs/screenshot.png)

> **Good to know**
> - It was born as *Aegis*, and still uses that name in the commands, the packages and its configuration files.
> - It is in English and Spanish, following the language of the session. Some technical details of the checks are only in English.
> - It is under active development. Changes to the network, the firewall and the kernel are real: try `--dry-run` first.

## What it does

- **Audit.** Six shields (network and DNS, firewalls, hardware and firmware, vaults, isolation, system and updates) with a
  [score from 0 to 100](docs/AUDIT_SCORING.md) and Markdown or JSON reports.
- **Isolation.** `aegis-run` runs any program in a Landlock sandbox, also from the Dolphin menus.
- **Encrypted vaults.** Each Flatpak app can keep its data in its own `gocryptfs` vault, which locks itself, with a
  [single master password](docs/DESKTOP_WALLET.md).
- **Threat detection.** Rules for credential theft, persistence and exfiltration, looked at once a minute, plus optional `auditd` and
  Tetragon (eBPF) sensors, which see everything in between, [boot integrity and a browser credential shield](docs/BOOT_AND_BROWSERS.md).
- **Network.** Encrypted DNS with filtering, global VPN with exceptions per app, outbound firewall, and which domains each app uses.
- **Hardening and privacy.** Kernel `sysctl` settings, random Wi-Fi MAC, clipboard clearing and Bluetooth on demand.

The [full list of features](docs/FEATURES.md) has the details and the limits of each one.

| Distribution | Profile |
| --- | --- |
| Fedora Kinoite and Silverblue | `rpm-ostree`, `firewalld`, SELinux |
| Fedora Workstation | `dnf`, `firewalld`, SELinux |
| Ubuntu | `apt`, `ufw`, AppArmor |
| CachyOS | `pacman`, `ufw`, `sdboot-manage`/Limine/GRUB |
| Bluefin Dakota | `bootc`/`composefs`, `nftables` |

## Install

MerlOS already includes it. On other distributions you need Podman, or Rust, CMake and the development files of Qt 6 and KDE
Frameworks 6 (6.18 or later).

```sh
git clone https://github.com/merl-os/merlon-defender.git && cd merlon-defender
./scripts/dev-container.sh build    # once: prepares the build container (needs the network)
./install.sh --dry-run              # shows what it would do, without changing anything
./install.sh                        # asks what to install; builds it first if needed
```

| Profile | What it installs |
| --- | --- |
| `--profile user` | The apps, `aegis-run`, the watchdog and the Dolphin menus, for your account and without root |
| `--profile recommended` | The above, kernel hardening and random Wi-Fi MAC |
| `--profile full` | The above, and full provisioning: Blocky, OpenSnitch, Chrony and the firewall. The VPN needs a key, so it is set up in the app |

Add `--yes` to skip the questions. `recommended` and `full` need the [administration package](docs/ADMINISTRATION.md). `aegis-run`
needs Landlock ABI 10 or later: check it with `aegis-run --info`. `./install.sh --uninstall` removes everything except your vaults and
your wallet.

For a distribution, `./scripts/dev-container.sh rpm` builds the `aegis`, `aegis-admin` and `aegis-defaults` packages in `target/rpm`.

## Use

```sh
aegis-ui                             # the security centre
aegisctl status                      # summary of the shields
aegisctl audit --markdown --output report.md
aegisctl plan                        # what is left to fix, and how
aegis-run --profile strict -- ./program
aegisctl vault --help                # also: dns, vpn, opensnitch, edr, harden, privacy, wallet…
```

Settings are read from `/etc/aegis/aegis.toml` and then `~/.config/aegis/aegis.toml`: see [Configuration](docs/CONFIGURATION.md).

## Development

| Folder | Contents |
| --- | --- |
| `crates/aegis-core` | The engine: shields, distribution profiles, provisioning, vaults, EDR |
| `crates/aegisctl` | The command line tool |
| `crates/aegis-run` | The Landlock sandbox |
| `crates/aegis-watchd` | The user watchdog and its tray icon |
| `crates/aegis-capi` | The engine as a C library, for the interface |
| `ui` | The interface, in C++20 and QML: see [its guide](ui/README.md) |
| `integrations` | Experimental changes to [Flatpak](integrations/flatpak/README.md) and [gocryptfs](integrations/gocryptfs/README.md) |
| `packaging` | The RPM packages |
| `tests` | Container matrix, vault round trip, and red and purple team tests |

Everything is built in a container that only sees this repository: no `$HOME`, vaults or D-Bus.

```sh
./scripts/dev-container.sh test --offline
./scripts/dev-container.sh release --offline
tests/containers/run-distro-container-test.sh --matrix   # installs and rolls back on the five profiles
```

The visible text is written in English in the code, and translated by hand in `po/<language>/aegis.po` and, for the interface,
`ui/po/<language>/aegis-ui.po`. A test fails if any
translation is missing or left over. To add a language, write its file and add a line to `CATALOGS`, in `crates/aegis-core/src/l10n.rs`.

CI runs the same checks on every push: see [Continuous integration](docs/CI.md).

## Documentation

- [Features](docs/FEATURES.md) and [security roadmap](docs/SECURITY_ROADMAP.md)
- [Configuration](docs/CONFIGURATION.md), [administration and packages](docs/ADMINISTRATION.md), and [local history and undo](docs/OPERATION_HISTORY.md)
- [Vaults and the desktop keyring](docs/DESKTOP_WALLET.md), and [opening an app in private](docs/PRIVATE_VAULTS.md)
- [Boot integrity and browsers](docs/BOOT_AND_BROWSERS.md)
- [Audit scoring](docs/AUDIT_SCORING.md)
- [Optional build with hardened_malloc](docs/HARDENED_MALLOC.md)

## Licence

GPL-3.0-or-later.
