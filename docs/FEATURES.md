# Features

What works today in Security: `aegis-core`, `aegisctl`, `aegis-run`, `aegis-watchd` and the `aegis-ui` interface (Qt 6 and
Kirigami). The interface is in English and Spanish.

## 1. Core engine and multi-distribution audit (`aegis-core`)

**Six modular shields** (the `Shield` trait), each scored from 0 to 100 ([how](AUDIT_SCORING.md)):

1. `network-dns`: Blocky DNS, `systemd-resolved`, DoH/DoT, prevention of ISP leaks (`dns=none` in NetworkManager), WARP tunnel and
   authenticated time with Chrony NTS.
2. `firewalls`: inbound firewall adapted to the distribution (`firewalld` `drop`, `ufw` `deny`, `nftables` `policy drop`), the outbound
   application firewall **OpenSnitch** (`deny`), and a check that the tunnel is safely excluded.
3. `hardware-firmware`: UEFI Secure Boot, kernel lockdown, module signatures (NVIDIA/akmods), `fwupd` HSI and
   `/sys/class/firmware-attributes/`.
4. `vaults`: state of the encrypted vaults (`gocryptfs`), auto-lock monitor, `oo7` master wallet. Without vaults there is nothing to review.
5. `isolation`: hardening of browsers and Flatpak apps (whether they can reach X11 or the whole personal folder, with the permissions that Flatpak really gives them), Wayland isolation, game sandbox (`bwrap` or the
   Steam Flatpak).
6. `system-updates`: SELinux enforcing or AppArmor, `sysctl` hardening and kernel arguments (`init_on_alloc=1`, `slab_nomerge`), memory
   dumps of the programs that crash, unattended updates.

**Five distribution profiles**, with integration tests from scratch in containers:

- **Fedora Kinoite** (`rpm-ostree`, `firewalld`, SELinux)
- **Fedora Workstation** (`dnf`/`dnf5`, `firewalld`, SELinux)
- **Ubuntu** (`apt`, `ufw`, AppArmor)
- **CachyOS** (`pacman`, `ufw`, `sdboot-manage`/Limine/GRUB)
- **Bluefin Dakota** (`bootc`/`composefs`, `nftables`, `/etc/aegis/bootc/`)

**Provisioning in phases.** On a real computer, `aegisctl bootstrap` without privileges only configures the desktop and personal files. As
administrator it configures the system, loads only the system configuration and leaves the personal folder out. `--user` gives the account
for the WARP rules. `--system-only` requires privileges and limits the operation to the system. The installer elevates operations through
the [administration helper](ADMINISTRATION.md). `--dry-run` gives a preview. To test without real services, use `--container-mode` and
`--root <sysroot>`.

**File rollback.** `aegisctl bootstrap --rollback` uses the manifest of its phase. It keeps the original before replacing a file and records
the fingerprint of the installed version. If it finds later changes, it keeps both the file and the original copy. Without a manifest, as in
old installations, files are left untouched. The private manifests are `/var/lib/aegis/bootstrap/manifest.json` for the system and
`~/.local/state/aegis/bootstrap/manifest.json` for the user. Rollback covers the recorded files; packages, active firewall rules, boot
options applied with commands, Flatpak permissions and the state of services have to be reviewed separately.

**Layered configuration:** built-in defaults → `/etc/aegis/aegis.toml` (distribution) → `~/.config/aegis/aegis.toml` (user). See
[Configuration](CONFIGURATION.md).

**Reports** in Markdown (`--markdown`) and JSON (`--json`), from the CLI and the interface.

## 2. Network, encrypted DNS, VPN and firewall

### First setup (`setup.rs`, `aegisctl setup`, `aegis-ui --page setup`)

- **An assistant in the first session of each person** asks about the DNS, the VPN, the firewall and the sensors, and shows what it is going to do before
  asking for the password. It recommends what the computer does not have yet. It opens again from System → Hardening, and closing its window without
  choosing leaves it for the next session.
- **Each protection is chosen or left out**, with a single authorization: the DNS (`--dns filtered` or `--dns encrypted`), a VPN (`--warp` or
  `--vpn-file <file.conf>`), OpenSnitch (`--firewall on` or `off`), the `auditd` rules (`--audit`) and Tetragon, which only detects
  (`--tetragon`). What is not chosen stays as it is, and one that fails does not stop the others. All of them can be changed later in their pages.
- **`--finish` says that those are all the choices**, as reaching the end of the assistant does: what is not there is not recommended again and the
  assistant does not open by itself, unless something failed. The first boot of MerlOS uses it for the new account.
  If a protection fails, the first session offers to retry just the outstanding choices without going through the five
  steps again. It waits for confirmation. The retry record in `aegis-setuprc` contains only preset names and switches,
  including whether the WARP terms were accepted. It never contains a WireGuard profile, keys or registration output.
- **WireGuard files are read, checked and written again.** Only the data of the tunnel is kept: commands such as `PostUp` are left out, because
  they would run as administrator. If the server does not answer within 20 seconds, the previous tunnel comes back.
- **Cloudflare WARP** needs `wgcf`, an independent program that Cloudflare neither makes nor supports, and accepting the
  [terms of Cloudflare](https://www.cloudflare.com/application/terms/) with `--accept-warp-terms`.
- **Limits:** a single server per file, which has to receive all the IPv4 traffic. If the file leaves IPv6 out, IPv6 goes outside the VPN. The
  exceptions per app only cover IPv4.

### DNS and Blocky (`dns_config.rs`, `aegisctl dns`)

- **Three modes** with a safe transition that does not cut the connection: `Blocky Local Proxy` (`127.0.0.1:5354`, cache, HaGeZi filtering and
  DoH/DoT), `Direct DoT` (`systemd-resolved` with TLS, without Blocky) and `System DHCP` (for captive portals).
- **Encrypted protocol:** DoH and DoT (`parallel_best`), DoH only (HTTPS 443) or DoT only (TLS 853).
- **Seven curated providers:** Quad9 + DNS4EU, Quad9 Protective, DNS4EU Protective, Cloudflare Security, Cloudflare, Digitale Gesellschaft and
  AdGuard.
- **Curated lists** of HaGeZi (from `Light` to `Ultimate`), OISD, 1Hosts, StevenBlack and AdGuard. The first three also block the subdomains; the
  last two only block the exact names that they contain. A copy on disk filters from the start even without internet.
- **Settings:** log privacy (`log.privacy`), five-minute pause (only for an administrator), resume and reload of the
  lists.

### Global VPN and split tunnelling (`vpn_config.rs`, `aegisctl vpn`)

- **Global tunnel** (`wg-quick@warp.service`): connect or disconnect right away, with three startup policies (`Global Always On`,
  `On-Demand Manual`, `VPN Disabled`).
- **Exceptions for Flatpak apps** in one click and without the root password: it manages
  `~/.config/systemd/user/app-flatpak-<id>-.scope.d/10-slice.conf` with `Slice=vpnbypass.slice`, and shows live which processes are leaving
  outside the VPN.
- **Exceptions for native apps** (`.desktop`): wraps or restores launchers with `sin-warp`, without root.
- **Persistent exceptions by IPv4 address or CIDR:** the `nftables` table `inet aegis_vpn_cidrs` (`fwmark 0xca6c`) and the unit
  `aegis-vpn-cidrs.service`.

### Connections by app (`app_network.rs`, `aegis-watchd`, Connections page)

- **Which domains each app uses, without root.** The Blocky log does not say who is asking, because queries go through `systemd-resolved`.
  Security crosses the addresses returned by each query with the open sockets of each app. If several domains share an address, the
  result is marked as likely.
- **The route of each app:** through the VPN, excluded by the user, or outside the VPN without being excluded, which is the only one that
  asks for a review.
- **Limits:** `aegis-watchd` looks at the sockets every 5 seconds, so a shorter connection may be left without an app. Blocked queries, or
  those without an address, are shown separately because nobody gets to connect.
- **Privacy:** the record only holds apps, addresses and times in `$XDG_RUNTIME_DIR/aegis/connections.json`, with 0600 permissions, and is
  gone when the computer is turned off.

### OpenSnitch outbound application firewall (`opensnitch_config.rs`, `aegisctl opensnitch`)

- **Questions in Security** (`aegis-watchd/src/firewall/`): `aegis-watchd` takes the place of `opensnitch-ui`. When a program connects to
  something new, a small window asks whether to allow it, there or anywhere, and until when. It never takes the keyboard. If
  `opensnitch-ui` is opened, it is the one that asks, and Security comes back when it is closed.
- **Without the window of OpenSnitch** (`opensnitch_config/window.rs`): `opensnitch-ui` is not needed, but its package opens it at every
  login. "Ask from Security" closes it and adds an entry with `Hidden=true` to `~/.config/autostart`, which is what its own settings do and
  can undo. Nothing is uninstalled, and no password is needed.
- **While it asks:** that program is blocked there for up to 18 seconds. Linux tries again by itself, so the answer arrives in time.
  Without one, the default action is applied, the question stays on the screen, and answering later still adds the rule.
- **What it warns about:** programs outside the folders of the system, and those that connect on behalf of others, such as `curl` or
  Python, which are only allowed where they want to connect. A program only shows the name of an application if it is really its own.
- **It does not ask before the first setup.** A distribution can bring OpenSnitch on with its own configuration, which lets everything through:
  Security starts asking when the assistant of the first session ends. If the firewall is chosen there, what nobody answers is blocked from then
  on. With `DefaultAction: deny` it asks from the start.
- **Services of the system** (`/system.slice/`) connect without a question. Their rules, for that program and that user, are saved, so that
  they also work before anybody signs in.
- **Recent connections** (`firewall/record.rs`, `opensnitch_config/log.rs`): which programs have connected, where, and what the firewall did,
  with the rule that decided it. A rule can be made from any of them. It is what the daemon tells to who asks, so there is nothing while
  `opensnitch-ui` is open. It is kept in `$XDG_RUNTIME_DIR/aegis/firewall-log.json`, in memory, so it goes when the computer is turned off:
  at most 400, with the repeated ones counted together. What the computer allows to itself (`localhost`) is left out.
- **Problems of the firewall:** what the daemon warns about, such as eBPF not loading, is on its page.
- **Limits:** the answers are added without a password, because the daemon obeys whoever has its socket, which any program of the same
  user could take. With several people logged in, only one of them is asked. The window cannot be used only with the keyboard.
- **Daemon and interface:** start, stop or restart `opensnitch.service` (or `opensnitchd.service`), turn startup on or off, and launch
  `opensnitch-ui`.
- **Non-destructive JSON editing** of `/etc/opensnitchd/default-config.json`: `DefaultAction`, `DefaultDuration`, `ProcMonitorMethod`,
  `Firewall`, `InterceptUnknown`, `QueueBypass`, `EnableChecksums`, `FlushConnsOnStart` and `LogLevel`.
- **VPN safety check:** if there is a VPN, verifies that `/etc/opensnitchd/system-fw.json` excludes its server, which `Deny` and `Reject`
  would block. Setting up the VPN from Security adds that rule.
- **Rules** (`opensnitch_config/rules.rs`): searched by program or place, turned on and off, removed, written and edited: allow or block,
  which program or Flatpak application, and optionally a domain, an address or a network, a port and TCP or UDP. A rule with something else
  in it, written by hand or in `opensnitch-ui`, can be turned off or removed, but not edited, so that nothing in it is lost. Those of the
  system are only shown. The temporary answers are also listed.
- **Each change of a rule restarts the firewall**, which only reads them all when it starts. That also forgets the temporary answers. The
  password is asked for each time.

### Hardened local sharing (LAN)

- **Read-only Samba** in the public folder: SMB3 and encryption required (`server smb encrypt = required`), SELinux context
  `samba_share_t` limited to that folder, and `firewalld` rules limited to the local network.
- **RQuickShare (Samsung Quick Share) in Bubblewrap** with `scripts/r-quick-share-bwrap`: it prefers the immutable `/usr/bin/r-quick-share` from
  the system image, to avoid updaters that can be modified by the user, with a static port and OpenSnitch rules for LAN and mDNS.

### Landlock sandbox, Dolphin menus, kernel hardening and privacy

- **Landlock isolation** (`aegis-run`). It needs [ABI 10 or later](https://docs.kernel.org/userspace-api/landlock.html) and refuses to run if it
  cannot filter Unix sockets, signals, and TCP and UDP ports. The `strict` and `dev` profiles can modify the working folder, except for
  sensitive roots. `dev` also shares development caches and allows TCP connections to port 443. `media` allows the chosen files and specific
  sockets of Wayland, PipeWire and PulseAudio. Apps that depend on D-Bus, portals or X11 may lose features. `--allow-tcp` adds outbound ports.
  `--allow-net` allows TCP and UDP while keeping the isolation of Unix sockets and signals.
- **Environment and limits.** Each run gets a temporary `TMPDIR`, a short list of environment variables and the standard input and output
  descriptors. `--desktop` also replaces the home and working folders with the temporary one. The exit code is kept, and AppImages are
  extracted instead of mounted with FUSE. Files shared with `--rw`, the standard streams, the allowed media services and the `dev` caches are
  still shared resources. Review the permissions with `--dry-run --json` or `--audit`, and the compatibility with `--info`.
- **KDE Dolphin menus** (`desktop_menus.rs`, `aegisctl desktop-menus`, `aegisctl open-isolated`): KIO6 service menus to run binaries, scripts and
  AppImages in a temporary space; to open PDFs, images and videos read-only in a Flatpak viewer without network, or in a system viewer under
  `aegis-run` with the `media` profile if there is none; and to manage vaults and VPN exceptions in one click.
- **Kernel and network hardening** (`hardening.rs`, `aegisctl harden`): a `sysctl` profile in `/etc/sysctl.d/99-aegis-hardening.conf`
  (`yama.ptrace_scope=2`, `kptr_restrict=2`, `dmesg_restrict=1`, `unprivileged_bpf_disabled=1`, `bpf_jit_harden=2`, `io_uring_disabled=2`), no memory dumps on
  the disk (`coredumps.rs`, `99-aegis-coredump.conf`, also alone with `aegisctl action disable-coredumps`), an IPv6
  leak detector (`aegisctl harden ipv6-check`) and a random Wi-Fi MAC that keeps the Ethernet one (`aegisctl harden mac-randomization on|off`).
- **Privacy** (`privacy.rs`, `aegisctl privacy`, `aegis-watchd`): automatic clearing of the clipboard and of the KDE Klipper history, without
  storing plain text on disk: texts, images, files and passwords, 30 seconds after being copied unless another time, or never, is chosen in System → Privacy, in the
  clipboard of the taskbar of Merlon or with `aegisctl privacy clipboard <seconds>`; and Bluetooth on demand that turns itself off after some minutes without connected devices.

## 3. Encrypted vaults per app and master wallet

**Vaults for any Flatpak** (`vault_manager.rs`, `vault_monitor.rs`, `aegisctl vault`):

- Mounts a dedicated `gocryptfs` vault **directly** on `~/.var/app/<app_id>` (`flatpak-<app_id>.enc`), without fragile symbolic links.
- Encryption and decryption with a safe rollback. An interrupted encryption is resumed or undone without losing data. Steam gets special
  support: its `SteamLibrary` stays outside FUSE for full performance.
- Encrypted apps that start with the session (`~/.config/autostart`) open their vault first. Their entry is adjusted when they are encrypted,
  `aegis-watchd` checks it in case the app writes it again, and the original command is restored when they are decrypted.
- **Vault monitor and auto-lock**, native in `aegis-watchd`, `aegis-ui` and the tray icon: detects which apps are using a vault through `/proc`
  and the Flatpak cgroups, shows a countdown, and can pause the auto-lock or close all of them in one click.
- An experimental [private opening](PRIVATE_VAULTS.md) and an experimental [access control](../integrations/gocryptfs/README.md).

**Master wallet** (`wallet.rs`, `aegisctl wallet`):

- Based on `oo7` (AES-256-CBC, PBKDF2-SHA256 and HMAC), in `~/.local/share/aegis/keyrings/v1/aegis-vaults.keyring`.
- Generates a **unique random 256-bit key for each vault**, while you only have to remember one master password. It can be changed without
  encrypting the vaults again. See [how to store and recover the keys](DESKTOP_WALLET.md).

**Suggestions:** `aegis-watchd` detects sensitive Flatpak apps that are not encrypted (browsers, messaging, password managers, Steam) and
offers to encrypt them or never ask again (`~/.config/aegis/vault-suggestions.json`).

## 4. Layered EDR and threat monitor (`edr.rs`, `aegisctl edr`)

**Layer 0: live heuristics and file integrity in `aegis-watchd`, without root.** It looks once a minute at what is open at that moment: a program
that reads a file and closes it at once is not seen. For that there is layer 2.

- `AEGIS-EDR-001`: a foreign process accessing `~/.var/app/<another-app>/`.
- `AEGIS-EDR-002`: unauthorised access to the master wallet.
- `AEGIS-EDR-003`: fileless execution (`memfd:`, `/dev/shm/`) or temporary binaries that are `(deleted)`.
- `AEGIS-EDR-004`: shell or `sudo` hijacking (`alias sudo=`, `LD_PRELOAD`, `curl|sh`, `/dev/tcp/`) in what a shell or
  the session reads when starting (the Bash, Zsh and Fish files, `~/.bashrc.d`, `~/.config/environment.d` and `~/.config/plasma-workspace/env`).
- `AEGIS-EDR-005`: suspicious persistence in `~/.config/autostart` and the user services with what changes them, plus an integrity monitor
  of all these files and `~/.local/bin`, by their content. The list is in `edr/startup_files.rs`. Whoever builds programs can add the folder of their projects
  (`aegisctl edr project <folder>`): what is installed in `~/.local/bin` and is byte for byte what a project has built (`build/stage/bin` or
  `target/release`) only goes to the history. The name alone is never enough, and startup files always give an alert.
- `AEGIS-EDR-006`: theft of development and cloud credentials (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.git-credentials`, `~/.cargo/credentials*`,
  `~/.pypirc`, `~/.npmrc`), with an allowlist for each credential. A program is known by its file, which has to be the one that the
  administrator installed: its name proves nothing, and one installed in the personal folder gives an alert. Those that are a script (`npm`,
  `aws`, `twine`…) can only be known by their name. A browser installed in the system reads its own profile without alerts.
- `AEGIS-EDR-007`: possible exfiltration or DNS tunnelling, from high entropy in the Blocky logs. If the user has Radicle, it accepts up to three
  malformed node addresses (`<id>@<host>`) per domain.
- Settings per rule and an allowlist of processes in `~/.config/aegis/edr.toml` (with an error in it, all the
  rules are on, the app says so, and nothing is written over it), one-click containment (`kill -9`) and a self-test with seven
  tests (`aegisctl edr self-test`).

**Layer 1: `auditd` kernel rules.** Generates and installs `/etc/audit/rules.d/99-aegis-edr.rules` (`aegisctl edr install-auditd`). Fedora turns the
auditing of processes off with a rule of its own; `zz-aegis-edr.rules` undoes it, because otherwise nothing would be recorded. Programs that were
already open are only covered after restarting them. Each account that asks for them has its own, and whoever they watch is in
`/etc/aegis/audit-accounts`. What applications do all the time, such as writing their own data, is not recorded. The records are in the system log of `auditd`, which only an administrator can read.

**Layer 2: Cilium Tetragon (eBPF).** Generates and deploys the `TracingPolicy` (detect only, or enforce with SIGKILL), a Podman Quadlet
(`aegis-tetragon.container`) and a JSON reader for the live activity. It watches the files of one account: in the others, the app
says so and offers to change it. See [Boot integrity and browsers](BOOT_AND_BROWSERS.md).

**Reproducible red and purple team tests** (`tests/redteam/`):

- `run-isolation-audit.sh`: an offline 6×6 audit with throwaway Flatpaks (`io.aegis.VaultCanary` and `io.aegis.RedTeamProbe`).
- `run-edr-purple-test.sh` and the self-test button of the app use the same diagnosis as `aegisctl edr self-test`. It simulates five situations
  with real processes and made-up data in a temporary profile, and checks that their alerts appear in Activity and go away after cleaning up. It
  respects disabled rules and exceptions, and is only complete if all seven tests pass. It covers the local heuristics; the kernel sensors and
  the browser shield are verified separately.

## 5. Services, firmware, watchdog and interface

- **Services** (`services.rs`, `aegisctl services`): a view of the `systemd` units of the system and the user in the style of Windows
  `services.msc`, with filters, search and full control through Polkit.
- **Fixes** (`repair.rs`, `aegisctl action repair-<check>`): System → Computer has a button for each check that can be fixed from there, and
  “Fix everything” for those that need no questions, with a single authorization. Only that check is changed, and it is read again afterwards.
  Restarting, SELinux and what `fwupd` changes in the board ask first. What has to be done by hand (Secure Boot and the rest of the settings of
  the board, signing the NVIDIA driver, SELinux when it is off) only says how to do it.
- **BIOS, UEFI and hardware** (`bios.rs`, `aegisctl bios`): DMI data, Secure Boot, `fwupd` HSI and `/sys/class/firmware-attributes/`.
- **Desktop watchdog and tray icon** (`aegis-watchd`):
  - **Native Plasma tray icon** (`StatusNotifierItem` and `DBusMenu` over `zbus`): a shield that follows the state, a tooltip with what needs a
    review, left click for the security summary and the latest alerts, and a menu with shortcuts.
  - **Notifications.** Shown inside the app in the foreground, and by the desktop in the background. The bell keeps the last 30 in
    `$XDG_RUNTIME_DIR/aegis-notices`. Each one opens a page with the time, the risk, the recommended steps and a link to its section. The data of
    the event may include paths and names of processes.
  - **Startup cost** (`startup.rs`): measures what each app opened at sign-in uses during its first minute, and how long it takes to finish
    loading. It sleeps until systemd creates the control group of the app and needs no root. It matches each Flatpak with the entry that opened
    it, and subtracts the time spent waiting for the password of its vault. Only the last measurement of each app is kept, in
    `~/.local/state/aegis/startup.json` with 0600 permissions, which is what the
    [Merlon Task Manager](https://github.com/merl-os/merlon-taskmanager) shows. Apps already open when `aegis-watchd` starts are not measured.
  - **Low use of resources:** the daemon does not repeat work if nothing has changed. While a known process keeps using a vault it only looks at that
    process (`vault_monitor/scan.rs`); it asks the kernel directly for connections (`app_network/sockets.rs`); it remembers slow answers until the
    file they depend on changes (`memo.rs`); it reads the signature of a large module from the end of its file only (`kernel_modules.rs`); and it
    only opens recent journal files (`journal.rs`), because `journalctl` reads them all, which is over 1 GB of disk at sign-in.
  - Watches `rpm-ostree`/`bootc` and Flatpak updates, NVIDIA mismatches between host and Flatpak, Blocky, degraded shields, vault suggestions and
    critical EDR alerts, and takes care of the clipboard and Bluetooth timers.
- **Interface** (`aegis-ui`, C++20, Qt 6 and Kirigami): a single-instance app (`io.aegis.ControlCenter`) with the layout of Windows 11. Its controls,
  colours and fonts are those of the global theme of Plasma. "Activity and alerts" shows what nobody has dismissed yet; what is dismissed, or solved
  by itself, goes to its history. It has `--page <section>` navigation and `--toggle` to minimise and restore. It reaches `aegis-core` through a small
  C library (`crates/aegis-capi`), so that no logic is duplicated.
- **Isolated development container** (`.devcontainer/` and `scripts/dev-container.sh`): mounts **only the repository** in `/workspace`, without
  `$HOME`, vaults or D-Bus, with `--cap-drop=ALL`, `no-new-privileges` and an `--offline` mode.
