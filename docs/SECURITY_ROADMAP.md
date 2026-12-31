# Security roadmap

Two principles guide the plan:

1. **Upstream first.** Leave the low-level plumbing to standard, audited tools of Linux and `systemd` (`homectl`, `systemd-creds`,
   `systemd-run`, `run0`, Landlock, USBGuard, `bootc`, `cosign`, Tetragon).
2. **Frictionless by design.** Advanced security has to work transparently on the desktop: Dolphin menus, one-click notifications, TPM2 and PIN
   unlock, and no popup fatigue.

## 1. Where it stands

| Capability | **Security on Kinoite** | **secureblue** | **Qubes OS** | **Spectrum OS** | **Kicksecure** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Immutable or atomic OS** | Yes (OSTree / bootc) | Yes (OCI signed with `cosign`) | Through VM templates | Yes (Nix + squashfs) | No (Debian) |
| **App isolation** | Flatpak + Bubblewrap + SELinux | Hardened Flatpak + SELinux | Full Xen VMs | KVM MicroVMs + Wayland | AppArmor / users |
| **Encryption at rest per app, with auto-lock** | **Yes (`gocryptfs` + `oo7`)** | No (global LUKS only) | Separate disks per VM | Per VM | No (LUKS only) |
| **Outbound firewall per app** | **Yes (OpenSnitch in `deny` mode)** | No (inbound `firewalld` `drop` only) | Per VM (`sys-firewall`) | Per VM | Limited |
| **Global VPN + split tunnel + DoH/ad blocking** | **Yes (WARP + `vpnbypass.slice` + Blocky)** | Unbound DoT/DNSSEC | Through `sys-vpn` per VM | Manual | Tor by default |
| **Layered EDR + file integrity + Tetragon** | **Yes (7 rules + `auditd` + Tetragon)** | No | No | No | No |
| **Memory and SUID hardening** | Standard (`glibc` + `sudo`) | **`hardened_malloc` + `run0` (no SUID)** | Depends on the VM | Standard | Partial |
| **NVIDIA and gaming (Steam + Proton)** | **Native** | Requires relaxing defences | Very limited | Experimental | Limited |
| **Modular graphical control centre** | **Yes (Qt/Kirigami + CLI)** | CLI only (`ujust`) | Qube Manager | Minimal | None |

This is our own reading of other projects, which change over time. Corrections are welcome.

## 2. What is left to upstream and what we add

| Layer or problem | Upstream tool | What Security adds |
| :--- | :--- | :--- |
| **Encrypting `$HOME` and wiping the key on suspend** | **`homectl` (`systemd-homed`)** and **`systemd-cryptenroll`** | Clean integration with SELinux in the `bootc` distribution, and visual management of TPM2 + PIN, FIDO2 and recovery keys. |
| **Protecting the master key with TPM2 + PIN** | **`systemd-creds`** (`--with-key=tpm2`) and **`oo7`** | `aegis-vaultd` guards the keyring in `/var/lib/aegis/` (`root:root 0600`), unlocks it with **TPM2 + PIN** (and optional biometrics) and keeps a temporary `mlock` cache in memory. |
| **Opening a Flatpak in private** | **Mount namespaces** and **gocryptfs** | [Private opening](PRIVATE_VAULTS.md) keeps the mount outside the desktop during that run. It is experimental, and ordinary launchers still use the shared mount. |
| **Isolating desktop apps** | **Flatpak**, **Bubblewrap** and **XDG portals** | Automatic hardening, one-click suggestions and direct vaults without symbolic links. |
| **Isolating command line tools and downloads** | **Landlock** and **`systemd-run`** (`ProtectHome=`, `PrivateNetwork=`) | **`aegis-run`** with ready-made profiles (`strict`, `dev`, `media`), `--audit` diagnosis and **Dolphin menus**. |
| **Isolated development environment** | **Podman** and **dev containers** (`--cap-drop=ALL`, no `$HOME`) | Ready-made templates (`.devcontainer/` and `scripts/dev-container.sh`) with an `--offline` mode and `ssh-agent` with confirmation. |
| **Elevation without SUID** | **`run0`** (`systemd`) | Replace `pkexec` and `sudo` in our administrative actions, and remove SUID bits in the `bootc` image. |
| **USB protection (BadUSB)** | **USBGuard** | Interactive notifications (allow once, always trust, block) and a view in the control centre. |
| **EDR and kernel auditing** | **`auditd`** and **Cilium Tetragon (eBPF)** | `aegis-watchd` tells what Tetragon and its own `AEGIS-EDR-001..007` rules find, watches the startup files of `$HOME` and stops a program in one click. `auditd` only keeps a record, which nothing correlates. |
| **Memory and a signed immutable OS** | **`hardened_malloc`**, **`bootc`/OCI**, **`cosign`** and **`fwupd`** | A signed image of our own, automatic exclusion of `hardened_malloc` for games and Proton, and a firmware panel. |

`homectl` protects the whole `$HOME` when the computer is **off, locked or suspended**: it wipes the LUKS key from memory on suspend and supports
TPM2 and FIDO2. Security adds [optional private mounts](PRIVATE_VAULTS.md) for Flatpak apps, isolation with Landlock, and monitoring. The
privileged service that guards the keys is still pending. Both layers are **complementary**. On Fedora Atomic, `systemd-homed` needs
`authselect enable-feature with-systemd-homed` and an explicit SELinux context (`defcontext=system_u:object_r:user_home_dir_t:s0`), which the
`bootc` image will bring already set.

## 3. A frictionless experience

1. **Dolphin menus** (`/usr/share/kio/servicemenus/`):
   - On binaries, AppImages and scripts: run isolated, with or without network → `aegis-run`.
   - On downloaded files (PDF, images, videos): open in an isolated viewer without network → a throwaway sandbox without `$HOME` or internet.
   - On any personal folder: protect it in an encrypted vault → created in one click and linked to the master wallet.
   - On `.desktop` apps: exclude from the VPN, or encrypt the data of this app.
2. **Fewer passwords, more protection:** replace typing a long passphrase over and over with **TPM2 and a short PIN**, with optional fingerprint
   or FIDO2, and a temporary cache in `aegis-vaultd`.
3. **Notifications you can act on, without manual configuration:**
   - Sensitive Flatpak apps that are not encrypted *(done)*.
   - New USB devices through USBGuard (allow once, trust, block).
   - Critical EDR and file integrity alerts with buttons to review or contain them *(done)*.

## 4. Phases

### Phase 1: the current host, the CLI and the interface

- [x] **Layered EDR engine (`AEGIS-EDR-001..007`)**, file integrity of persistence points and its interface.
- [x] **Isolated Podman dev container** (`.devcontainer/` and `--offline`).
- [x] **Full catalogue of features** ([Features](FEATURES.md)).
- [x] **`aegis-run` with Landlock and Dolphin menus** (`strict`, `dev`, `media`, `--audit`, `aegisctl open-isolated` and
  `aegisctl desktop-menus`).
- [x] **`sysctl` hardening** (`aegisctl harden`): `kernel.yama.ptrace_scope=2`, `kptr_restrict=2`, `dmesg_restrict=1`,
  `unprivileged_bpf_disabled=1`, `bpf_jit_harden=2`, `io_uring_disabled=2`.
- [x] **IPv6 leak check and random MAC** (`aegisctl harden ipv6-check` and `mac-randomization`), and **RQuickShare ready for immutable delivery**
  (`scripts/r-quick-share-bwrap` prefers `/usr/bin/r-quick-share` over updaters that the user can modify).
- [x] **Automatic clearing of the clipboard and Bluetooth on demand** (`aegisctl privacy` and `aegis-watchd`).

### Flatpak apps encrypted by default

Apps will start out encrypted, and decrypting will be an exception that the user asks for. Outside browsers the mode is **Monitor**, which
protects the data while the vault is closed. Browsers use **Strict** because they hold sessions, cookies and passwords. The tasks follow the
order of implementation.

- [x] **Resumable migration:** each phase is recorded next to the vaults, without keys. If it is interrupted, the app is shown as such and, when
  resumed, the copy is repeated if the original profile has not moved, the change is finished if the vault passes the checks again, or the
  original is put back in its place. The key is stored before the profile is replaced, and free space is checked before starting.
- [ ] **Wallet during setup:** create the master key and require a verified recovery backup before encrypting. Creating, verifying and restoring
  backups already works, but is optional.
- [ ] **Existing apps:** migrate them one by one with progress. Offer to leave out very large ones and those that start with the session, which need
  the wallet to be unlocked.
- [ ] **New apps:** create the vault before the first run, with the wallet linked to the desktop. The Flatpak in Fedora does not include our
  [preflight check](../integrations/flatpak/README.md), so opening an app right after installing it has to be covered.
- [ ] **Mode for each app:** apply Strict to browsers, now that the packages bring `aegis-gocryptfs`. Monitor will only be a warning in a browser,
  both in the audit and in the interface.
- [ ] **Interface:** show “Encrypted” as the normal state and “Not encrypted” as an exception with a button to encrypt it again. Decrypting will
  explain what is lost and leave Strict mode without manual steps.
- [ ] **Sharing data without decrypting:** allow another app into a vault in Strict mode. Today that mode only accepts its owner, and Interactive
  grants permission for 30 seconds.

### Phase 2: privilege separation, TPM2 + PIN and peripherals

- [ ] **`aegis-vaultd` and `systemd-creds`** (TPM2 + PIN, optional biometrics): move the keyring to `/var/lib/aegis/keyrings/<uid>/`
  (`root:root 0600`), with a safe `mlock` cache in memory and D-Bus/Polkit communication.
- [x] **Private mounts on demand** for Flatpak, from the interface and the CLI.
- [ ] **Full integration of private mounts** with launchers, links, D-Bus activation and instance management.
- [ ] **USBGuard:** interactive notifications against BadUSB and a view of trusted devices.
- [x] **Native control centre in Qt and Kirigami** (`aegis-ui`), with the look of the global theme.

### Phase 3: an immutable distribution of our own

It is being built in [merlon-os](https://github.com/merl-os/merlon-os).

- [ ] **Signed `bootc` OCI image:** every binary and launcher in the read-only `/usr/bin/`, and updates verified cryptographically.
- [ ] **`systemd-homed` preconfigured:** `$HOME` encrypted with LUKS2 and Btrfs, SELinux, the key wiped on suspend, and native support for TPM2 +
  PIN and FIDO2.
- [ ] **`run0` instead of SUID:** move elevation away from `sudo` and `pkexec`, as secureblue does.
- [ ] **Selective `hardened_malloc`:** on globally, with an automatic exclusion profile for Steam, Proton and games.
- [ ] **DMA, kernel and disk protection:** `iommu=force`, `efi=disable_early_pci_dma`, a blocklist of legacy modules (`firewire-core`, `cramfs`,
  `hfsplus`, `udf`), `zram` without swap on disk, and **LUKS2 + TPM2 measured boot + PIN**.
- [ ] **Advanced desktop isolation:** Xwayland on demand (games and Proton), a hardened browser with separate profiles (banking and general in
  different vaults), and optional **KVM MicroVMs** for critical profiles.
