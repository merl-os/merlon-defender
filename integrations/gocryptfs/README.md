# Experimental access control for Flatpak vaults

In **Bóvedas → Mis bóvedas** (Vaults → My vaults), expand a direct vault managed by the wallet and choose its mode in **Acceso a los datos**
(Data access). The change needs the app and the vault to be closed; if they are open, you are asked to confirm before they are closed. The
choice is stored in `~/.config/aegis/vault-access/ID.mode` and applies to the next mount started by Security.

| Mode | Effect |
|---|---|
| Monitor (`monitor`) | The initial behaviour, with the gocryptfs of the system and the alerts set in the EDR. |
| Interactive (`interactive`) | KDialog asks for permission for external requests. Cancelling, waiting 20 seconds or having no dialog denies access. The decision is remembered for up to 30 seconds for the process that asked. In a private opening, strict mode applies. |
| Strict (`strict`) | The file system checks the identity of the app before opening files and folders. Processes without a matching identity get a permission error. |

```sh
aegisctl vault access com.valvesoftware.Steam
aegisctl vault access com.valvesoftware.Steam strict
# To go back to the previous behaviour, with the vault closed
aegisctl vault access com.valvesoftware.Steam monitor
```

The query shows the configured policy. Check the desktop mount with `findmnt -M "$HOME/.var/app/ID" -o FSTYPE`. The protected modes use
`fuse.gocryptfs-strict` or `fuse.gocryptfs-interactive`. A private opening is outside the mount namespace of the desktop. To remove the
encryption permanently, go back to monitor first.

## Scope

The component compares the read-only metadata of Flatpak and the instance registry. Decisions are tied to the FUSE task identifier, its
start time, its executable and its mount namespace. The owner is validated again after five seconds. The threads of an app may cause
separate requests. Only one dialog per mount is allowed at a time.

The control applies to the open, create and modify operations listed in `hooks.py`. It has exceptions for the folders prepared by Flatpak,
bubblewrap and the portal, and for the loader cache in `.ld.so`, which Flatpak makes again, and points to with another link, the first time
that an app starts after an update. In Steam, Flatpak and bubblewrap may read the target of the `data`, `config` and `cache` profile links. Flatpak also needs to resolve the direct links of `usr/etc` in the Steam Runtime when it prepares the environment
of the client and the games. These exceptions only cover reading the target of the link. Bubblewrap can also open the lock file `usr/.ref`
of those environments read-only during startup. Names and basic attributes may still be visible. Permission granted to a file that is
already open lasts until it is closed. Strict mode does not prevent an authorised app from sharing information.

What is denied goes to the journal (`journalctl --user -t gocryptfs`), once for each operation and program, without the name of the file.
Reading extended attributes is left out, because the desktop does it with every folder.

The configuration, the executables and the keyring belong to the user. This control is not a global mandatory policy against code that
controls that account or has administrator privileges. External Plasma Vault mounts, apps that access other copies, and external files are
outside its reach. Use test data before adopting strict mode with a new app.

## Building and verifying

The `aegis` package brings it in `/usr/libexec/aegis-gocryptfs`: `scripts/package.sh` builds it with `prepare.sh`, which downloads the
sources the first time. If it is not installed, the app does not offer to limit the access, nor warns about it. For a single account:

The script builds a separate binary from the pinned commit of gocryptfs 2.6.1, with the Go implementation of the cryptography. It does not
change the format on disk. It needs Git, Go, Python 3, a C compiler and FUSE. The local binary has to be rebuilt when the base or its
dependencies are updated.

```sh
git clone --depth=1 --branch v2.6.1 https://github.com/rfjakob/gocryptfs.git /tmp/aegis-gocryptfs-src
bash integrations/gocryptfs/build.sh /tmp/aegis-gocryptfs-src ./aegis-gocryptfs
bash integrations/gocryptfs/test.sh ./aegis-gocryptfs com.valvesoftware.Steam
install -Dm755 ./aegis-gocryptfs ~/.local/lib/aegis/aegis-gocryptfs
install -Dm644 /tmp/aegis-gocryptfs-src/LICENSE ~/.local/lib/aegis/gocryptfs.LICENSE
```

The test needs a Flatpak installed in the system with a shell and grep. It replaces the startup command of the client with a file test on a
temporary profile that has the loader cache of a previous version. It checks that the owner can read and write, that reading, listing and
deleting are denied on the desktop, and that the vault can be reopened with the standard gocryptfs.
