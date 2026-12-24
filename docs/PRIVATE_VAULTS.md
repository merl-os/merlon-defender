# Opening a Flatpak app in private

**Steam has an experimental path with a portal of its own.** All other apps keep using the portal of the desktop, and their
helpers may write data outside the vault. Avoid opening other apps in private if they need to launch processes through that
portal.

This experimental option applies to a single run of an installed app with a direct vault. Close the app and its desktop vault. In
**Bóvedas → Aplicaciones Flatpak** (Vaults → Flatpak apps) press **Abrir en privado** (Open in private), or run this command with the
identifier of your app.

```sh
aegisctl vault run-private org.example.App
```

The command waits until Flatpak ends. To close the private vault you have to quit the app, including its background processes.
Closing the desktop vaults only affects the mounts of that desktop. Manual mode asks for the key. The other modes can use the linked
keyring.

## Scope

- The supervisor creates user, mount and process namespaces. Identity 0 in the first user namespace is the unprivileged desktop
  user. Before running Flatpak, the original user and group numbers are recovered in a second user namespace.
- The vault key reaches gocryptfs through a pipe. The private propagation and the mount are checked before the app starts. If that
  fails, the launch is cancelled. When the supervisor of the process namespace exits, its remaining processes end.
- Cooperative locking prevents Merlon Defender from opening the vault twice while the command is active. Plasma Vault and other
  external programs may ignore that lock. Avoid opening the same vault in other ways.
- Ordinary launchers, and opening vaults when the session is unlocked, still use the shared mount. Choose **Bajo demanda** (On demand)
  or **Manual**, and use the private button every time. A Flatpak without the integration may write to the empty folder if it is
  started directly.
- Isolation keeps the mount out of the normal view of the desktop. It does not guarantee confidentiality against code with your own
  identity, access to the keyring, debugging permissions or administrator privileges. The app itself keeps access to the decrypted
  data and its network permissions.
- It needs user namespaces, util-linux, FUSE, gocryptfs and Flatpak. Portals, helper processes and apps with shared instances have
  to be validated one by one.

## Integration test

The ignored test `disposable_private_flatpak` needs an empty temporary HOME under /tmp, and AEGIS_TEST_FLATPAK with an ID installed in
the system whose runtime provides /bin/sh and grep. It replaces the command of the app with a file test. It checks isolation during
use, persistence after reopening, and that a mount point in use is rejected. Run the test binary of aegis-core without privileges and
with temporary XDG folders for data, configuration and cache.

### Steam and the Flatpak portal

Steam starts helpers through `flatpak-spawn`. The portal of the normal session creates those processes outside the private mount. For
`com.valvesoftware.Steam`, the supervisor starts a separate D-Bus bus and an instance of `flatpak-portal` inside the same mount
namespace as the client. The socket and the configuration live in a private tmpfs. The launch waits until the portal is ready, and is
cancelled if it fails. The bus does not activate desktop services, which may limit notifications, file choosers and external links.

`/usr/libexec/flatpak-portal`, `/usr/bin/gdbus` and `/usr/bin/dbus-daemon` are required. On Fedora Atomic, a copy of the executable in
`~/.local/lib/aegis/dbus-daemon` is also accepted, extracted from the signed Fedora RPM that matches the installed version of
dbus-libs. This local copy needs maintenance after updating dbus-libs. The desktop bus is left unchanged.

To run the disposable Steam test, use `AEGIS_TEST_FLATPAK=com.valvesoftware.Steam` and, if the system executable is missing, give its
absolute path in `AEGIS_TEST_DBUS_DAEMON`. The test runs `flatpak-spawn true`, verifies that the helper can read a file of the client, and
checks writing the other way with `--share-pids`. The desktop must still see the empty folder. This test does not run Proton games.
