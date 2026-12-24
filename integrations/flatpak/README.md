# Opening vaults on demand in Flatpak 1.18.6

An experimental patch for the Flatpak 1.18.6 client and library (`7a986ba376d9e2fd8857b0afcdf5d171ef733b1f`). It requires building
Flatpak. The official Fedora package does not include this change.

From the root of this repository, with a clean tree of that version in `$src`, prepare the build with these commands.

```sh
bash integrations/flatpak/test.sh
git -C "$src" apply --check "$PWD/integrations/flatpak/flatpak-1.18.6.patch"
git -C "$src" apply "$PWD/integrations/flatpak/flatpak-1.18.6.patch"
cp integrations/flatpak/aegis-preflight.h "$src/common/"
meson setup "$src/build" "$src" --prefix=/usr \
  -Dsystem_bubblewrap=/usr/bin/bwrap -Dsystem_dbus_proxy=/usr/bin/xdg-dbus-proxy
ninja -C "$src/build" app/flatpak
"$src/build/app/flatpak" --aegis-vault-api
```

The component test needs an unprivileged user, a C compiler and the GIO headers. To distribute the change, keep the client and libflatpak
on the same patched version and test every update again.

## How it works and its limits

- The folder `~/.local/share/plasma-vault/flatpak-ID.enc` is checked before migrating or creating the data. If it is missing, the normal
  flow goes on. Keep the encrypted storage available: a missing folder cannot tell a lost vault from an app that is not encrypted.
- For an existing vault, it waits until `~/.local/bin/aegisctl vault prepare-flatpak ID` checks the registry and the mount. If that fails,
  the launch is stopped. Only the identifier of the app is passed.
- Merlon Defender does not create launchers when `/usr/bin/flatpak --aegis-vault-api` answers `aegis-vault-v1`. It keeps the previous
  launchers. Before going back to an unpatched client, restore opening from the launcher for the new vaults.
- The encryption covers `~/.var/app/ID`. User and system installations of the same ID share those data. External files are left out. The
  check takes place when the app is launched: it does not guarantee that the mount is still there if it is unmounted later, and does not
  control processes that are already running.
