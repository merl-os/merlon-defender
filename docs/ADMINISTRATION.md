# Administration

The `user` profile works without installing any system component. To apply network changes, kernel protection, auditing or
provisioning from the `recommended` and `full` profiles, install the administration package of the same version in the image
or the system. Queries and vault operations run with your own account.

## Building and deploying

Whoever maintains the distribution should start from reviewed sources and a trusted build environment. On Fedora, these
commands build the RPMs without installing them.

```sh
./scripts/dev-container.sh rpm
rpm -qplv target/rpm/aegis-admin-*.rpm
```

| Package | Contents |
| --- | --- |
| `aegis` | The apps, the Dolphin menus and the watchdog unit, for every account |
| `aegis-admin` | What needs privileges: the files in the table below |
| `aegis-defaults` | For the image of a distribution: enables the watchdog in every account and brings the kernel protection, the random Wi-Fi MAC and the privacy defaults |

The local package is not signed. To distribute it, verify and sign the artifact with the usual procedure of your
distribution. On Fedora Atomic it can be part of the system image. Other packagers should use the same paths and
permissions as in the table.

| Path | Permissions | Contents |
| --- | --- | --- |
| `/usr/libexec/aegis-admin` | root, 0755 | Helper for a single operation |
| `/usr/libexec/aegis-edr-bridge` | root, 0755 | Service that reads the Tetragon log |
| `/usr/share/polkit-1/actions/io.github.catunlock.aegis.policy` | root, 0644 | Output of `aegis-admin --print-policy` |

A user installation never copies programs to those paths. If the helper is missing, the installer says so before
changing the desktop. Updating the package keeps the existing units. To migrate an older bridge, apply the Tetragon
policy again from the app and check the unit with `systemctl cat aegis-edr-bridge.service`.

The unit of Blocky that older versions installed publishes its API, which has no password: any program could pause the filter. The app
warns about it and closes it with a button, and any change of the DNS closes it too (`dns_config/pause.rs`).

## Authorisation and limits

The interface uses the annotations of [pkexec](https://polkit.pages.freedesktop.org/polkit/pkexec.1.html) to give each
operation its own message. Administrator authentication is requested in an active local session. It is asked for every
operation, except for the DNS settings and the pause of its filter: the unlock button in the title bar enables them for a few minutes, only for the
process that asked for it, and the lock button withdraws the permission right away. The CLI can use sudo. The helper
requires the action to match the request it receives on standard input. It rebuilds paths, files and commands from
the options it accepts. The identity of the account is looked up through the UID from Polkit or sudo. The system phase of
provisioning only reads `/etc/aegis/aegis.toml`.

No command is run as administrator outside the helper. Services are changed with its `service` operation, which only takes one
of a few actions and the name of a unit. Restarting into the settings of the firmware is asked of systemd, which has its own
authorization.

`repair` takes the names of the checks to fix from a closed list. It writes the same files as provisioning and `aegisctl harden`,
and only those of the checks it was asked for. The settings that `fwupd` can change in the board do not go through the helper: `fwupdmgr` asks for its own
authorization.

The kernel protection is always `/etc/sysctl.d/99-aegis-hardening.conf`, and the memory dumps `99-aegis-coredump.conf` (of
`sysctl.d` and of `coredump.conf.d`), whoever writes them: the package, `aegisctl harden`, a repair or provisioning. Provisioning
used to write `99-hardening.conf` and `10-disable.conf`, with other values that won over these ones. Any of those changes removes
them, unless somebody has added something of their own.

Provisioning tells what it could not do, step by step, and `aegisctl bootstrap` ends with an error if there is anything. It does
not write a WireGuard tunnel: its key comes from the provider, so it is set up in the VPN page. With nftables, the rules are loaded
by `aegis-firewall.service`, after those of the distribution.

The change plan for DNS, OpenSnitch, CIDR exceptions, auditing and boot settings verifies the files before and after
publishing them. It keeps the originals during the operation and puts them back if applying the change fails. If it finds
a later edit, it keeps the copy and tells you so that you can review it. This is a rollback for errors detected while
running: an unexpected shutdown, or changing a kernel parameter in memory, may need manual work. The state of the DNS
service and of the local API is checked without querying external domains. There is only one change at a time: the lock is a file of
`/run` that only root can open, so that no program can hold it and stop the rest.
