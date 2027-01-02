#!/usr/bin/env bash
# Build the system packages from release artifacts as an unprivileged user:
#
#   aegis           the applications, for every account
#   aegis-admin     the privileged helper, its Polkit policy and the EDR bridge
#   aegis-defaults  for a distribution image: watchdog enabled in every account, the setup in its
#                   first session, kernel hardening, Wi-Fi MAC randomization and privacy defaults
#
# The files come from the same installer that sets up a single account, so both stay alike.
# The packages end up in target/rpm.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $(id -u) == 0 ]]; then
    echo "Build the package from an unprivileged account." >&2
    exit 1
fi
top=$(mktemp -d "$PWD/target/aegis-rpm-XXXXXXXX")
trap 'rm -rf "$top"' EXIT
stage="$top/stage"
home="$stage/root"
mkdir -p "$top/SPECS" "$stage"/usr/{libexec,share/polkit-1/actions,lib/systemd/user,lib/systemd/user-preset} "$stage/etc/skel/.config"

target/release/aegisctl install --quiet --profile recommended --container-mode \
    --root "$stage" --bin-dir /usr/bin --from-dir target/release
# Paths of a single account -> paths shared by every account.
mv "$home/.local/share/applications" "$home/.local/share/kio" "$home/.local/share/icons" "$home/.local/share/locale" "$stage/usr/share/"
mv "$home"/.config/systemd/user/*.{service,timer} "$stage/usr/lib/systemd/user/"
mv "$home/.config/aegis" "$stage/etc/skel/.config/"
rmdir "$home/.config/systemd/user"
if leftovers=$(find "$home" -type f | grep .); then
    printf 'The installer writes files that the package does not include:\n%s\n' "$leftovers" >&2
    exit 1
fi
rm -rf "$home"
printf 'enable aegis-watchd.service\nenable flatpak-auto-update.timer\n' >"$stage/usr/lib/systemd/user-preset/80-aegis.preset"

# Asks how to protect the computer with the first session of each account.
install -Dm 644 packaging/io.aegis.Setup.desktop -t "$stage/etc/xdg/autostart/"

install -m 755 target/release/aegis-{admin,edr-bridge} "$stage/usr/libexec/"
integrations/gocryptfs/prepare.sh target/gocryptfs
install -m 755 target/gocryptfs/aegis-gocryptfs "$stage/usr/libexec/"
install -Dm 644 target/gocryptfs/LICENSE "$stage/usr/share/licenses/aegis/gocryptfs.LICENSE"
target/release/aegis-admin --print-policy >"$stage/usr/share/polkit-1/actions/io.github.catunlock.aegis.policy"
for package in aegis aegis-admin aegis-defaults; do
    install -Dm 644 LICENSE "$stage/usr/share/licenses/$package/LICENSE"
done
chmod -R u=rwX,go=rX "$stage"

cp packaging/aegis.spec "$top/SPECS/"
rpmbuild --quiet --define "_topdir $top" --define "stage $stage" -bb "$top/SPECS/aegis.spec"
rm -rf target/rpm && mkdir target/rpm
cp "$top"/RPMS/*/*.rpm target/rpm/
ls target/rpm
