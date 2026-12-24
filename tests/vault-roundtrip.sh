#!/usr/bin/env bash
# Run after cargo build -p aegisctl on a host with gocryptfs and FUSE.
set -euo pipefail
umask 077
scratch=$(mktemp -d)
export HOME="$scratch"
cleanup() {
    if grep -Fq "$scratch/" /proc/self/mountinfo; then
        echo "There is still a mount in $scratch. The test folder is kept." >&2
        return
    fi
    python3 -c 'import shutil,sys; shutil.rmtree(sys.argv[1])' "$scratch"
}
trap cleanup EXIT
export XDG_RUNTIME_DIR="$HOME/run" XDG_CONFIG_HOME="$HOME/.config" XDG_DATA_HOME="$HOME/.local/share" XDG_CACHE_HOME="$HOME/.cache" DBUS_SESSION_BUS_ADDRESS="unix:path=$HOME/run/bus"
export PATH="$HOME/bin:/usr/bin:/bin"
unset DISPLAY WAYLAND_DISPLAY
mkdir -p "$HOME/bin" "$HOME/run" "$HOME/.config" "$HOME/.var/app/org.example.AegisTest/sub"
printf 'scratch-only' > "$HOME/.var/app/org.example.AegisTest/sub/fixture"
ln -s sub/fixture "$HOME/.var/app/org.example.AegisTest/readme"
cat > "$HOME/bin/flatpak" <<'EOT'
#!/bin/sh
case "$1" in
  info|ps|override) exit 0;;
  list) printf "org.example.AegisTest\tTest\t1\tuser\n";;
  *) exit 1;;
esac
EOT
chmod 700 "$HOME/bin/flatpak"
cli="${1:-$PWD/target/debug/aegisctl}"
echo "fixture $HOME"
printf '  test-only password  \n  test-only password  \n' | "$cli" vault encrypt org.example.AegisTest --password-stdin
test ! -e "$HOME/.var/app/org.example.AegisTest/sub/fixture"
test -f "$HOME/.local/share/plasma-vault/flatpak-org.example.AegisTest.enc/gocryptfs.conf"
copy="$scratch/backup.keyring"
if printf '  test-only password  \nrecovery secret\nwrong repeat\n' | "$cli" wallet export "$copy" --password-stdin; then exit 1; fi
test ! -e "$copy"
printf '  test-only password  \nrecovery secret\nrecovery secret\n' | "$cli" wallet export "$copy" --password-stdin
printf 'recovery secret\n' | "$cli" wallet verify "$copy" --password-stdin
mv "$HOME/.local/share/aegis/keyrings" "$scratch/old"
mv "$HOME/.local/share/aegis/wallet-index.json" "$scratch/old/"
printf 'recovery secret\n  new master password  \n  new master password  \n' | "$cli" wallet restore "$copy" --password-stdin
printf '  new master password  \n' | "$cli" vault decrypt org.example.AegisTest --password-stdin
test "$(cat "$HOME/.var/app/org.example.AegisTest/readme")" = scratch-only
test "$(readlink "$HOME/.var/app/org.example.AegisTest/readme")" = sub/fixture
echo 'Live filesystem roundtrip passed'
