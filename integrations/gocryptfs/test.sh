#!/bin/bash
# Run as the desktop user with a system-installed Flatpak runtime. No user vaults.
set -euo pipefail
guard=$(realpath "$1")
id=${2:-com.valvesoftware.Steam}
[[ $id =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]+$ && $id != *..* ]]
flatpak info --system "$id" >/dev/null
export HOME=$(mktemp -d)
export XDG_DATA_HOME=$HOME/.local/share XDG_CONFIG_HOME=$HOME/.config XDG_CACHE_HOME=$HOME/.cache
mp="$HOME/.var/app/$id"
mkdir -p "$mp" "$HOME/cipher"
cleanup(){
    if mountpoint -q "$mp"; then fusermount3 -u "$mp" || return; fi
    if rmdir "$mp"; then rm -rf -- "$HOME"; fi
}
trap cleanup EXIT
echo test | gocryptfs -q -init "$HOME/cipher"
echo test | gocryptfs -q "$HOME/cipher" "$mp"
echo check >"$mp/marker"
# As after an update: the active loader cache is that of the previous version.
old=$(printf '0%.0s' {1..64})
mkdir "$mp/.ld.so"
touch "$mp/.ld.so/$old"
ln -s "$old" "$mp/.ld.so/active"
if [[ $id == com.valvesoftware.Steam ]]; then
    # Steam's persistent home differs from a newly created Flatpak profile.
    mkdir -p "$mp/.local/share" "$mp/.config" "$mp/.cache" "$XDG_CONFIG_HOME"
    ln -s .local/share "$mp/data"
    ln -s .config "$mp/config"
    ln -s .cache "$mp/cache"
    runtime=.local/share/Steam/steamrt64/pv-runtime/steam-runtime-steamrt/var/tmp-test/usr/etc
    mkdir -p "$mp/$runtime"
    touch "$mp/$runtime/../.ref"
    ln -s ../lib/os-release "$mp/$runtime/os-release"
    echo 'XDG_DOWNLOAD_DIR="$HOME/Downloads"' >"$XDG_CONFIG_HOME/user-dirs.dirs"
fi
fusermount3 -u "$mp"
echo test | AEGIS_VAULT_ACCESS=strict "$guard" -q "$HOME/cipher" "$mp"
findmnt -rn -M "$mp" -t fuse.gocryptfs-strict >/dev/null
deny(){
    if "$@" >/dev/null 2>&1; then echo "Unexpected access by $1" >&2; exit 1; fi
}
deny cat "$mp/marker"
deny ls "$mp"
if [[ $id == com.valvesoftware.Steam ]]; then
    deny cat "$mp/$runtime/../.ref"
    for link in data config cache "$runtime/os-release"; do deny readlink "$mp/$link"; done
fi
deny rm "$mp/marker"
flatpak run --command=/bin/sh "$id" -ec 'grep -qx check "$1/marker"; echo owner > "$1/created"; ls "$1" >/dev/null' -- "$mp"
deny cat "$mp/created"
fusermount3 -u "$mp"
echo test | gocryptfs -q "$HOME/cipher" "$mp"
grep -qx owner "$mp/created"
[[ $(readlink "$mp/.ld.so/active") != "$old" && -s "$mp/.ld.so/active" && ! -e "$mp/.ld.so/$old" ]]
[[ -z $(find "$mp/.ld.so" -name '.switched-symlink-*') ]]
echo "Guard integration passed"
