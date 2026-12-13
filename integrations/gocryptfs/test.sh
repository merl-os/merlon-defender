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
fusermount3 -u "$mp"
echo test | AEGIS_VAULT_ACCESS=strict "$guard" -q "$HOME/cipher" "$mp"
findmnt -rn -M "$mp" -t fuse.gocryptfs-strict >/dev/null
deny(){
    if "$@" >/dev/null 2>&1; then echo "Unexpected access by $1" >&2; exit 1; fi
}
deny cat "$mp/marker"
deny ls "$mp"
deny rm "$mp/marker"
flatpak run --command=/bin/sh "$id" -ec 'grep -qx check "$1/marker"; echo owner > "$1/created"; ls "$1" >/dev/null' -- "$mp"
deny cat "$mp/created"
fusermount3 -u "$mp"
echo test | gocryptfs -q "$HOME/cipher" "$mp"
grep -qx owner "$mp/created"
echo "Guard integration passed"
