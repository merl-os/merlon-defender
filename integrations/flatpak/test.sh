#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME=$tmp
cat > "$tmp/main.c" <<'C'
#include "aegis-preflight.h"
int main(void) {
    g_autoptr(GError) error = NULL;
    return aegis_prepare("org.example.Test", &error) ? 0 : 1;
}
C
cc -I. -Wall -Werror "$tmp/main.c" -o "$tmp/run" $(pkg-config --cflags --libs gio-2.0)
"$tmp/run"
mkdir -p "$HOME/.local/share/plasma-vault/flatpak-org.example.Test.enc" "$HOME/.local/bin"
if "$tmp/run"; then exit 1; fi
cat > "$HOME/.local/bin/aegisctl" <<'SH'
#!/bin/sh
test "$#" = 3 && test "$1" = vault && test "$2" = prepare-flatpak &&
test "$3" = org.example.Test && test "$ALLOW" = yes
SH
chmod 700 "$HOME/.local/bin/aegisctl"
if ALLOW=no "$tmp/run"; then exit 1; fi
ALLOW=yes "$tmp/run"
