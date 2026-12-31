#!/bin/bash
# Downloads the pinned gocryptfs and builds aegis-gocryptfs in the folder of the argument, with its licences.
# It does nothing if that folder already has the one of these sources, so without network it works from then on.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m "$1")
wanted=$(cat "$here"/{*.sh,*.go,*.py} | sha256sum | cut -d' ' -f1)
if [[ -x "$out/aegis-gocryptfs" && $(cat "$out/sources" 2>/dev/null) == "$wanted" ]]; then exit; fi
tmp=$(mktemp -d)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
git -c advice.detachedHead=false clone --quiet --depth=1 --branch v2.6.1 https://github.com/rfjakob/gocryptfs.git "$tmp/source"
export GOPATH="$tmp/go" GOCACHE="$tmp/cache" GOTOOLCHAIN=local
rm -rf "$out"
mkdir -p "$out"
bash "$here/build.sh" "$tmp/source" "$out/aegis-gocryptfs"
# Its own licence, and those of the libraries that the program includes.
{
    cat "$tmp/source/LICENSE"
    go version -m "$out/aegis-gocryptfs" | awk '$1 == "dep" {print $2 "@" $3}' | while read -r library; do
        printf '\n\n---- %s ----\n\n' "$library"
        cat "$(cd "$tmp/source" && go list -m -f '{{.Dir}}' "${library%@*}")"/LICENSE*
    done
    printf '\n\n---- Go ----\n\n'
    cat "$(go env GOROOT)/LICENSE" 2>/dev/null || cat /usr/share/licenses/golang*/LICENSE
} >"$out/LICENSE"
echo "$wanted" >"$out/sources"
