#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source_tree=$(realpath "$1")
out=$(realpath -m "$2")
rev=25e85a4454e93643ad92397d01ed532a360d7ee2
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$source_tree" archive "$rev" | tar -xf - -C "$tmp"
cp "$here"/aegis*.go "$tmp/internal/fusefrontend/"
cd "$tmp"
sed -i '/srv, err := fs.Mount(args.mountpoint/i\    fusefrontend.ConfigureGuard(args.mountpoint)' mount.go
grep -q 'fusefrontend.ConfigureGuard' mount.go
sed -i 's/mOpts.Name = "gocryptfs"/mOpts.Name = "gocryptfs-" + os.Getenv("AEGIS_VAULT_ACCESS")/' mount.go
grep -q 'mOpts.Name = "gocryptfs-"' mount.go
python3 "$here/hooks.py"
go mod download
go mod verify
go test -tags without_openssl -run '^TestAegis' ./internal/fusefrontend
go build -trimpath -tags without_openssl -o "$out" .
