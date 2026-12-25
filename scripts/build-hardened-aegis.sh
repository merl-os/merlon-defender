#!/usr/bin/env bash
# Build an opt-in bundle for Aegis. This never updates the system loader.
set -euo pipefail

src=${1:?Pass the path to the GrapheneOS hardened_malloc Git checkout}
dest=${2:?Pass a new output directory}
if [[ "$(uname -sm)" != 'Linux x86_64' ]] || ! getconf GNU_LIBC_VERSION >/dev/null; then
    echo "This build currently targets Linux x86_64 with glibc." >&2
    exit 1
fi
if [[ -e "$dest" || -L "$dest" ]]; then
    echo "Output directory already exists: $dest" >&2
    exit 1
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
# GrapheneOS release signing key from https://grapheneos.org/allowed_signers
cat > "$work/signers" <<'KEY'
contact@grapheneos.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIUg/m5CoP83b0rfSCzYSVA4cw4ir49io5GPoxbgxdJE
KEY
commit=3bee8d3e0e4fd82b684521891373f40ab4982a5a
git -C "$src" -c gpg.ssh.allowedSignersFile="$work/signers" verify-tag refs/tags/14
test "$(git -C "$src" rev-parse 'refs/tags/14^{commit}')" = "$commit"
# Ignore uncommitted changes and previous build artifacts in the source checkout.
mkdir "$work/source"
git -C "$src" archive "$commit" | tar -xf - -C "$work/source"
make -C "$work/source" CONFIG_NATIVE=false CONFIG_CXX_ALLOCATOR=false
export AEGIS_MALLOC_LIB="$work/source/out"
cat > "$work/cc" <<'LINKER'
#!/usr/bin/env bash
exec cc -Wl,--no-as-needed -L"$AEGIS_MALLOC_LIB" -lhardened_malloc -Wl,--as-needed \
    '-Wl,-rpath,$ORIGIN/../lib/aegis' "$@"
LINKER
chmod 700 "$work/cc"
bundle="$work/bundle"
install -Dm755 "$AEGIS_MALLOC_LIB/libhardened_malloc.so" "$bundle/lib/aegis/libhardened_malloc.so"
install -Dm644 "$work/source/LICENSE" "$bundle/lib/aegis/hardened_malloc.LICENSE"
# Keep the normal release artifacts independent of the optional allocator.
check() {
    local first
    first=$(LC_ALL=C readelf -d "$1" | awk '/NEEDED/ && !seen++ { print $NF }')
    test "$first" = '[libhardened_malloc.so]'
    install -Dm755 "$1" "$bundle/bin/${1##*/}"
}
for bin in aegisctl aegis-watchd; do
    cargo --config 'profile.hardened.inherits="release"' rustc --locked --offline \
        --profile hardened --target-dir target -p "$bin" --bin "$bin" -- \
        -C linker="$work/cc" -C linker-flavor=gcc
    check "target/hardened/$bin"
done
cmake -G Ninja -S ui -B target/hardened/ui -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
    -DCMAKE_EXE_LINKER_FLAGS="-Wl,--no-as-needed -L$AEGIS_MALLOC_LIB -lhardened_malloc -Wl,--as-needed" \
    -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON -DCMAKE_INSTALL_RPATH='$ORIGIN/../lib/aegis'
CARGO_NET_OFFLINE=true cmake --build target/hardened/ui
check target/hardened/ui/bin/aegis-ui
"$bundle/bin/aegisctl" --version
mkdir -p "$(dirname "$dest")"
mv -T "$bundle" "$dest"
