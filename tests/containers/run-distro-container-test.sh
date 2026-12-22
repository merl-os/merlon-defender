#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

DISTRO="kinoite"
MATRIX=0
NATIVE_IMAGE=0
AEGISCTL_BIN=""
CONTAINER_ENGINE="${AEGIS_CONTAINER_ENGINE:-}"
BASE_TOOLBOX_IMAGE="${AEGIS_BASE_IMAGE:-}"

usage() {
    cat <<'EOF'
Usage: run-distro-container-test.sh [OPTIONS]

Run end-to-end Aegis provisioning, config validation, idempotency, and rollback
inside ephemeral Podman or Docker containers simulating Linux distributions from zero.

Options:
  --distro <name>     Target distro: kinoite|fedora|ubuntu|cachyos|bluefin (default: kinoite)
  --matrix            Run all 5 supported distributions sequentially
  --native-image      Pull/use official upstream OCI image for each distro (requires network)
  --engine <name>     Container runtime: podman|docker (default: auto-detect podman then docker)
  --base-image <img > Override default base container image
  --bin <path>        Path to compiled aegisctl binary (default: target/release/aegisctl)
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --distro)
            DISTRO="${2:?Missing value for --distro}"
            shift 2
            ;;
        --matrix)
            MATRIX=1
            shift
            ;;
        --native-image)
            NATIVE_IMAGE=1
            shift
            ;;
        --engine)
            CONTAINER_ENGINE="${2:?Missing value for --engine}"
            shift 2
            ;;
        --base-image)
            BASE_TOOLBOX_IMAGE="${2:?Missing value for --base-image}"
            shift 2
            ;;
        --bin)
            AEGISCTL_BIN="${2:?Missing path for --bin}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ -z "$CONTAINER_ENGINE" ]]; then
    if command -v podman >/dev/null 2>&1; then
        CONTAINER_ENGINE="podman"
    elif command -v docker >/dev/null 2>&1; then
        CONTAINER_ENGINE="docker"
    else
        echo "ERROR: Neither podman nor docker is available in PATH." >&2
        exit 1
    fi
fi

if [[ "$CONTAINER_ENGINE" != "podman" && "$CONTAINER_ENGINE" != "docker" ]]; then
    echo "ERROR: Unsupported --engine: $CONTAINER_ENGINE (expected podman or docker)" >&2
    exit 1
fi

if [[ -z "$BASE_TOOLBOX_IMAGE" ]]; then
    if [[ "$CONTAINER_ENGINE" == "podman" ]] && podman image exists registry.fedoraproject.org/fedora-toolbox:45 2>/dev/null; then
        BASE_TOOLBOX_IMAGE="registry.fedoraproject.org/fedora-toolbox:45"
    else
        BASE_TOOLBOX_IMAGE="registry.fedoraproject.org/fedora:latest"
    fi
fi

if [[ -z "$AEGISCTL_BIN" ]]; then
    if [[ -x "$REPO_ROOT/target/release/aegisctl" ]]; then
        AEGISCTL_BIN="$REPO_ROOT/target/release/aegisctl"
    elif [[ -x "$REPO_ROOT/target/debug/aegisctl" ]]; then
        AEGISCTL_BIN="$REPO_ROOT/target/debug/aegisctl"
    else
        echo "ERROR: Could not find aegisctl binary in target/release or target/debug." >&2
        exit 1
    fi
fi

if [[ ! -x "$AEGISCTL_BIN" ]]; then
    echo "ERROR: Binary not executable: $AEGISCTL_BIN" >&2
    exit 1
fi

image_for_distro() {
    local d="$1"
    if [[ "$NATIVE_IMAGE" -eq 0 ]]; then
        echo "$BASE_TOOLBOX_IMAGE"
        return
    fi
    case "$d" in
        kinoite|fedora) echo "registry.fedoraproject.org/fedora-toolbox:45" ;;
        ubuntu)         echo "docker.io/library/ubuntu:24.04" ;;
        cachyos)        echo "docker.io/library/archlinux:latest" ;;
        bluefin)        echo "ghcr.io/ublue-os/bluefin:dakota" ;;
        *)
            echo "Unsupported distro: $d" >&2
            exit 1
            ;;
    esac
}

run_single_distro() {
    local target="$1"
    case "$target" in
        kinoite|fedora|ubuntu|cachyos|bluefin) ;;
        *)
            echo "Unsupported --distro: $target" >&2
            exit 1
            ;;
    esac

    local image
    image="$(image_for_distro "$target")"
    local extra_opts=()
    if [[ "$CONTAINER_ENGINE" == "podman" || -d /sys/fs/selinux ]]; then
        extra_opts+=(--security-opt label=disable)
    fi

    echo "============================================================"
    echo " Aegis Container Test: distro=$target engine=$CONTAINER_ENGINE image=$image"
    echo "============================================================"

    "$CONTAINER_ENGINE" run -i --rm --network none --user 0:0 \
        "${extra_opts[@]}" \
        -e "AEGIS_TEST_DISTRO=$target" \
        -v "$AEGISCTL_BIN:/usr/local/bin/aegisctl:ro" \
        "$image" \
        bash -s <<'CONTAINER_EOF'
set -euo pipefail

DISTRO="${AEGIS_TEST_DISTRO}"
TEST_USER="aegistest"

echo "[1/5] Seeding $DISTRO rootfs environment..."
rm -f /etc/os-release /run/ostree-booted /run/bootc /etc/sdboot-manage.conf /etc/default/grub
mkdir -p /etc/chrony /etc/NetworkManager/conf.d /etc/systemd/resolved.conf.d

case "$DISTRO" in
    kinoite)
        cat > /etc/os-release <<'EOF'
NAME="Fedora Linux"
VERSION="45 (Kinoite)"
ID=fedora
VARIANT_ID=kinoite
PRETTY_NAME="Fedora Linux 45 (Kinoite)"
EOF
        : > /run/ostree-booted
        echo "pool 2.fedora.pool.ntp.org iburst" > /etc/chrony.conf
        USER_HOME="/var/home/$TEST_USER"
        EXPECTED_KIND="fedorakinoite"
        ;;
    fedora)
        cat > /etc/os-release <<'EOF'
NAME="Fedora Linux"
VERSION="45 (Workstation Edition)"
ID=fedora
VARIANT_ID=workstation
PRETTY_NAME="Fedora Linux 45 (Workstation Edition)"
EOF
        echo "pool 2.fedora.pool.ntp.org iburst" > /etc/chrony.conf
        cat > /etc/default/grub <<'EOF'
GRUB_TIMEOUT=5
GRUB_CMDLINE_LINUX="rhgb quiet"
EOF
        USER_HOME="/home/$TEST_USER"
        EXPECTED_KIND="fedoraworkstation"
        ;;
    ubuntu)
        cat > /etc/os-release <<'EOF'
NAME="Ubuntu"
VERSION="24.04.2 LTS (Noble Numbat)"
ID=ubuntu
ID_LIKE=debian
PRETTY_NAME="Ubuntu 24.04.2 LTS"
EOF
        echo "pool ntp.ubuntu.com iburst" > /etc/chrony/chrony.conf
        cat > /etc/default/grub <<'EOF'
GRUB_DEFAULT=0
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"
EOF
        USER_HOME="/home/$TEST_USER"
        EXPECTED_KIND="ubuntu"
        ;;
    cachyos)
        cat > /etc/os-release <<'EOF'
NAME="CachyOS Linux"
ID=cachyos
ID_LIKE=arch
PRETTY_NAME="CachyOS Linux"
EOF
        echo "pool 2.arch.pool.ntp.org iburst" > /etc/chrony.conf
        echo 'LINUX_OPTIONS="quiet splash rw"' > /etc/sdboot-manage.conf
        USER_HOME="/home/$TEST_USER"
        EXPECTED_KIND="cachyos"
        ;;
    bluefin)
        cat > /etc/os-release <<'EOF'
NAME="Bluefin"
ID=bluefin
VARIANT_ID=dakota
IMAGE_ID=bluefin-dakota
PRETTY_NAME="Bluefin Dakota (bootc)"
EOF
        : > /run/bootc
        echo "pool time.cloudflare.com iburst" > /etc/chrony.conf
        USER_HOME="/var/home/$TEST_USER"
        EXPECTED_KIND="bluefin"
        ;;
esac

mkdir -p "$USER_HOME" /etc/firefox/policies /etc/wireguard /etc/bootstrap-home-fixture
chown 1001:1001 "$USER_HOME"
ln -s /etc/bootstrap-home-fixture "$USER_HOME/.local"
printf '%s' '{"policies":{"DisableAppUpdate":true}}' >/etc/firefox/policies/policies.json
printf '%s' 'existing-warp-config' >/etc/wireguard/warp.conf
chmod 600 /etc/wireguard/warp.conf
run_user_phase() {
    HOME="$USER_HOME" USER="$TEST_USER" setpriv --reuid=1001 --regid=1001 --clear-groups \
        /usr/local/bin/aegisctl bootstrap --container-mode --user "$TEST_USER" "$@"
}

echo "[2/5] Checking initial platform detection via aegisctl status..."
rc=0
/usr/local/bin/aegisctl status --root / --container-mode --json > /tmp/status.json || rc=$?
if [[ "$rc" -gt 2 ]]; then
    echo "ERROR: aegisctl status returned unexpected exit code $rc" >&2
    exit 1
fi

if command -v python3 >/dev/null 2>&1; then
    python3 - /tmp/status.json "$EXPECTED_KIND" <<'PYEOF'
import json, sys
data = json.load(open(sys.argv[1]))
kind = data["platform"]["distro_kind"]
norm = str(kind).lower().replace("-", "").replace("_", "")
expected = sys.argv[2]
assert norm == expected, f"Expected distro_kind {expected}, got {kind}"
print(f"Detected distro_kind={kind}, initial overall_score={data['overall_score']}")
PYEOF
else
    norm_status="$(tr -d ' \n\r\t_-' < /tmp/status.json | tr '[:upper:]' '[:lower:]')"
    case "$norm_status" in
        *"\"distrokind\":\"${EXPECTED_KIND}\""*)
            echo "Detected expected distro_kind (${EXPECTED_KIND}) via POSIX JSON check"
            ;;
        *)
            echo "ERROR: Expected distro_kind ${EXPECTED_KIND} not found in /tmp/status.json" >&2
            cat /tmp/status.json >&2
            exit 1
            ;;
    esac
fi

echo "[3/5] Running aegisctl bootstrap --container-mode --user $TEST_USER..."
/usr/local/bin/aegisctl bootstrap --container-mode --system-only --user "$TEST_USER" --json > /tmp/bootstrap1.json
test ! -e /etc/bootstrap-home-fixture/bin
test ! -e "$USER_HOME/.var"
test ! -e "$USER_HOME/.config"
test "$(stat -c %a /var/lib/aegis/bootstrap/manifest.json)" = 600
unlink "$USER_HOME/.local"
run_user_phase --json >/tmp/user-bootstrap1.json
test "$(stat -c %u "$USER_HOME/.local/bin")" = 1001
test "$(stat -c %u "$USER_HOME/.var/app")" = 1001

echo "[4/5] Validating generated configuration files..."
grep -q "connectIPVersion: v4" /etc/blocky/config.yml
grep -q "wildcard/pro.plus-onlydomains.txt" /etc/blocky/config.yml
grep -q "wildcard/tif-onlydomains.txt" /etc/blocky/config.yml

test -f /etc/containers/systemd/blocky.container
case "$DISTRO" in
    kinoite|fedora)
        grep -q ":ro,Z" /etc/containers/systemd/blocky.container
        ;;
    ubuntu)
        if grep -q ":ro,Z" /etc/containers/systemd/blocky.container; then
            echo "ERROR: Ubuntu blocky.container must not contain SELinux :ro,Z" >&2
            exit 1
        fi
        grep -q ":ro" /etc/containers/systemd/blocky.container
        ;;
    cachyos|bluefin)
        grep -q "/etc/blocky/config.yml:/app/config.yml:ro" /etc/containers/systemd/blocky.container
        ;;
esac

grep -q "127.0.0.1:5354" /etc/systemd/resolved.conf.d/10-blocky.conf
grep -q "dns=none" /etc/NetworkManager/conf.d/10-blocky-dns.conf
grep -q "systemd-resolved=false" /etc/NetworkManager/conf.d/10-blocky-dns.conf

if [[ "$DISTRO" == "ubuntu" ]]; then
    grep -q "nts" /etc/chrony/chrony.conf
    grep -q "ntsdumpdir" /etc/chrony/chrony.conf
    test -f /etc/apt/apt.conf.d/20auto-upgrades
    grep -q "init_on_alloc=1" /etc/default/grub.d/99-aegis-hardening.cfg
else
    grep -q "nts" /etc/chrony.conf
    grep -q "ntsdumpdir" /etc/chrony.conf
fi

if [[ "$DISTRO" == "cachyos" ]]; then
    grep -q "init_on_alloc=1" /etc/sdboot-manage.conf
    grep -q "slab_nomerge" /etc/sdboot-manage.conf
fi

if [[ "$DISTRO" == "bluefin" ]]; then
    test -f /etc/aegis/bootc/Containerfile.aegis
    test -f /etc/aegis/bootc/10-aegis-kargs.toml
    grep -q "init_on_alloc=1" /etc/kernel/cmdline.d/10-aegis-hardening.conf
    grep -q "slab_nomerge" /etc/kernel/cmdline.d/10-aegis-hardening.conf
    test -f /etc/nftables.d/aegis-inbound.nft
fi

bash -n /etc/wireguard/warp-bypass.sh
bash -n /etc/NetworkManager/dispatcher.d/90-warp-bypass
test -f /etc/sysctl.d/99-hardening.conf
test -f /etc/systemd/coredump.conf.d/10-disable.conf
test -f /etc/aegis/aegis.toml

for s in juego-aislado lanzar-con-boveda vault-autolockd sin-warp; do
    test -x "$USER_HOME/.local/bin/$s"
done
bash -n "$USER_HOME/.local/bin/juego-aislado"
bash -n "$USER_HOME/.local/bin/lanzar-con-boveda"
bash -n "$USER_HOME/.local/bin/sin-warp"

if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$USER_HOME/.local/bin/vault-autolockd"
    python3 -m json.tool /etc/opensnitchd/system-fw.json >/dev/null
    python3 -m json.tool /etc/opensnitchd/default-config.json >/dev/null
    python3 -m json.tool /etc/chromium/policies/managed/10-privacy-webrtc.json >/dev/null
    python3 -m json.tool /etc/firefox/policies/policies.json >/dev/null
    python3 - /etc/opensnitchd/default-config.json /etc/opensnitchd/system-fw.json <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert str(d.get("DefaultAction", "")).lower() == "deny", d
fw = open(sys.argv[2]).read()
assert "162.159.192.1" in fw and "2408" in fw, "Missing WARP UDP exclusion in system-fw.json"
PYEOF
else
    grep -Eiq '"DefaultAction"[[:space:]]*:[[:space:]]*"deny"' /etc/opensnitchd/default-config.json
    grep -q '162.159.192.1' /etc/opensnitchd/system-fw.json
    grep -q '2408' /etc/opensnitchd/system-fw.json
    grep -q 'WebRtcIPHandling' /etc/chromium/policies/managed/10-privacy-webrtc.json
    grep -q 'media.peerconnection' /etc/firefox/policies/policies.json
fi

echo "[5/5] Verifying second-run idempotency and --rollback..."
/usr/local/bin/aegisctl bootstrap --container-mode --system-only --user "$TEST_USER" --json > /tmp/bootstrap2.json
run_user_phase --json >/tmp/user-bootstrap2.json

if command -v python3 >/dev/null 2>&1; then
    python3 - /tmp/bootstrap2.json <<'PYEOF'
import json, sys
rep = json.load(open(sys.argv[1]))
by_id = {s["id"]: s for s in rep["steps_executed"]}
for sid in ("blocky", "chrony-nts", "warp", "opensnitch", "isolation-vaults"):
    assert sid in by_id, f"Missing step {sid}"
    assert by_id[sid]["changed"] is False, f"Step {sid} was not idempotent on second run: {by_id[sid]}"
print("Idempotency verified for all file-managed steps.")
PYEOF
else
    compact_rep="$(tr -d ' \n\r\t' < /tmp/bootstrap2.json)"
    for sid in blocky chrony-nts warp opensnitch isolation-vaults; do
        step_obj="$(printf '%s' "$compact_rep" | grep -Eo "\{\"id\":\"${sid}\"[^}]*\}" || true)"
        if [[ -z "$step_obj" ]] || [[ "$step_obj" != *'"changed":false'* ]]; then
            echo "ERROR: Step $sid missing or not idempotent on second run: $step_obj" >&2
            exit 1
        fi
    done
    echo "Idempotency verified for all file-managed steps (POSIX fallback)."
fi

/usr/local/bin/aegisctl bootstrap --container-mode --system-only --user "$TEST_USER" --rollback >/dev/null
test -f "$USER_HOME/.local/bin/sin-warp"
run_user_phase --rollback >/dev/null
test ! -e "$USER_HOME/.local/bin/sin-warp"
test "$(cat /etc/wireguard/warp.conf)" = existing-warp-config
test "$(cat /etc/firefox/policies/policies.json)" = '{"policies":{"DisableAppUpdate":true}}'
test ! -e /var/lib/aegis/bootstrap/manifest.json
for f in /etc/blocky/config.yml /etc/opensnitchd/system-fw.json /etc/sysctl.d/99-hardening.conf; do
    if [[ -e "$f" ]]; then
        echo "ERROR: Rollback failed to remove $f" >&2
        exit 1
    fi
done

if [[ "$DISTRO" == "ubuntu" ]]; then
    grep -q "ntp.ubuntu.com" /etc/chrony/chrony.conf
elif [[ "$DISTRO" == "bluefin" ]]; then
    grep -q "time.cloudflare.com" /etc/chrony.conf
else
    grep -q "pool.ntp.org" /etc/chrony.conf
fi

echo "PASS: $DISTRO container lifecycle verified."
CONTAINER_EOF
}

if [[ "$MATRIX" -eq 1 ]]; then
    for d in kinoite fedora ubuntu cachyos bluefin; do
        run_single_distro "$d"
    done
    echo ""
    echo "ALL 5 DISTRO CONTAINER MATRIX TESTS PASSED."
else
    run_single_distro "$DISTRO"
fi
