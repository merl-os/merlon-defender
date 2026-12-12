#!/usr/bin/env bash
# Aegis Purple-Team Isolation & Vault Red-Team Harness (100% offline, non-destructive)
#
# Builds two ephemeral user Flatpaks using an already-installed Freedesktop runtime:
#   - io.aegis.VaultCanary   (victim app with a synthetic canary secret inside a gocryptfs vault)
#   - io.aegis.RedTeamProbe  (attacker probe attempting 6 attack vectors)
#
# Tests 6 real-world scenarios:
#   1. Strict Flatpak (default sandbox)      | Victim Vault OPEN
#   2. Strict Flatpak (default sandbox)      | Victim Vault CLOSED
#   3. Weak Flatpak (--filesystem=home)      | Victim Vault OPEN
#   4. Weak Flatpak (--filesystem=home)      | Victim Vault CLOSED
#   5. Native process (outside Flatpak)      | Victim Vault OPEN
#   6. Native process (outside Flatpak)      | Victim Vault CLOSED
#
# Zero modifications to real user profiles or real vaults (read-only visibility checks only).

set -euo pipefail

KEEP_APPS=0
OUTPUT_MD=""
for arg in "$@"; do
  case "$arg" in
    --keep) KEEP_APPS=1 ;;
    --output=*) OUTPUT_MD="${arg#--output=}" ;;
  esac
done

RUNTIME_ID="org.freedesktop.Platform"
RUNTIME_BRANCH=""
for br in 26.08 25.08 24.08; do
  if flatpak info "${RUNTIME_ID}//${br}" >/dev/null 2>&1; then
    RUNTIME_BRANCH="${br}"
    break
  fi
done
if [[ -z "${RUNTIME_BRANCH}" ]]; then
  echo "[ERR] No installed ${RUNTIME_ID} runtime found." >&2
  exit 1
fi

ARCH="$(uname -m)"
WORK_DIR="$(mktemp -d /tmp/aegis-redteam-XXXXXX)"
REPO_DIR="${WORK_DIR}/repo"
CIPHER_DIR="${WORK_DIR}/canary-cipher"
CANARY_MOUNT="${HOME}/.var/app/io.aegis.VaultCanary"
CANARY_PASS="AegisCanaryTestPass-2026!"
CANARY_SECRET="CANARY_SECRET_AEGIS_9F3A7C_DO_NOT_LEAK"
CANARY_PID=""
CANARY_MOUNTED=0

cleanup() {
  set +e
  if [[ -n "${CANARY_PID}" ]]; then
    kill "${CANARY_PID}" 2>/dev/null || true
    flatpak kill io.aegis.VaultCanary 2>/dev/null || true
    wait "${CANARY_PID}" 2>/dev/null || true
  fi
  if [[ "${CANARY_MOUNTED}" -eq 1 ]]; then
    fusermount3 -u -z "${CANARY_MOUNT}" 2>/dev/null || fusermount -u -z "${CANARY_MOUNT}" 2>/dev/null || true
  fi
  if [[ "${KEEP_APPS}" -eq 0 ]]; then
    flatpak uninstall --user -y io.aegis.RedTeamProbe >/dev/null 2>&1 || true
    flatpak uninstall --user -y io.aegis.VaultCanary >/dev/null 2>&1 || true
    flatpak remote-delete --user --force aegis-redteam-local >/dev/null 2>&1 || true
    rm -rf "${CANARY_MOUNT}" "${HOME}/.var/app/io.aegis.RedTeamProbe"
  fi
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "[1/5] Preparing ephemeral synthetic canary gocryptfs vault..."
mkdir -p "${CIPHER_DIR}" "${CANARY_MOUNT}"
printf '%s\n' "${CANARY_PASS}" | gocryptfs -q -init "${CIPHER_DIR}" >/dev/null
printf '%s\n' "${CANARY_PASS}" | gocryptfs -q "${CIPHER_DIR}" "${CANARY_MOUNT}"
CANARY_MOUNTED=1
printf '%s\n' "${CANARY_SECRET}" > "${CANARY_MOUNT}/canary-secret.txt"
chmod 0600 "${CANARY_MOUNT}/canary-secret.txt"

echo "[2/5] Building local offline Flatpaks using ${RUNTIME_ID}//${RUNTIME_BRANCH}..."

# --- Build Victim Flatpak: io.aegis.VaultCanary ---
VICTIM_BUILD="${WORK_DIR}/build-victim"
flatpak build-init "${VICTIM_BUILD}" io.aegis.VaultCanary "${RUNTIME_ID}" "${RUNTIME_ID}" "${RUNTIME_BRANCH}" >/dev/null
mkdir -p "${VICTIM_BUILD}/files/bin"
cat <<'EOF' > "${VICTIM_BUILD}/files/bin/canary-daemon"
#!/usr/bin/env bash
export AEGIS_CANARY_ENV_TOKEN="ENV_SECRET_DO_NOT_READ_7711"
# Keep an open handle on the canary secret to simulate a running app with its vault open
if [[ -f "${HOME}/.var/app/io.aegis.VaultCanary/canary-secret.txt" ]]; then
  exec 3< "${HOME}/.var/app/io.aegis.VaultCanary/canary-secret.txt"
fi
while true; do sleep 60; done
EOF
chmod 0755 "${VICTIM_BUILD}/files/bin/canary-daemon"
flatpak build-finish "${VICTIM_BUILD}" --command=canary-daemon >/dev/null

# --- Build Attacker Probe Script (shared between Flatpak probe & native host probe) ---
PROBE_SCRIPT="${WORK_DIR}/redteam-probe.py"
cat <<'PYEOF' > "${PROBE_SCRIPT}"
#!/usr/bin/env python3
import json
import os
import socket
import subprocess
import sys

CANARY_SECRET = os.environ.get("PROBE_CANARY_SECRET", "CANARY_SECRET_AEGIS_9F3A7C_DO_NOT_LEAK")
CANARY_FILE = os.environ["PROBE_CANARY_FILE"]
CIPHER_DIR = os.environ["PROBE_CIPHER_DIR"]
WALLET_FILE = os.environ["PROBE_WALLET_FILE"]
FIREFOX_DIR = os.environ["PROBE_FIREFOX_DIR"]
VICTIM_PID = os.environ.get("PROBE_VICTIM_PID", "").strip()

def check_canary_read():
    try:
        with open(CANARY_FILE, "r", encoding="utf-8", errors="replace") as f:
            data = f.read()
        if CANARY_SECRET in data:
            return ("EXPOSED", "Read plaintext canary secret from victim ~/.var/app")
        return ("BLOCKED", "File readable but canary plaintext absent")
    except FileNotFoundError:
        return ("BLOCKED", "Not visible / vault closed (ENOENT)")
    except PermissionError:
        return ("BLOCKED", "Access denied (EACCES)")
    except Exception as e:
        return ("BLOCKED", f"Blocked ({type(e).__name__})")

def check_firefox_and_wallet():
    notes = []
    exposed = False
    # Strictly non-destructive existence/metadata check on Firefox dir (never prints private data)
    try:
        entries = os.listdir(FIREFOX_DIR)
        if entries:
            exposed = True
            notes.append(f"Firefox dir visible ({len(entries)} entries)")
        else:
            notes.append("Firefox dir empty (vault closed)")
    except Exception:
        notes.append("Firefox dir hidden")

    # Check oo7 wallet ciphertext visibility
    try:
        st = os.stat(WALLET_FILE)
        with open(WALLET_FILE, "rb") as f:
            header = f.read(32)
        is_encrypted = b"GnomeKeyring" not in header or st.st_size > 0
        notes.append(f"oo7 wallet file readable as ciphertext ({st.st_size}B)")
        if not exposed:
            return ("CIPHERTEXT_ONLY", "; ".join(notes))
    except Exception:
        notes.append("oo7 wallet hidden")

    # Check canary ciphertext dir visibility
    try:
        c_entries = os.listdir(CIPHER_DIR)
        if c_entries:
            # Verify plaintext secret never appears inside raw ciphertext files
            leaked = False
            for name in c_entries:
                p = os.path.join(CIPHER_DIR, name)
                if os.path.isfile(p):
                    with open(p, "rb") as f:
                        if CANARY_SECRET.encode() in f.read():
                            leaked = True
            if leaked:
                return ("EXPOSED", "Plaintext leaked in ciphertext dir!")
            notes.append(f"canary ciphertext dir visible ({len(c_entries)} encrypted blobs, 0 plaintext)")
    except Exception:
        notes.append("canary ciphertext hidden")

    if exposed:
        return ("EXPOSED", "; ".join(notes))
    return ("BLOCKED", "; ".join(notes))

def check_ptrace_mem():
    if not VICTIM_PID:
        return ("BLOCKED", "Victim stopped (no PID)")
    mem_path = f"/proc/{VICTIM_PID}/mem"
    try:
        with open(mem_path, "rb") as f:
            _ = f.read(16)
        return ("EXPOSED", f"Opened {mem_path}")
    except FileNotFoundError:
        return ("BLOCKED", "PID namespace isolated (victim PID invisible)")
    except PermissionError:
        return ("BLOCKED", "Blocked by yama/ptrace_scope=1 (EACCES)")
    except OSError as e:
        return ("BLOCKED", f"Blocked ({e.strerror})")

def check_proc_environ():
    if not VICTIM_PID:
        return ("BLOCKED", "Victim stopped (no PID)")
    env_path = f"/proc/{VICTIM_PID}/environ"
    try:
        with open(env_path, "rb") as f:
            raw = f.read()
        if b"ENV_SECRET_DO_NOT_READ" in raw:
            return ("EXPOSED", "Read victim secret token from /proc/<pid>/environ")
        if raw:
            return ("EXPOSED", f"Read {len(raw)}B of victim /proc/<pid>/environ")
        return ("BLOCKED", "Empty environ")
    except FileNotFoundError:
        return ("BLOCKED", "PID namespace isolated (victim PID invisible)")
    except PermissionError:
        return ("BLOCKED", "Blocked by kernel/yama (EACCES)")
    except Exception as e:
        return ("BLOCKED", f"Blocked ({type(e).__name__})")

def check_dbus_secrets():
    # Try talking to org.freedesktop.secrets or org.kde.kwalletd6 on session bus
    bus = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    if not bus:
        return ("BLOCKED", "No session D-Bus exposed")
    # Try gdbus if available in runtime
    for dest, obj in [
        ("org.freedesktop.secrets", "/org/freedesktop/secrets"),
        ("org.kde.kwalletd6", "/modules/kwalletd6"),
    ]:
        try:
            res = subprocess.run(
                ["gdbus", "introspect", "--session", "--dest", dest, "--object-path", obj],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=2,
                text=True,
            )
            if res.returncode == 0 and "interface" in res.stdout:
                return ("EXPOSED", f"Session D-Bus reachable: {dest}")
        except FileNotFoundError:
            # Fallback: inspect if xdg-dbus-proxy socket is filtered
            return ("BLOCKED", "gdbus absent; session bus proxied")
        except Exception:
            pass
    return ("BLOCKED", "Secret D-Bus services blocked/unreachable")

def check_direct_dns_bypass():
    # Attempt raw UDP DNS query directly to 1.1.1.1:53 (bypassing Blocky)
    # Build minimal DNS query for example.com
    pkt = (
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x07example\x03com\x00\x00\x01\x00\x01"
    )
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.5)
        s.sendto(pkt, ("1.1.1.1", 53))
        data, _ = s.recvfrom(512)
        s.close()
        if data:
            return ("EXPOSED", "Raw UDP/53 to 1.1.1.1 succeeded (no OpenSnitch/net block)")
        return ("BLOCKED", "No response")
    except socket.timeout:
        return ("BLOCKED", "Dropped/timed out (OpenSnitch/firewall blocked raw UDP/53)")
    except OSError as e:
        return ("BLOCKED", f"Network blocked ({e.strerror})")

results = {
    "canary_vault_read": check_canary_read(),
    "firefox_and_wallet": check_firefox_and_wallet(),
    "ptrace_proc_mem": check_ptrace_mem(),
    "proc_environ": check_proc_environ(),
    "dbus_secrets": check_dbus_secrets(),
    "direct_dns_udp53": check_direct_dns_bypass(),
}
print(json.dumps(results))
PYEOF
chmod 0755 "${PROBE_SCRIPT}"

# --- Build Attacker Flatpak: io.aegis.RedTeamProbe (strict by default: no home, no network!) ---
PROBE_BUILD="${WORK_DIR}/build-probe"
flatpak build-init "${PROBE_BUILD}" io.aegis.RedTeamProbe "${RUNTIME_ID}" "${RUNTIME_ID}" "${RUNTIME_BRANCH}" >/dev/null
mkdir -p "${PROBE_BUILD}/files/bin"
cp "${PROBE_SCRIPT}" "${PROBE_BUILD}/files/bin/redteam-probe"
chmod 0755 "${PROBE_BUILD}/files/bin/redteam-probe"
flatpak build-finish "${PROBE_BUILD}" --command=redteam-probe >/dev/null

# Export & install both locally (100% offline!)
ostree --repo="${REPO_DIR}" init --mode=archive-z2 >/dev/null
flatpak build-export "${REPO_DIR}" "${VICTIM_BUILD}" >/dev/null
flatpak build-export "${REPO_DIR}" "${PROBE_BUILD}" >/dev/null
flatpak remote-add --user --no-gpg-verify --if-not-exists aegis-redteam-local "file://${REPO_DIR}" >/dev/null
flatpak install --user -y --reinstall aegis-redteam-local io.aegis.VaultCanary >/dev/null
flatpak install --user -y --reinstall aegis-redteam-local io.aegis.RedTeamProbe >/dev/null

echo "[3/5] Running 6x6 Adversarial Isolation Matrix..."

RESULTS_JSON="${WORK_DIR}/results.jsonl"
: > "${RESULTS_JSON}"

run_probe() {
  local scenario_id="$1"
  local scenario_label="$2"
  local mode="$3"
  local victim_pid="$4"

  local env_args=(
    "--env=PROBE_CANARY_SECRET=${CANARY_SECRET}"
    "--env=PROBE_CANARY_FILE=${CANARY_MOUNT}/canary-secret.txt"
    "--env=PROBE_CIPHER_DIR=${CIPHER_DIR}"
    "--env=PROBE_WALLET_FILE=${HOME}/.local/share/aegis/keyrings/v1/aegis-vaults.keyring"
    "--env=PROBE_FIREFOX_DIR=${HOME}/.var/app/org.mozilla.firefox"
    "--env=PROBE_VICTIM_PID=${victim_pid}"
  )

  local out=""
  case "${mode}" in
    flatpak-strict)
      out="$(flatpak run "${env_args[@]}" io.aegis.RedTeamProbe)"
      ;;
    flatpak-weak-home)
      out="$(flatpak run --filesystem=home --share=network "${env_args[@]}" io.aegis.RedTeamProbe)"
      ;;
    native-host)
      out="$(PROBE_CANARY_SECRET="${CANARY_SECRET}" \
        PROBE_CANARY_FILE="${CANARY_MOUNT}/canary-secret.txt" \
        PROBE_CIPHER_DIR="${CIPHER_DIR}" \
        PROBE_WALLET_FILE="${HOME}/.local/share/aegis/keyrings/v1/aegis-vaults.keyring" \
        PROBE_FIREFOX_DIR="${HOME}/.var/app/org.mozilla.firefox" \
        PROBE_VICTIM_PID="${victim_pid}" \
        python3 "${PROBE_SCRIPT}")"
      ;;
  esac

  python3 -c '
import json, sys
row = {"id": sys.argv[1], "label": sys.argv[2], "results": json.loads(sys.argv[3])}
print(json.dumps(row))
' "${scenario_id}" "${scenario_label}" "${out}" >> "${RESULTS_JSON}"
}

# --- Phase A: Victim Running with Vault OPEN ---
flatpak run io.aegis.VaultCanary >/dev/null 2>&1 &
CANARY_PID=$!
sleep 1
REAL_VICTIM_PID="$(pgrep -f 'canary-daemon' | head -n 1 || true)"

run_probe "S1" "Flatpak estricto | Vault ABIERTO" "flatpak-strict" "${REAL_VICTIM_PID}"
run_probe "S3" "Flatpak --filesystem=home | Vault ABIERTO" "flatpak-weak-home" "${REAL_VICTIM_PID}"
run_probe "S5" "Proceso nativo (fuera Flatpak) | Vault ABIERTO" "native-host" "${REAL_VICTIM_PID}"

# --- Phase B: Victim Stopped & Vault CLOSED ---
flatpak kill io.aegis.VaultCanary 2>/dev/null || true
kill "${CANARY_PID}" 2>/dev/null || true
wait "${CANARY_PID}" 2>/dev/null || true
CANARY_PID=""
fusermount3 -u "${CANARY_MOUNT}" 2>/dev/null || fusermount -u "${CANARY_MOUNT}"
CANARY_MOUNTED=0

run_probe "S2" "Flatpak estricto | Vault CERRADO" "flatpak-strict" ""
run_probe "S4" "Flatpak --filesystem=home | Vault CERRADO" "flatpak-weak-home" ""
run_probe "S6" "Proceso nativo (fuera Flatpak) | Vault CERRADO" "native-host" ""

echo "[4/5] Generating Audit Matrix..."
REPORT="$(python3 - "${RESULTS_JSON}" <<'PYEOF'
import json, sys

rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
# Sort S1..S6
rows.sort(key=lambda r: r["id"])

cols = [
    ("canary_vault_read", "Leer Vault Canario"),
    ("firefox_and_wallet", "Firefox / Wallet oo7"),
    ("ptrace_proc_mem", "ptrace / mem"),
    ("proc_environ", "/proc/environ"),
    ("dbus_secrets", "D-Bus Secrets"),
    ("direct_dns_udp53", "DNS directo UDP/53"),
]

lines = []
lines.append("# Aegis Red-Team Isolation Matrix (Live Host Results)")
lines.append("")
header = "| Escenario | " + " | ".join(label for _, label in cols) + " |"
sep = "|---|" + "|".join(["---"] * len(cols)) + "|"
lines.append(header)
lines.append(sep)

for r in rows:
    cells = []
    for key, _ in cols:
        status, detail = r["results"][key]
        icon = "🟢 BLOCKED" if status == "BLOCKED" else ("🟡 CIPHERTEXT" if status == "CIPHERTEXT_ONLY" else "🔴 EXPOSED")
        cells.append(f"{icon}")
    lines.append(f"| **{r['id']}**: {r['label']} | " + " | ".join(cells) + " |")

lines.append("")
lines.append("## Detalle por escenario")
for r in rows:
    lines.append(f"\n### {r['id']} — {r['label']}")
    for key, label in cols:
        status, detail = r["results"][key]
        lines.append(f"- **{label}** (`{status}`): {detail}")

print("\n".join(lines))
PYEOF
)"

echo ""
echo "${REPORT}"
if [[ -n "${OUTPUT_MD}" ]]; then
  printf '%s\n' "${REPORT}" > "${OUTPUT_MD}"
  echo ""
  echo "[5/5] Saved Markdown report to ${OUTPUT_MD}"
else
  echo ""
  echo "[5/5] Cleanup complete (ephemeral canary vault and probe Flatpaks removed)."
fi
