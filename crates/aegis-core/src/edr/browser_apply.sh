# Included in the privileged command. Policy content is passed as data, never evaluated.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
umask 077
cd /etc/aegis
exec 9>.browser-shield.lock
flock -n 9 || { echo 'Another change is in progress.' >&2; exit 1; }
file=tetragon/aegis-browser-shield.yaml
test ! -L "$file"
if [[ -f "$file" ]]; then
    [[ -n "$1" ]] && cmp -s "$file" <(printf '%s' "$1") || { echo 'The policy changed. Open Security again.' >&2; exit 1; }
else
    test -z "$1"
fi
systemctl is-active --quiet aegis-tetragon.service || { echo 'Start the Security sensor first.' >&2; exit 1; }
# The pinned Tetragon image supports current_task/cred.euid.val. Older versions of Security asked for it by its name.
if [[ -n "$2" ]]; then
    podman inspect -f '{{.ImageName}}' aegis-tetragon | grep -Fxq -e 'quay.io/cilium/tetragon@sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d' -e 'quay.io/cilium/tetragon:v1.8.0' || { echo 'This version of Tetragon has not been validated.' >&2; exit 1; }
fi
temp=$(mktemp .browser-shield.XXXXXXXX)
trap 'rm -f -- "$temp"' EXIT
write_policy(){
    if [[ -n "$1" ]]; then
        printf '%s' "$1" > "$temp"
        chmod 0644 "$temp"
        mv -fT "$temp" "$file"
    else
        rm -f -- "$file"
    fi
}
verify(){
    local listing
    for attempt in {1..18}; do
        if listing=$(podman exec aegis-tetragon tetra tracingpolicy list 2>/dev/null); then
            if awk -v expected="$1" '
                $2=="aegis-vault-edr" && $4=="enabled" {base=1}
                $2=="aegis-browser-shield" {found=1; if ($4=="enabled" && $0 ~ / enforce /) active=1}
                END {exit !(base && (expected ? active : !found))}' <<<"$listing"; then return 0; fi
        fi
        sleep 1
    done
    return 1
}
expected=0
[[ -z "$2" ]] || expected=1
if [[ "$1" == "$2" ]]; then verify "$expected"; exit; fi
rollback(){
    trap - EXIT
    set +e
    write_policy "$1"
    rm -f -- "$temp"
    previous=0
    [[ -z "$1" ]] || previous=1
    if systemctl restart aegis-tetragon.service && verify "$previous"; then
        echo 'The previous policy was restored.' >&2
    else
        echo 'The recovery could not be verified. Check aegis-tetragon.' >&2
    fi
    exit 1
}
trap 'rollback "$1"' EXIT
write_policy "$2"
systemctl restart aegis-tetragon.service
verify "$expected"
trap - EXIT
rm -f -- "$temp"
