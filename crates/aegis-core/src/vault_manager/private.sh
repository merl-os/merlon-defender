# Invoked by Aegis inside private mount, PID and user namespaces.
# No password in argv or environment. PID 1 waits for Flatpak, keeping
# gocryptfs alive only for this launch.
set -eu
device=$1
mount=$2
uid=$3
gid=$4
shift 4
test "$$" = 1
test "$uid" -gt 0
test "$gid" -gt 0
test "$(/usr/bin/findmnt -rn -M / -o PROPAGATION)" = private
if /usr/bin/mountpoint -q "$mount"; then exit 1; fi
case "${AEGIS_MOUNT_MODE:-monitor}" in
    monitor) fstype=fuse.gocryptfs; /usr/bin/gocryptfs -q "$device" "$mount" ;;
    strict|interactive)
        # Host requesters have no PID in this namespace. Never prompt for them.
        fstype=fuse.gocryptfs-strict
        AEGIS_VAULT_ACCESS=strict AEGIS_OUTER_UID="$uid" "$HOME/.local/lib/aegis/aegis-gocryptfs" -q "$device" "$mount" ;;
    *) exit 1 ;;
esac
unset AEGIS_MOUNT_MODE
exec </dev/null
/usr/bin/findmnt -rn -M "$mount" -S "$device" -t "$fstype" >/dev/null
if [ "${mount##*/}" = com.valvesoftware.Steam ]; then
    # Hide the private bus socket from the desktop mount namespace.
    dir=$(/usr/bin/mktemp -d /tmp/aegis-portal.XXXXXXXX)
    trap '/usr/bin/umount -l "$dir" && /usr/bin/rmdir "$dir"' EXIT
    /usr/bin/mount -t tmpfs -o mode=0700,nosuid,nodev,noexec,size=1M tmpfs "$dir"
    /usr/bin/unshare --map-user="$uid" --map-group="$gid" /bin/sh -es -- "$dir" "$@" <<'STEAM'
dir=$1
shift
daemon=/usr/bin/dbus-daemon
if [ ! -x "$daemon" ]; then daemon="$HOME/.local/lib/aegis/dbus-daemon"; fi
unset DBUS_STARTER_ADDRESS DBUS_STARTER_BUS_TYPE
export DBUS_SESSION_BUS_ADDRESS=unix:path=$dir/bus
# No desktop service activation. SteamRT also registers per-instance names.
/usr/bin/cat > "$dir/config" <<'XML'
<busconfig>
 <type>session</type>
 <listen>unix:tmpdir=/tmp</listen>
 <auth>EXTERNAL</auth>
 <policy context="default">
  <allow user="*"/>
  <allow send_destination="*"/>
  <allow receive_sender="*"/>
  <allow own="org.freedesktop.portal.Flatpak"/>
  <allow own_prefix="com.steampowered"/>
 </policy>
</busconfig>
XML
"$daemon" --config-file="$dir/config" --address="$DBUS_SESSION_BUS_ADDRESS" --fork
/usr/libexec/flatpak-portal --no-idle-exit </dev/null &
/usr/bin/gdbus wait --session --timeout 5 org.freedesktop.portal.Flatpak
/usr/bin/flatpak run --die-with-parent "$@" </dev/null
STEAM
else
    /usr/bin/unshare --map-user="$uid" --map-group="$gid" /usr/bin/flatpak run --die-with-parent "$@"
fi
exit $?
