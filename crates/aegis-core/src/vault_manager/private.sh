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
/usr/bin/gocryptfs -q "$device" "$mount"
exec </dev/null
/usr/bin/findmnt -rn -M "$mount" -S "$device" -t fuse.gocryptfs >/dev/null
/usr/bin/unshare --map-user="$uid" --map-group="$gid" /usr/bin/flatpak run --die-with-parent "$@"
exit $?
