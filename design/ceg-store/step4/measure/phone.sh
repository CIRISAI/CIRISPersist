#!/bin/bash
# phone.sh <the test program move_over> <rows> <MB of room beside the old file>
# A phone's shape: a read-only root, no folder for temporary files, one small volume to write in. Needs root on Linux.
set -e
PROG=$(realpath "$1"); ROWS=$2; ROOM=$3
MADE=$(mktemp -d); trap 'rm -rf "$MADE"' EXIT
CIRIS_MOVE_IN=$MADE CIRIS_MOVE_ROWS=$ROWS "$PROG" --ignored --exact make > /dev/null
SIZE=$(( $(stat -c %s "$MADE/old.db") / 1000000 + 1 ))
echo "$ROWS statements, an old file of $SIZE MB, $ROOM MB beside it"
unshare --mount bash -c '
    set -e
    mount --make-rprivate /
    mkdir -p "$0/v"; mount -t tmpfs -o size=$(( ($1 + $2) * 1000000 )) none "$0/v"
    cp "$0/old.db" "$0/v/"
    # everything else is read-only, the usual temporary folders too
    awk "{print \$2}" /proc/self/mounts | sort -r | while read -r m; do
        [ "$m" = "$0/v" ] || case "$m" in /proc*|/sys*|/dev*) ;; *) mount -o remount,bind,ro "$m" 2>/dev/null || true;; esac
    done
    for d in /tmp /var/tmp /usr/tmp . /dev/shm; do ! touch "$d/probe" 2>/dev/null || { rm -f "$d/probe"; [ "$d" = /dev/shm ] || { echo "$d can be written"; exit 1; }; }; done
    unset TMPDIR SQLITE_TMPDIR
    cd /; CIRIS_MOVE_IN=$0/v "$3" --ignored --exact moves_it_and_says_how_long --nocapture | grep -E " s |VmHWM|room asked|panicked"
    echo "left in the volume:"; ls -la "$0/v" | tail -n +4 | awk "{print \$5, \$9}"; du -sm "$0/v/old.db.ceg" 2>/dev/null || true
' "$MADE" "$SIZE" "$ROOM" "$PROG"
