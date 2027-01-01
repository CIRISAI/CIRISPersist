#!/bin/bash
# power_cuts.sh <the test program move_over> [rows] [one cut in so many operations of the move]
# Writes down all that a move does to the files of both stores, SQLite's too, and then cuts the power at operations all along. Linux, with a C compiler.
set -e
T=$(realpath "$1"); ROWS=${2:-300}; export CIRIS_MOVE_EVERY=${3:-10}
W=$(mktemp -d /dev/shm/power-cuts-XXXXXX); trap 'rm -rf "$W"' EXIT
cc -O2 -shared -fPIC -o "$W/trace.so" "$(dirname "$0")/../../bench/trace.c" -ldl -lpthread
mkdir "$W/first" "$W/moved" "$W/tmp"
CIRIS_MOVE_IN=$W/first CIRIS_MOVE_ROWS=$ROWS "$T" --ignored --exact make > /dev/null
# As a killed node leaves it: many commits are in the write-ahead file, and each of the older ones lacks a statement that is there at the end.
python3 - "$W/first/old.db" "$W/moved" <<'E'
import shutil, sqlite3, sys
c = sqlite3.connect(sys.argv[1], isolation_level=None)
c.execute("PRAGMA wal_autocheckpoint = 0")
for (key,) in c.execute("SELECT statement_id FROM ceg_statements LIMIT 12").fetchall():
    row = c.execute("SELECT * FROM ceg_statements WHERE statement_id = ?", [key]).fetchone()
    c.execute("DELETE FROM ceg_statements WHERE statement_id = ?", [key])
    c.execute(f"INSERT INTO ceg_statements VALUES ({','.join('?' * len(row))})", row)
for end in ("", "-wal"):
    shutil.copy(sys.argv[1] + end, sys.argv[2])
E
cp "$W/moved/"* "$W/first/"
cp -r "$W/moved" "$W/kept"
# a move, and a rehearsal, after which the old store stays in use
for what in MOVE REHEARSE; do
echo "== $what"; rm -r "$W/moved"; cp -r "$W/kept" "$W/moved"; cp "$W/kept/"* "$W/first/"
# a rehearsal does little to its files: every operation
[ $what = MOVE ] || export CIRIS_MOVE_REHEARSE=1 CIRIS_MOVE_EVERY=1
TRACE_DIR=$W/moved TRACE_OUT=$W/trace LD_PRELOAD=$W/trace.so CIRIS_MOVE_CHILD=$W/moved/old.db "$T" --ignored --exact child > /dev/null
ls -l "$W/trace" | awk '{print $5, "bytes written down"}'
TMPDIR=$W/tmp CIRIS_MOVE_IN=$W/first CIRIS_MOVE_TRACE=$W/trace "$T" --ignored --exact power_cuts_in_all_files --nocapture
done
