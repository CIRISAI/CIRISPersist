#!/bin/bash
# power_cuts.sh <the test program move_over> [rows] [one cut in so many operations]
# Writes down all that a move does to the files of both stores, SQLite's too, and then cuts the power at operations all along. Linux, with a C compiler.
set -e
T=$(realpath "$1"); ROWS=${2:-300}; export CIRIS_MOVE_EVERY=${3:-10}
W=$(mktemp -d /dev/shm/power-cuts-XXXXXX); trap 'rm -rf "$W"' EXIT
cc -O2 -shared -fPIC -o "$W/trace.so" "$(dirname "$0")/../../bench/trace.c" -ldl -lpthread
mkdir "$W/first" "$W/moved" "$W/tmp"
CIRIS_MOVE_IN=$W/first CIRIS_MOVE_ROWS=$ROWS "$T" --ignored --exact make > /dev/null
# all of it in the one file
python3 -c 'import sqlite3, sys; print(sqlite3.connect(sys.argv[1]).execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone())' "$W/first/old.db"
cp "$W/first/old.db" "$W/moved/"
TRACE_DIR=$W/moved TRACE_OUT=$W/trace LD_PRELOAD=$W/trace.so CIRIS_MOVE_CHILD=$W/moved/old.db "$T" --ignored --exact child > /dev/null
ls -l "$W/trace" | awk '{print $5, "bytes written down"}'
TMPDIR=$W/tmp CIRIS_MOVE_IN=$W/first CIRIS_MOVE_TRACE=$W/trace "$T" --ignored --exact power_cuts_in_all_files --nocapture
