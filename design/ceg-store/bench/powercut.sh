#!/bin/bash
# powercut.sh <disks for each point> <store...>   e.g. ./powercut.sh 40 ceg+redb sqlite-slim-full
# The index and SQLite's checkpoints are made to happen often, so that the cuts fall into them too.
set -e
cd "$(dirname "$0")"
V=$1; shift; W=$PWD/work; mkdir -p "$W"
export CHECKPOINT=${CHECKPOINT:-40} INDEX_EVERY=${INDEX_EVERY:-12}
[ trace.so -nt trace.c ] || cc -O2 -shared -fPIC -o trace.so trace.c -ldl -lpthread
X=$PWD/target/release/ceg-store-bench
for k in "$@"; do
    rm -rf "$W/$k" "$W/$k.trace"
    TRACE_DIR=$W/$k TRACE_OUT=$W/$k.trace LD_PRELOAD=$PWD/trace.so $X workload "$k" "$W/$k"
    $X powercut "$k" "$W/$k.trace" "$V"
done
