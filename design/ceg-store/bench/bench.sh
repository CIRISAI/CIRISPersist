#!/bin/bash
# bench.sh <rows> <rows with a commit each> <store...>   e.g. ./bench.sh 100000 2000 sqlite-today sqlite-slim-full ceg+redb
# Needs about 1.2 GB of disk for 100,000 rows. DATA: a folder on the disk to measure (default ./data).
set -e
cd "$(dirname "$0")"
N=$1; S=$2; shift 2; T=$((N + S)); D=${DATA:-$PWD/data}
[ -e ceg.sql ] || python3 schema.py
X=$PWD/target/release/ceg-store-bench
for k in "$@"; do
    rm -rf "$D"; mkdir -p "$D"
    $X load "$k" "$D/s" 0 "$N" 64
    $X load "$k" "$D/s" "$N" "$T" 1
    $X open "$k" "$D/s" "$T"
    echo -n "cold  "; $X read "$k" "$D/s" "$T"
    echo -n "warm  "; $X read "$k" "$D/s" "$T"
    if [ -e "$D/s/index" ]; then
        rm -f "$D"/s/index*; echo -n "index deleted, made again from the log: "; $X open "$k" "$D/s" "$T"
    fi
    $X erase "$k" "$D/s" "$T"; echo
done
rm -rf "$D"
