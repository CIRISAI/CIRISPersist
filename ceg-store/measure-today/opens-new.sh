#!/bin/bash
# The same of the new store: opens-new.sh <the folder that proof_million.rs made>. After its test of a kill, 63 rows
# are not in the index. ROWS is how many rows may be read.
set -u
new=$(dirname "$0")/target/release/new
for n in 1 2 3 4 5; do sync; echo 1 > /proc/sys/vm/drop_caches
    "$new" open "$1" | sed 's/^said //' | tr '\n' ';'; echo " [${2:-as it is}, cache dropped]"; done
for n in 1 2 3 4 5; do "$new" open "$1" | sed 's/^said //' | tr '\n' ';'; echo " [${2:-as it is}, cache kept]"; done
