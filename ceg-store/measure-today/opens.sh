#!/bin/bash
# The opens of today's Persist, five of each kind: opens.sh <the store's folder>. Needs the right to drop the
# system's cache. Each line is what one process said; the reports' numbers are the middle ones of them.
set -u
store=$1 how=${2:-engine}
today=$(dirname "$0")/target/release/today
drop() { sync; echo 1 > /proc/sys/vm/drop_caches; }
one() { # what to do after it, and a name
    THEN=$1 HOW=$how "$today" open "$store" | sed 's/^said //' | tr '\n' ';'; echo " [$2]"
}
killed() { # put rows until it is killed, somewhere in the first two seconds of writing
    THEN=write HOW=$how "$today" open "$store" > "$store/writer" &
    local writer=$!
    until grep -q writing "$store/writer"; do sleep 0.05; done
    sleep "$((RANDOM % 2)).$((RANDOM % 9))1"
    kill -9 $writer; wait $writer 2> /dev/null
}
# whatever was left is settled first, and what the first open after the fill does is seen
one close "not counted: the first open"
for n in 1 2 3 4 5; do drop; one close "$how, closed, cache dropped"; done
for n in 1 2 3 4 5; do one close "$how, closed, cache kept"; done
# dies without a close; what it leaves is found by the next
one 63 "not counted"
for n in 1 2 3 4 5; do one 63 "$how, died after 63 puts, cache kept"; done
for n in 1 2 3 4 5; do drop; one 63 "$how, died after 63 puts, cache dropped"; done
for n in 1 2 3 4 5; do killed; one 0 "$how, killed while writing, cache kept"; done
for n in 1 2 3 4 5; do killed; drop; one 0 "$how, killed while writing, cache dropped"; done
one close "not counted"
