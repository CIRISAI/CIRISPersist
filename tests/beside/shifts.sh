#!/bin/bash
# The worlds on sound code under other seeds: shifts.sh FROM TO [folder for the logs]
#
# Each store gets a new folder of its own, so nothing has to be made or emptied.
# The disks of `the_disk_is_full_for_a_while` are mounted, which needs root.
# One line for each run; a red one has its log.
set -u
cd "$(dirname "$0")/../.."
logs=${3:-target/beside-shifts}
mkdir -p "$logs"
export CARGO_PROFILE_DEV_OPT_LEVEL=2 CARGO_PROFILE_DEV_DEBUG=0
export BESIDE_B='ceg://{}/store' BESIDE_JOBS=${BESIDE_JOBS:-4} BESIDE_OUT=$logs BESIDE_SHORTEN_SECS=60
build=(cargo test --features sqlite,test-anchor,cirisgraph,ceg --test beside)
"${build[@]}" --no-run 2>&1 | tail -3
test=$("${build[@]}" --no-run 2>&1 | sed -n 's/.*(\(.*beside-[0-9a-f]*\)).*/\1/p' | tail -1)
[ -x "$test" ] || { echo "the build failed"; exit 1; }
one() {
    local name=$1 since=$SECONDS
    shift
    "$@" > "$logs/$SHIFT-$name.log" 2>&1
    echo "SHIFT $SHIFT $name: $(grep '^test result' "$logs/$SHIFT-$name.log" || echo 'NO RESULT') ($((SECONDS - since)) s)"
    grep ' \.\.\. FAILED' "$logs/$SHIFT-$name.log"
}
for SHIFT in $(seq "$1" "$2"); do
    export SHIFT
    one short "$test"
    for lose in '' index heads seals headers:steward_purge headers:withdrawal_descent \
        headers:dmca512 headers:ncmec_csam headers:community_standards; do
        one "loss-${lose:-all}" env ${lose:+BESIDE_LOSE=$lose} "$test" --ignored --exact \
            no_answer_is_wrong_in_silence_after_a_loss --nocapture
    done
    one full "$test" --ignored --exact the_disk_is_full_for_a_while --nocapture
    one agents "$test" --ignored --exact \
        every_step_of_an_agent_that_one_side_leaves_out_is_found --nocapture
done
# The longest one last: a hundred differences, each hunted for.
for SHIFT in $(seq "$1" "$2"); do
    export SHIFT
    one planted env BESIDE_STEPS=20000 "$test" --ignored --exact \
        every_planted_difference_is_found --nocapture
done
