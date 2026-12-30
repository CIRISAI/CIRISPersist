# leg.sh <name> <tree> <features> <build folder> : the whole suite of one tree, in a build folder no other tree uses
S=${S:?a folder for the output}; cd "$2"
export CIRIS_PERSIST_CHECK_KEPT_SETS=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$4"
[ -d "$4/debug/deps" ] && find "$4/debug/deps" -maxdepth 1 -type f ! -name '*.*' -size +10M -delete
[ -d "$4/debug" ] && find "$4/debug" -maxdepth 1 -type f -size +10M -delete
t0=$(date +%s); h=$(git rev-parse --short HEAD)
cargo nextest run --all-targets --no-fail-fast --color never --features "$3" -E 'not kind(bench)' > $S/leg_$1.log 2>&1
x=$?
echo "$1 $h exit $x secs $(( $(date +%s)-t0 ))" >> $S/legs.txt
