# off.sh [none cut fault full kill hurt]: my tests with one kind of damage taken out (off.py). Every test that counts has to fail in the world that takes its own damage out.
cp "$(dirname "$0")/off.py" ${S:?a scratch folder with the worktree S/res}/off.py; export CARGO_TARGET_DIR=$S/res-target RUST_BACKTRACE=0
cd $S/res && git reset -q --hard && cd ceg-store || exit 1
T=$(ls tests/proof_*.rs | grep -v "million\|mistakes\|size\|lag" | sed 's/.*\//--test /; s/\.rs//' | tr '\n' ' ')
for k in ${@:-none cut fault full kill hurt}; do
 git reset -q --hard; [ $k = none ] || python3 $S/off.py $k || { echo "off $k unfit"; continue; }
 find src tests -name '*.rs' -exec touch {} +
 t0=$(date +%s); timeout 2400 cargo test --release --no-fail-fast $T -- --include-ignored --skip volume --skip the_other_process --test-threads 2 > $S/off-$k.log 2>&1
 echo "$k: $(grep -c '^test .*ok$' $S/off-$k.log) pass, $(grep -c '^test .*FAILED$' $S/off-$k.log) fail, $(grep -c '^error\[' $S/off-$k.log) errors, $(( $(date +%s)-t0 )) s"
done; git reset -q --hard
