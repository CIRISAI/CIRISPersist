# round.sh <commit> [nowide]: the round of part E on one commit. S is a scratch folder, S/res a worktree of its own in it: what is not committed there is thrown away.
S=${S:?a scratch folder with the worktree S/res}; H=$1
cd $S/res && git reset -q --hard && git clean -fdq ceg-store/tests && git checkout -qf $H && cd ceg-store || exit 1
export CARGO_TARGET_DIR=$S/res-target RUST_BACKTRACE=0; find src tests -name '*.rs' -exec touch {} +
say(){ echo "=== $(date +%H:%M) $*"; }
say LINT $(git rev-parse HEAD); ok=1; for f in "" "--features mistakes" "--no-default-features"; do cargo clippy -q --all-targets --keep-going $f -- -D warnings 2>&1 | grep -A5 "^error" | head -12; [ ${PIPESTATUS[0]} = 0 ] || ok=0; done; cargo fmt --check >/dev/null || ok=0; echo "lint $ok"
T=$(ls tests/proof_*.rs tests/sim_*.rs | grep -v "million\|proof_size\|copied\|best_effort" | sed 's/.*\//--test /; s/\.rs//' | tr '\n' ' ')
cargo test --release --no-run --lib $T 2>&1 | grep "^error"
if [ -z "$2" ]; then say WIDE; for i in 0 1 2 3; do SHIFT=$i FULL=1 EACH=26 cargo test --release --test proof_full what_ -- --nocapture > $S/w-$i.log 2>&1; echo "wide S$i"; grep "KNOWN\|SILENT\|OTHER\|AN OPEN\|times names\|known);\|panicked\|^test .*\(ok\|FAILED\)$" $S/w-$i.log | cut -c1-230; done; fi
say SHIFTS; for i in $(seq 0 15); do SHIFT=$i cargo test --release --no-fail-fast --lib $T -- --nocapture > $S/shift-$i.log 2>&1; echo "SHIFT $i: $(grep '^test result' $S/shift-$i.log | awk '{p+=$4;f+=$6;i+=$8}END{print p,f,i}') $(grep '\.\.\. FAILED\|^    [a-z_:]*$' $S/shift-$i.log | sort -u | cut -c1-120 | tr '\n' ' ') $(date +%H:%M)"; done
say ROUNDDONE
