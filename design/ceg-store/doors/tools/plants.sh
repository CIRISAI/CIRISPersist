S=${S:?a folder for the output}; cd $S/brk_tree
export CIRIS_PERSIST_CHECK_KEPT_SETS=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$S/brk_target CARGO_BUILD_JOBS=1
cargo test --features "sqlite encrypted-kv host test-anchor" --test piece_doors --no-run > $S/plants_build.log 2>&1 || { echo BUILDFAIL >> $S/plants.txt; exit; }
B=$(ls -t $S/brk_target/debug/deps/piece_doors-* | grep -v '\.d$' | head -1); mkdir -p $S/plants
for m in none $(grep -o 'brk("[a-z_]*")' $S/brk_all.py | sed 's/.*"\(.*\)".*/\1/' | awk '!x[$0]++'); do
  BRK=$m $B --test-threads 2 memory:: a_chunk_costs > $S/plants/$m.log 2>&1
  echo "$m: $(grep -c '\.\.\. ok' $S/plants/$m.log) ok; failed: $(grep '\.\.\. FAILED' $S/plants/$m.log | sed 's/test memory:://; s/test //; s/ \.\.\..*//' | tr '\n' ' ')" >> $S/plants.txt
done; echo PLANTSDONE >> $S/plants.txt
