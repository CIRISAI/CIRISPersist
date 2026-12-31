# What `../MOVE.md` measured

All stores are made here, with random or numbered rows.

| file | what it shows | how to run it |
|---|---|---|
| `tables.py` | every table of the migrations is in one list of the move | `python3 tables.py` |
| `writers.py` | which functions write a table that is left open, and which doors of Python lead there; by name only | `python3 writers.py [a group or a table ...]` |
| `plants_of_the_move.py` | 72 mistakes in the move, all in one build of Persist | `python3 plants_of_the_move.py`, on Linux with a C compiler |
| `plants_of_the_facts.py` | 63 mistakes in what becomes of a line of the old store, the same way | `python3 plants_of_the_facts.py` |
| `plants_of_the_wipe.py` | 23 mistakes in the wipe of a copy, and which test sees each; to be run on every commit that is named for a merge | `python3 plants_of_the_wipe.py` |
| `erased_text.py` | where SQLite keeps deleted text; what an exclusive lock keeps out | `python3 erased_text.py` |
| `free_pages.py` | free pages from before `secure_delete`, and how they are written over | `python3 free_pages.py` |
| `move_measure.rs` | statements moved, and every read of the store compared; a mark that shuts 63.9.0 out | below |
| `phone.sh` | a move with a read-only root and one small volume, and its time and memory | `phone.sh <the test program move_over> 17000 250`, as root on Linux |
| `power_cuts.sh` | a power cut at operations all along on the files of both stores, SQLite's too | `power_cuts.sh <the test program move_over> 12 5`, on Linux with a C compiler |
| `empty.py` | the moved tables of an old file emptied in small steps | `python3 empty.py old.db`, with the file that `KEEP` left. **It empties that file** |

    cp design/ceg-store/step4/measure/move_measure.rs tests/
    export AT=/a/folder CARGO_PROFILE_DEV_OPT_LEVEL=2 CARGO_PROFILE_DEV_DEBUG=0
    F="sqlite test-anchor ceg ceg-under-test"
    ROWS=17000 KEEP=/a/folder/old.db cargo test --features "$F" --test move_measure how_long -- --ignored --nocapture
    cargo test --features "$F" --test move_measure a_mark -- --ignored --nocapture

`move_measure.rs` puts the statements with a rule of its own that has about as many keys as Persist's, for that one is
private. The store is then opened as Persist's backend, which makes the index again with the real rule, and all reads are
asked of that.
