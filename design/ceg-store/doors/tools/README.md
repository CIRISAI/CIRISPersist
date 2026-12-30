# Work in progress: the tools that checked the doors

Not for a merge. Kept so that they are not lost with the machine they were written on. No CI runs them. The path
of the output folder became the variable `S` when they were copied here; the scripts have not been run since.

| file | what it is |
|---|---|
| `brk_all.py <tree>` | Writes 42 planted breaks into `src/engine/piece_doors.rs`, each behind `BRK=<name>`. It stops if a place is not found. |
| `plants.sh` | Copy a tree to `$S/brk_tree` and `brk_all.py` to `$S`, plant the breaks, then run this: one build, and the tests once for each break. |
| `plants.txt` | The result on `b3749bc89d2642425df5b12ca3dcb4104ae33b92`: 42 of 42 found. |
| `leg.sh <name> <tree> <features> <build folder>` | The whole suite for one set. No other worktree may use that build folder, or cargo can link the wrong library. |
| `freshdb.sh` | An empty Postgres database for the next set. It DROPS all others on that server. |
| `measure.rs.txt` | What `statement_id_of` and `ids_of` cost. Copy it to `tests/measure.rs` to run it. |

**To do before they fit `ceg-store/statement-id-named`.** `begin_blob` asks for a takedown in one place there, so
`brk_all.py` stops at the breaks `down_always_asked`, `down_here`, `gather` and `down_no_manifest`. Take these out or
write them for the new code, and add the two of `51b2a4ca5`: the takedown not asked for a small file, and not
asked for a chunk. The breaks in the cut (`cutscope`, `cutnone`) need a new pattern, because its future is boxed now.
`plants.sh` names the test `a_chunk_costs`; there it is `what_a_chunk_costs`.
