A kept seat reading ends by the questions it asked, not by any seat row (#1389, step 3, part A)

**For the reviewer, first**

- *What changes for a node:* a row that comes makes it work out again only the rooms and people that row can matter to. Before, one such row made it work out every room again. The answers are the same.
- *What could go wrong:* if a reading forgets to note a question, a kept answer about who sits in a room could be out of date. So the tests make every kept reading again and compare it, and SQLite marks a read that says nothing of what it asks.
- *Tested:* on SQLite, scenes, random worlds and planted mistakes; the whole suite, with Postgres in its legs. *Only read:* that the readings note every question on Postgres, which has no such mark.
- *The limits:* a change that cannot be told of still ends every reading. A node with many such changes gains little; three new counters show how many.

This pull request stands on #1407 (step 5a) and shows part A alone. When #1407 is merged, its base becomes `main`, `main` is merged in, and the suite and the planted mistakes run once more.

**What changes**

"Who sits in this room" is worked out from rows and kept. Until now a changed row of any of the nineteen families the seat law reads, or a row behind one, ended every kept reading of the node. Now a reading notes each question it puts to the store, and a changed row ends only the readings that asked a question it can answer (`ask/touches.rs`). No answer changes, and no rule about who may do what is touched.

- A change that cannot be told of still ends every reading: an erased row, a signed object, more than 256 rows at once, more than 8,192 rows behind the changed ones. Three new counters say how often and why: `seat_ends_gone`, `seat_ends_many`, `seat_ends_far`.
- SQLite notes what is asked at its one door for reads. A read there that does not say what it asks makes the reading good for one state only. A forgotten question costs a reading, not a wrong answer. Postgres has no such door; there the list of questions was checked by reading.
- A fault from before this change is mended: `purge_drop_tombstoned_row` wrote a stub also for a row that was not held, and no count of changes moved. A stub is written now only of a row that goes.

**What it buys**

- Another room is founded by two of three members: no reading of the first room or of its people is made again. Before, all were (`kept_seat_readings`).
- Three random worlds of 5 to 7 rooms that share people, the same questions, debug build: 286, 410 and 307 readings were answered from a kept one before, 620, 901 and 730 now.
- The new question to the store, `edition2_rows_behind`, on SQLite in a room of 3,000 with a talk of 400 messages: 1.5 ms behind the last message, 2.7 ms behind all 400 (401 rows each), 0.05 ms behind the first. Median of 21; release build with LTO off and 16 codegen units; a virtual machine with 4 processors at 2.1 GHz. Not timed on Postgres.

The time a door saves by this was not measured.

**What a caller must know**

- `FederationDirectory` has a new method, `edition2_rows_behind(ids, most)`. It has a default, so a store of one's own still builds. The default reads step by step; SQLite and Postgres ask it in one query.
- `Counters` has three new public fields. Code that writes the struct out in full needs them.
- No new table and no migration.
- A room with a landed removal by one key is still read again after every row, as before.

**What was run**

The whole suite, on tree `82718f84` (commit 03fd349b). Linux only. The head of this branch (9bbd4f39, tree `7415e232`) is that and one more test in `tests/kept_reading_scenes.rs`; on it fmt, both clippy runs, the tests of that file and the planted mistakes were run again. Each leg had a new Postgres database (#1405), and `core` and `rest` ran whole, not in parts as in the CI.

| leg | passed | skipped |
|---|---|---|
| fmt, clippy as shipped, clippy with all features | yes | |
| test-anchor | 2,599 | 18 |
| test-anchor-pg | 412 | 0 |
| core | 3,457 | 22 |
| rest | 3,992 | 22 |
| benches | 72 | 0 |
| fixtures | 9 | 0 |
| secrets | 3,507 | 22 |
| cirisaudit | 3,494 | 22 |
| cirisgraph | 3,554 | 22 |
| telemetry | 3,588 | 22 |

**Planted mistakes.** 16 mistakes were written into the source, one at a time, and each makes a test fail: `all`, `ids`, `keys`, `targets`, `rooms`, `groups`, `about`, `families`, `over`, `behind`, `wide`, `put`, `stub`, `bound`, `sql`, `door`. All tests pass with none. In the run of all 16 on this tree, 15 were found and `put` was not: in the random worlds it shows only when a reader and the writer meet. The library has a test of it that does not depend on that (`a_reading_begun_before_a_change_is_not_taken_in_after_it`), which the script had not run. Run with it on the same tree, `put` is found by both. One of them, `wide` (the question "every row over this one", of which no change is told, is passed over), was found by no test at first. The new test is for it: a row that comes late joins an old message of a removed key to the removal, and the key is back.

**Not run:** macOS, Windows, iOS, the wheels.

**Notes**

- When a SQLite door changes, run the library's own tests with `test-anchor`'s features. `store::sqlite_conn_model` checks each function by its door, and it failed here until it knew the new doors.
- One conflict with step 5a, in `sqlite.rs` at `dag_chunks_of_manifest`, was kept to 5a's side: that function is gone. Part A calls none of the 126 functions 5a removes (by reading).
- `room_tips` over the kept rows (#1408) was not in the tree the suite ran on. A local merge of the two had no conflict; there `room_tips_kept` passes and both its planted mistakes are found. The whole suite did not run on that merge.
