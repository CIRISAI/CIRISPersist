# Where step 3 stands

30 December 2026. Read this first; the other pages of this folder are the detail behind it. Tested, measured and only read are told apart.

## In short

- Three pull requests are open and none is merged: #1408, #1412, #1413. What they do is done and tested.
- When #1407 is merged, #1412 needs one more push: the richer random worlds, which are nearly ready, and then its suite and its 17 planted mistakes once more.
- One change is worth most for a program that holds several stores: keep the newest states for each store and not for the process. It is measured and not designed. A node with one store gains nothing by it.

## 1. The three pull requests

| | what it does | head | stands on | what was run |
|---|---|---|---|---|
| **#1408** | `room_tips`, a member's newest rows in a room, reads over the kept rows | `ceg-store/s3-tips`, f4ad7cb7 | `main` | see its text |
| **#1412**, part A | a kept seat reading ends by the questions it asked, not by any seat row | `ceg-store/s3-part-a`, 878bd9c1, tree `009fff2d` | #1407 (`ceg-store/s5-uncalled-126`) | whole suite, 17 of 17 planted mistakes, sixteen shifts of the seeds; CI green |
| **#1413**, the uncounted read | a question that only asks whether bytes are held counts no use, so it writes nothing | `ceg-store/s3-uncounted-read`, 50fb3405, tree `d2857937` | #1412 | whole suite, 13 of 13 planted mistakes; in CI 26 green, 8 skipped, and the iOS device leg found no runner |

The texts are `pr/PART-A.md` and `pr/UNCOUNTED-READ.md`; the four patches of #1413 are in `pr/look/`. The lead opens, pushes and merges; this session hands over commits.

### In which order, and what is to be done at each merge

1. **#1408** stands alone and can go at any time. After it, run `python3 bench/plants.py tips FOLDER` once on the merged tree. A local merge with part A had no conflict (its own test and both its planted mistakes ran there, not the whole suite).
2. **#1407** (step 5a) is before #1412.
3. **#1412:** its base becomes `main`; `main` is merged in; the richer worlds go in (section 3); then on that tree fmt, both clippy, the whole suite, and `python3 bench/plants.py door FOLDER` with the last line "17 planted, 17 found, 0 that did not fit, 0 not run"; then CI once.
4. **#1413:** its base becomes `main`; `main` is merged in; the same, with `python3 bench/plants.py look FOLDER` and 13. It needs Postgres, named by `CIRIS_PERSIST_TEST_PG_URL`.

Known while merging: 5a took `dag_chunks_of_manifest` out of `sqlite.rs`; it stays out.

**This branch, `ceg-store/s3-kernel`, is for pages, scripts and patches. Do not merge it as code:** its source stands on an older base.

## 2. Measured on 30 December

A virtual machine with 4 processors, nothing else running. Two runs of each, in an order that was turned round; both are given. Times are of Persist's own doors.

### Several stores in one process

Six pairs of nodes, so 12 stores; for each pair a private room and a file of 6 chunks, with manifest and receipts here. The gate is `may_receive_file_blob`. **Before** is v63.9.0, **now** is #1413's tree, **raised** is the same with the two limits on kept states at 64 in place of 2 (an experiment, in no branch). Processor time for one gate, ms:

| build, store; stores asked, gates at once | before | now | raised |
|---|---|---|---|
| dev, in memory; 1 store, 6 gates | 23.8 / 21.0 | 18.2 / 18.3 | 18.5 / 19.2 |
| 2 stores, 1 gate each | 33.2 / 30.8 | 23.5 / 23.5 | 23.0 / 23.0 |
| 6 stores, 1 each | 167 / 158 | 142 / 149 | 19.7 / 19.7 |
| 6 stores, 6 each | 129 / 117 | 116 / 117 | 15.2 / 15.2 |
| optimised, in files; 6 stores, 1 each | 52.5 / 56.7 | 51.8 / 56.7 | 8.0 / 7.8 |
| 6 stores, 6 each | 44.0 / 46.7 | 44.9 / 49.1 | 5.4 / 5.4 |

- **Why:** six stores throw out each other's kept state. Rooms gathered anew for each gate: 0 to 0.1 with one store, 18 with six, at most 0.15 with the limits raised.
- **It is one of the two limits.** `SHARED_SCANS_MAX` alone at 64 gives all of it (17.2 / 17.1 ms for the case "6 stores, 6 each" in the dev build, where both raised gave 18.1 / 19.3 in the same run). `KEPT_CONTEXTS_MAX` alone gives nothing here (120 / 138), for no gate asks for an audience context.

### The uncounted read

A room of two, one file of 1,311 chunks, all held; optimised build. "Stored meanwhile": chunks of another file go in all the while. Medians, ms:

| | before | now |
|---|---|---|
| in a file: the gate, one asker | 7.0 / 6.5 | 5.3 / 5.9 |
| the gate, four askers | 9.6 / 9.4 | 7.7 / 7.4 |
| the gate, four askers, stored meanwhile | 10.8 / 10.3 | 9.4 / 9.3 |
| `owed_files` | 544 / 541 | 207 / 215 |
| `owed_files`, stored meanwhile | 936 / 932 | 432 / 481 |
| `file_holdings` | 517 / 471 | 206 / 206 |
| in memory: `owed_files` | 318 / 328 | 186 / 202 |
| Postgres 16: the gate, one asker | 19.6 / 19.8 | 17.4 / 22.3 |
| `owed_files` | 2,098 / 2,136 | 1,686 / 1,739 |

A gate gains 1 to 2 ms in a file and nothing that can be seen elsewhere. The listings gain more. What is left in them is one question to the store for each chunk.

## 3. The richer random worlds (not finished)

*Why:* part A's random tests hold floors, "so many of each kind of case". The floors came from worlds 1 and 2 and were missed in 28 of 48 runs with other worlds. The answers of the store were right in all of them.

*What:* every world gets each kind that a floor counts, at drawn places, beside what chance brings. The floors then hold for each world and are set from 32 of them.

*Where:* `wip/richer-worlds-5.patch`, for 878bd9c1, changes `tests/kept_readings_random.rs` alone. **Unfinished: it ran over the 32 worlds in part, and its floors are not set.** `wip/worlds32.sh` runs worlds 1 to 32 and prints the counts (paths are this session's; the patch holds a switch for measuring, `KEPT_MEASURE`, which lets every floor pass: take it out of `at_least` at the end).

| draft | what it still lacked in some of the 32 worlds |
|---|---|
| 1 | removals in force, objections, owners of nodes, a room kept across another's row |
| 2, 3 | removals in force, rooms that can be read at the end: a row that a room needs had been erased |
| 4 | a removal in force, in 3 worlds |
| 5 | nothing that a floor should count; each removal now has a room founded for it |

**The fifth draft was stopped on 30 December, 16:00 UTC, on the owner's word.** What ran, with the switch `KEPT_MEASURE` on, so that no floor could fail:

- `a_kept_reading_is_what_the_store_gives_now` and `a_reading_stands_while_rows_come_that_it_did_not_ask_for`: worlds 1 to 32, all of them. The answers of the store were right in each.
- `a_reading_begun_before_a_change_is_not_kept_after_it` (the race): worlds 1 to 5. World 6 was cut off; 7 to 32 did not run.

The least count of each kind in any of the 32 worlds, from which the floors are to be set:

| kind of case | least in one world, `a_kept_reading_…` / `a_reading_stands_…` | floor in the patch (old, for two worlds) |
|---|---|---|
| readings given as kept | 321 / 321 | 400 |
| readings made | 491 / 277 | 400 |
| changes that ended all: a row gone | 3 / 3 | 2 |
| answers looked at | 4111 / 4111 | 4000 |
| rooms read | 3 / 3 | 5 |
| removals in force | 1 / 1 | 2 |
| group:roster | 4 / 4 | 5 |
| membership:.stage | 6 / 6 | 17 |
| identity:occurrence | 4 / 4 | 8 |
| identity:occurrence_revocation | 2 / 2 | 3 |
| key:record | 17 / 17 | 18 |
| key:revocation | 3 / 3 | 4 |
| objection:.state | 3 / 3 | 4 |
| window held | 3 / 3 | 4 |
| window landed | 2 / 2 | 2 |
| rooms given as kept across a row of the seat law | - / 2 | 20 |
| removals that came into force | 1 / 1 | none yet |
| answers about a known room | 120 / 120 | none yet |

*Left:* the race in worlds 6 to 32; the floors, for one world and from these counts. Two kinds are looked at only at the end of a world, so what came and went before is missed, and their floor should go: "rooms read" and "removals in force"; "answers about a known room" and "removals that came into force" were made to take their place. Then take the switch out, and run the plants.

## 4. What is left, in this order

The size is a guess: S under 200 lines with its tests, M under 800, L above. Each is a pull request of its own, from the head of the one before it.

| | what | size | to be asked or decided first |
|---|---|---|---|
| 1 | **The richer worlds**, into #1412 | S, mostly there | nothing |
| 2 | **The states kept for each store.** Today two for the process (`SHARED_SCANS_MAX`, `ask/rows.rs`). To be settled on one page before it is built: what names a store (two engines can be open on one file, and two copies can share a state); how many stores, and which goes first; a bound on memory, for the limit went from 8 to 2 for that reason (#1330); a process with one store keeps exactly what it keeps now | M | the lead reads the page. **Owner:** how much memory a process with many stores may use for this |
| 3 | **`owed_files` in a large store:** asked by message; the lead decides | | |
| 4 | **`owed_file(me, row, max_size)`**, the listing's answer for one row, with **one question to the store for all chunks of a file** in place of one for each | M | nothing; Edge is to see the form |
| 5 | **`file_marks_since(generation)`**: which file rows to ask again (`OUTSIDE.md`) | M | nothing; Edge is to see the form |
| 6 | **The bytes of a withdrawn file get their tombstone in the same change as the header** (`execute_cut`, `ask/disclosures.rs`). Today it is a second step; a withdrawal damaged between the two leaves bytes that nothing calls withdrawn. Red first on both stores | S to M | what a reader of the row gets then |
| 7 | **The per-room answers:** the newest rows of a member kept and carried on (part C), and answers that say how long they hold (part D, `ROOMS.md` 4.3 and 4.4). To be mended in that page: for a file's gate the file's own change counts, not "that room got a row" | L, two or three pull requests | Edge agreed to the form on 29 December. **Constitution:** is a row that names a row of a room of that room (CIRISConstitution#333)? Until then: of both |
| 8 | **#1391**, a signer's proven keys kept by their notes (part I) | M | nothing |
| 9 | **One budget in bytes over all rooms** (parts B and G) and **loss** (part H) | M each | the owner's counts of real rooms (`COUNTING.md`) set the number |
| 10 | **The room in the new store's rule**, and the scans of reports, files and MLS taken off (parts E and F) | L | after the new store's steps 1 and 2 |
| 11 | **The arena beside the Kernel's `Held`** (`ROOMS.md` 4.6). Decided by the lead: later, and only if a measurement asks for it | L | **Kernel:** a form of `Held` that takes shared pointers and does not borrow, for Persist allows no unsafe code. And: may one `Held` go on when a new key comes, or is the room made anew |

## 5. Known limits, left as they are

- That the readings note every question, and which facts they reach, is tested on SQLite and only read for Postgres.
- Questions that act on "is it held" still count a use; `pr/UNCOUNTED-READ.md` names each with its line.
- A change that cannot be told of still ends every kept reading; three counters say how often.
