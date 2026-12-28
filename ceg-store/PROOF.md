# What is shown of step 1 (CIRISPersist#1389), and what is not

Measured on 2026-12-28 on a virtual machine: Linux 6.18, 4 cores of a Xeon at 2.1 GHz, ext4 mounted `nobarrier`,
toolchain 1.97.0. "Disks" are those of the simulator: what a power cut can leave. How many are **different** is said
beside it, for an operation with little to lose has few.

**On which code.** Step 1 is still changing, so the full numbers are made once, on its last commit. Until then:

- **short**: a round of about 5,000 disks for each kind, on f6e8debb, which has step 1 at 02727840 (the log's reader,
  tidying in steps).
- **older**: a full round on 928da91d, which has step 1 at 6bcc2181. It says nothing about the code since.

## The six boxes

| box | shown? | test | result |
|---|---|---|---|
| 1. Power cuts, 100,000 for each kind of record, a new segment, tidying, a new index | yes, simulated | `proof_cuts` | short: clean, 23 kinds and work with three threads; older: clean, 20 kinds with 100,000 each |
| 2. The six mistakes are found | yes | `proof_mistakes` (feature `mistakes`) | each from each of 6 workloads, on 20 or more of about 500 disks |
| 3. A full disk, a short write, a failed sync, a flipped bit | yes | `proof_faults`, `proof_system` | only a plain run on f6e8debb, clean; the full run not made |
| 4. The index deleted at any moment: the same answers | yes, but for proofs, which are in the index alone | `proof_index` | short: clean |
| 5. 1,000,000 rows open in under 50 ms and 16 MB | **after a close, yes. After a kill, no** | `proof_million` | below |
| 6. Under 1 MB in a binary built for size | yes, with little to spare | `proof_size` | 966 KB: 989,704 bytes, 27 KB more than on 928da91d |

### Box 1: each kind by itself

Nothing was wrong on any of these disks. After each cut the store is opened, read, compared with its ledger, given a
new row, closed, opened, and one row of every segment is erased and its text looked for in the log's files (the last
only in the short round).

| kind | short: disks | different | second cuts | older: disks | different | second cuts |
|---|---|---|---|---|---|---|
| a put | 5,176 | 2,888 | 826 | 100,317 | 54,683 | 17,559 |
| a batch | 5,250 | 2,902 | 875 | 100,817 | 52,895 | 18,737 |
| a new segment | 5,626 | 2,771 | 860 | 100,506 | 43,582 | 17,809 |
| a new fact | 5,243 | 946 | 1,003 | 100,111 | 18,818 | 19,623 |
| a fact replaced | 5,246 | 1,127 | 1,026 | 100,382 | 13,671 | 19,990 |
| a fact deleted | 5,236 | 665 | 1,034 | 100,201 | 13,249 | 19,944 |
| Erase | 5,538 | 3,237 | 729 | 100,933 | 59,162 | 18,396 |
| several voices erased | 5,333 | 2,524 | 980 | 100,983 | 50,012 | 18,928 |
| PieceWhole | 5,308 | 803 | 1,008 | 100,128 | 13,294 | 19,374 |
| PieceInSteps | 5,240 | 903 | 1,020 | 101,231 | 14,150 | 19,742 |
| PieceGivenUp | 5,220 | 2,252 | 1,044 | 100,572 | 37,316 | 18,786 |
| PieceRemoved | 5,218 | 637 | 1,005 | 100,208 | 12,428 | 19,670 |
| Tidy | 5,265 | 1,331 | 782 | 100,879 | 29,717 | 18,151 |
| a tidying's note | 5,232 | 748 | 1,016 | – | – | – |
| a tidying copies | 5,192 | 1,159 | 904 | – | – | – |
| a tidying ends | 5,300 | 1,261 | 996 | – | – | – |
| TidyFacts | 5,455 | 2,764 | 812 | 100,820 | 54,801 | 18,154 |
| Flush | 5,288 | 3,710 | 1,024 | 100,580 | 68,707 | 19,836 |
| Close | 5,331 | 2,813 | 972 | 101,034 | 49,972 | 18,991 |
| End | 5,209 | 3,548 | 948 | 100,597 | 69,284 | 19,142 |
| NewRule | 5,856 | 2,857 | 1,104 | 100,625 | 48,365 | 14,375 |
| NoIndex | 5,586 | 2,557 | 931 | 100,749 | 46,369 | 18,318 |
| Proof | 5,271 | 3,807 | 996 | 100,106 | 72,686 | 19,612 |

And on f6e8debb, also with nothing wrong:

- `proof_beside`: one thread puts, erases and changes facts, one tidies all the time, one reads all the time; what the
  reader has seen of a put must be there after a cut. 11,256 disks of all of it, 11,713 of erasures that had to write
  into both files of a segment; and a fault at every operation (three workloads).
- `proof_best_effort`: files that say `BestEffort` and still keep what is synced: 54,509 disks, so the first look at the
  log costs nothing. Files that keep nothing: 11,903 disks, no panic and no wrong text; rows are lost there, erased ones
  can be back, and on 15 disks the index did not say what one made anew says (not looked into).

### Box 5: 1,000,000 rows of 4,500 bytes (log 4,357 MB, index 1,089 MB), older

In a process of its own on real files, with the system's cache dropped before each open. Five opens each. Memory is
the most that was resident of the whole process, the binary's pages with it (`VmHWM`, set back before the open).

| the process before | time to open, least / middle / most | memory after the open | after 20,000 reads |
|---|---|---|---|
| closed the store | 2.5 / 3.6 / 4.3 ms | 4,768 KB | 14,044 KB |
| was killed, 16 rows not in the index | 25 / 36 / 73 ms | 8,284 KB | 14,404 KB |
| was killed, 64 rows not in the index | 76 / **82** / 101 ms | 13,684 KB | 14,564 KB |
| was killed, 255 rows not in the index | 216 / **256** / 510 ms | 14,572 KB | 14,644 KB |

The target is 16,384 KB. 255 is the most that `flush_every: 256` allows. Each row that is not in the
index's file costs 1 ms or more, for the pages it goes to are read one by one. A phone kills its programs, so this is
the usual case there. The ignored test `a_million_rows_after_a_kill` fails for this reason.

With 100,000 rows on f6e8debb the same is seen: after a kill 28, 65 and 139 ms, and 5.4 s and 17 MB without the index.

An index that is gone costs 109 s and 30 MB, once. A wrong checksum or a failed sync in the index costs the same.

### Box 6: what takes the room

Three stripped programs built with `--profile small`: one that calls every function of the store, one that does
nothing (the difference is 966 KB), and one that uses files, maps and locks of the standard library as any host does
(919 KB). By the symbols, on code before 6bcc2181, 29 KB smaller: redb 502 KB, the standard library
89, our index in redb 64, the log 47, crc32fast 21, the blocks and sums under redb 10, the store with files and lock
10, formatting 6, `fs4` 0.1. The rest is tables for unwinding (about 108 KB of `.eh_frame`) and relocations.

What could be cut, none of it tried: the unwinding tables (`-C force-unwind-tables=no` with `panic = "abort"`), the
hardware versions of the checksum in crc32fast, and fewer types of tables in redb.

## Each check was seen to fail

The code was broken in a copy, one way at a time, on c81df24b and 903949f3 (step 1 at 02727840), except where it says
otherwise:

| what was broken | what failed |
|---|---|
| the last commit is not written again at open | a failed sync, an open, a cut |
| nor synced | a killed process, an open, a cut |
| a commit is not synced | cuts in a put, a batch, a new fact |
| an interrupted step is not finished at open | cuts in erasing, replacing, deleting |
| nor a tidying settled | cuts in copying a segment and in the end of a tidying |
| the note of a tidying is not synced | cuts while a segment is copied |
| of two files of a segment the wrong one stays | the same, and the end |
| what is erased is not overwritten in the new file | both tests with three threads |
| a commit not synced, a body not checked, on `BestEffort` | both tests of `proof_best_effort` |
| a piece is not synced; is only deleted | cuts in the pieces |
| a tidied segment is not synced; facts are wiped before they are written again | cuts in the tidyings |
| the index neither syncs nor checks | cuts in flush, close, end, new rule, no index, proof |
| the error of a sync is not looked at | a fault, a cut |
| a body is not checked | both tests of a flipped bit |
| a new index is not told of erasures | both tests of the index gone |
| a flush leaves redb a repair to do | an open after a cut reads little |
| `open_folder` keeps no lock; a batch is several commits | the real folder; the killed process |
| a full disk has no error of its own | the full volume |
| a cache of 64 MB (older code, 300,000 rows: 50 MB used; the small test does not see it); an index always made again (0.5 s) | a million rows; the small one |
| built for speed (1.4 MB) | the size |

**One is not seen any more:** the sync of a new segment's header (`begin` in `src/log/chain.rs`). On older code 4 of 666
disks did not open without it; now none of 20,000 is wrong. Either the open forgives a missing header since, or the
tests miss what the line is for.

One gap of these tests was found this way: with the settling of a tidying taken out nothing failed, for a file that
nothing reads does no harm until its text is erased. Hence the erasures after each cut.

The sequence "a failed sync, an open, a cut, an open" was also tried on a small store with that mistake
(`proof_harness`): the older sequences find nothing there and the new one does.

## A fault that was found

**A tidied segment that lost its end is told of by nobody.** A segment that was never tidied has its length in the next
one's header, and one that was has not. With the index gone too, statements are missing and `Opening::damage` is empty.
The ignored test `a_tidied_segment_that_lost_its_end_is_told_of` (`proof_best_effort`) is the smallest case: 12 rows,
one erased, a tidying, the file cut at the end of a commit. It needs files that do not keep syncs, or a damaged file
system: no cut on a disk that keeps syncs did it. What follows from it was seen on 4 of 2,808 such disks: the lost part
had the record of an erasure, the row was put again and that was damaged, and it is called erased, not damaged.

## What is not shown

- **A real power cut.** All cuts are simulated. The simulator does not model a drive that lies about a sync or a
  sector torn in itself (`tests/index_cuts.rs` does the second for the index alone).
- **Windows: that a new file is there after a power cut.** The file layer syncs the file, not its folder, and
  still says `Synced`. `a_disk_that_loses_new_files_loses_rows` shows what it would cost: confirmed rows. The code
  should claim less there, or somebody has to cut the power of a real machine.
- **`Error::Full` from a real disk on macOS and Windows.** Shown on Linux (tmpfs of 12 MB, ext4 of 16 MB) by
  `a_volume_that_is_really_full`, which runs anywhere with a small volume in `FULL_DIR`.
- **`Durability::BestEffort` on a real volume** that cannot sync a folder. `store_trouble::no_sync` tries it on the
  simulator only, and so does `proof_best_effort`.
- **That redb's long repair is refused at open.** Shown: after any cut an open needs none and reads at most
  1% of the file. The refusal itself ran only in the broken copy.
- **The workload is small**: segments of 6 KB, 46 steps, at most 16 rows named. Cuts in a large store are not tried.
- **Time and memory on macOS, Windows or a phone**; memory of one read that lists a whole large room, which is given
  as one `Vec`.
- **A damaged index found out late.** It is one error to the caller (also of a `put` whose row may be in the log),
  and the next open is right. The tests ask for that and no more.

## To run it again

```text
CUTS=100000 cargo test --release --test proof_cuts -- --nocapture             # about 2 hours on 4 cores
CUTS=100000 FAULTS=10 cargo test --release --test proof_beside -- --nocapture
CUTS=100000 cargo test --release --test proof_best_effort -- --nocapture
FULL=1 cargo test --release --test proof_faults -- --nocapture
CUTS=100000 cargo test --release --test proof_index -- --nocapture
KILLS=500 cargo test --release --test proof_system -- --nocapture a_process
FULL_DIR=<a volume of 8 to 24 MB> cargo test --test proof_system -- --ignored --nocapture
DIR=<a new folder, 7 GB free> cargo test --release --test proof_million -- --ignored --nocapture --test-threads 1
cargo test --test proof_size -- --ignored --nocapture
cargo test --features mistakes --test proof_mistakes -- --nocapture
```

A plain `cargo test` runs all of these small, in about 140 s together; `proof_mistakes` needs its feature, and what is
ignored needs the lines above.
