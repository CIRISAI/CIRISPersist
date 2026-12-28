# What is shown of step 1 (CIRISPersist#1389), and what is not

Measured on 2026-12-28 on a virtual machine: Linux 6.18, 4 cores of a Xeon at 2.1 GHz, ext4 mounted `nobarrier`,
toolchain 1.97.0. "Disks" are those of the simulator: what a power cut can leave. How many are **different** is said
beside it, for an operation with little to lose has few.

**On which code.** Step 1 is still changing, so the full numbers are made once, on its last commit. Until then:

- **short**: a round of about 5,000 disks for each kind, on 0550b2ae, which has step 1 at 5a73ea60. `cargo test` there:
  191 passed, 0 failed.
- **now**: e7acdcd0, where only `flush_every` changed since (64, before 256).
- **older**: a full round on 928da91d, which has step 1 at 6bcc2181. It says nothing about the code since.

## The six boxes

| box | shown? | test | result |
|---|---|---|---|
| 1. Power cuts, 100,000 for each kind of record, a new segment, tidying, a new index | yes, simulated | `proof_cuts` | short: clean, 23 kinds and work with three threads; older: clean, 20 kinds with 100,000 each |
| 2. The six mistakes are found | yes | `proof_mistakes` (feature `mistakes`) | each from each of 6 workloads, on 20 or more of about 500 disks |
| 3. A full disk, a short write, a failed sync, a flipped bit | yes | `proof_faults`, `proof_system` | only a plain run, clean; the full run not made |
| 4. The index deleted at any moment: the same answers | yes, but for proofs, which are in the index alone | `proof_index` | short: clean |
| 5. 1,000,000 rows open in under 50 ms and 16 MB | after a close: yes. After a kill on a machine that stays up: yes, 20 ms at the most that the index can be behind. **After a power cut or a restart: no**, about 90 ms | `proof_million` | below |
| 6. Under 1 MB in a binary built for size | **under 1 MiB by 45 KB, over 1,000,000 bytes by 2.8 KB** | `proof_size` | 1,002,824 bytes |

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

And in the short round, also with nothing wrong:

- `proof_beside`: one thread puts, erases and changes facts, one tidies all the time, one reads all the time; what the
  reader has seen of a put must be there after a cut. 11,310 disks of all of it, 11,360 of erasures that had to write
  into both files of a segment; and a fault at every operation (three workloads).
- `proof_best_effort`: files that say `BestEffort` and still keep what is synced: 54,509 disks, so the first look at the
  log costs nothing. Files that keep nothing: 11,903 disks, no panic and no wrong text; rows are lost there, erased ones
  can be back, and on 15 disks a second open found other things than the first. The four
  of them that were looked at show the second fault below.

### Box 5: 1,000,000 rows of 4,500 bytes (log 4,357 MB, index 1,089 MB)

In a process of its own on real files, five opens each: least / middle / most. **Cold**: the system's cache dropped
before the open, as after a power cut or a restart. **Warm**: as the killed process left it. Memory is the most that was
resident of the whole process, the binary's pages with it (`VmHWM`, set back before the open). The target is 50 ms and
16,384 KB.

| the process before | cold | warm | most memory after the open | after 20,000 reads | code |
|---|---|---|---|---|---|
| closed the store | 9 / 18 / 30 ms | not asked | 5,092 KB | 14,368 KB | 5a73ea60 |
| was killed, 16 rows not in the index | 35 / 44 / 51 ms | 9 / 10 / 13 ms | 8,644 KB | 14,664 KB | e7acdcd0 |
| was killed, 63 rows: the most at `flush_every` 64 | 61 / **89** / 95 ms | 19 / 20 / 36 ms | 13,904 KB | 14,728 KB | e7acdcd0 |
| was killed, 255 rows: the most at 256, as it was | 242 / **289** / 378 ms | 66 / **79** / 89 ms | 14,712 KB | 14,756 KB | 5a73ea60 |

A closed store opened in 2.5 / 3.6 / 4.3 ms on 928da91d. The code, the disk and how the cache is dropped have changed
since; which of them it is was not looked into.

**Where it goes** (`where_the_time_goes`, every operation on a file counted). Cold, it is reading 4 KB blocks of the
index's file one after another: 18 to 28 for each row that is not in the index, 0.04 to 0.09 ms each. An open does not
flush at its end. Warm, most of it is no operation on a file at all (69 to 78 ms at 255 rows, 15 of them reading and
writing); not profiled.

**What a smaller `flush_every` costs**, over 512 puts of one row, one run each:

| flushed after | the index writes for each row | a put |
|---|---|---|
| 256 | 55 KB | 1.44 ms |
| 128 | 59 KB | 1.54 ms |
| 64, the default | 69 KB | 1.68 ms |
| 32 | 86 KB | 1.95 ms |
| 16 | 111 KB | 1.83 ms |
| 8 | 152 KB | 2.17 ms |

An index that is gone costs 109 s and 30 MB, once (928da91d). A wrong checksum or a failed sync in the index costs the
same.

### Box 6: what takes the room

Three stripped programs built with `--profile small`: one that calls every function of the store, one that does
nothing (the difference is 1,002,824 bytes, 979 KB), and one that uses files, maps and locks of the standard library as
any host does (954,280 bytes, 931 KB). By the symbols, on much older code, 40 KB smaller: redb 502 KB, the standard
library 89, our index in redb 64, the log 47, crc32fast 21, the blocks and sums under redb 10, the store with files and
lock 10, formatting 6, `fs4` 0.1. The rest is tables for unwinding and relocations.

What could be cut, each tried in a copy:

| cut | gives back | costs |
|---|---|---|
| fewer types of tables in redb: keys, rooms and ids of one length; facts and statements as bytes | 75,168 bytes: 927,656 are left | longer keys in the index's file, a new format; how much larger was not measured here |
| crc32fast without the hardware's instructions | 800 bytes | slower checksums |
| `-C force-unwind-tables=no` | **nothing**, though 129 KB of `.eh_frame` are there | |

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
| a panic in a change is passed over; an index being made says that it covers all; what an erased row was read as is lost (on 0550b2ae) | the three tests of `proof_rest` |
| a cache of 64 MB (older code, 300,000 rows: 50 MB used; the small test does not see it); an index always made again (0.5 s) | a million rows; the small one |
| built for speed (1.4 MB) | the size |

**One is not seen any more:** the sync of a new segment's header (`begin` in `src/log/chain.rs`). On older code 4 of 666
disks did not open without it; now none of 20,000 is wrong. Either the open forgives a missing header since, or the
tests miss what the line is for.

One gap of these tests was found this way: with the settling of a tidying taken out nothing failed, for a file that
nothing reads does no harm until its text is erased. Hence the erasures after each cut.

The sequence "a failed sync, an open, a cut, an open" was also tried on a small store with that mistake
(`proof_harness`): the older sequences find nothing there and the new one does.

## Two faults that were found

Both are in the log, and part B has them.

**A tidied segment that lost its end is told of by nobody.** A segment that was never tidied has its length in the next
one's header, and one that was has not. With the index gone too, statements are missing and `Opening::damage` is empty.
The ignored test `a_tidied_segment_that_lost_its_end_is_told_of` (`proof_best_effort`) is the smallest case: 12 rows,
one erased, a tidying, the file cut at the end of a commit. It needs files that do not keep syncs, or a damaged file
system: no cut on a disk that keeps syncs did it. What follows from it was seen on 4 of 2,808 such disks: the lost part
had the record of an erasure, the row was put again and that was damaged, and it is called erased, not damaged.

**A second open cuts off what the first one has shown.** The last segment lost its header and its commits. The first open
tells of it and cuts the file to 1,024 bytes; to the next open such a file is a segment that was never begun, so damage
in the last commit of the segment before is taken for a torn end. The commit is cut off, sound statements in it too, and
nobody is told. The index has to be gone at the second open. The ignored test
`a_second_open_finds_what_the_first_one_found` (`proof_best_effort`) is the smallest case. It too needs files that do
not keep syncs, or outside damage: one wrong bit is handled (`proof_faults::a_flipped_bit_before_an_empty_segment`).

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

### Of the store's own list

What part D knows to be open in `src/store/`, in its order. Taken off, for a test covers it: a rule that panics, the
flush in the middle of an index being made, a new rule over erased rows (all `proof_rest`); a real process killed
(`proof_system`); a failed sync, an open, a power cut, an open (`proof_faults`); an old file that comes back (repaired).

- **Unfinished.** `tidy_facts` holds the log for its whole step. A read waits for a sync in two cases: for the very thing
  being changed or moved, and when the index's file grows; for rows of a 64 MB segment whose tidying is being finished
  that was 31 to 46 ms. A really damaged record is read twice each time, and the second read waits for the change under
  way. `under` and `namers` have a limit but no way to go on from there; `voices`, `room` and `waiting` give everything
  in one `Vec`.
- **No test.** `tidy_facts(true)`, which gives up damaged facts. What `usage` and `usage_facts` count, against numbers
  worked out by hand; `free_space`.
- **Weak tests.** Where syncs are not kept a disk may refuse to open, and nobody looked into each. A flipped bit may
  make a read fail and stop the store; it is asked only that nothing wrong is served. The tests with threads that race depend on
  timing, `proof_beside` too: a pass is no proof. `at_every_moment_of_a_change` does not, but it looks at operations on
  files only.
- **Only read.** That no file of a piece is open at its removal within one open store. Why about 0.9 ms of a put was
  unexplained in one run with 4 readers that never pause.

## On macOS and Windows

From the fork's session, not from here: 5a73ea60 passed on both, 167 of 167 tests each, with the six mistakes and clippy
(run 52270340056). A sync of a file took 0.5 to 1 ms on the macOS runner and 3 to 6 ms on the Windows one. With four
readers that never stop the longest change was a tidying, 0.73 s on macOS and 0.19 s on Windows (the test allows 5 s).
That is step 1 **without** the tests of this page; their first run there is not in yet.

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

A plain `cargo test` runs all of these small, in about 120 s together; `proof_mistakes` needs its feature, and what is
ignored needs the lines above.
