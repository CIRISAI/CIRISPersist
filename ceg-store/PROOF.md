# What is shown of step 1 (CIRISPersist#1389), and what is not

Measured on 2026-12-28 on a virtual machine: Linux 6.18, 4 cores of a Xeon at 2.1 GHz, ext4 mounted `nobarrier`,
toolchain 1.97.0. The code is that of 928da91d (step 1 at 6bcc2181). "Disks" are those of the simulator: what a power
cut can leave. How many are **different** is said beside it, for an operation with little to lose has few.

## The six boxes

| box | shown? | test | result |
|---|---|---|---|
| 1. Power cuts, 100,000 for each kind of record, a new segment, tidying, a new index | yes, simulated | `proof_cuts` | the full run is under way; a plain run is clean |
| 2. The six mistakes are found | yes | `proof_mistakes` (feature `mistakes`) | each from each of 6 workloads, on 20 or more of about 500 disks |
| 3. A full disk, a short write, a failed sync, a flipped bit | yes | `proof_faults`, `proof_system` | the full run is under way; a plain run is clean |
| 4. The index deleted at any moment: the same answers | yes, but for proofs, which are in the index alone | `proof_index` | the full run is under way; a plain run is clean |
| 5. 1,000,000 rows open in under 50 ms and 16 MB | **after a close, yes. After a kill, no** | `proof_million` | below |
| 6. Under 1 MB in a binary built for size | yes, with little to spare | `proof_size` | 939 KB: 962,384 bytes, under 1,000,000 too |

### Box 1: each kind by itself

The full run is under way.

### Box 5: 1,000,000 rows of 4,500 bytes (log 4,357 MB, index 1,089 MB)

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

An index that is gone costs 109 s and 30 MB, once. A wrong checksum or a failed sync in the index costs the same.

### Box 6: what takes the room

Three stripped programs built with `--profile small`: one that calls every function of the store, one that does
nothing (the difference is 939 KB), and one that uses files, maps and locks of the standard library as any host does
(892 KB). By the symbols, before the merge of step 1 at 6bcc2181, which added 2 KB: redb 502 KB, the standard library
89, our index in redb 64, the log 47, crc32fast 21, the blocks and sums under redb 10, the store with files and lock
10, formatting 6, `fs4` 0.1. The rest is tables for unwinding (about 108 KB of `.eh_frame`) and relocations.

What could be cut, none of it tried: the unwinding tables (`-C force-unwind-tables=no` with `panic = "abort"`), the
hardware versions of the checksum in crc32fast, and fewer types of tables in redb.

## Each check was seen to fail

The code was broken in a copy, one way at a time (on d53e5df6, before the merge):

| what was broken | what failed |
|---|---|
| the last commit is not written again at open | a failed sync, an open, a cut |
| nor synced | a killed process, an open, a cut |
| a commit is not synced | cuts in a put, a batch, a new fact |
| an interrupted step is not finished at open | cuts in erasing, replacing, deleting, tidying |
| a new segment's header is not synced | cuts in a new segment |
| a piece is not synced; is only deleted | cuts in the pieces |
| a tidied segment is not synced; facts are wiped before they are written again | cuts in the tidyings |
| the index neither syncs nor checks | cuts in flush, close, end, new rule, no index, proof |
| the error of a sync is not looked at | a fault, a cut |
| a body is not checked | both tests of a flipped bit |
| a new index is not told of erasures | both tests of the index gone |
| a flush leaves redb a repair to do | an open after a cut reads little |
| `open_folder` keeps no lock; a batch is several commits | the real folder; the killed process |
| a full disk has no error of its own | the full volume |
| a cache of 64 MB (300,000 rows: 50 MB used); an index always made again (0.5 s) | a million rows; the small one |
| built for speed (1.4 MB) | the size |

The sequence "a failed sync, an open, a cut, an open" was also tried on a small store with that mistake
(`proof_harness`): the older sequences find nothing there and the new one does.

## What is not shown

- **A real power cut.** All cuts are simulated. The simulator does not model a drive that lies about a sync or a
  sector torn in itself (`tests/index_cuts.rs` does the second for the index alone).
- **Windows: that a new file is there after a power cut.** The file layer syncs the file, not its folder, and
  still says `Synced`. `a_disk_that_loses_new_files_loses_rows` shows what it would cost: confirmed rows. The code
  should claim less there, or somebody has to cut the power of a real machine.
- **`Error::Full` from a real disk on macOS and Windows.** Shown on Linux (tmpfs of 12 MB, ext4 of 16 MB) by
  `a_volume_that_is_really_full`, which runs anywhere with a small volume in `FULL_DIR`.
- **`Durability::BestEffort` on a real volume** that cannot sync a folder. `store_trouble::no_sync` tries it on the
  simulator only, where nothing panics and nothing wrong is served; rows may be lost there.
- **That redb's long repair is refused at open.** Shown: after any cut an open needs none and reads at most
  1% of the file. The refusal itself ran only in the broken copy.
- **The workload is small**: segments of 6 KB, 46 steps, at most 16 rows named. Cuts in a large store are not tried.
- **Time and memory on macOS, Windows or a phone**; memory of one read that lists a whole large room, which is given
  as one `Vec`.
- **A damaged index found out late.** It is one error to the caller (also of a `put` whose row may be in the log),
  and the next open is right. The tests ask for that and no more.

## To run it again

```text
CUTS=100000 cargo test --release --test proof_cuts -- --nocapture             # about 90 minutes on 4 cores
FULL=1 cargo test --release --test proof_faults -- --nocapture
CUTS=100000 cargo test --release --test proof_index -- --nocapture
KILLS=500 cargo test --release --test proof_system -- --nocapture a_process
FULL_DIR=<a volume of 8 to 24 MB> cargo test --test proof_system -- --ignored --nocapture
DIR=<a new folder, 7 GB free> cargo test --release --test proof_million -- --ignored --nocapture --test-threads 1
cargo test --test proof_size -- --ignored --nocapture
cargo test --features mistakes --test proof_mistakes -- --nocapture
```

A plain `cargo test` runs all of these small, in about 95 s together; `proof_mistakes` needs its feature, and what is
ignored needs the lines above.
