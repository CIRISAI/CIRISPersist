# The plan for CIRISPersist#1389: Persist without SQL

**For where things stand, read `STATE.md` first. This file is the journal:** every decision with its time and its reason, in the order it came. What it says of a state is true for its date only.

The issue has the five steps and their pass/fail targets. The design is `design/ceg-store/README.md`.
This file says who builds what, in which order, on which branch, and where it is tested.
One lead session keeps this file and merges. Each part is built by one session of its own.

## Rules for every session

- **Do not start the CIRISAI organisation's CI.** Push only to branches named `ceg-store/...`. No pull
  request, no tag, no manual workflow run, nothing to `main`, `v62-int*` or `release/62`.
- Linux tests run in your own machine. macOS and Windows run in the fork (below); the lead pushes there.
- The Kernel decides; the store keeps and finds. No rule about who may do what goes into the store.
- No data of a real node in a file, a test or a message.
- Errors, not panics: nothing may panic on what it reads from a disk. `#![forbid(unsafe_code)]` stays.
- New dependencies need a reason in your report. The crate must stay under 1 MB in a binary built for size.
- **Say what is tested and what is only read. A check that has never failed is not a check yet**: for each
  test that matters, break the code once and see the test fail, and say that you did.
- Work in `ceg-store/` only, in the files your part owns. Commit in small steps and push often.
- When you are done, or stopped by something you cannot decide: push, then tell the lead in one message
  what is done, what is tested, what is only read, and what you would change in the contract.

## The contract

`src/types.rs`, `src/error.rs`, the two traits in `src/files.rs` and the trait in `src/index.rs` are what
the parts say to each other. They are on `ceg-store/step1` and the same for all.

If your part needs one of them changed, do not work around it. Change it in a commit of its own whose
message begins `contract:`, keep building, and name it in your report. The lead brings such changes together.

The points of the design that the contract already fixes:

- A record's place is `(segment, offset, length)`. Segments are numbered files; there is no rename and no
  listing, so the log finds its segments by number and pieces of bytes from its own records.
- Names and keys are **not** in a record. A `Rule` reads them from the statement; a new version of the
  rule throws the index away and leaves the log alone.
- A row's number in order of arrival stands for it in the index. An erased row keeps its number.
- The index is told of whole commits only (`index::Commit`), after the log has synced them, and says which
  log position it covers. After a power cut it is at an earlier commit, never a later one.
- The store checks no signature and no hash.
- A file's name is at most 96 bytes. A piece of bytes is `bytes/<2 hex>/<64 hex>`.
- A delete may be undone by a power cut (`Files`, in `src/files/mod.rs`). What must be gone is overwritten
  and synced first, and a file that comes back is known from the log for what it is.

## Step 1: the store, as a crate of its own

### Wave 1, three parts at once

| part | branch | owns | builds |
|---|---|---|---|
| **A** files and the simulator | `ceg-store/a-files-sim` | `src/files/`, `src/sim/`, `src/lock.rs`, `tests/sim_*` | the system's files; a simulated disk; the power-cut and fault harness |
| **B** the log | `ceg-store/b-log` | `src/log/`, `tests/log_*` | records, segments, commits, recovery, erasure, own facts, tidying, large pieces of bytes |
| **C** the index | `ceg-store/c-index` | `src/index/`, `tests/index_*` | the index in memory (the model) and in redb, over the file layer |

Each part adds its own `pub mod` line to `src/lib.rs` and nothing else there.

**A. Files and the simulator**

- `SystemFiles`: `Files` over a folder, on Linux, macOS, Windows, Android and iOS. A new file's folder entry is
  made safe before `open` returns. On macOS a sync must reach the medium (`F_FULLFSYNC`); without `unsafe`
  in this crate, so find what the standard library does and test it, or say what is missing.
- A lock (`<store>/lock`) that a second process cannot take, and that a dead process does not keep.
- `SimFiles`: `Files` in memory that records every write, truncate, delete and sync in order. From the record
  it makes the disks a power cut can leave after **each** operation: a sync makes the earlier writes of its
  file safe; every later write is there, missing, or torn (only its first part, or any of its 512-byte
  sectors by itself). This takes the place of `bench/trace.c` and `LD_PRELOAD`, so it runs on every system.
- Faults at a chosen operation: a full disk, a short write, a failed sync, one flipped bit in what is read.
- The harness: given a way to open a store on a `Files`, a workload that says what it confirmed, and a way
  to look at what is left, it runs every cut and counts what `bench/src/powercut.rs` counts (does not open,
  wrong bytes, a row missing before a later one, half a commit, index wrong, takes no new row, confirmed
  rows lost, erased row readable, erased text in a file). It must be able to run 100,000 cuts in a test.
- Prove the harness on a small store of your own with planted mistakes (no sync; a commit in two writes; no
  checksum). It must find each, and find nothing in the right version.
- It does not model a folder entry that was never synced, nor a drive that lies. Model the first if you can.

**B. The log**

- A record: `magic, kind, state, last, length, checksums`, then for a statement its id, the row's id, when it
  was first held, and the statement. Start from `design/ceg-store/bench/src/ceg.rs`, which says at its top
  why each step is safe. Write the format down in `src/log/mod.rs` before the code.
- Segments of a fixed size (a setting; small in tests). A commit never crosses a segment.
- A commit is one write and one sync, and is confirmed after the sync. At the end of the log a commit counts
  only whole; what follows the last whole commit is cut off at open.
- After a failed write or sync the log stops (`Error::Stopped`), and is read again at the next open.
- Erasure: first a record of its own, synced; then the body overwritten and synced; done again at open if it
  was interrupted. After it returns, the text is in no file. A damaged record is reported missing
  (`Error::Damaged`) and never served.
- This device's own facts: put and delete under a space and a key, in segments of their own. A value that is
  replaced or deleted is overwritten at once.
- Tidying: an old segment written anew without what may go (erased bodies, replaced facts), with no rename.
  A power cut at any point leaves the old or the new, whole. It reports what moved (`index::Commit::moved`).
- Large pieces of bytes: one file each under `bytes/`, named by its hash, known from a record of the log.
- Reading for the index: walk whole commits from a `Position` on and give `index::Commit`s (with a `Rule`).
- Test on a plain in-memory `Files` of your own under `tests/` until part A's is merged.

**C. The index**

- `MemoryIndex`: every table in ordinary maps. It is the model the other is compared with, and it is what
  tests of the other parts use.
- `RedbIndex`: the eight tables of README §3.3 in redb, opened over a `Files` through redb's own storage
  trait, with a cache of 8 MB. An index that does not open is thrown away, not repaired.
- `add` is seen at once and safe after `flush`; after a cut it is at an earlier commit, whole.
- "All rows of a room in these families" is one read (`room`).
- Random commits into both, every read compared after each: at least 100,000 steps, with reopening,
  erasures, moved records and a reset between.
- Measure and report: opening with 1,000,000 entries (target under 50 ms and under 16 MB of memory at an
  8 MB cache), bytes written for one entry, and what redb adds to a binary built with `--profile small`.

### Wave 2, after the lead has merged wave 1 into `ceg-store/step1`

| part | branch | builds |
|---|---|---|
| **D** the store | `ceg-store/d-store` | `Store`: open (lock, read the log from where the index is, finish erasures, a new rule's version), put, the reads, erase, tidy, close. The six deliberate mistakes behind the feature `mistakes` |
| **E** the proof | `ceg-store/e-proof` | step 1's targets as tests, each seen to fail once: 100,000 cuts for every kind of record, a new segment, tidying and a new index; the four faults; the index deleted at any moment; 1,000,000 rows; the size |
| **F** other systems | (the fork session) | the same tests on macOS and Windows, after each merge into `ceg-store/step1` |
| **G** a tool | `ceg-store/g-tool` | list, show, check, export: there is no `sqlite3` for this store |

Step 1 is done when every box of the issue's step 1 is ticked by a test that has been seen to fail.

### What wave 1 found, for wave 2

Parts A, B and C are merged into `ceg-store/step1` (2026-12-28): 72 tests together. Their reports say, and
parts D and E must use:

- **The index stops after any error but `Invalid`.** Every call but `reset` then gives `Stopped`. Open it
  again: it is at its last flush that worked, and the log is read from `covers`. After a failed sync or a
  wrong checksum its file is emptied and the next open begins at position 0.
- **Flush the index seldom.** At 1,000,000 entries one entry costs 334 KB written if each is flushed, 69 KB at
  every 64 and 55 KB at every 256. The log is the truth, so D flushes the index after many commits and at
  close, never for each commit. The index file is about 1.1 KB an entry.
- **Size is tight.** The index (redb and the checksums under it) adds 811 KB of the 1 MB. E measures the
  whole crate with `fs4` and says what to cut if it is over.
- **Opening** with 1,000,000 entries took 1.4 ms and under 14 MB in part C's measurement; E measures the
  whole store.
- **Flipped bits:** ask `served_nothing_wrong()` of the harness's `flipped_bits`, not `clean()`: a damaged end
  of the log looks like a power cut.
- **A lock is shared by a process made with fork and no exec.**
- **Not shown by any test yet:** that a new file's folder entry survives a power cut on Windows (the file
  layer makes no call for it there and still says `Synced`); `Error::Full` from a real full disk on macOS
  and Windows; `Durability::BestEffort`; that redb's long repair is refused at open. E either tests each or
  makes the code claim less.
- **A gap in the harness** (found by part B): `faults` cuts the power after a fault but never opens the
  store first and cuts then. The sequence "a failed sync, an open (the bytes can still be read), a power
  cut, an open" is not made by it. Part B's own `what_an_open_has_shown_stays` covers it for the log; E adds
  the sequence to the harness, or to the store's tests.
- **Part B** keeps each row's number in its record (`Entry.number`); the index takes it from there and does
  not count. After damage the log's `walk` tells again where everything in the tidied segments is, so a move
  may name a number the index already has there, or does not have: both are harmless.
- **A commit is to one log:** a statement and an own fact cannot be put in one atomic step. Erasing needs
  room for its record, so it fails on a completely full disk. `erase` needs the places of all voices of a row.
- **Compare the index's `covers` with the log after every open**, also after a close in the same process:
  closing gives no error, and if its sync failed the next open is an empty index.
- **An old index can come back** after a power cut, whole. It does not look current: a tidying writes its
  own records in the log, so the position moves and the old index is told what moved. D keeps that true and
  tests it.
- **The order at open** (part B): `Log::open(files, settings, the index's positions)`; if `index_fits` is
  false, reset the index and begin from the default positions; `walk` into the index; then `remove_piece`
  for each key of the space `LOOSE`. `tidy` and `tidy_facts` take the position the index has FLUSHED.
  `change`, the piece functions and `tidy_facts` take a function that asks the index where a fact is now.
- **A piece in steps** is built: `begin_piece`, the writer's `write` and `sync`, `finish_piece`,
  `give_up_piece`; `put_piece` is these in one call, `read_piece` reads a range. Step 2 puts Edge's blob
  doors on them. A piece of 4 KB as a file of its own costs 4 file syncs against 1 in the log, and at 1 MiB
  there is little in it, so step 2 decides below which size a piece lives in the log.
- **A damaged erasure** (repaired by part B, `tests/log_erased.rs`): when an erasure's own record is damaged,
  `walk` now tells the index of the erased rows in a commit of its own, also for an index that lags. Three
  cases are left where an index made again can say `erased: false` while the log gives no bytes: the last
  commit is an erasure and both its record and its end are damaged; a power cut between cutting off a
  damaged last erasure and writing it again; a whole lost segment with an erasure in it (no test). In none
  does text come back. So for D: `Log::statement` giving `bytes: None` is always the truth about a
  statement, over `Held.erased`.
- **No test that runs puts the log or redb on `SystemFiles`**, on any system: the large tests are in memory,
  and only the ignored measurements open real files. E adds a run of the whole store on `SystemFiles`,
  short enough for every system.
- **The fork** (2026-12-28, `ceg-store/step1` at 39a86416): 71 of 71 tests pass on macOS and on Windows,
  in about 3 min 15 s each. The 72nd, a real full disk, is Linux-only.
- **Where syncs are not kept** (`Durability::BestEffort`) redb can panic after a cut, since old blocks with
  their old checksums look sound. D's rule there: the index is made again at open unless the store was
  closed cleanly. A drive that lies about syncs stays outside what is modelled.
- The harness does not tear a write inside one 512-byte sector. Part C's own disk (`tests/index_cuts.rs`)
  does, and stays for that.
- Parts B and C each ran on part A's `SimFiles` and harness by themselves (121,665 and 124,536 disks, every
  count 0). E runs them together, as the store.

### Where step 1 stands, and wave 3

Part D, the store (`src/store/`), is merged (2026-12-28): 101 tests of all parts together, and 7 more with
`--features mistakes` (the six deliberate mistakes, each found by itself). `Store::open_folder` takes the
lock; `put`, the reads, own facts, pieces whole and in steps, `erase`, proofs, both kinds of tidying, `flush`,
`close`. The table of who waits for whom is at the top of `src/store/mod.rs`. Now, at the same time:

| part | branch | owns | does |
|---|---|---|---|
| **B2** the log again | `ceg-store/b-log` | `src/log/`, `tests/log_*` | (1) a statement whose head is sound and whose body is damaged is told to the index, so that `erase` reaches what is left of it (the ignored test `erasing_reaches_a_damaged_statement_the_index_never_saw` in `tests/store_trouble.rs` must pass); (2) `give_up_piece` and `remove_piece` free the file before they write their record, so that a disk the piece itself filled does not stop the log; (3) a reader of the log's own, so that reads of bytes go on while a commit is written and synced; (4) tidying in steps, holding the log only for its two records |
| **C2** the index again | `ceg-store/c-index` | `src/index/`, `tests/index_*` | `Index::flush` takes `&self` (a `contract:` commit), so that reads go on during the index's sync |
| **E** the proof | `ceg-store/e-proof` | `tests/proof_*`, additions to `src/sim/` | step 1's targets as tests (below) |
| **G** a tool | `ceg-store/g-tool` | `src/bin/`, `tests/tool_*` | list, show, check, export |
| **D2** the store again | `ceg-store/d-store` | `src/store/`, `tests/store_*` | after B2 and C2 are merged: the store's locks follow, and its table of who waits for whom gets shorter |

C2 is merged (2026-12-28): `Index::flush` takes `&self`, and reads of the index go on while its file is
synced. For D2: hold the index's lock shared for the flush, and do not let an `add` or `set_proof` queue on
that `RwLock` during a flush, since std's lock may make new readers wait behind a waiting writer. `add` stays
`&mut self`; ask again only if D2 measures the wait for one `add` as a problem.

B2's first two pieces are merged (2026-12-28). The walk tells of a statement whose head is sound and whose
body is damaged, with an empty reading, so `erase` reaches what is left of it; a damaged head still leaves a
hole in the numbers. A piece that filled the disk can be given up and removed. One consequence, only read: a
row whose only statement is damaged now counts as held, so rows that name it are not in `waiting`. What tells
of it is the damage list of the opening and `Text::Damaged`. Asking a peer for it again is for step 2, from
that list.

B2's last two pieces are merged (2026-12-28), 118 tests together. For D2:

- `log.reader()` gives a `Reader` (it can be cloned, for any thread): `statement`, `fact`, `piece_len`,
  `read_piece`, as on `Log`. **After any error of a reader, take the log's lock, ask the index again and read
  again**: the place may be an old one (a fact replaced, a segment tidied, a piece removed), and a reader
  cannot tell that from damage. What is said under the lock is so. A reader sees a commit as soon as it is
  synced, before the index is told. Do not use a reader after its log is closed.
- `log.begin_tidy(segment, flushed)` gives a `Tidying`; `t.step()` is called without the log until it gives
  false (about 1 MiB a step); then `log.finish_tidy(&mut t)`, or `log.give_up_tidy(t)` after an error. The log
  is held in `finish_tidy` for one record and its sync, cutting the old file, a second sync and the delete.
  One tidying at a time. On the disk there is a new small file `tidying`; record kind 5 is gone.
- `Store::empty` in `src/store/pieces.rs` is not needed any more: the log frees a piece that filled the disk.
- `Commit::moved` cannot name a number that an index made again does not have, for any damage that stays as
  it is (from reading). The index's rule that such a move is harmless stays.
- Only read: Windows, where a reader can have a segment's old file open while it is deleted.

Part G, the tool, is merged (2026-12-28), 143 tests together: the binary `ceg-store` with `list`, `show`,
`check` and `export` (`src/bin/ceg-store/`, `tests/tool_*`). It never changes a store, and it refuses a store
that another process holds. It reads the log's format a second time (`raw.rs`), so a change of the format
must be followed there; its tests fail when it is not. What it cannot do is in its report: `check` cannot
compare names, keys and rooms (the tool has no rule), and an index that a power cut left just begun looks
like a damaged one.

**A fault in the tidying in steps, found by part G and repaired by part B** (B3, merged 2026-12-28, 148
tests together; `tests/log_tidying.rs`). With both copies of the note `tidying` lost and two files for a
segment, an open took the new file while the index had the old places, and `erase` left text in both files.
Part B found two more of the kind that need no lost note (a wrong bit in the last word "tidied"; a damaged
head in the new file with an index from before). Now: the word "tidied" in the log decides which file counts;
without a note the open looks at every segment, tells of damage where one has two files, and writes the note
again; `erase` with an old place in a tidied segment looks for the row there, and overwrites what has no sound
head in that segment. Left, and told of by the walk: a record whose head is damaged with an index made from
nothing; nobody knows whose it is, so `erase` does not reach it. A file that goes is cut to nothing and
synced before it is deleted; its old blocks on the disk are not overwritten. The look without a note costs
about 3.4 us a segment at every open of a store that was never tidied. For D, from reading: on
`Durability::BestEffort` the store opens the log once before the real open, and that first open settles and
mends the note, so its damage is told to nobody.

**No file of the log is open while it is deleted** (part B, merged 2026-12-28, 152 tests together). The fork
session saw from the source that a reader of a piece could have its file open during a removal; part B found
two more such places (a finished `PieceWriter` kept its file; a reader looking for a segment opened both
names). Without POSIX deletes (older Windows, some file systems) the name would stay and making it again
would be refused. Now a piece's file is open only under a lock of its reader's own, a removal waits for the
reads of pieces under way, a finished writer lets its file go, and a reader opens the file that does not
count only if there is no other. The test `a_piece_removed_while_it_is_read_on_real_files` also runs over
a file layer that refuses to delete an open file, so this is checked on every system. For D: `Store::empty`
in `src/store/pieces.rs` opens a piece's file itself; nobody has checked whether it can be open at a delete.

The tool follows (part G, merged 2026-12-28, 153 tests together): `which_file_of_a_segment_counts` runs 20
states of a segment's files and the note. One state is left that the log does not settle, and it is not
repaired: a sound note that names another segment, while a second segment has two files. An open leaves both,
and no erasure reaches the text in the file that does not count. From reading, no tidying, power cut or
single wrong bit makes it; copying files into a store by hand can. `check` tells of it as damage.

**D2 is merged** (2026-12-28, 156 tests together; `tests/store_threads.rs`). Reads of bytes use the log's
reader and do not wait for a change's write and sync, a tidying's steps or a flush of the index. Where a read
still waits for a sync: for the very thing that is being changed or moved (the row being erased, the fact
replaced, the piece removed, rows of a segment whose tidying is being finished, what `tidy_facts` moves); and
when the index's file grows, since redb syncs inside `add` then (it grows by doubling, so seldom). A proof is
in the index alone: seen at once, safe only after a flush. `tidy_facts` still holds the log throughout.
Part D's numbers (release, ext4, 4 cores, 4 threads reading rows by id): reads during puts 10,000 to 12,500
a second before and 253,000 to 292,000 after; the longest wait of a read during puts 21 to 50 ms before and
4 to 6 ms after, during a tidying of that segment about 220 ms before and 35 to 40 ms after. **The cost:**
puts fell from about 2,700 a second to 960 to 1,490 with 4 readers that never pause (5 busy threads on 4
cores; not profiled), and are the same with no reader.

**The fork's run of ddd17e1b** (2026-12-28): macOS 151 of 151 and the six mistakes; **Windows red**, 145
passed and 3 failed, all three in the tool's test helper and not in the tool. The helper copied the folder of
an open store, and on Windows nobody can read a file that is locked (`LockFileEx`), not even the same process
through another handle. The helper takes `lock` as empty now. **For the design: on Windows a copy or backup of
an open store's folder will fail on `lock`**; a backup skips that file (it never has a byte in it), or uses
the tool's `export`. Removing a piece while it is read passed on real Windows files, also over the layer that
refuses to delete an open file. Two real-file tests of `log_reader` were very slow on Windows in that run
(136 s and 142 s, the second was 16 s the run before); they ran side by side and nobody knows yet whether it
is the tests, the log's new locks or the runner's disk. The workflow now runs every test file and every step
also after a failure.

**D2's second part is merged** (2026-12-28, 158 tests together). Damage that the first look on
`Durability::BestEffort` mends is in the opening's damage list, and the index is made again then.
`readers_do_not_keep_a_writer_out` (`tests/store_threads.rs`): with four readers that hold the index nearly
all the time no change may take 5 s; here the longest is about 0.2 s, and an unfair lock put in on purpose
made a put wait 7.5 s. How long a change takes (release, 4 cores, median / longest): a put 0.29 / 2.8 ms with
no reader and 0.32 to 0.43 / 8.4 to 10.2 ms with 4 readers that never stop. So the median hardly moves and
the longest are 3 to 4 times as long; where that time goes was not profiled.

**Where a put's time goes with readers** (part D; release, 4 cores, one sync a put): with 4 readers at about
900 reads a second each, puts are as fast as with none (1,868 to 2,609 a second across the runs; 3,318 in one
run of the lead's). With 4 readers that never pause, 533 to 904 a second: a put then waits about 0.67 ms for
a processor and 0.05 ms at the index's lock, never for the log's lock. So it is the processor (5 busy threads
on 4 cores), not a lock, and no change of the locks is planned. About 0.9 ms of the slower run is not
explained. `THREADS=4 RATE=1000 cargo test --release --test store_measure how_long_a_read_waits -- --ignored
--nocapture`. **The fork's run of 677c262b:** `store_threads` 4 of 4 on macOS and Windows, nothing hung.

**The fork's run of e97d5898** (2026-12-28): **green on both, and for the first time everything ran on
Windows**: 155 of 155 tests, the six mistakes, clippy, on macOS and on Windows; the tool's tests among them.
A sync of a file took about 1 ms on the macOS runner and 5 to 6 ms on the Windows one (0.1 ms on the
sessions' Linux machines), and syncs were 91 to 98 % of the real-file tests' time on Windows; so the slowness
there was the disk, which differs much from runner to runner. The Windows job took 19 of its 30 minutes, so
the limit is 45 now. On Windows the many-threads test on real files tidied only 6 segments (53 on macOS).

**Three things part D found in the log, repaired by part B** (B4, merged 2026-12-28, 168 tests together):
1. The race (a segment of own facts open while it is deleted): `Shared::damaged` opened a segment that was
   given up. Repaired, with a test inside the log that failed surely. The lead ran the test that failed in 1
   run of 25 for 80 runs: none failed. Of the same kind, repaired too: whatever outlives its log (a `Reader`,
   a `Tidying`, a `PieceWriter`) kept files open that the next open deletes. The log closes them when it is
   dropped; after that a reader finds nothing, a `Tidying` says `Stopped`, a writer says `Invalid`. So an
   open works with an old writer still there (the store's test and docs say so now).
2. The slowness under load was the test: its threads gave way to threads that spin. Four copies at once take
   0.2 s now, and 21.5 s before. A reader checks a record's checksum after it lets the lock go.
3. An old file that comes back where syncs are not kept: with two whole files the log reads behind that
   segment for the word "tidied". Found: the new file counts. Not found and all could be read: the old one
   counts. Not found and something could not be read: the new one counts and the word is written again. If
   the old file is back and the new one lost, the open tells of damage and the index is made again. Not
   measured: what that reading costs on a large store. Only read: that a closing log waits for a `Tidying`
   in the middle of its sync.

**The fork's run of 67aa987e, Windows** (2026-12-28): green, 158 of 158 and the six mistakes.
`readers_do_not_keep_a_writer_out` there: the longest change with four readers that never stop was a tidying,
165 ms; a put 1 ms, an erasure 2.3 ms, a flush 0.3 ms. macOS got no runner and was run again. The tests of
the reader now go on until they have met what they are there to show (10 segments tidied and 10 statements
read again because of a tidying; for pieces 50 whole reads and 20 reads again), and fail after 120 s with
words that say what was missing.

**The fork's run of 5a73ea60** (2026-12-28): **green on macOS and Windows**, 167 of 167 tests each, the six
mistakes, clippy. `src/` of step 1 is at that commit. No writer was kept out: with four readers that never
stop the longest change was a tidying, 0.73 s on macOS and 0.19 s on Windows. The real-file test tidied 12
segments on Windows. Noted and not looked into: the tool's tests take 15 to 59 s on Windows from run to run
(4 to 5 s on macOS), lost in a few pauses of 7 to 16 s; the guess is the runner starting child processes.

**The fork's runs of 250590ab and 1770b2d0** (2026-12-28): **Windows green both times, with part E's
`proof_*` tests for the first time**: 187 of 187 and then 199 of 199 tests, 13 of 13 of the two mistake
tests, clippy. A process really killed there 12 times: 569 commits confirmed, all there, and no kill left
half a commit, so that says nothing yet about one cut off. **macOS has no result for these**: four times
the job got no runner and was cancelled with no step run (GitHub's arm64 Macs were all taken; since 09:35
UTC 3 jobs of 4), and once the lead's own next push cut off one that had a runner. So the `proof_*` tests
have not run on macOS. Rule since: a job that has a runner is never cut off. The Windows job took 32
minutes of its 45 on a slow runner (23 on another). The workflow now has a second macOS job on the Intel
runners, which are another pool, and 75 minutes.

**The fork's run of f449392f** (2026-12-28): **green on macOS (the Intel runner) and on Windows, and the
first result of the `proof_*` tests on macOS**: 201 of 201 tests, 13 of 13 of the two mistake tests, clippy,
on both. The arm64 Mac got no runner again. `log_twice`, the second open and the tidied segment's end pass
on both. A process really killed 12 times: 570 and 569 commits confirmed, all there. **The Intel Mac took
60 minutes** (Windows 27): compiling 12 and a half, the tests 36. One test is 8 min 34 s of that:
`index_threads::readers_that_never_stop_get_the_models_answers`, 514 s there, 74 to 89 s on the arm64 Mac,
and the whole file 25 s on Windows. And beside four readers that never stop a put waited up to 0.71 s on
the Intel Mac (1.7 ms on Windows) and a tidying 1.9 s; inside the test's 5 s, but the longest seen
anywhere. The limit of a job is 120 minutes now.

**Writers wait for readers, and the cause is std's `RwLock`** (part C, C4, 2026-12-28; from the source of
Rust 1.97.0, and measured by building std here with macOS's choice of locks; no Mac was used). On macOS and
iOS the `RwLock` is std's own queue: when a writer waits alone and the last reader leaves, the lock is
marked free before the writer wakes, so a reader that comes straight back gets in first. The store has two
such locks (`log`, `index`). With macOS's lock code the longest put in the store's test was 15 ms and a
tidying 528 ms; with a gate before both locks 10 ms and 225 ms. **On Linux too:** with one reader that
comes back at once a writer on a bare `RwLock` once waited over 7 s; the store with one such reader, put
9.9 ms and tidying 355 ms, with the gate 1.4 and 86 ms. Single runs. **The lead's earlier reading, that
puts beside readers that never pause are slow for want of processors and not for a lock, was wrong or at
least not the whole of it.** The repair is asked of part D (D3): a test that fails today, a gate that
costs a read little, and the numbers before and after. The index holds no lock of its own over a whole
read, and redb's readers do not hold its writer out. Part C's test of the index has the gate in it now,
prints where its time goes (how often and how long the writer waited, an add alone, a flush), and stops
after 25 s for each cache: the file takes 26 s here. Whether this is all of what the Intel Mac shows is a
guess: the wait fits (0.77 s here, 0.71 s there), the 514 s do not; the fork's next run prints it.

**The store's two locks repaired by part D** (D3, merged 2026-12-28, 214 tests together;
`src/store/turns.rs`): a count of waiting writers that a reader only looks at, one atomic load, and
`try_read`; only if a writer is coming or that fails does a reader take the gate and wait there. The test
`a_reader_that_comes_back_at_once_waits_its_turn` counts the reads that get in during one change, so it is
the same on a slow system: on the old lock it failed 6 of 6 runs for part D (up to 832 reads during one
put, the longest put 0.68 s, a tidying 2.2 s); on the new one a put lets 1 read in and takes 2 to 3 ms
(the lead's run: 2.2 ms, a tidying 89 ms). The lead did not see it fail himself. It is the case with ONE
reader that fails the old lock here; with three it keeps the limits on Linux. Cost, `store_measure`,
means of 3 or 4 runs: reads alone with 4 readers 511,000 a second before and 534,000 after; puts beside
them 1,370 and 1,140 (no clear change: one run of the old was 1,955); with 1 reader 3,070 and 3,590. Part
C's simple gate halved the puts beside 4 readers, so it was not taken. Beside 4 readers that never pause a
put still waits about 0.4 ms for a processor: **both were true, short reads cost puts the processor and
long reads kept them out at the lock.** The size: 887,456 bytes, 640 more. **Only read, not run: macOS and
iOS**; the fork shows it. **The log has the same fault** in its lock for pieces (`Reader.pieces`: 229 to
296 reads got in during one removal of a 2 MB piece; the ignored test
`a_reader_of_bytes_that_comes_back_at_once_waits_its_turn`) and perhaps in `Shared::gate`: with part B, the
last point of B7.

**The fork's run of a037c241** (2026-12-28): green on macOS (Intel) and Windows, 203 of 203 tests each, 13
of 13 of the mistake tests, clippy. So part E's two checks of every disk hold there. 50 minutes on the
Intel Mac, 23 on Windows. A process killed in commits of 4 MB: 26 kills on the Mac and 11 on Windows,
every batch whole, **and no kill fell inside a commit there, so half a commit after a real kill is seen on
Linux and in the simulator only**. Beside four readers a put waited 0.43 s and a tidying 1.8 s on the Mac,
on the old locks.

**The fork's run of 43e746a5, Windows** (2026-12-28): green, 206 of 206 tests, 13 of 13 of the mistake
tests, clippy; 36 minutes on a slow runner. Part C's test prints there: on std's bare `RwLock` a writer
beside 3 readers waited 3 ms each time and 41 ms at the most, with the gate 0.9 ms and 12 ms. So Windows
shows the same in small. The Macs had no runner at first; the Intel one is running.

**The fork's run of 43e746a5, macOS on Intel** (2026-12-28): green, 206 of 206 tests, 13 of 13 of the
mistake tests, clippy; 46 minutes. `macos-15` on arm64 got no runner again. So this commit is green on
Windows and on the Intel Mac. **Part C's cause is confirmed on a real Mac:** on std's bare `RwLock` a writer
beside 1 reader waited 16 ms each time and 391 ms at the most, beside 3 readers 35 ms and 238 ms; with the
gate 0.66 ms and 7 ms, and 0.83 ms and 8 ms. The file `index_threads` took 50.7 s there (514 and 670 s in
its old form). One thing to know: `readers_that_never_stop_get_the_models_answers` was stopped by its own
limit of 25 s there, at 324 and 347 of 400 steps, and passed. With the gate an add waited 53 to 57 ms each
time behind three readers that each read everything for 40 to 100 ms: fair turns behind long reads, by the
fork session's reading. Part C has the numbers and says so if it reads them otherwise. The store's old
locks, on the same Mac: a put waited 0.37 s and a tidying 1.4 s at the longest beside readers. No kill
landed in the middle of a commit there either (12 and 22 kills).

**The fork's run of 20ce4ee7 (the code of 366a4d3d: B7, D3 and the log's locks), 2026-12-28:** green on
all three systems, the arm64 Mac among them, for the first time with the `proof_*` tests. On each 229 of
229 tests, 13 of 13 of the mistake tests, clippy. The jobs took 23 minutes (arm64 Mac), 44 (Intel Mac) and
20 (Windows).
- **Half a commit, cut by a real kill, was seen for the first time on a real system:** on the Intel Mac,
  1 of 30 kills in a large commit, and the store was right after it. On the arm64 Mac (273 kills) and on
  Windows (35) none landed there, and the test says so.
- Part C's cause for waiting writers is confirmed on the arm64 Mac too: on the bare lock a writer waited
  7 ms each time and 132 ms at the most beside one reader; with the gate 0.46 ms and 1 ms.
- **The store's locks after D3, not yet understood on the Intel Mac:** the longest put beside readers is
  0.24 to 0.27 s there (0.37 to 0.71 s on the old locks), with only 3 to 10 reads going by meanwhile in
  most cases and 95 in one. On the arm64 Mac a put waits 6 to 8 ms, on Windows under 34 ms. A tidying
  lets hundreds of reads by on every system. Part D is asked whether that is the gate's working or a path
  that is left, and to make the test tell waiting for a turn from the work itself.
- `log_reader::many_threads_in_memory` took 3 minutes on the arm64 Mac: it goes on until 10 statements
  were read again because of a tidying, and needed 162,596 rounds there in place of 4,000. To part B, for
  a cap on the rounds.

**Part E's tests are merged** (2026-12-28; `tests/proof_*`, additions to `src/sim/`, `PROOF.md`): 190 tests
of all parts together here in 9 min 20 s, and 13 more with `--features mistakes` (`store_mistakes`,
`proof_mistakes`). PROOF.md says what is shown of each of the issue's six boxes and what is not. Its first
round, short (about 5,000 disks for each of 23 kinds of work, on step1 at 02727840) and an older full one
(100,000 for each of 20 kinds, on 6bcc2181): nothing wrong. The full round on the last commit takes about
4 hours and is not run yet.

**What part E found, open:**
- **A fault in the log, repaired by part B (B5, merged 2026-12-28, 197 tests together; `tests/log_lost.rs`):**
  a tidied segment that lost its end was told of by nobody. A segment's header now says where a tidied
  segment ends (the field was always 0 before), and the walk tells of the missing part. Part B looked through
  the log for more of the kind "lost and nobody tells" and repaired three: **`own-first` lost with the index
  gone began a new, empty log of facts beside the old one, so all keys of a device were gone without a
  word**; all files of one of the two logs gone with the index; a log that ends before the place the index
  has seen. Also: a newer voice that is damaged reads as damaged and not as erased when its mark says that
  it was never overwritten. The sync of a new segment's header is needed (a cut in the first commit of a
  segment), and has a test of its own now. **Still not told, and not repaired:** whole commits or files gone
  at the end of the log when the index is gone too or lags behind that place; both logs and the index gone
  (it looks like a new store); loss before the place an index covers (a read says `Damaged`); a piece whose
  file is gone (told when it is read, or by the tool's `check`); one of a header's two copies damaged
  (harmless, neither told nor mended). And if one of the two logs is wholly gone while the index has seen
  it, the open gives `Error::Damaged`: such a store opens only after its index is deleted.
- **Box 5, an open after a kill.** Part E's numbers on 5a73ea60, 1,000,000 rows of 4,500 bytes, the middle
  of five opens. After a close: 18 ms with the system's cache dropped. After a kill, with the cache as the
  killed program left it: 12 ms for 16 rows that are not in the index, 22 ms for 64, 79 ms for 255. With the
  cache dropped (a power cut, a restart): 53, 105 and 289 ms. Memory stays under 16 MB in all. Where it goes,
  cold: 18 to 28 reads of single 4 KB blocks of the index's file for each such row, one after another; there
  is no flush at the end of an open. What the index writes for each row: 55 KB at `flush_every` 256, 59 at
  128, 69 at 64, 86 at 32, 111 at 16. **Decided by the lead (2026-12-28): `flush_every` is 64 by default.**
  A program killed on a machine that stays up then opens in about 22 ms at most, for a quarter more written
  to the index; after a power cut or a restart it is about 105 ms at most, and that is said openly. **The
  owner accepted that (2026-12-28): about 105 ms for an open after a power cut or a restart is acceptable.**
  So box 5 reads: under 50 ms after a close, and after a kill on a machine that stays up; about 105 ms at
  the most after a power cut or a restart, accepted. A host
  that calls `Store::flush` when it has nothing to do leaves few such rows (step 2: Persist's layer). Not
  begun, and only if 105 ms is too slow for somebody: the rows that are not in the index kept in memory over
  redb until the next flush (about 20 to 40 ms cold by part E's estimate; new code in the most delicate
  part). Reading the blocks ahead with 16 threads gave 93 ms in the best case, so it does not reach 50.
  All of it is on a virtual disk; a phone's storage is not measured.
- **Box 6, the size: 886,496 bytes now** (865 KiB over an empty program, 818 KiB over one with files; the
  lead's run with C3 merged), 113 KB under 1,000,000. It was 1,002,824. Part C made every table of the index
  byte strings to nothing or byte strings to byte strings, two types in place of six, with numbers written
  short in keys (C3, merged 2026-12-28). With 1,000,000 entries the pages in use grew by 0.5 %, and what is
  written for a row fell a little (67.6 KB at every 64). The index's format is 2; an index of another format
  is thrown away and made again. More that could go if room is needed again (tried for size only): all
  tables of one type, 31 KB; `waiting.retain_in` as a plain loop, 10 KB. **A finding, not changed: half of
  the index's file is free pages** (573 of 1,142 MB in use at 1,000,000 entries); redb has a `compact()`,
  not tried.
- **One more fault in the log, repaired by part B (B6, merged 2026-12-28, 205 tests together;
  `tests/log_twice.rs`):** a second open cut off rows that the first open had shown, and told of nothing.
  Found by part E from 15 disks of 11,903 that keep no syncs. Two repairs, for both logs: a last segment
  with more than a header, no sound header and no whole commit is damage and is not cut off, and the log
  goes on in a new segment; a damaged last commit that only the index knew to be confirmed gets an empty
  commit behind it, so the log says itself that it was confirmed. The check: every disk that a power cut
  leaves, with 0 to 3 more hurts, is opened, and opened again with the index kept and with none: the same
  rows, facts and pieces, nothing cut, the same damage told (about 240,000 disks, part B's run). The size
  after it: 886,816 bytes. The cost: an open whose index covers all of the log reads the last commit once
  more. **What the check lets pass, open:** some losses are told once only, by the open that mends them (a
  log lost whole and begun anew, a loss at the end that only the index knew of, damage in `tidying` and
  `own-first`), so a host that does not keep what an open tells has lost the news; nothing in the store
  keeps it. With the index deleted the second open may show more than the first (an index older than the
  file of a tidied segment says "damaged" where a walk finds the row). And about 1 in 10 of these hurt
  disks does not open at all, the first time and the second: the next point.
- **The disks that do not open, and what the lead decided (2026-12-28).** Part B counted 60,668 hurt disks
  of small logs in scratch copies of 7967b34c: 6,047 refused to open (10.0 %), 95 % of them with one hurt
  alone. A small node has one file for each log (segments are 64 MB and 4 MB), so one file's hurt is the
  whole log's. By cause:
  - *D, 7 %: a hole in the facts.* **On a disk that keeps syncs one wrong 512-byte sector in the facts
    keeps the store from opening, on every try, until the index is deleted**, if an unfinished piece is
    noted there; and without a piece the store opens, but a change of a fact in the hole gives `Invalid`
    each time until the index is made again. **To be repaired now (B7):** where the old place lies wholly in
    bytes that are no sound record the log overwrites it and goes on.
  - *A1, 37 %: records there, but no sound header in any file of that log* (both copies of a header are in
    the first 4 KB, so one lost 4 KB sector does it). The header has the salt of the checksums; both logs
    are begun with one salt, so the other log's header has it and a sound record proves it. Tried by part
    B: 1,135 refusals of the facts became 115, 1,084 of the statements 276; 736 bytes; no change of the
    format. **To be done now (B7).**
  - *A2 and B, 55 %: a log whose files are all zeros or gone.* 1,552 of 1,563 with an index that has seen
    the log, and 1,457 of those open once the index is deleted: **a cache decides whether the node opens**,
    and without the index the log is begun anew. Going on means: with the statements lost every erasure is
    forgotten, so the node would take erased rows again from others, and numbers begin at 1 again; with the
    facts lost what the Kernel keeps there reads as "never was". That is for the caller to decide, not for
    the store and not for a cache. **To be done now (B7): an open refuses wherever the store can know that a
    log is lost, with the index or without it, and goes on only when the caller says so in the settings;
    then it tells what is lost.** Where both logs and the index are gone and nothing else is left, nobody
    can know: that is a new store.
  - *C, 1 %: a sound header that is not where it is needed* (nearly always two hurts). Stays as it is.
  - *E:* the only file of a tidied segment lost with the index kept: the log's walk fails and, from reading
    only, the store makes its index again. Not run.
- **One more on a disk that keeps syncs, found by part E, with part B (B7):** an open acts on `own-first`
  before it is safe. A process is killed after it wrote `own-first` and before it synced it; the next open
  reads it from the system's cache, cuts the facts segments before it to nothing and does not sync
  `own-first`; then the power goes, and `own-first` is empty and so are those segments. The open after that
  tells of damage where none was. No fact was lost on any disk tried (14 of 9,021 disks show it; the ignored
  test `proof_faults::a_process_killed_while_facts_are_tidied`). Asked of part B for all of the log: an
  open may not remove or cut anything on the word of a file that this open has not made safe.
- **A fault that came with B6, found by part E's tests of single hurts (`tests/proof_hurt.rs`), with part B
  first of all (B7): a store that never opens again.** The last segment has lost its first 4 KB, its header
  and the beginning of its only commit; behind them are sound statements with no whole commit around them.
  With the index gone the store opens, shows them and goes on in a new segment, but the next number it gives
  is one that they have. A put then gives `Invalid`, and so does every open after it, with the index and
  without. On 58 of 11,903 disks that keep no syncs; one lost 4 KB block does it on any disk. The lead ran
  the smallest case here and saw it: `a_store_goes_on_after_the_beginning_of_its_last_segment_is_lost`.
  **What B6's own check did not ask: it opened twice and wrote nothing.** Asked of part B: after the opens a
  put, a change of a fact, an erasure and a piece, and a third open.
- **One wrong 512-byte sector, the index kept (the same tests; the lead saw the four ignored tests fail
  here):** in the facts, a change of the fact and the removal of a piece give `Invalid`, and with an
  unfinished piece noted there the store does not open; **in the statements an erasure gives `Invalid`, so
  a row cannot be erased while the index is kept**. With the index gone every call works. One wrong bit:
  22,683 places in all files, the store always opens and every call works or says `Damaged` for the one
  thing. With the index kept and deleted the answer to "does it open" differs only for the only file of a
  log gone and for the sector with a piece noted in it.
- **Part E's harness asks two things more of every disk now** (merged 2026-12-28, 207 tests together): an
  open of a disk that was only cut and keeps syncs tells of no damage (seen to fail with the sync of a new
  segment's header out); and an open is the same the second time, for the whole store, with the index kept
  and deleted (35 of 11,903 disks that keep no syncs differed before B6, none after). A real process is
  killed in commits of 4 MB until half of one was cut off: in 150 kills 20 times, every batch whole or not
  there. Disks that do not open on a970b043: none after cuts alone on a disk that keeps syncs; 320 of
  11,903 that keep no syncs (263 before B6).
- **B7 is merged** (2026-12-28; 231 tests together with D3 and C4, 13 of 13 of the mistake tests; the
  size 891,600 bytes; `tests/log_holes.rs`, `log_twice.rs`, `log_lost.rs`). What it did:
  1. *The hole.* A place that lies wholly in bytes that are no sound record is written over and the log
     goes on, for facts and for statements, also in a lost file or a lost end. One wrong bit was never
     enough for the fault; a sector, a lost end or a lost file was. **An erasure of a row in a hole works
     now.**
  2. *The salt* from the other log's header, as tried.
  3. *The refusal.* `log::Settings::begin_lost_anew`, false by default, passed through `store::Settings`
     (the contract commit cdd2f2f7). That a log was there is known from the index, the other log,
     `own-first` and `tidying`; not from pieces, for files cannot be listed. 116 of 40,400 hurt disks still
     answer differently with the index and without: no file of a log is longer than a header there and
     `own-first` and `tidying` are gone, so only the index knew.
  4. *An open removes nothing on the word of a file that it has not made safe:* `own-first` is synced
     first; and one more of the kind, found by reading all of the log: where damage hid whether a tidying
     was done, the new file was taken and the old one removed without a sync of the new one.
  5. *The creation.* The sign that a store was once whole is a commit in the statements; before the first
     commit of facts goes an empty one of statements. A power cut at any moment of a first open leaves a
     new store. No refusal on disks that keep syncs in `proof_cuts`, `store_cuts`, `log_powercut`. **On
     disks that keep no syncs 320 of 13,981 did not open before, 15 now**; 6 of the 15 are the new rule
     (statements there, all files of facts empty).
  6. *The store that never opened again:* the next number is after all that an open shows and after as
     many as fit in what cannot be read (about 35.8 million are left out where a lost segment's length is
     unknown). Numbers can jump after damage; none is given twice.
  Part B broke its repairs in 27 places and 26 were caught; the other changed nothing that can be seen and
  is out. Its check opens every disk twice, writes after each open (a put, every fact, an erasure, a
  piece), and opens a third time: 40,644 disks clean. **Changed by the lead in the merge:** the mistake of
  no checksum gets 12,000 disks in `store_mistakes`: it shows on 2 or 3 disks of 10,000 only, and with
  4,000 none was drawn any more. **That check is weak** and should find its mistake surely (asked of part
  D later). **Open after B7:** the tool exports nothing where a log is lost (part G, G2: it keeps its
  writes in memory, so it may say the word); the log's own locks (the last point of B7); from reading
  only, with the first 9 or more segments of statements lost an open without the index refuses and one
  with it does not; and an erased row whose record nobody can name any more (its head is damaged and the
  index was made again) stays in the file: after one wrong bit at 9 of 110 places and after one wrong
  sector at 29 of 65 in part E's count. The open tells of that damage. **It stays for good today** (part
  E, tested after B7, 60 of 60 texts): `Store::tidy` says Damaged and leaves such a segment, and the last
  segment cannot be tidied at all. An earlier line here said "until the segment is tidied"; that was
  wrong. It breaks the promise that an erased text is in no file. To part B as B10.
- **Part E's harness after B7** (merged with it): after every look at a disk the store must take a put,
  a new fact, a fact replaced, a piece and an erasure in each segment, and open again with them there;
  "does not open" means only that, with "a call fails" and "false damage" beside it; "killed, opened, then
  the power goes" is run after every operation of the whole workload (114,720 disks, nothing but
  `own-first`, which B7 repaired). **Found for the contract of `Files`:** a file that a killed process
  made must get a safe entry when the next process opens it; `SystemFiles` does that by syncing the folder
  at the first file opened in it, and nothing said that a file layer must (part A, A2). The real kill is
  aimed at the write now: here 28 of 150 kills cut a commit in half; where it sees none it prints "NOT
  SEEN on this system".
- **The log's own locks** (the last point of B7, merged 2026-12-28): `turns.rs` is at `src/turns.rs` and
  `Shared::gate` and `Reader.pieces` use it. During a removal of a piece at most 3 reads get in now (229 to
  296 before). Part B made the gate itself fail on Linux with one reader of a 2 MB fact that comes straight
  back: up to 387 reads before one change on the old lock, 1 on the new.
- **Many segments lost in a row, found by part B while checking (older than B7), to be repaired now (B8).**
  An open cannot list files; it looks for the next number and steps over a gap only if one of the next 8
  is there. With 8 or more segments in a row lost in the middle and the index gone, the log takes the one
  before the gap for its end: the sound rows behind it are not shown, **nothing is told**, numbers are
  given again, and the next new segments run into the old files; a new segment then deletes an old sound
  file that has its number, and the index refuses the mix. It takes 8 whole files of 64 MB and the index,
  so no sector does it; a copy or a backup that left files out does. No segment of statements goes by
  itself (a tidied one stays as a short file), so it is damage and not a fault of tidying. **Decided by
  the lead: the number of the newest segment is noted outside the segments, for both logs**, written and
  synced after the new segment's header and before its first commit. That also closes the oldest hole in
  the list, files gone at the END of the log with the index gone, which an interrupted copy gives. What
  it cannot close: the end of the last segment cut off with the index gone. A larger gap was not taken:
  it makes the case rarer and does not end it. The format changes with it, and no store exists yet.
- **How it compares with today's Persist: measured** (asked by the owner, 2026-12-28; by a session of
  its own, with its programs and scripts in `ceg-store/measure-today/`, branch `ceg-store/measure-today`).
  Persist 63.6.2 with the system's SQLite 3.45.1 and the new store at 366a4d3d, on one virtual machine
  with 4 processors, ext4 on a virtual disk, 1,000,000 rows of 4,500 bytes made up there. Opens are the
  middle of five, speeds the middle of three. The lead has not run these programs.

  | | today's Persist | the new store |
  |---|---|---|
  | open after a close, cache dropped | 38.9 ms | 9.6 ms |
  | open after a kill, cache kept | 32.8 ms | 13.4 ms |
  | open after a kill, cache dropped | 52.4 ms | 71.9 ms |
  | most memory at the open | 21 to 27 MB | 4.7 MB closed, 13.3 MB killed |
  | most memory after 20,000 reads | 320 to 343 MB, about 40 of it allocated | 14.2 MB |
  | on the disk | 6,568 MB | 5,766 MB |
  | puts a second, 1 thread / 4 | 219 / 178, not on the disk when they return | 1,350 / 965, on the disk |
  | puts a second on the disk (`synchronous = FULL`) | 155 / 178 | as above |
  | reads a second by row id, 1 thread / 4 | 20,576 / 62,130 | 94,719 / 134,660 |
  | added to a binary built for size | 13,968,256 bytes; the SQLite backend alone 2,210,552 | 892,048 bytes |

  - **The two are not the same thing.** Persist's engine also verifies and answers what rows mean; the new
    store keeps bytes. The SQLite backend alone is the nearer relative, and step 2 puts Persist's meaning
    on top of the new store, which will cost some of this.
  - **Today a put is not on the disk when it returns** (WAL with `synchronous = NORMAL`: 4,000 puts made
    383 syncs). A power cut can take the last rows there; that is read, not tested.
  - **Today's open does not grow with the rows** (20,000 rows: 40.4 ms). The one line where today is
    faster is the open after a kill with a cold cache, where the new store reads the end of its log.
  - One put in a hundred takes 150 to 190 ms today; taken for the WAL's checkpoint, not looked into.
  - Filling today's store with 1,000 rows to a transaction: 650,000 rows in 23 minutes, then stopped. The
    new store: 58 s for 1,000,000.
  - Not measured: a power cut, a phone, Postgres. The size with SQLite built in: 15,034,408 bytes; with
    the features `host` and `postgres` 16,734,656.
  - **Where the new store's open after a kill goes, with the cache dropped** (seen with strace, 63 rows
    not in the index): about 84 ms on that day's disk, of which about 50 ms is waiting for about 1,170
    reads of single 4 KB blocks of the INDEX, one after another, 18 for each missed row. The log's end is
    85 reads and 10 ms; B8's notes are 12 small reads, 0.6 ms. With the cache kept the same open is 10
    to 12 ms. Today's Persist reads more bytes there (its WAL, 4 MB from beginning to end) and waits
    less. So the cost is the index taking in the rows it missed, row by row. Part C is asked whether a
    cheap way is in sight; nothing is owed, since the owner accepted about 105 ms for this case.
  - **What a power cut can take from today's Persist** (counted, no cut was made): the WAL is synced
    only at a checkpoint, at 1,000 pages, so every 29 to 33 puts of rows of this size. After a put the
    last 15 rows on average were behind the last sync, 32 at most. It is a bound of pages, not of time:
    if nothing more is put, the last rows stay unsynced until the system writes them out by itself. The
    new store: none, by its contract, and its simulator tests that.
  - The speeds of the table came after the opens, on stores that had grown by up to 100,000 rows; that
    holds for both, more for today's.
- **The contract of `Files` has a sentence more, from part A (A3, merged 2026-12-28):** a file that `open`
  gives has a safe name, whoever made it. `SystemFiles` did not keep that in two places: a second thread
  could be given a file before its name was safe, and on Windows a file that was found was never synced.
  The first repair (A2) held one lock during every sync and was sent back. As merged: a name that is being
  made is marked, and only who finds that very name waits; no lock is held during a sync. On a host that
  cannot sync a folder (Windows) a file is synced when made, a found file once in a process when it is
  opened with `create`, and a found file that is only read is given as it is. The contract says so, for
  such hosts only.
  - Measured by part A (ext4; two threads read 5,000 pieces while a third makes and syncs new ones):
    432,000 reads a second before A2, 198,000 to 227,000 with A2's lock, 394,000 to 433,000 now.
  - Tested by part A: 17 breaks of the code, 16 caught, and the 17th was no mistake. A copy of the whole
    suite in which every simulated disk is of the new kind (`SimFiles::names_by_file()`): no loss.
  - Read only: that the Windows rule loses nothing confirmed. It rests on the assumption that a sync of a
    file makes its name safe there. Nothing of A3 has run on macOS or Windows yet.
  - Checked by the lead on Linux after the merge: 245 passed, 0 failed, 14 ignored; the planted mistakes
    found; clippy, fmt and docs clean. **Box 6: 903,464 bytes** (892,048 before A3), so 145,112 are left
    under 1 MB, and wave 4 will take some of them.
- **Keeping the news of what an open found: not now.** Part B tried it: a fact in a space of the log's own
  for each piece of news, 1,088 bytes, about 150 bytes and one sync at an open that found something. It
  needs a call that says "seen", a reserved space, and changes in the store and the tool, and a power cut
  between the mending and the news still loses it. With the refusal above the worst case (a log lost whole
  and begun anew) is no longer mended without the caller's word. What stays told once only: a loss at the
  end of the log that only the index knew of, and damage in `tidying` and `own-first`, which the open
  mends with nothing lost.
- The power-cut simulator over the whole store, for every kind of record, a new segment, tidying and a new
  index: 100,000 cuts each, nothing lost, nothing wrong, no half commit, no erased text. `CUTS=n` in
  `tests/store_cuts.rs` is where to begin; about 330 disks a second on 4 cores.
- The six mistakes are still found, at the number of disks a plain run uses. Two are found weakly ("no
  checksum" on 3 of 5,264 disks, "the index first" on about 70 of 4,992): make the workload find them surely.
- The same with a full disk, a short write, a failed sync and a flipped bit; and the sequence "a failed sync,
  an open, a power cut, an open", which nothing makes yet.
- The index deleted at any moment: the same answers.
- 1,000,000 rows: opens in under 50 ms, under 16 MB of memory at an 8 MB cache.
- Under 1 MB added to a binary built for size, measured for the whole crate; if it is over, say what to cut.
- A short run of the whole store on `SystemFiles`, for every system the fork runs; a real process killed.
- What the code claims and no test shows (the list above): each gets a test, or the code claims less.

### Part E's round after B7, and what goes to part B after B8

On 978b678e, short round (about 5,000 disks for each of 23 kinds of work): clean. Of 11,903 disks that keep
no syncs, 15 do not open (262 before B7) and none fails at a later call (58 before). All 15 open with
`begin_lost_anew`, tell what is lost, take every kind of change, and open again without the word.

- **B10, erased text that no erasure reaches.** See above. Two ways are put to part B: bytes that a walk
  reaches by no record are written over with zeros when the walk finds them; or `tidy` learns to give up
  damage, the last segment becomes tidyable, and an erasure tidies a segment with known damage before it
  answers. The lead leans to the first, since it needs nothing from the caller.
- **B11, a sync that failed, and then the process ends.** The next open syncs `own-first` and that
  succeeds, but on Linux a sync after a failed one does not write what the failed one left. After a power
  cut the file is empty and the open tells of damage that is none (19 of 14,074 disks; nothing lost). It
  has to be written again and then synced. Part B reads every place where an open makes something safe by
  a sync alone and says for each whether it can lose what was confirmed.
- **B12.** With `begin_lost_anew` and the same salt given in the settings, old records are read again
  behind the new log and a put is refused.
- Not done by part E: the breakages of the code were not run again on B7 and D3. They come with the full
  runs.

### What step 2 needs from the store (wave 4, begun 2026-12-28)

The part "rows" of step 2 read every way today's Persist keeps and finds a statement
(`design/ceg-store/step2/ROWS.md`, branch `ceg-store/s2-rows`). Every list Persist answers is in order of a
hash, and some are paged; the store's lists are in order of arrival. So the store grows before its format
is final, which is the gain of starting step 2 early. **The full proof runs of step 1 wait for this.**

| what | why | who |
|---|---|---|
| a key with an order the rule gives: `Reading` gets pairs of a key and bytes to sort by; a page under several such keys, after given bytes | three reads of a person's rows are paged by row id (12 ms a page at 20,000 rows without it, growing with the square); the names of a family in order | C5, then D4 |
| `erase_voice(statement)`: the text of one voice | Persist deletes single voices of a bundle while the others stay; a fact that hides one would leave its text in a file | C5 (`Commit`), B9 (the log), D4 (the door) |
| `statements_from`: statement ids in order of hash | the pages of `edition2_statement_ids_since` | C5, D4 |
| `newest`: the entry with the highest number | the next first-held time; a cursor's place in the feed | C5, D4 |
| `proofs` by the rules' version, and several set in one commit | `voice_proofs` wants all of one version at start | C5, D4 |
| `put` says which statements were new | the trait answers it, and the generation moves only then | D4 |
| `Put::first_held` is a number the caller gives, not milliseconds | Persist's is in microseconds, and the last digits decide an order | D4 (words), G (the tool prints a date today) |

Order: part C pushes the change to `index::Commit` first; part B builds the log's side after B8; part D
builds the doors on both. Part E's harness learns the new kinds of work after that, and the tool the new
record. Box 5 and box 6 still bind and are measured at each merge.

**Where wave 4 stands (2026-12-28, evening):**

- **C5, the first point, is merged** (9d69c2dd): `index::Commit` gets `erased_voices`, by number and not
  by statement id, because one statement can be in the log twice (put again after damage or an erasure).
  244 passed, 0 failed, 14 ignored here; 903,976 bytes. Part C read in the log, and did not run: the walk
  takes any overwritten statement as a sign that its ROW is erased, which with single voices would erase
  the voices that stay. Part B answers that in B9.
- **D4, the three points that need nobody, are merged:** `put` returns `Vec<Kept>`, the number and
  whether this call wrote it, true also for a statement that was erased or damaged and is put again.
  `Put::first_held` is the caller's number. Checked here: 245 passed, 0 failed, 14 ignored; 903,720 bytes.
- **A damaged statement that is put again**, by part D's test, with nothing changed in the store: the new
  copy has a new number and the time of the second put; `held` goes on giving the old number; the
  statement is in the lists by key twice; and **a kept index still lists the damaged copy under its keys
  where an index made again does not**, since the rule cannot read its text, before the second put and
  after it. So box 4 ("the index deleted at any moment: the same answers") is for a log without damage,
  and PROOF.md says so. Persist's side takes a statement once by its id: the bytes and the place in the
  feed from the highest number that can be read, the first-held time the least of all copies that are not
  erased. It does not check every list of row ids against the text (about 9 times the cost), so under
  damage a row can be in such a list and gone from it when the index is made again. A known difference.
- **One commit for statements and facts together: not built, by part D's reasoning.** Two logs need two
  syncs either way, and a commit that counts only if the other log has it breaks the rule the recovery
  rests on. The rule for Persist's side is in step 2's decision 6.

### The fork's run of 1531e6d1 (A3): one test red on Windows, no Mac (2026-12-28)

Windows: 238 passed, 1 failed. `files::system::tests::no_entry_is_left_unsafe` asks that the folder above
a new file is synced; on Windows the file layer now syncs the file itself, as it was meant to. So the test
is older than the change, by the fork session's reading of the source. To part A (A4): the test says what
is expected in both ways and both run on Linux; and whether a sync at each open with `create` of a file
this process made is meant. **Repaired (A4):** the test runs for both kinds of host on every system and
says what is owed when a file is made, opened again, deleted, and found by another process; five breaks,
each caught on Linux. The extra sync is meant: one more for each name and process, not one for each
open, because remembering every made file would grow with the pieces.
Both Macs got no runner within 15 minutes, so A3 has not run on macOS yet.
The tool's comparisons byte for byte hold on Windows (24 and 4 tests).

### Where `ceg-store/step1` stands for the fork's next run (2026-12-28, evening)

One commit holds: A3 with its test repaired (A4), the lock that is let go by saying so (A5), the file
layer's 9 KB less, B8 with the tool's notes, part D's `put` that says what was new and its thread test
in three stages, C5 (format 3), part E's tests, and the measuring session's folder. Checked by the lead
on Linux: **260 tests passed, 0 failed, 20 ignored**; the planted mistakes found (6 and 7); clippy in
three feature sets, the macOS target without redb, fmt and docs clean; **898,216 bytes** for box 6.
None of it has run on macOS, and on Windows only what was in 1531e6d1.

Still to come before part E's full proof runs: B9 (the record of one erased voice) with its door and the
tool's record, B10, B11, B12, B13, the doors on C5's reads, and the check that takes a rule.

**Box 6 was counted too small, found by part D (2026-12-28).** `tests/proof_size/with.rs` is meant to
call every function of the store, and it did not call C5's reads, so the linker left them out. The
898,160 and 898,216 above are therefore too small; the second went to the owner in a report and is
corrected in the next one. With the new doors called: **911,224 bytes** (the lead's measurement on the
commit that has part D's doors), so 137,352 are left under 1,048,576 and 88,776 under 1,000,000, for B9,
B10, B13 and `erase_voice`. **A rule for every part from now on:** a door that is not called in that
file does not exist for box 6, and whoever adds a door adds its call there in the same commit.

**The store's doors on C5's reads are merged (D4, points 5 to 8):** `rows_under(keys, after, limit)`,
`statements_from(from, limit)`, `newest()`, `proofs(rules, after, limit)`, `set_proofs`. All the reads
ask the index alone. `set_proofs` keeps all of one call or none (a power cut after each of its
operations, 24 disks each), and asks for some hundreds at once, not all. `rows_under` and
`statements_from` differ between a kept index and one made again while a statement is damaged, like the
lists by key (read, not tested for these two). Who uses `newest` and reads the text next makes two
calls; between them the row can be erased, and the text is then `Erased`, never missing. Checked by the
lead with the tool's work for format 3 and part E's tests: **268 passed, 0 failed, 19 ignored**; the
planted mistakes found; clippy in three feature sets, the macOS target, fmt and docs clean.

**B9 to B13 are pushed, not merged yet** (`ceg-store/b-log` at 0b6949ee; part B's full report and its
run of the whole suite on that commit are still to come). `Log::erase_voice(row, number, at, rule)`
gives a commit with `erased_voices`; the other voices of the row stay; twice is once. The record is
kind 5. The statements may begin behind number 1 if a note `log-first` says so. A log written before is
read as before; a program from before B9 takes a kind 5 for damage. Part D builds the door
`Store::erase_voice` on it now, and part G the tool's reading of it.

**C6, the walk for a check, is pushed** (`ceg-store/c-index` at ea269561): `Index::lines(table, f)` over
nine tables, behind the feature `check`; `index::FORMAT` is public. With the feature off the machine
code is the same; a program that calls the walk gains about 8.7 KB. A plain `cargo test` does not run
it: the lead's checks and the fork's workflow need one run with `--features check`. Part G builds the
comparison on it. From part C, for later and from reading only: the open after a kill on a cold disk
could read ahead (a few threads look up the missed rows' keys, so the blocks come at once), which
writes nothing and so risks no wrong answer; keeping the missed rows in memory until a flush it would
not do, since every read would then join two indexes.

**The fork may use side branches** (the owner's answer, 2026-12-28): test runs may be pushed to branches
named `ci/...` of emooreatx/CIRISPersist, one branch for each commit, never a second push to a branch
whose jobs have a runner. Still no pull request, no tag, no manual run, nothing in CIRISAI.

### A lock that nobody holds, for a moment (found by part C, repaired by part A, 2026-12-28)

`proof_system::the_workload_in_a_folder_of_the_system` failed once with `Locked` at an open right after a
close: 1 of 25 runs of the whole file, 0 of 12 with one test at a time. Part C's reading, not shown: other
tests start child processes meanwhile, and a child holds a copy of the lock's file between fork and exec.
So a program with several threads that starts a child in one and opens a store again in another can be
told `Locked` though no other process has the store.
- **Shown by part A:** a new test (`tests/sim_lock.rs`: three threads start children, one takes and drops
  the lock, for 3 s) failed on the old lock in 3 of 3 runs: `Locked` right after a drop about 3,600 times
  in 2.2 million takes, held for 1.4 ms at the longest. `proof_system` failed in 3 of 52 runs there.
- **Repaired without a clock (A5):** the lock was let go only by closing its file, and on Unix it stays
  held while any copy of that file is open. An explicit unlock counts for all copies at once. The lock
  now unlocks when it is dropped, and only the process that took it does so, since a forked child that
  dropped its copy would else unlock its parent's store. After it: `Locked` 0 times in 3 runs of about
  2 million takes; `proof_system` 0 of 105. Cost: one system call at a close, 136 bytes.
- What stays: a process that is KILLED while it starts a child leaves the lock held until that child's
  own program begins. The next try works. No waiting was built for it.
- Windows: read, not run. A child gets a handle only if it was made inheritable; but Microsoft says of
  a closed file's lock that how soon it is let go "depends upon available system resources", and advises
  to unlock. So the same repair is right there, and the new test runs on all three systems in the fork.

### C5, decided: the index holds no text, not even a part of one

Part C built the rows under several keys in order of their row id (`Reading.by_row`, `rows_under`), the
statements in order of their id, the newest entry, and proofs by rules with `set_proofs`. It did NOT
build an order by bytes the caller gives, and the lead agrees: those bytes would be text of a statement
in the index's file, redb leaves freed bytes in its file, and an erasure could not take them out for
certain. So the distinct texts of a family stay with the caller, as `ROWS.md` section 3 has it.
- **What of the caller's bytes stays in plain in the files after a removal** (parts C and D; a test of
  part D looks through the files): the KEY of an own fact, in the index's file and in the log of facts,
  where it is in the record's head and in the record of the delete until `tidy_facts` drops that
  segment (its value is gone when `change` returns); and the bytes of a proof, in the index's file. So
  a caller puts nothing into a fact's key that has to be gone some day, and a proof does not quote its
  statement. Persist's layer keeps to both by its plan (ids and hashes as keys; a proof is the text of
  the rules). The words of `change`, `set_proof` and `erase` say it.
- **Merged** (2026-12-28). Checked by the lead after the merge: 255 passed, 0 failed, 15 ignored; the
  planted mistakes found; clippy, the macOS target, fmt and docs clean; **898,160 bytes** for box 6. The
  new reads are compared with the model inside tests that were there; the store has no doors on them yet.
- Cost, by part C, 1,000,000 entries with two such keys a statement: 94 bytes a statement more in pages
  (+16%), +26% written at a flush, the open after a kill 5.5 ms in place of 2.1. Format 3.
- 127,719 power cuts with all counts 0; 9 planted mistakes, each seen to fail. Not run on macOS, Windows.

### A hole in the locks' gate, found by part D (2026-12-28; a known limit, see D5 below)

`Turns` makes a writer wait twice: for its turn, at a `Mutex` in front, and then for the `RwLock`. Once it
has its turn each reader gets in once at most, and that holds. But on the way to its turn readers go
through the same `Mutex`, and std promises no order there on any system: a reader that comes back at once
can take it again and again before the writer has woken.

- Measured by part D with a copy of the lock alone, 3 readers: 44,498 reads passed one waiting writer, and
  279,617 with 8 busy threads beside; the writer's longest wait for its turn was 2.6 ms and 19 ms. With
  readers that hold the lock 20 us or more and nothing else busy: 1 at most. So it needs very short holds
  or a loaded machine, and the harm is bounded in time by when the writer wakes, not in count.
- Whether this is what the Intel Mac showed (a put of 0.25 s) is not known: a writer the system has put
  to sleep looks the same. The thread test now prints three stages for the longest change of each kind,
  and how long a thread that only sleeps was held up, so the next run on the fork tells the machine from
  the hole. A test for the repair is in `src/turns.rs`, ignored, and fails today.
- **D5, decided: the lock stays as it is, and the hole is a known limit.** Part D built two repairs on
  `ceg-store/d-turns` (not merged, kept): a middle way (a reader that sees a writer coming sleeps until
  one writer has come in) and a strict queue. Both close the hole; the test for it passes with both.
  Puts a second with `store_measure`, 4 processors, three runs each, old / middle / queue: without
  readers and with 1 reader the same within the noise, idle and with 8 busy threads beside; with 8 busy
  threads and 4 readers about 465 / 280 / 205. So the middle way costs about 40% of the puts there and
  the queue about 55%, and the longest put gets 7 ms shorter at best (31 ms to 24 ms). Reads are the
  same with all three.
- It opens again only if a real machine shows the hole: a long wait for the log with many reads while a
  thread that only sleeps was hardly held up. Reads meanwhile alone do not prove it (the middle way still
  showed 17 and 25 during one put on a busy machine). The fork's workflow prints the count inside the
  lock on each system, in a step that may fail.
- A tidying lets hundreds of reads by on every system. That is within what the gate allows: one tidying
  after the other over all segments, each taking the log at its beginning and its end.

### B8, the note of the newest segment (merged with the tool's change, 2026-12-28)

Checked by the lead on the commit that holds B8, the tool's notes, part A's smaller file layer and part
D's test printing: 255 tests passed, 0 failed, 15 ignored; the planted mistakes found (6 and 7); clippy in
three feature sets, the macOS target without redb, fmt and docs clean; **895,568 bytes** for box 6.


Two small files, `newest-log` and `newest-own`, one for each log, written and synced when a new segment
begins, after its header and before its first commit. An open from nothing goes as far as the note says,
tells of every missing segment, shows what is sound behind a gap, and gives no number twice. Files lost at
the end are told of now. Cost: 1,216 bytes of program; 2 writes and 2 syncs for each new segment; 10 reads
at an open, with no difference in time seen.

- Tested by part B: 30,640 disks of `log_twice`, 30,000 of lost files (18,341 with 8 or more in a row),
  120,000 power cuts; 13 breaks of the code, 12 caught, and the 13th was a condition that did nothing and
  is taken out. On disks that keep no syncs, 13 of 13,478 do not open (15 of 13,981 before).
- **Still not told, and kept as known limits:** the end of the LAST segment cut off with the index gone
  (part B's half way, a note of the length at each flush of the index, is not built); where a note is lost
  together with segments, those at the end and what lies behind 8 or more in a row.
- Part E's test of lost files on B8, in a scratch copy: of 32 cases 26 were wrong before and 10 are now;
  all 22 that B8 claims are right, the numbers given twice with the index kept among them. The 10 left
  are B13's.
- The tool (part G): `check` prints the noted number for each log and whether the files agree, tells of a
  missing newest file and of a lost note, and names each segment file behind a log's end. 1,000 power
  cuts, 1,200 wrong bits and 3,000 hurt disks compared with the store; 8 planted mistakes, each found,
  the eighth after a check was added for it. One difference is let pass: an erased statement whose mark
  is damaged and whose erasure's record is lost is "erased" to the store with its index and "damaged" to
  the tool; neither shows text.
- **B13, new:** a segment lost in the middle with the index KEPT is told only when a read meets it. With
  the note an open knows which numbers must be there, so it asks for each file and tells of each that is
  missing, if that costs under 1 ms at 100 segments.

### B10, decided: what no record reaches is written over

Bytes that a walk reaches by no record are written over with zeros and synced when the walk finds them.
Part B's reasoning, from reading: a record is in the index only if a walk could read its head, so then
every statement in the log either has its place in the index, where an erasure reaches it even if it is
damaged later, or its bytes are gone. The other way (a `tidy` that gives up damage) does not hold the
promise, because an open that keeps its index does not read the log and would not know of the damage.

- Only bytes that are no record. A record with a sound checksum of a kind this program does not know is
  not garbage: a newer program's records survive an older one.
- **A log begun anew with `begin_lost_anew` leaves nothing of the old log in a file.** Its sound old
  segments hold texts that no index knows, so no later erasure would reach them. The open removes them,
  and what a power cut brings back is met by the rule above. The words of `begin_lost_anew` say that this
  ends any rescue, and that the tool's `export` is the way to keep what is left before the word is said.
- **The price, written down:** a text behind a head with one wrong bit could be got out by hand today and
  cannot after this. A wrong read that passes (the same wrong page read twice) makes zeros of something
  that was sound on the disk; part B knows no way to rule that out through the file layer.
- **Not built now:** part B's proposal to try each bit of a damaged head the other way round before
  giving it up (about 1,000 tries, only where there is damage), which would bring back a head with one
  wrong bit. A lost statement is "missing, put it again" for Persist and its peers send it again.

### The tool and format 3, and a check that takes a rule (decided 2026-12-28)

Part G read C5: without a rule the tool cannot compare the new table by row with the log, as it cannot
compare names, keys and rooms today; `check` says "not compared" for them.
- The tool: a sound head of another format is a note and exit 0, and says plainly that the index was not
  checked; for an older format "the next open makes a new one", for a newer one "use a newer tool".
  `check` compares `statements_from` and `newest` with the log in full, and holds proofs against
  themselves. `show` says of a statement whether it has a proof and under which rules, and gives the
  rows under a key in order of their id; `list --by-id` goes by the log.
- Done by part G at 28e6d0ff (to be merged). An index that lies in one thing at a time, 16 lies: each
  is told. On real files, 1,500 blocks altered under a right checksum: 495 are seen; on 5 nothing but
  the two new reads saw it; the comparison of proofs has so far found only planted lies; **about 1,000
  are seen by nothing**, some in free pages and some in tables the tool cannot read. A fault of the tool
  itself was found and repaired: redb's error text can hold raw bytes of the file, and the tool printed
  them.
- **The check that takes a rule is built (part G, `src/check/`, with part C's walk):**
  `Anew::of(&log, Some(&rule))` reads all of the log, and `compare(&index, &mut answer)` gives for each
  table "full", "partly" or "not, and why", and the differences as values. With the rule: voices,
  statements, names, keys, rooms, who waits and facts in full, both ways; rows in order where a
  statement is not erased; proofs not, since the log knows nothing of them. There is no "is sound". It
  takes a `Log` and an `Index`; a door on `Store` for an open store is part D's next piece (D6).
  Counted by part G: of 1,500 blocks altered under a right checksum 576 are seen with the rule, 748 lie
  in blocks nobody reads, 176 are read and change no entry, and 0 change something that is not
  compared. Of 6,000 single wrong bits, 460 changed what the index has, and all 460 are found with the
  rule (452 without). No false difference on 1,376 indexes after power cuts.
- The crate is its own dev-dependency with `check` on, so `cargo test` runs the comparison's tests, and
  **no test runs with the feature off**. Accepted, since the feature only adds code; part G adds a test
  that fails if anything is compiled only with the feature off.
- A warning from part G: on a damaged index redb can panic while it unwinds from another panic, which
  aborts the process. The tool keeps the index in `ManuallyDrop`. Asked: under which damage exactly.
- **A check that takes a rule, behind a feature `check` of the library that is off by default** (so box 6
  pays nothing): part G moves the tool's comparison into the library (`src/check/`) as a function that
  takes a `Rule`; part C adds a walk over whole tables to `Index` (C6), without which the comparison
  finds an entry that is missing and not one too many. Persist's layer calls it in step 2 with its rule,
  in tests and after the long side-by-side runs. Its answer says which tables it compared in full, which
  one way and which not at all.

### The side-by-side test, first report (part "beside", 2026-12-28)

`tests/beside.rs` on `ceg-store/s2-beside`: a world of random admissions into two stores, every read
compared. Each store has a process of its own, because Persist keeps readings in memory for the whole
process and two stores in one pushed each other's out. The clock is given everywhere, and one seed gives
keys, names, nonces and salts. A close can be a kill of the process.
- First worlds on SQLite in memory against SQLite in a file: 1,500 to 2,000 steps without a difference,
  about 40 reads a step on each side, 30 to 45 steps a second for one world. Not yet: the planted
  differences, the long run.
- **Two values are not compared as values, by right, and the test names and counts them:** the
  generation's random token, and the address of a sealed envelope (sealed under a random key; it shows in
  a tombstone's reference and so in a purge's digest). Compared instead: whether the token moved and is
  the same when asked twice; the rows the envelope is of, and that the digest is the one its tombstones
  give.
- At 30 to 45 steps a second a world of 1,000,000 steps takes 6 to 9 hours. How the last pass target of
  step 2 is run is decided when the part reports its long run.

### The tool after B7 (G2) is merged

`list`, `show` and `export` open a store that refuses to open (a lost log), in memory only, with
`begin_lost_anew`, say on the error output which log is lost, and give what is left. `check` names each lost
log as damage and checks the rest. The tool no longer blames a sound index for what the log lost, knows the
salt that one log keeps for the other, and takes a folder with only `own-...`, `own-first` or `tidying` for a
store.

- Tested by part G: 6,000 hurt disks, 941 of them refused by the store. The tool names a lost log exactly
  where the store refuses, and where the store tells of damage `check` does too. Nine planted mistakes, each
  found. The folder is compared byte for byte before and after each command.
- Checked by the lead on Linux after the merge: 239 passed, 0 failed, 13 ignored; the planted mistakes found;
  clippy, fmt and docs clean; 892,048 bytes, unchanged.
- Only read: the tool always says `Synced` for its files, so on a disk that keeps no syncs it can say "lost"
  where the store would go on. With only `bytes/` left it says "no store in this folder".
- Open, for after B8: the tool goes by the log's end as the store does. Once B8's note is in, the tool learns
  it, and `check` can name each segment file beyond the end, since the tool can list the folder.

## Step 2: the statement layer on the store

**Begun on 2026-12-28, at the owner's word ("Start step 2 now"), before the tag `v63.8.0` is out and before
Postgres has left (#1390).** So step 2 starts from Persist 63.6.2, on the branch `ceg-store/step2`, cut from
`ceg-store/step1`. When the tag is out, step 2 is moved onto it. Three rules keep that move cheap:

- New code goes into new files. Each line changed in a file that exists is listed in
  `design/ceg-store/STEP2.md` under "Touched lines", with the reason.
- **Nothing in `src/ask` changes**, as the issue says. Two store traits have their SQLite and Postgres
  versions inside `src/ask` (`TreeCacheStore`, `RemovalAckStore`); the new versions live in `src/store/ceg/`.
- The `Postgres` arm is left as it is. Nothing of step 2 is built or tested with Postgres.

Step 1 goes on beside it on `ceg-store/step1`. The lead merges `step1` into `step2` after each merge there.

### What was read in Persist 63.6.2 before this plan (read, not run)

Three surveys by the lead's read-only agents. The counts are by a script over names, checked by hand in part.

- **The traits a backend has.** `FederationDirectory` (`src/federation/mod.rs:1208`): 246 functions, 207 of
  them with a body in the trait, and many of those bodies answer "unsupported". `BlobStorage`
  (`src/federation/blobs.rs:1556`): 101, two with a body. These are the issue's "two store traits". Beside
  them: `Backend` (`src/store/backend.rs:56`, 23 functions) and about 20 small traits that only this crate
  can see (`BlobFloorStore`, `BlobWriteStore`, `TreeCacheStore`, `RemovalAckStore`, `ManifestBlobs` and
  others). SQLite's versions are 24,614 lines in one file.
- **What is called.** From `src/ask`, `src/present`, `edition2` and the engine: 91 functions of
  `FederationDirectory`, 21 of `BlobStorage`, 12 of `Backend`. 176 of the first two have no caller at all,
  which agrees with the issue's 177. This counts direct calls by name. Helpers elsewhere in
  `src/federation` call some more, and the engine calls functions of the SQLite type that are in no trait
  (`pinned_blob_bytes`, `set_admission_gate`, `repair_minter_sentinel`). **So the true list comes from
  running, not from this count** (the shell, below).
- **How a backend is held.** A closed list of two, `BackendDispatch { Postgres, Sqlite }`
  (`src/engine.rs:135`), made from an address by `build_backend` (`src/engine.rs:9581`: `sqlite://...`,
  `sqlite::memory:`, `postgres://...`). `src/ask` takes any type that has the traits and never looks at the
  list. The list is named on 97 lines of `engine.rs`, 8 of `src/engine/*` (six copies of the macro
  `on_backend!`) and 132 of `src/ffi/pyo3.rs`.
- **One function, one commit.** There is no transaction in the traits: each function takes one planned
  value and commits inside (`put_edition2_statement(&AdmittedRow)`, `put_edition2_genesis` for a bundle,
  `put_fold_record`, `store_planned_blob`). One admission can be several commits. SQLite runs in WAL with
  `synchronous=NORMAL`, so a power cut can lose its last commits. The new store syncs each one.
- **What triggers do.** `edition2_generation` and the list of the last 4,096 changed rows are kept by SQL
  triggers on the statements' table. No Rust code does it. The new backend has to do it itself.
- **Tests.** Tests have no one place where they get a store. `"sqlite::memory:"` is written 505 times, in
  155 files of `tests/` and 16 of `src/`, most often in a copy of a macro `both!` (51 copies). By a static
  count about 500 tests in `tests/` and 40 in `src/` open a store by an address, and about 300 open SQLite
  directly and follow no address. No test compares two backends answer by answer; the nearest is
  `tests/scan_index.rs:283`. A random test over both backends once existed
  (`src/federation/substrate_machine.rs`) and is gone.
- **Blobs.** Bytes are in a column of SQLite (`federation_blobs.bytes_inline`), at most 1 MiB each by
  default; a chunk of a file is 512 KiB. The receiving functions take the bytes whole
  (`Engine::put_file_bytes`, `put_file_chunk`). The checks of a chunk against its manifest are in
  `src/ask/chunks.rs` (`put_chunk`), which takes the bytes whole too. `get_blob_range` is in the trait and
  nothing calls it. Each range read and each `has_blob` is a write there (a counter). An erasure is a
  `DELETE` with `secure_delete=ON` and a cut WAL. `adopt_blobs` is a name of Edge's port, not of Persist.

### What Edge's session said about its suite (2026-12-28; it measured the first point and read the rest)

- **The suite.** In the root of CIRISEdge: `cargo test --lib --features "transport-reticulum mesh-harness
  test-anchor" store_port::`. 235 tests, 224 passed and 11 ignored, 267 s after the build, on 4 cores. 211
  of them go through the adapter over a real Engine. The adapter is driven from other tests too, so the
  whole proof is the whole library suite, about 15 minutes. Eight tests (`live_receipt_tests`) fail there
  today for a cause nobody has traced, before and after any of this work.
- **A build of Persist from a branch.** Edge names Persist by a git tag, with the features `sqlite`,
  `encrypted-kv`, `host`, and `test-anchor` for tests. A `[patch]` to a path does it. Cargo refuses a patch
  to the same git source, so a path, or a branch in another repository. The Kernel comes in through Persist.
  CIRISVerify is pinned at v27.0.0 there: if step 2 moved Persist's CIRISVerify, the signer types would not
  meet. Step 2 moves no dependency of that kind.
- **How it chooses a store.** By an address that Persist parses, in nine places: `sqlite:///<path>` and
  `sqlite::memory:`. With `ceg-under-test` (decision 3) none of the nine has to change.
- **One place looks at the backend.** `with_backend!` in Edge's `store_port/persist/blobs.rs:481` takes
  `BackendDispatch::Sqlite` and answers "unavailable" for any other, for four things: `inline_bytes_cap()`,
  and `ask::blobs::get`, `has`, `cut_if_withdrawn`. **Decided: Persist gets an Engine door for each of the
  four (part P), so that Edge stops looking at the backend.** They work on SQLite today.
- **What Edge has when it receives.** The blob's id and its whole length, before the first byte. Records of
  at most 16,384 bytes in order; a blob of at most 1 MiB + 4096 bytes. A receive belongs to a pull and stays
  open over a gap of seconds when a stream is cut. An abort is common and has to be cheap. After a power cut
  Edge begins that blob again from byte 0.
- **How Edge's adapter keeps a blob today** (its `adopt_blobs(row, items)`, read by Edge's session). It has
  the row, the blob's id and the bytes. A row whose bytes are kept inline: `put_file_bytes(row, bytes)`. A
  chunked row: it reads the whole list of chunks (`file_chunks(row, 0, 1 << 20)`) to find every position
  that names the digest, and calls `put_file_chunk(row, seq, bytes)` for each. A manifest arrives as Edge's
  own bundle of manifest and head and goes to `put_file_manifest`. To serve, it has the id alone:
  `ask::blobs::get`, the stored bytes by digest.
- **The key of a receive, decided from that (2026-12-28):** `begin` takes the row, the blob's id and the
  declared length. One door for inline bytes and for a chunk. At `finish` Persist hashes what came and
  refuses bytes that are not the declared id, then finds the place itself: inline, or every position the
  manifest names the digest at. So the read of the whole chunk list leaves Edge. The manifest does not go
  through this door; it stays on `put_file_manifest`. The range door is keyed by the blob's id alone and
  gives that part of what `ask::blobs::get` gives, and nothing where that gives nothing.

### What the lead decided

1. **The new backend lives in the Persist crate**, in the new folder `src/store/ceg/`, behind a new feature
   `ceg` that is off by default, with `ceg-store` as a dependency by path. It cannot be a crate of its own,
   because the small traits are visible in this crate only.
2. **It is a third entry in the list**: `BackendDispatch::Ceg`. Its addresses are `ceg://<folder>` and
   `ceg::memory:`. `ceg` and `pyo3` are not built together, and a `compile_error!` says so: the Python
   surface leaves in step 5, and its 132 lines get no third arm.
3. **Tests are pointed at it in one place.** A second feature, `ceg-under-test`, which is never part of a
   release, makes `build_backend` open the new store where a test writes an SQLite address. The 155 test
   files stay as they are, so nothing collides with 63.8.0. The box "every test that takes a store address
   also runs on this one" is then one command.
4. **The shell comes first, and it counts.** Before any function is written, the new backend has every
   function, and each answers the error "not yet: <its name>" and notes the call. The tests that take an
   address are run on it once. That gives the true list: which functions are reached, and by how many tests
   each. It also gives the number to watch from the first day: the tests that pass on the new store, of
   those that take an address.
5. **One file for each group of functions.** In Rust a trait's version for a type is one block, so eight
   sessions would collide in it. The shell writes that block once, and each function in it hands over to a
   function of the same name in its group's own file. After that a part changes its own files only.
6. **What goes where in the store.**
   - A statement is one `Put`. A bundle (a genesis) is one `put` of several, so one commit.
   - What a statement is found by (its family, key, author, address, what it names, its room) is read from
     its bytes by Persist's `Rule`. That is one file with one owner, the part "rows". Nothing of it is
     stored a second time. A part that needs one key more asks that owner.
   - What changes and is not a statement (fold records, tombstones, purge executions, hints, the halt,
     grants and keys) is a fact of this device: `Store::change`, each kind in a `Space` of its own. The
     spaces are listed in `src/store/ceg/spaces.rs`, one line for each, kept by the shell's owner.
   - ~~The generation is the store's own count of commits, and "changed since" is `feed`.~~ **Changed after
     the map of reads:** SQLite's counter moves for a new voice, a deletion and a merge of receipts, and
     not for a statement put again nor for a fact. `feed` shows only the first, and a count of commits
     would move for every fact and every tidying and throw away kept answers each time. So the backend
     keeps the token and the last 4,096 changed rows in memory. They begin anew at each open, and a reader
     with an older token is told "cannot say", which today's callers handle. **The token is a new random
     one at each move**, never the same twice in one store or in two stores of one process: Persist's
     caches find what they keep by the token alone and never look at the count (`Scan::kept`,
     `src/ask/rows.rs:1529`), and SQLite makes a new one at each move too. (The lead first wrote "one for
     each open"; the part "rows" caught it. With that, the first cached answer would have been served
     until the next open.) The side-by-side test compares whether the tokens change together and the
     count's movement within one open as a number, and counts "after an open the new store cannot say"
     under a name of its own: the one difference allowed there.
   - **The bytes of a held statement can change.** Receipts are in the unsigned header; when a later copy
     brings new ones SQLite writes the held bytes again and moves the statement in the feed. The store
     keeps the first bytes. So the merged receipts and the new place are one fact, put together with the
     log's bytes at a read. An erasure of the row takes that fact away in the same call.
   - Bytes are pieces: files named by their SHA-256. Small ones may go into the log later, if the four
     syncs of a small file (0.77 ms against 0.15 ms, measured in step 1) show in a real figure.
   - An erasure is `Store::erase`, and `remove_piece` for bytes. After it returns the text is in no file.
   - **Where SQLite writes two kinds in one transaction** (a statement and a fact, or a fact and bytes),
     the store's `put` and `change` stay two commits. **Decided with part D:** a fact that can be worked
     out from statements is written AFTER them, together with one more fact, "worked out up to number N",
     and an open does the rest again from `feed(N)`. A fact that cannot be worked out is written BEFORE
     the statement. Nothing hangs on `new`: after a power cut and a retry, `put` says "not new". Each part
     says for each such place which of the two kinds it is.
   - No rule about who may do what goes into `src/store/ceg/`. It translates, and nothing else.
7. **The same answers, not better ones.** Where SQLite's answer looks wrong, the new backend gives the same
   one and the part writes the case down. An example: `put_attestation` answers "unsupported" in both
   backends today, and `edition2/typed.rs:801` calls it.
8. **The doors for Edge get their agreed shape now, and their inside in step 3.** Receive in steps is
   `begin` (the row, the blob's id, the declared length), `write` in order, `finish` with today's
   verdict, `abort`. In step 2 the inside gathers the bytes in memory, at most the declared length and at
   most today's cap, and hands them whole to today's doors (`put_file_bytes`, `put_file_chunk`) at
   `finish`, because the checks are in `src/ask`. So nothing is kept before the checks pass, on either
   backend, and Edge does not change a second time when the inside becomes a writer into a piece. Serve by range is a new door of the engine
   that never serves what today's read by digest would not. Both are built on SQLite first, in a new file
   `src/engine/piece_doors.rs`, and run on the new backend when its blobs are in. `put_file_chunk` and
   `file_chunk` stay beside them.
9. **Not in step 2:** Postgres; the Python surface; the about 300 tests that open SQLite directly (they are
   listed with what each one tests, for step 5); anything in `src/ask`; rooms kept ready (step 3); a `Files`
   for a node built for `wasm32`, which its host would have to give.

### What the map of reads found (part "rows", 2026-12-28), and what was decided on it

- Every list is in order of row id or statement id, except the feed, and `after` is always left out of
  the page. An erased row answers as if it had never been held. `RowSelector` has 10 kinds; 26 was the
  number of cases in `tests/scan_index.rs`.
- A usual statement goes under 4 keys, one about somebody else under 6. No read of step 2 uses the
  store's `room`. **For step 3:** a row of a "follows" family names no room in its bytes, so a room's rows
  cannot come from the rule alone.
- **A damaged record** has no like in SQLite. Decided: the statement is missing in reads that give bytes
  or heads, a put writes it again (the store does that already, with a new number), and the backend writes
  one warning line with the statement's id.
- **`edition2_rows_naming` after `purge_delete_tombstoned_statements`** still answers a deleted row in
  SQLite, because that function leaves the names. Nothing calls it. Decided: not copied; written down.
- **SQLite trusts the fields a caller gives; the new store reads the bytes.** A test that puts an object
  with made-up bytes will differ. Such tests are listed when the count shows them, and decided one by one.
- For the part "erase": a stub kept as a fact has to be written before the text goes;
  `purge_drop_tombstoned_row` leaves the fold record today where the two `drop_` functions delete it.
- A genesis writes no fact: `plan_keys` fills nothing since v62. Its erasures go first, as in SQLite,
  because the plan drops a voice only for one that is new.
- **`drop_held_row` is the one place where neither order of text and fold record is mended by the next
  call.** Decided, for the part "erase": a fact "row R is being dropped", then `erase`, then one `change`
  that deletes the fold records and the note; an open finishes every note it finds. Three commits for a
  rare call.

### The doors for Edge, first round (part P, 2026-12-28; branch `ceg-store/s2-doors`, not merged yet)

Built on SQLite in `src/engine/piece_doors.rs`, with two touched lines in `src/engine.rs`: a receiver for
a chunk by its number, one for a file's inline bytes, and a range of a chunk. 16 tests pass (8 in memory,
8 on a file); 19 breaks of the doors, each caught by a test. After each failure the tables' row counts
are compared and the files are searched for the bytes.

- **Found:** `get_blob_range` alone would serve the bytes of another file where a chunk's bytes are that
  file's clear manifest, and `file_chunk` gives nothing there. A test shows it. The door asks the blob's
  kind first. Nothing calls `get_blob_range` today. The part "blobs" must keep this answer.
- Decided by part P and kept: two receivers for one blob are allowed, since a refusal would let one
  stalled sender keep a chunk from everybody; Edge limits their number and their time.
- **Second round, done:** one receiving door keyed by the blob's id, `begin_blob(row, id, declared)`,
  for a file kept as one blob and for a chunk; `blob_range(id, from, len)`; and the four small doors
  (`inline_bytes_cap`, `blob`, `has_blobs`, `cut_withdrawn_file_blob`). The first two receivers are gone;
  nobody used them. `begin_blob` says at once: here already; no file row; the id is the stream's address;
  withdrawn; no manifest yet (a deferral; today's door carries no time, so Edge sets it); not named;
  another length; over the cap. 18 tests pass (9 in memory, 9 on a file), each verdict compared with the
  old way; 26 breaks of the doors, 25 caught at once, and the 26th showed a test that read the same
  backwards and is corrected.
- **Three answers differ from Edge's own way today**, all written in `EDGE_DOORS.md`: a withdrawn chunked
  file is "withdrawn" where the old way defers without end; a length over the cap is refused before the
  bytes come; an id a one-blob file does not name is "not named" before the bytes, not "not the address"
  after.
- `begin_blob` also says "here already" before a byte is sent, with the answer the whole door gives
  (third round; 20 tests, 30 breaks, each caught). So a blob held since before the cap was lowered is
  "here", and that difference from the whole door is gone.
- **A fault of today's Persist, found on the way and shown by a test on SQLite:** two public files with
  the very same bytes, cut alike, have the same clear manifest. `federation_dag_chunks` has the key
  (manifest, seq) and ignores a second insert. For the second file `put_file_manifest` answers "stored",
  `file_manifest` then gives nothing, and its chunks wait for ever. The test pins today's answer
  (decision 7); whoever mends the fault changes it. The part "blobs" has to know. No issue is opened.
- `cut_withdrawn_file_blob` gives the answer of today's call: it knows this device's keys only where the
  caller runs in their scope, and outside it the author's own withdrawal waits and nothing is cut. Its
  sister door for chunks sets the scope itself. **Edge's session read its own call: it runs inside the
  scope**, so nothing is cut wrongly today, and the door stays as it is.
- **Merged into `ceg-store/step2` at 5a806bfa** (2026-12-28). Checked by the lead with Edge's features:
  the 20 tests and `own_copy`'s 6 pass, clippy clean, `cargo check` clean with `sqlite` alone. The whole
  suite of the main crate was not run on it.
- **Edge's session moves its adapter on a branch of its own fork**, with Persist pinned at the commit
  5a806bfa: first the four small doors, then `adopt_blobs` over `begin_blob`, then the read, then its
  puller. It sends what its suite says, with every verdict that differs. **So the history of
  `ceg-store/step2` is never rewritten:** the move onto the tag `v63.8.0` is a merge, not a rebase. The
  doors are in no tag, and a tag is the owner's to ask for.
- For the part "blobs": `begin_blob` reads the whole list of a row's chunks at the beginning and again at
  `finish` to find the digest's positions. The new backend wants an index by digest there.
- **Edge on the doors, its steps 1 and 2 of four** (its branch `store-doors`, Persist pinned at
  5a806bfa; reported by Edge's session, not run by the lead): the adapter names no backend any more, and
  `adopt_blobs` goes through `begin_blob`, `write`, `finish`. Edge's `store_port::` suite: 224 passed,
  0 failed, 11 ignored; 194 more through the adapter pass. Six chunked-file tests that need a live peer
  do not reach their 45 s limit, on the tag as well, so they are not laid on the doors; Edge times them.
  **Four verdicts differ from the tag**, each with a test of Edge's: a chunk of a withdrawn chunked file
  whose manifest this node never held is refused by name, where the tag deferred it without end; a named
  digest offered with another length is refused before the bytes; a chunk the manifest names at two
  places is kept at both by one adopt; a digest the manifest does not name is refused at `begin`.
- Open with Edge: what `cut_withdrawn_file_chunks` answers at a room member's node. Through the door for
  one blob a chunked file's manifest answers "false" there, which is the wrong door answering. If the
  right door does not cut there either, it is today's rule in `src/ask` and a question for the owner.
- On SQLite a range read loads the file row and writes a counter each time: 32 of each for 512 KiB read in
  steps of 16 KiB. Edge can read larger parts.

### The parts

| part | branch | owns | starts |
|---|---|---|---|
| S, the shell | `ceg-store/s2-shell` | the feature and the dependency; `src/store/ceg/mod.rs`, the trait blocks, `spaces.rs`; the third arm in `engine.rs` and `src/engine/*`; the addresses; the test switch; the count | now |
| P, the doors for Edge | `ceg-store/s2-doors` | `src/engine/piece_doors.rs` and its tests, on SQLite | now |
| rows | `ceg-store/s2-rows` | `rule.rs`; statements in and out; the `edition2_*` reads; heads; the generation | now: the map, `design/ceg-store/step2/ROWS.md`, with what the store's API lacks; the code after S |
| fold | `ceg-store/s2-fold` | fold records and their reads, the key projection, roster proposals | after S |
| erase | `ceg-store/s2-erase` | dropping, tombstones and purge, with a look through the files after each | after S |
| keys | `ceg-store/s2-keys` | keys, people, attestations, grants, the content keys | after S |
| blobs | `ceg-store/s2-blobs` | `BlobStorage` over pieces, the small blob traits, streams and chunks; then P's doors on it | after S |
| rest | `ceg-store/s2-rest` | `Backend`'s functions, hints, the halt, seals, receipts, and what the count shows beyond the groups | after S |
| beside | `ceg-store/s2-beside` | `tests/beside.rs`: random admissions into two stores, every read compared | now, with SQLite on both sides and planted differences; the new store's address when it exists |
| Edge's suite | `ceg-store/s2-edge` | `StorePort`'s suite run on a build from the branch | when Edge has said how it is run |

Started on 2026-12-28: S, P, rows (its map) and beside (on two SQLite stores). Part P measured a first
build of the main crate with one test file at 2 min 39 s (feature `sqlite`, no debug information, 4 cores).

The groups are from the count by name. S's count by running may move functions between them. S proposes the
final split in `design/ceg-store/STEP2.md`, and the lead fixes it before the other parts start.

### The shell is done, and the split is fixed (part S, 2026-12-28)

`ceg-store/s2-shell` at b03f969 (not yet merged into `ceg-store/step2`: it first takes in the doors for
Edge and the store as it is now). Reported by part S; the lead has read `design/ceg-store/STEP2.md` and
has not run the suite.
- 31 traits, 477 functions, each block written once by a script (`design/ceg-store/step2/shell.py`).
  The third arm is everywhere in the engine; in the files that existed, lines were only added.
- One statement goes in through `Engine` and comes back byte for byte, also after a close and an open.
  Two breaks of the code, each caught by the right test.
- **The count.** Every test that takes an address stops at `edition2_generation` on an empty shell, so
  the script also makes a "mirror": a throwaway copy in which every function notes its call and hands it
  to SQLite. By the mirror: of 941 tests that take an address 890 pass, and of the 1,866 that take none,
  all. **80 of the 477 functions carry all 890**, and the first 23 let 636 through. On the backend as it
  is, 18 pass: that is the number to watch.
- **The split, fixed** (functions a test reaches / all): (1) rows and the rule, 28 of 30; (2) keys and
  fold, 8 of 142; (3) erase, 9 of 23; (4) blobs and a new file `sealed.rs` for content keys, grants and
  seals, 29 of 129; rest and audit, 6 of 135, go to whichever of 2 and 3 is done first. Rows starts
  first: no other part sees a test of its own pass until the reads are in. The others begin with their
  map.
- **The 397 functions that no such test reaches stay at "not yet"** until a caller shows itself. Edge's
  suite, run with the count on, says which it needs.
- **The first box of step 2 cannot be met as the issue words it** ("every test that takes a store
  address also runs on this one, and passes"): 50 tests ask for the SQLite backend by name, and one
  checks that the engine's own database file is refused. Part S lists the 51 in three kinds: a test of
  SQLite itself, a test of Persist that opens SQLite by habit, and one that needs a twin. **For the
  owner**, with that list.
- **CI would fail on this branch if it went to `main` as it is:** `clippy --all-features` turns on `ceg`
  and `pyo3` together and meets the `compile_error!`, and `scripts/ci_feature_matrix.py` puts the new
  features into the leg that has Python. Part S writes the smallest change as a patch in
  `design/ceg-store/step2/`, not applied: nothing under `.github/` or `scripts/` changes without the
  owner.
- Six test files had no third arm in their `match`; they have 12 arms now (two of the files were in the
  runs, the other four are built only with Postgres and were only compiled).
- **Merged into `ceg-store/step2` at 13ada93c** (2026-12-28), with the store's doors on the new reads.
  Checked by the lead after the merge: `cargo check` with `sqlite` alone; with `ceg` the shell's 4 tests
  and the doors' 20 pass; clippy clean; `shell.py check` says 0 new, 0 twice. The whole suite was not run
  by the lead. Part S: with `ceg-under-test` 1,890 pass and 943 fail, the 943 being the 961 tests that
  take an address less the 18 that pass.
- **The numbers for the owner, corrected by part S:** 961 tests take an address. **881 can pass on the
  new store as they are written. 80 reach into SQLite:** 10 test SQLite itself (migrations, readers and
  the WAL, which SQL index a query uses, the tables); 36 test what Persist does and only get the backend
  by the name `sqlite_backend()`, so a third arm is enough; 34 need a twin, 18 of them in
  `piece_doors.rs`, where they count rows in five tables. Until the owner says otherwise the first box
  of step 2 is read so: the 881 pass, the 36 get their arm and pass, the 34 get twins that pass, and the
  10 are listed by name with one line each. Part S builds a module for tests beside the backend (put a
  fact below every door, damage a held statement, count what a store holds), the arms and the twins.
- One of them would have been silently green in part: `takedown_v62` searches for erased text only in
  files whose names begin with `node-..db`, and the new store is a folder it does not enter. So the
  search becomes one helper for all such tests, which lists the files it looked into and fails if it
  looked into none.
- **The rule for bytes** (part S, from reading; changed the same day after the map of the part
  "blobs"): a blob is held if the FACT of its row is there, never because the piece is there. A write
  puts the pieces first and then one `change`. A delete is one `change` that takes the fact away and
  writes a note "this piece must go", and then the piece is removed, also when the fact is missing: a
  takedown of a blob whose fact was lost must not answer "not held" and leave the bytes. An open always
  removes noted pieces. ~~An open removes every piece that has no row.~~ That first rule would delete
  good bytes: if the log of facts is damaged or lost, every piece looks loose, and one lost file of this
  device's own records would delete all bytes the node holds. So an open that tells of damage or loss in
  the facts, or begins a lost log anew, first writes a fact "loose pieces are kept", and while that fact
  is there no open removes a piece that is not noted. Nothing clears it in step 2; a later repair does,
  and can make the facts of one-blob files again from their statements and the pieces that are there.
- **No counters of blob reads**, if Edge does not call `sweep_candidates` (asked). SQLite writes one at
  each `has_blob` and `get_blob`. The part "blobs" found their one reader: `sweep_candidates`, which
  nothing in Persist calls and no test reaches, so it stays "not yet". The eviction that runs goes by
  `last_served_min` of the file-tree cache, which is kept exactly.

### The map of the part "blobs" (2026-12-28; read, with a few things run)

`design/ceg-store/step2/BLOBS.md` on `ceg-store/s2-blobs`. Beyond the two points above:
- **A takedown can miss a blob** if the tombstone is written without the lock for bytes: a write that
  has already looked can still keep its blob. SQLite's one writer prevents it. So the part "erase"
  holds that lock around the `change` in `put_erasure_execution` and `store_purge_execution`. Part S
  keeps one written order of the backend's locks in `STEP2.md`.
- No function of "erase" removes bytes: `src/ask` writes the tombstone and then calls `delete_blob`.
- `discard_trace_blob` has a safe order: the lock for bytes, the lock of statements, look, `change`, let
  the statements go, remove the piece. Nothing more is needed from the store.
- `delete_blob_unless_claimed` never finds a claim in SQLite today, since no code writes the row it
  looks for. The same answer.
- In plain in the store's files, as in SQLite today: the content key of the software kind. Keys of
  single blobs stay wrapped.
- A damaged piece in step 2: the read gives an error and `has_blob` still says yes. Listed, with its
  consequence: such a blob cannot be taken again, because the node says it has it.
- Finding a digest's place without the whole list of chunks needs a change in `src/ask`: step 3. The
  facts for it are written from now on.
- **`Store::change` slows with the square of the number of facts in one call** (measured by the part):
  5,000 take 31 ms, 20,000 take 417 ms, 40,000 take 2.6 s; 40,000 in parts of 4,000 take 272 ms. The
  cause is a search for a key that is there twice (`ceg-store/src/log/mod.rs:548`). To part B as B14.
  Until then callers give `change` parts of 4,000 at most.

### Decided after the three maps (2026-12-28, evening)

The maps of "erase" (`ERASE.md`), "keys and fold" (`KEYS.md`) and "blobs" (`BLOBS.md`, section 4a) came
in together with the first code of "rows". What they changed:

- **One writer's lock for the whole backend** (proposed by "erase"). It is the lock of `held.rs`. Every
  write that looks before it writes takes it: a put of statements, a fold record, a tombstone, a blob;
  pieces are written and removed under it. Reads never take it. SQLite has one writer, so this is its
  behaviour, and there is no order of locks to get wrong. A put waits while a blob of up to 1 MiB is
  written and synced; accepted for step 2, and measured once by part S.
- **A state "records lost"** (from "keys and fold" and "blobs"; built by part S). Persist takes a
  genesis bundle WITHOUT a fold record as concluded, and a first bundle that is concluded is rooted by
  its own id: the absence of that fact says "trusted". In the same way no tombstone says "not taken
  down", and no row for a piece says "loose". In SQLite one file holds all. Here the statements can stay
  while facts are lost. **The rule: where the absence of a fact says something that harms if it is
  wrong, absence is not read from a log of facts that is known to have lost records whose keys are not
  known.** If an open tells of such a loss (a lost segment, a damaged head of a record, a log begun
  anew), the backend writes one lasting fact and is in that state: a read that finds no fact there
  answers an error that names the loss, a write that looks before it writes fails the same way, and an
  open removes no piece that is not noted. A damaged value whose key is known is not this state. Nothing
  clears it in step 2. **So after such a loss a node on the new backend stops answering those reads
  until a repair exists, and the repair is not built.** This takes the place of the fact "loose pieces
  are kept". Part D gives the question to ask of an open's news (D7).
- `has_blob` says yes also where the row is missing, if the store knows the piece and a tombstone for
  bytes names it, so that a takedown reaches bytes whose row was lost; `src/ask` asks `has_blob` first
  and deletes only after a yes. SQLite cannot be in that state.
- `drop_held_row` stays "not yet": its only caller, `lapse_short_counted_rows`, has no caller. No note
  is built. The note as planned could also have lost a fold record (`genesis.rs:3465` writes the record
  of a short bundle before its voices).
- The key read model gets no "worked out up to N": SQLite has the same gap between its two
  transactions, the same record offered again mends it in both, and an open that projected the rest
  would give keys SQLite does not give. `put_edition2_genesis` keeps key records and does not project
  them; only the statement door projects.
- The place in the order of serving is kept in the fact's value though no reached function reads it:
  the clock time in it could not be made again.
- The list of settled roster proposals answers empty: nobody calls either of its two writers.

**What the maps found in today's Persist, the same answers in step 2, for the owner:**
- **A duty holder cannot take down a file that is kept in chunks.** RAN by "blobs" on today's SQLite
  (`tests/takedown_chunked.rs` on `ceg-store/s2-blobs`): a public file of three chunks in a room, notices
  on the basis `court_order`. A notice that cites the manifest is refused (`takedown_unauthorised`), and
  so is one that cites a chunk; no tombstone is written and nothing is deleted. A notice that cites the
  file's hidden name is carried out and reaches the name only. After all of them the manifest and the
  three chunks are held and served. Only a withdrawal of the row by its author takes the four blobs
  away. The cause, read: `takedown_of` (`src/ask/seats.rs:2106`) takes a notice only if the row names
  the cited digest in `body.digest` or among its hidden members, and a chunked file's row has a
  `stream_id` in place of `digest`. Not tried yet: a steward's purge, and a private room. (The lead's
  first sentence here, "the notice removes one blob and leaves the chunks", was from reading and was
  wrong.)
- **A withdrawn small file can keep the copy of its bytes after a power cut** between the drop of the
  row and the delete of the copy; nothing asks for it again.
- **The stub of an erased row keeps the row's payload** without the file's bytes. So "the text is in no
  file" holds for the statement's bytes and the file's bytes, not for what the stub keeps.
- `delete_blob_unless_claimed` never finds a claim: no code writes the row it looks for.
- Two public files with the very same bytes share one manifest (found earlier by part P).

**What the maps found in the store, to part B:** B14, `change` with the square of the number of facts in
one call ("erase" measured 10,000 facts 0.47 s, 20,000 2.4 s, 40,000 11 s; one purge is one `change`).
B15, bytes that nobody knows: after the log of facts is lost and begun anew, `has_piece` says no,
`remove_piece` answers `Ok(false)`, and the bytes are still in their file.

**The first code of "rows"** (`ceg-store/s2-rows` at dca056e; its report, not run by the lead): every
function of its group but one path; **70 of the 961 tests that take an address pass on the backend, 18
before.** What stands in the way next, by calls: `purge_tombstone_notices` 10,188, `fold_held` 2,673,
`purge_tombstoned` and `purge_row_stub` 1,145 each. Part S is where the parts' code meets: it merges a
part's commit and runs the whole suite, and the lead merges what S names into `ceg-store/step2`.

### Merged: one voice can be erased, and the log's repairs B9 to B13

`ceg-store/step1` now holds part B's B9 to B13, part D's door and the tool's reading of them.

- **B9 and `Store::erase_voice(statement) -> bool`.** A record of kind 5 erases one voice of a row; the
  others stay. True: something was erased. False: not held, or erased already, and nothing is written.
  The last voice of a row leaves the row as after `erase`; no read tells the two apart. A statement that
  is there twice (damaged, then put again) loses all copies, the oldest first, each a commit of its own,
  so a power cut can leave some and asking again does the rest. **Several voices of a bundle are several
  calls, not one step.** An older program takes kind 5 for damage.
- **B10.** The walk at an open writes zeros over bytes that are no record, and over what no erasure
  reached: a text half overwritten by a cut, old values of a commit that is not whole, a damaged place in
  a tidied segment. A sound record of an unknown kind is told of and stays. A log begun anew removes
  every file of the old one (cut to nothing, synced, deleted) and a note `log-first` says where the
  statements begin. **Not covered: when the facts are lost, the files of large pieces stay** (B15).
- **B11.** Every place where a sync alone was trusted after an ending was read; none can lose something
  confirmed; two are tested, the rest is from reading.
- **B12.** The salt of a log begun anew is mixed with its segment number.
- **B13.** The open tells of files lost in the middle with the index kept. 100 segments: 0.2 ms more warm,
  0.4 ms cold, by part B's measure.
- Part B planted 25 breaks. **One is caught only by `log_twice` with 40,000 cuts and not at its normal
  size**: "garbage in a commit does not make it not whole".
- The tool shows an erased voice, knows `log-first`, and counts a sound record of an unknown kind as a
  fault. `tests/check_only_adds.rs` fails if anything in `src/` is compiled only with the feature
  `check` off.
- **redb can abort the process on a damaged index**, but only for a block altered under a RIGHT checksum:
  1 case in 20,000 single wrong bits, at the drop of the index. Under a wrong checksum the index's own
  layer stops it. No fault of the store; written in the docs of `check`.

Checked on Linux by the lead on the merged tree: **311 tests passed, 0 failed, 15 ignored**; the planted
mistakes found; clippy in three feature sets and for the library with `check` off; the macOS target;
fmt; docs. **Box 6: 922,352 bytes, 126,224 left.** Not yet run on macOS or Windows.

### The fork's run of f127b14d: green on all three

Reported by the fork session, not run by the lead. arm64 Mac, Intel Mac, Windows: **256 / 256 / 253 tests,
0 failed** (Windows has three unit tests fewer, for Unix only), the planted mistakes 13 of 13, clippy
clean. Whole job 23 min / 55 min / 37 min. It is the first run of A3, A4 and A5 on macOS, and of A5 on
Windows: the tests of `system.rs` and `lock.rs` pass, `sim_lock` took the lock 146,457 / 132,014 /
17,332 times beside children being started and it was never held after a close; `proof_system` 5 of 5
with no open that was not at once. Kills of the real process: 12 kills and 585 / 569 / 569 confirmed
commits all there; no machine saw a kill in the middle of a commit this time.

- **The step that may fail did fail on all three**, as expected: reads go first past a waiting writer
  (the hole of D5). On the Intel Mac the longest put was 119 to 126 ms with only 1 to 3 reads meanwhile,
  so that wait was one long read or a stop of the machine, not many reads; puts with 15 and 23 reads
  meanwhile happened too.
- Longest change of each kind beside readers: a put 6 / 133 / 25 ms, a tidying 0.29 / 0.61 / 1.93 s,
  facts 287 ms once on the Intel Mac.
- `index_model` and `index_cuts` take two to three times as long as before C5 (575 s on the Intel Mac).
  Part C is asked why.
- The Macs are the narrow place: one Intel job is close to an hour. From now on only the last commit of a
  batch is named to the fork.
- **One thing against A5, on Linux, from part B:** `the_workload_in_a_folder_of_the_system` failed once
  with `Locked` at the open after a drop, in a full run, and never again. Not explained. Part A looks.

### How Edge uses the doors, and what that asks of the new backend

Edge reads and receives through the doors only now (its branch `store-doors`; by its report 428 tests
passed there on SQLite). One receiver for each sender of a blob; two receivers for one blob do happen;
runs of up to 16 KiB; at most 96 receivers open, 60 s without a byte ends one; **Edge no longer hashes a
received blob, so the check at `finish` is the only one.** Answered from the code: each receiver has its
own bytes until `finish` (the first in the store's file, a second for the same blob in memory, as
`EDGE_DOORS.md` says); a `write` of the store does not sync; **the store does not check a piece's hash,
so the backend's receiver must hash as the bytes pass**, with a test that has been seen to fail.
**Corrected the same evening:** the answer above about a file of the store is STEP 3. In step 2 nothing
behind the doors changes (decision 8): a receiver gathers in memory, hashes as the bytes pass, and
hands them whole to the store at `finish`. So a piece is written whole under the one lock, a put can
wait while one blob of up to 1 MiB is written and synced, and a takedown cannot meet a piece that is
being written. The lead told Edge and three parts the step 3 picture as if it were now; "blobs" held to
the plan, and all were told again.

**Edge asks for a tag that carries the doors.** The doors do not need the new store and are on the branch
`ceg-store/step2` only. To reach a tag they need a pull request into `main`: the owner's to ask for.

### A repair after lost records: part G's view, nothing built

Copy the store before any open: an open writes zeros over what it cannot read and begins a lost log
anew, so the first ordinary open destroys evidence. The tool stays read-only and writes a report a
program can read: the holes, the keys in doubt (an index from before the damage can name them, and is
the best source there is), files of bytes without a record, records without a file. The repair itself is
a call of Persist with that report and the operator's decisions. It must never say "not there" for a key
that may have been in a hole, never give a file without a record its record back by itself (the note
that it must go can be lost in the same hole), never delete such a file, never print a lost fact's
bytes. A report without holes is no proof that nothing is lost. **To settle first: which tombstones and
fold records can be made again from statements, and which are only in facts.** Asked of "erase" and
"keys and fold"; for those that cannot, a second copy is worth more than a repair.

### Step 2, where the parts stand (2026-12-28, 19:40 UTC)

All by the parts' own reports; the lead has not run the main crate's whole suite.
- **rows** (`s2-rows` 85fb5e8): written but the one path for `erase_voice`, which the store now has.
  30 planted mistakes, 28 seen to fail, 2 that give the same answer by a longer way. One of its facts
  is dangerous when absent: "under which rows a blob was received" (a blob could be offered wider).
- **erase** (`s2-erase` d1352f46): all 11 functions; `drop_erased_row` not complete (fold record,
  attestation gate). 16 own tests on both stores, 25 planted mistakes found. No power cut tried.
  The whole suite once: 2,458 tests ran, 1,576 passed; **of those that take an address 954 ran and 75
  passed**; no test without an address failed.
- **blobs** (`s2-blobs` beeff040): 30 functions; 1,000 random steps beside SQLite with a close and an
  open every 40, every read and eight tables compared; 24 breaks caught, to be run again after the move
  to the one lock.
- **keys and fold**: map only. `fold_held` is what stands in the way of the most tests now (8,224 calls).
- **S** merges the three and names a commit with the one number. 27 tests have their third arm
  (`takedown_v62` with the 26), so **908 of the 961 can pass in step 2**, 10 in `src/ask` wait for
  step 3, 33 need twins, 10 test SQLite itself.
- **beside**: 53 kinds of difference planted in one side, and 51 of them again in one answer of 16: all
  104 found within 100,000 steps (a plain one after 1 to 314 steps). The run of 1,000,000 steps with
  SQLite on both sides is going, 940 worlds. One world (seed 1006) is very slow in today's Persist
  itself: single `may_receive` readings of 3 s on fewer than 1,000 rows. Not traced.

**Records that are only in a fact** ("erase", read): the list of records of a steward's purge (the notice
holds only its hash); a person's word "keep" or "delete" for their own copy (a lost "keep" can lead to a
cut of their own file); the stub of a dropped row. A takedown's header and tombstone can be made again
from the held notice, with the waiting time begun anew. The lists and words are small enough to keep
twice. In the state "records lost", `purge_execution` answers an error: a cut cannot be taken back.

**More of today's Persist, for the owner:** the stub of a dropped row keeps the whole payload except
`body.bytes`, so any other text a family writes in clear stays in plain. The gap of the withdrawn small
file could be closed by the other order in `cut_if_withdrawn` (`src/ask/blobs.rs:964`): the bytes first,
then the row.

### The fork: 69eb638a green on two, and the arm64 Mac has no runner

69eb638a: Intel Mac 264 tests and Windows 261, 0 failed; the arm64 Mac got no runner, and none for
a5dacd70 either, so nothing after f127b14d has run on it. Next for the fork: 78c16078, once a5dacd70's two
jobs have ended; if the arm64 job gets no runner again it is run again once. Part A could not make part
B's one `Locked` happen with A5 (0 in 11,495 opens beside 34,507 children; 1,598 in 11,333 on the old
lock) and reads it as a run of a tree from before A5; B is asked.

### `Store::check`, built by part D (D6), being checked

`Store::check() -> Checked { answer, damage }` behind the feature `check`: the comparison of
`src/check/` on an open store by its own rule. It holds the log shared from beginning to end, so every
change waits (100,000 rows 2.2 s in D's one run) and plain reads go on. `Ok` does not mean "right": ask
`found_nothing()`, and damage is not a difference. Proofs are only checked for being of a statement
that is there. It writes nothing to the disk.

### "Records lost", decided again (2026-12-28, 20:00 UTC)

"erase" showed what the first rule does: every row offered at the door asks `purge_tombstoned` for its
own id (`src/ask/admit.rs:499`), so an error there refuses every row, every write of a body fails, and
nothing ends the state in step 2. Decided again:

1. **The state is entered as seldom as can be:** only if the log of facts lost confirmed records AND
   their keys are not known. Not after a power cut whose torn end was never confirmed. Not when the index
   is kept and still names the key: that key reads "damaged", alone. So it takes two faults at once, a
   hole in the facts' log and an index that was lost or made again. Part D says which news of an open
   means that (D7).
2. **What a read does in the state is one table in one file of part S:** for each read where absence is
   dangerous, `Stop` (an error that names the loss and the read) or `GoOn` (the answer "none", and a
   count the host can read). A part calls the helper with its read's name; no part writes its own choice.
3. **The default is `Stop` for every read**, which is what a damaged SQLite database does today: the
   node stops until somebody restores or begins again, and serves nothing that was taken down.
   **For the owner:** should the reads that every offered row makes (`purge_tombstoned`,
   `purge_tombstone_notices`) be `GoOn`, at the price that something taken down can come back when a peer
   offers it again? And `purge_execution`: `Stop` protects a person's own copy and stops new takedowns.
   An answer changes lines of the table and nothing else.
4. One thing is not in the table: in the state an open removes no piece that is not noted.
5. Not built in step 2: a way to end the state (an operator's act, recorded with what was given up), and
   a second copy of the few records that are only in a fact. Those are, by the parts' tables: the list
   of records of a steward's purge; a person's word "keep" or "delete"; the stub of a dropped row; and
   **"this halt was judged"** (lost, the same invocation put again counts as fresh, and can latch the
   halt again and begin its fuse anew). The fold records are few: 48 written in 275 tests.
   *Corrected on the tag by "keys and fold" (read on `v63.8.0`, not run):* "this halt was judged" cannot
   be made again, but since `v63.8.0` little hangs on it, because the latch itself says which halts there
   were; it is asked only for a halt that the latch does not have and whose signer has no seat any more.
   A new line takes its place: **the latch: partly.** The held halts are applied again, but how much of
   each fuse has run and which halts have lapsed is lost; a lapsed halt stands again until its fuse has
   run once more. That errs towards the halt. **So the latch and the fold records are the first for a
   second copy.** And for the repair: a damaged latch stops every row of its accord, and a damaged fold
   record of a genesis bundle stops the reading of the genesis; neither is mended by the door that would
   write it, because that door reads first.

### "keys and fold" is written; `Store::check` and a lock test merged

- **keys and fold** (`s2-keys` e431a278, its report): all eight reached functions, 20 breaks each caught,
  **136 of the tests that take an address pass in its own run** (rows and keys, without erase). It takes
  `rest.rs` and `audit.rs` next. Read, not tried, from "erase": a steward's purge that names the row of a
  key record is not refused (`key:record` is not in the list at `migration.rs:427`); "erase" tries it.
- **`ceg-store/step1`** has part D's `Store::check` and part A's test that a store which was closed or
  dropped is free at once (it fails on the lock as it was before A5: 504 times `Locked` in 577 opens).
  Checked by the lead with the door: **319 tests passed, 0 failed, 15 ignored**; the planted mistakes;
  clippy in three feature sets; the macOS target; fmt; docs; 922,368 bytes.
- Part G's proposal for the tool with a rule: a small crate of its own beside the store with
  `run(rule)`, so that Persist depends on the tool and never the store on Persist. Not now.

### The tag `v63.8.0` is out: step 2 moves onto it

Seen on 2026-12-28 at 19:55 UTC. Since the base of step 2 (63.6.2) the tag has 62 commits and 153 changed
files: 38 in `src/ask`, 7 in `src/store`, 59 in `tests/`. The merge into `ceg-store/step2` has one
conflict, a line of `Cargo.toml`. **The traits have 5 new functions, 482 in all:**
`FederationDirectory::held_blob_is_a_disclosure`, `first_row_stating`, `get_halt_latch` (group rest),
`BlobStorage::blob_first_seen_ms`, `BlobFloorStore::stream_producer` (group blobs). The shell's script
wrote a "not yet" for each and one more arm in `src/engine/agent_doors.rs`. Part S counts again on the
tag; each part reads what the tag changed in SQLite's functions of its group and runs its side-by-side
tests on it.

### The store after the tag: lost facts are told, a change of many facts is fast (2026-12-28, 20:10 UTC)

- **D7, `Opening.facts_lost`.** A field, not a sum over the damage list: an open tells of a damaged record
  only while it reads past it, so the next open would say nothing. The store writes the loss down in a
  file `facts-lost` before the index can cover the place, before the facts are begun anew and before a
  tidying gives a record up; it is true at every later open. It counts everything damaged in the log of
  facts and its two notes except a value whose key was read. **Nothing takes it back**; the door for
  that is not built, and who may say "this is repaired" is Persist at an operator's act. Tested on 6,496
  disks (each file and note removed, cut every 96 bytes, one bit every 13 bytes, each block zeroed),
  each opened three times, the third without its index; broken on purpose in 8 ways, each seen to fail.
  **Limits:** the last commits of the last segment, damaged and not yet seen by the index, look like a
  commit that was never confirmed, and go without a word (by test). A note found lost with the power
  gone in that same open is not told (by reading; B17). On a volume that keeps no syncs nothing holds.
- **B14.** There were two squares in a change of facts, and an open that did its overwritings again
  synced once for each fact. All three are gone. One call of 10,000 / 40,000 / 200,000 facts: put 20 ms
  / 87 ms / 0.7 s, replace 41 ms / 271 ms / 4.1 s (part B, whole store, optimised, one run). One call is
  at most one commit of 1 GiB. So no caller needs parts of 4,000.
- **B15.** `remove_piece` frees the file of that hash also when no record names it, and answers true.
  **Decided for the rest (B15 b): tell, do not take back in.** After an open that began the facts anew or
  tells of damage in them, the open's news names the files of bytes that have no record (how many, how
  many bytes, their hashes). The store never removes them and never takes them back in by itself: it
  does not know the hash function, and they may be the only copy. Needs one function of part A that
  lists a folder and may answer "this host cannot".
- **A damaged piece is held** (part D, tested): `put_piece` says so and mends nothing. To mend: remove,
  then put.
- **B16, decided: the log's header gets a number that a new kind raises, and a program refuses to open
  a log with a higher number.** An unknown record stays and is told of since B10, but what it asks for is
  not done by an older program: one from before B9 cuts a last record of kind 5 off as a torn end and
  then erases the whole row. No release has gone out, so the refusal costs nothing today and cannot be
  added later.
- Part C's index tests ask the new reads in one step of four and take about half the time; nothing in
  the index became slower. **The full proof runs use `STEPS=100000 CUTS=1` for `index_model` and
  `index_cuts`.** Part B's one `Locked` was on a commit from before A5 (c611e8fd): settled.
- Part "beside": 106 planted differences found; step kinds can be left out by name; two sides that
  crash alike are now a failure. SQLite beside SQLite ran 94,000 steps without a difference, at 38
  steps a second on 4 cores, so 1,000,000 steps are 5 to 7 hours. It writes steps for blobs and chunked
  files next. Nothing has run against the new store yet.

Checked on Linux by the lead on the tree with D7, B14, B15 a and part C's tests: **329 tests passed,
0 failed, 15 ignored**; the planted mistakes found; clippy in three feature sets and for the library
with `check` off; the macOS target; fmt; docs. **Box 6: 932,856 bytes, 115,720 left.**

### Step 2: 894 of 963, and what the tag changes (2026-12-28, 20:20 UTC)

**Part S merged the four parts (`s2-shell` af15ed4, on the base before the tag) and ran the whole suite:
894 of the 963 tests that take an address pass on the new backend, 73 before; 2,885 tests ran; no test
that takes no address fails.** S's run, not the lead's. The 69 that do not pass:
- 25: two engines open on one folder in one process. **Decided (b):** in one process a second open gets
  the same open store, with the same writer's lock and generation; another process is still refused.
  SQLite allows it, so refusing would be a difference of the backend. The key is the folder as the
  system knows it; an address that slips through must end as `Locked`, never as two stores.
- 8: a function not yet written (`put_at_rest_grant`, `removal_acks_among`, `get_active_halt`,
  `insert_trace_events_batch`, `list_attestations`, `record_entry`): "keys and fold".
- 13: twins still to write. 10: in `src/ask`, step 3. 12: SQLite itself (10, and 2 that open a bare
  SQLite backend beside the engine).
- 1: `kept_memory`: an admitted row leaves 763 bytes in memory, the test allows 511. To "rows"; the test
  is not loosened.

**The tag changes the group of "rows" in three places the script does not show** (read by "rows"): a new
selector `RoomRoster(group)` inside `edition2_rows_where`, on which the build stops; `Past` follows
fewer names, which its tests would have missed until their world got such a family; and
`first_row_stating`, a read of statements. So `s2-shell` is merged into `ceg-store/step2` only after S
has merged the tag and "rows" has built the three.

**The default in the table for lost records is `Stop` for every read.** The lead wrote `GoOn` for the two
frequent reads to S for one minute and took it back: a node that stops can be restored, and something
taken down that came back in has been served.

**Edge measured where the time of its chunked receipt tests goes: in Persist's gate readings, not in the
doors.** One run, 12 real stores, 4 cores: `may_receive_blob` 341 ms at the shortest and 1.6 s in the
mean with eight receivers at work, `owed_blobs` 185 ms / 1.3 s, `may_offer_blob` 573 ms / 1.7 s; a
chunk's begin, bytes and finish together about 0.2 s. Edge asks about ten receive-gate readings for
each blob and an "owed" scan every 2 s. The same is seen by "beside" (single `may_receive` readings of
3 s on fewer than 1,000 rows). **This is what step 3 is for, and the first thing it counts.** Edge
wishes a gate answer that carries the store's mark, so that it need not ask again while nothing moved:
a change of `ask`, the owner's. Edge does not call `sweep_candidates`: no counters of blob reads.

**The fork, a5dacd70:** Windows green (273). The Intel Mac red by one test,
`a_reader_of_bytes_that_comes_back_at_once_waits_its_turn`: 71 reads passed one waiting `remove_piece`
in 0.40 s, the test allows 40. It is the hole of D5. D5 stands; **the tests of `store_threads` are
changed to assert only what the lock promises (a bound in time), and the strict counts move into the
step that may fail**, so that the suite is not red now and then for a known reason.

### The tag brought an agent's graph and notes; more of today's Persist (2026-12-28, 20:30 UTC)

- **Two things of the tag keep data in SQL tables of their own and have no place on the new store:**
  the notes about an agent's records (`AgentRecordNotes`, 16 functions) and the agent's graph
  (`GraphService`, 11 functions, feature `cirisgraph`). Part S gave them "not yet" by hand, so all of
  `src/engine/agent_doors.rs` stops there. The script did not see them: they are no store traits. **A
  new part "agent"** (session_01RmimP6Xp1UcFdeKRfT9kFs, `ceg-store/s2-agent`) maps them first: what a
  test or the engine reaches, what can be worked out again from statements, and where the line to step
  5 is, which takes the agent's tables out.
- **One open store for a folder in one process** is built by S: 23 of the 25 tests pass with it; the
  other two need a function that "keys and fold" has written since.
- "keys and fold": the six reached functions of `rest.rs`; 896 of 954 in its own run on the old base.
  "blobs": 36 functions, 31 breaks caught; the doors' 20 tests pass on the new store and 6 fail with the
  receiver's comparison taken out. "erase": 752 of 954 with rows and keys, before S and the tag.
- A damaged piece is not mended at a put: the doors ask `has_blob` first and never put. Listed.

**For the owner, faults of today's Persist found by the parts:**
- **A cut can lose a halt for good on 63.6.2; the tag `v63.8.0` mends it** ("keys and fold"; both RUN on
  SQLite, the door stopped by a trigger that makes one write of `put_invocation` fail). On 63.6.2: the
  latch write fails, and after the open the halt is held and judged and not in force, also when it is
  offered again. On the tag the three writes are still three steps, but `read_latch` applies every held
  halt that the latch has no record of at each read, so the halt is in force after the open. By
  reading, an upgrade brings back a halt lost this way; an upgrade of such a file was not run, and
  versions before 63.6.2 were not looked at. No repair in the backend is needed. (The lead told the
  owner this first as "read, not yet run, in today's Persist", and corrected it.)
- **A steward's purge can drop the row of a key record** ("erase"; RUN on SQLite,
  `tests/purge_key_record.rs`). `steward_purge.rs` says a purge never reaches a key, but `key:record`
  is not in the list at `migration.rs:427`. It needs a majority of the root's holders. The keys' read
  model still has the key afterwards.
- **A chunked file** ("blobs"; RUN on SQLite of 63.6.2 and of the tag `v63.8.0`, four cases, the same
  answers on both): a duty holder's
  notice that cites the manifest or a chunk is refused, in a public and in a private room; a steward's
  purge that names blobs is carried out for exactly those; the author's withdrawal takes all.
- The gate readings are slow: Edge's table above, and the world of seed 1006.

### For step 3: Edge's timer, the base line of the gate readings

Edge committed its timer (test code, off unless set): branch `store-doors` of emooreatx/CIRISEdge at
7f5d4d2d, file `src/mesh/wire/blob/store_time_tests.rs`. With `CIRIS_EDGE_STORE_TIMES=1` any of the twelve
`live_receipt_tests` prints one line for each store call the blob wire made: calls, shortest, mean and
longest in ms. A time is the caller's, so it counts the wait beside other calls. Run it alone. The base
line, one run of `a_chunked_file_reaches_both_devices_of_a_reader_after_its_receipts` on 4 cores, 12
real stores on SQLite, in ms (calls / shortest / mean / longest):

| call | calls | shortest | mean | longest |
|---|---|---|---|---|
| `may_receive_blob` | 480 | 243 | 1,271 | 2,320 |
| `owed_blobs` | 202 | 128 | 1,026 | 2,088 |
| `may_offer_blob` | 56 | 387 | 1,415 | 2,121 |
| `may_serve_blob` | 460 | 51 | 391 | 923 |
| `holders_of` | 212 | 2 | 269 | 1,658 |
| `put` | 56 | 32 | 334 | 685 |
| `receive_begin` + `receive_finish` | 48 each | 12 to 25 | 56 to 90 | 154 |
| `receive_write` | 80,056 | 0 | 0 | 2.8 |

Step 3 runs the same test before and after and compares these lines.

### The names in a folder (part A, for B15 b)

`Files::names(folder) -> Result<Option<Vec<String>>>`: the names of what is directly in a folder; `None`
means the host cannot list. It promises one thing: a file that is there with a safe name is listed, if
nobody changes the folder meanwhile. The list may have more, so nothing follows from a name before `open`
gave the file, and nothing in the store may need it to work: it is for telling. 30,575 names in 256
folders took 12 ms warm (part A). **Decided: no default body.** With one, a layer that wraps another and
forgets `names` says "cannot list" without a word from the compiler; there are 25 implementations of
`Files` in the crate. Part A takes the default out and writes the function in each.

**Done and merged** (part A's 428f301). Every wrapper passes the call on. The store's own wrapper is there
only with the feature `mistakes`, so its test runs with `--features mistakes --lib`; that is in the
lead's checks now and goes to the fork. Three wrappers were made to answer "cannot list" on purpose and
each time its own test failed. **The trap did its work once more at the first merge into step 2:** the
main crate's `HostFiles` (`src/store/ceg/files.rs`) wraps the system's files and did not have `names`; the
build stopped until the lead wrote the line. On Windows a deleted file that is still open may keep its
name in the list until the last close; the contract allows both and a new test prints which it is.
Checked on Linux by the lead on the merged tree: **344 tests passed, 0 failed, 17 ignored**; the library
with `mistakes` 26 passed; the planted mistakes found; clippy; the macOS target; fmt; docs; 935,336 bytes.

### Step 2 on the tag: 952 of 1,087 (2026-12-28, 20:40 UTC)

**Part S ran the whole suite on the merged backend on the tag (`s2-shell` 0139b029): 952 of the 1,087
tests that take an address pass.** The tag has 124 more such tests than the old base. 3,050 tests ran;
none that takes no address fails, but for four comparisons with SQLite in the parts' own tests (three
of "rows" at `Past`, as it had read; one of "blobs" at a seal the tag changed). S's run, not the lead's.
Of the 135 that do not pass:
- 92 meet a function that is not written: `load_or_init_content_kem_identity` 33 (the agent's tests;
  behind it they ask for the notes and the graph), `stream_producer` 28, `held_blob_is_a_disclosure` 13,
  `room_roster` 6, `removal_acks_among` 4, `put_at_rest_grant` 2, the graph's `get_node` 2, and one each
  for four more. Most have been written since, in the parts' branches.
- 12 test SQLite itself; 10 are in `src/ask` (step 3); 18 need twins (13, and 5 new ones in
  `own_content` that move a row's first-held time with SQL); 2 follow from `Past` or the roster.
- `kept_memory`: the cause is found by "rows". redb keeps up to 8 MB of the index's pages in Rust's
  memory, where the test looks; SQLite keeps its pages in C, where it does not. Not a leak. **Decided:
  the index's cache becomes a setting of the store** (parts C and D), default as today, and this one
  test opens with 64 KB so that it goes on watching what Persist itself keeps.

**Rules of the backend added today:**
- `Error::Damaged` from a read of a fact is never read as "absent". Part D made `facts_lost` narrower:
  with the index kept and a segment of the facts gone it is false, and each fact that was in the hole
  reads as damaged.
- The one lock, after part D's look: never take it in the rule's `read` (the store calls the rule with
  its log held); never give `put_piece` a reader that waits for something else; no `tidy`, `check` or
  `flush` inside it; and **a panic while it is held does not close it, so every sequence of several
  calls under it must bear being found half done in a running process**, not only at an open.
- **What the store's lock promises** (part D): once a change has its turn each reader goes first once
  at most; before that nothing is bounded by design, neither in reads nor in time. The tests assert
  that no change waits 5 s and that 80 changes together do not take 20 s; the second fails with the gate
  taken out, the first alone does not.

Checked on Linux by the lead on the tree with part D's lock tests and narrower `facts_lost`, part A's
`Files::names` and part E's newest proof tests: **341 tests passed, 0 failed, 17 ignored**; the planted
mistakes found; clippy; the macOS target; fmt; docs. **Box 6: 935,336 bytes, 113,240 left** (the size
program now calls three more functions that part E's new test found missing). That test,
`every_function_is_measured`, failed in the first run on `check` and `found_nothing`, which are behind
the feature `check`; the lead made it leave out `src/store/check.rs`. The harness now erases single
voices and sets proofs in batches. **The full run of `proof_cuts` takes about 5 hours and stays whole:**
the second open is asked of every disk.

### Step 2: 1,008 of 1,088, merged; the first run beside SQLite (2026-12-28, 21:30 UTC)

**`ceg-store/step2` has the four parts' code on the tag** (part S's de4102fd, merged at ca1b6274). **By
S's run 1,008 of the 1,088 tests that take an address pass**; 3,060 tests ran, without `key_walk_needed`.
Of the 80: 46 meet a function that is not written (`load_or_init_content_kem_identity` 33, `room_roster`
6, two each for the graph's `get_node` and `put_at_rest_grant`, three more), 10 are in `src/ask`, 12 test
SQLite itself, 9 wait for twins or their functions, 2 follow `Past`, and `kept_memory`. Run by the lead
on the merge: it builds, the shell's check finds 482 functions and none new, `ceg_shell` 9 passed and
`piece_doors` 20 passed on the new backend. In it: the state "records lost" entered by `facts_lost`
alone, all 19 reads on `Stop`, and a test that compares the table with the calls.

**The side-by-side test ran against the new backend for the first time** (part "beside", on a commit of
"blobs" before the merge) **and found one real difference**: the new store uses up a place in the feed for
a statement it already holds, and SQLite does not, so with a clock that stands still the next new
statement gets its two times one microsecond later. Found at step 98 of seed 1 and shortened to three
steps (`tests/beside/cases/place_in_the_feed_after_a_copy.json`). "rows" writes the repair. With the place
put back in a throwaway copy, ten seeds of 1,000 steps showed no difference. **That run left out the
engine's own admission** (`door:Put`, `door:Engine`, the genesis) and four reads that answered "not yet";
it is a run of the reads and the sweeps, and the next one, on ca1b6274, takes them in.

**Decided for the part "agent"** (map `AGENT.md`, 11 probes of today's SQLite, no code yet):
- It builds the 16 notes and the 6 functions of the graph that the engine's doors ask, the 22 that tests
  reach. The other 5 (`query_nodes`, three counts, `traverse_k_hop`) are called by Python or by nobody and
  stay "not yet": the issue's step 2 is for what `ask`, `present`, `edition2` and `engine` use.
- A node's key in the store is a hash made with the content master, as `name_key` is: a node's id can
  name a person, and keys stay after a delete. Without the content master the door is an error. The old
  value of a changed node stays in the facts' segments until a tidying, so the part says which calls make
  it go and shows it by looking at the bytes.
- All its reads are on `Stop` when records are lost, as everywhere.
- Its 35 tests all ask two functions of "blobs" first (`load_or_init_content_kem_identity`,
  `load_content_kem_private_halves`); "blobs" writes them.

**One thing "blobs" did beyond a decision, being looked at again:** in the state "records lost" its
`has_blob` says yes for any missing blob that a takedown names, so that the delete is called for a file
the store has no record of. The lead's doubt: such a file needs no state (a lost note of a piece makes
one), so the rule misses the worse case; better that the backend frees the file where the takedown's
record is written and `has_blob` keeps one meaning. Open until "blobs" answers.

**For the owner, new:**
- **The tag promises "two processes on one database"** (CHANGELOG of 63.8.0; `src/engine/agent_doors.rs:36`;
  and since 63.x "several processes can write one SQLite file"). **The new store refuses a second
  process**: one lock for a folder, by the contract of step 1. The tag's test for it opens both engines in
  one process, where the new backend gives the second the same open store, so the test passes and does
  not show this. A host on which the agent, Edge and a lens each open the same database from their own
  process cannot move to the new store as it is. This is a question about the shape, not a fault to mend
  in a part.
- Five things in the agent's records of today's Persist, each RUN on SQLite (part "agent"): a record its
  owner took away stays readable in the graph as long as the place cannot sign for the agent; of two
  agents on one store, one that has not synced yet brings back what the other forgot, where the changelog
  says otherwise; a cut between writing a node and noting its view leaves the node no longer following
  its record until the host puts it again; a replaced word of a node stays in the `-wal` until something
  else erases; `upsert_node` writes a node that is not there whatever version is expected. The new backend
  does as SQLite does in the first three and the last, so that the side-by-side test has nothing to know.
- On the new store nobody can list an agent's nodes while `query_nodes` is "not yet" and the keys are
  hashes: either the agent searches by itself or a listing has to come.

### The log refuses a newer format, tells before it mends, and names files without a record (2026-12-28, 22:00 UTC)

**Merged from part B** (efcc7f79; part B ran 353 tests on its own commit):
- **B16.** `Error::Newer`, a new variant of the contract's error. The format's number is the last byte of
  the header's word. A sound header with a higher number is refused before anything is written and
  before the index is touched. A wrong bit in the number is damage and locks nobody out. One limit,
  tested: with the newest header damaged twice and an older segment carrying the higher number, the open
  learns it only in its walk; it still refuses, after it has begun one empty segment. What raises the
  number and what whoever raises it must do is written in the log's docs and not built, for there is no
  lower number yet.
- **B17.** `Log::open_saying`: the caller is told of all lost notes and of a log to be begun anew, in one
  call, before the first write that takes that damage away; if the telling fails the open ends and
  nothing is mended. Seven kinds of loss, a cut at every operation. **The gap is closed only when the
  store uses it at both opens** (part D, next).
- **B15 b.** `Opening.unrecorded`: nothing, the files of bytes that no record names (hash and length), or
  "not known" where the host cannot list. **It is asked at every open while facts are lost**, not only at
  the one that finds the loss, so that a caller that dies with the news gets it again; a healthy store
  pays nothing. Nothing is removed or read. A file may be one that was never finished: the caller checks
  the hash.
- A segment of the facts that is gone: `tidy_facts(true)` answers "damaged" for ever (read by B, run once
  by D). So such a host cannot tidy its facts again. Whether a tidying may give up a gone segment as it
  gives up a damaged one is open; part B says what it costs.

**The index's cache is a setting** (parts C and D): `Settings::index_cache`, default 8 MB as before, no
least value (0 works, with the same answers). Part C's table, for step 4; 100,000 rows of 4.5 KB, release
build, Linux, warm, each size in a process of its own:

| cache | puts a second | file reads for each put | KB written for each put | memory after puts |
|---|---|---|---|---|
| 0 | 640 | 116 | 309 | 0.5 MB |
| 64 KB | 1,000 | 78 | 278 | 0.6 MB |
| 256 KB | 1,120 | 44 | 188 | 0.8 MB |
| 1 MB | 1,200 | 23 | 110 | 1.6 MB |
| 8 MB | 1,210 | 6 | 57 | 9.0 MB |
| 32 MB | 1,190 | 2 | 57 | 34 MB |

Choose by the counts and not by the rates: Linux had the file in its own memory, a phone may not. The
bytes written are the stronger reason against a very small cache. 1 MB is what to try first on a phone.
Not measured: a cold file, a phone.

**The fork, 78c16078** (the fork session's run): the Intel Mac is green, 308 passed. **Windows is red by one
test**, `store_threads::readers_do_not_keep_a_writer_out`: no change waited long, but the four readers
finished no round while the writer did its 60 steps, where other runs had 676 to 942. Either the writer
was done before the readers' threads got going, or a writer that comes straight back keeps readers out;
the log cannot tell which. Part D writes the test that tells. The condition is still in 731774b2, which
runs now. **The arm64 Mac got no runner for three commits in a row**; its last result is f127b14d. Not yet
run on real Windows files: a log begun anew (its tests use files in memory); part B writes one.

Checked on Linux by the lead on the tree with all of the above and part E's newest proof tests (`Store::check`
at every look, facts lost without a word, a change of thousands of facts): **354 tests passed, 0 failed,
19 ignored**; the library with `mistakes` 26 passed; the planted mistakes found; clippy; the macOS
target; fmt; docs. **Box 6: 944,680 bytes, 103,896 left**; the three repairs of the log cost 9 KB. Part
E's test of the size program failed once more in the first run, on `Settings::open_index`, which the
store's own open of a folder calls; the lead added that name to the one the test already let pass. The
fork's workflow has a new step, the unit tests with the feature `mistakes`.

**Step 2, "erase":** all four tests about erasing pass on the new backend. Writing the tests for "damaged
is never none" it found two faults of its own and mended them: a damaged stub would have stopped the drop
of its row for ever, and a damaged newest place in the order of takedowns would have stopped every new
takedown. A panic planted between the two calls of both drops: the same call from another task finishes
the drop. Open with part S: nobody outside one file can read whether the store is in the state "records
lost", or its count; a host must be able to ask.

### Evening: what the parts found by testing the two rules, and what was decided (2026-12-28, 22:10 UTC)

**The two rules of the backend found five faults in the parts' own code before any node met them:**
- "erase": a damaged stub would have stopped the drop of its row for ever; a damaged newest place in the
  order of takedowns would have stopped every new takedown.
- "rows": a panic between the commit and the move of the generation left every kept answer valid; the
  generation now moves when a guard is dropped. And one damaged receipt refused the whole store at open.
- "keys and fold": two damaged facts are not mended by the door that would write them (above).

**Decided:**
- **A statement whose merged receipts are damaged is served** with the receipts it came with, at its first
  place, with a warning ("rows"). It is the one named exception to "damaged is never none", for serving:
  an error for that key would fail every page of the feed for ever though the signed statement is whole,
  and the same receipts from a peer mend it. Conditions: "rows" says exactly what is lost with that fact
  and lists every read that decides by it (a read where fewer voices would let something stand that had
  been ended must be an error); and the host can count such statements.
- **`has_blob` keeps one meaning** ("blobs"). Where it finds no row, and a tombstone names the blob or a
  delete of it was cut, it takes the lock, looks again, removes whatever file has that name and says a
  true "no". It is the one read that takes the lock. The lead's first idea (free the file where the
  takedown's record is written) was wrong: that moment is before the 72 hours, when the purge may still
  be reversed. The price, accepted: in the state "records lost" the file goes at the first question, also
  inside the window; bytes that a takedown names and no record reaches cannot be kept right by this
  store, and of the two mistakes keeping them is the worse.
- **One difference from SQLite stays by decision** ("rows"): if the newest statement is dropped and the
  clock stands still, SQLite gives its time a second time, so that a peer that has paged past would miss
  the new statement. The new store does not copy that; the side-by-side test allows exactly this one by
  name and counts it. The place in the feed is mended (47a3632e); "rows" ran SQLite first and found that
  in a mixed write the order of the feed differed too.
- **The engine's own retention** calls four prunes. Announced peers and transport destinations are
  written ("keys and fold"). Traces and the audit's entries get NO storage on the new backend, since step
  5 takes those tables out: a prune answers "0 removed", an insert says by name that this store keeps
  none; first "keys and fold" looks whether a door that step 2 serves writes an audit entry on its way.
- **A tidying may give up a segment of facts that is gone** (part B builds it; 208 bytes), with a power
  cut at every operation and the order with part D's file `facts-indexed` shown by a test. Without it the
  facts' log of such a store only grows and keeps the keys of deleted facts for ever.
- The mirror is no longer kept up; the backend itself and the side-by-side test are the comparison.
- The host can ask: `Engine::records_lost() -> Option<u64>` (part S).

**Part S: 1,023 of 1,090** at af1dd054; the run with everything newer is on. Of the 25 tests that open
two engines on one folder, 2 mean two processes, 13 say "opened again" or "a restart" while the first
engine still lives (so on the new store nothing is opened), and 11 put two nodes on one store to save a
second. `key_walk_needed` passes as it is written, in 16 minutes.

**For step 4, what a put writes** (part C, 100,000 rows of 4.5 KB, 8 MB of cache): of 57 KB written for
each put, **49 KB are the index** and 8 KB the log. A page is 4 KB and is written whole, and no page is
written in place, so a changed page goes to a new place with the pages above it. A put of the test's row
adds about 11 entries in 7 tables. Flushed after every put it is 184 KB; every 64 puts (today) 49 KB;
every 1,024 puts 36 KB, or 23 KB with 32 MB of cache. Without the four keys of a row 33 KB; with nothing
read of a row at all 16 KB, which is the floor. In order of effect on a phone: do not flush after each
put; keep the cache at 1 MB or more; a higher `flush_every` only with a cache that can hold the changed
pages; fewer keys for a row, which is the rule's choice. The number of keys and names is the test's, not
that of real rows.

**The side-by-side test:** the control (SQLite on both sides) ended at 118,000 steps in 112 worlds with
no difference. A long run can now go on after a stop. Against the new store with nothing left out the
first difference was the place in the feed again (seed 1 step 51, seed 2 step 8), now mended by "rows".

**Merged and checked by the lead on Linux** (parts B, C, G, E and D's newest together): **359 tests passed,
0 failed, 20 ignored**; the library with `mistakes` 26 passed; the planted mistakes found; clippy; the
macOS target; fmt; docs. **Box 6: 945,464 bytes, 103,112 left.** In it: **the store's two opens use the
log's telling** (part D), so a loss of facts is written down before the log mends what says it, which
closes B17's gap; two tests in a real folder for a log begun anew and for files without a record (part
B, for the fork's Windows); the size check reads what is behind a feature (part E), and the size program
opens the index by the store's setting, so the lead's exception by name is out again.

**The fork, 731774b2** (the fork session's run): **Windows green, 337 passed.** The test that was red there
on 78c16078 passed with 616 rounds of reads. A deleted file that is still open leaves the folder's list
at once on that Windows (Server 2025). **Neither Mac got a runner this time**, the Intel one too.

**The tool** (part G) ends with one sentence for a log written by a newer program, lists the files of
bytes that no record names, and will say when the store itself has written down that facts were lost.

Merged and checked by the lead on Linux after this (part B's tidying past a gone segment, part G's note
about lost facts): **361 tests passed, 0 failed, 20 ignored**; the library with `mistakes` 26 passed; the
planted mistakes found; clippy; the macOS target; fmt; docs. **Box 6: 945,496 bytes, 103,080 left.** A
tidying with `true` now gives up a segment of facts that is gone; `facts-indexed` is written before the
segment is given up, shown by a test with a cut between the two. The tool found and mended a fault of
its own: on a store that had given a damaged fact up it called the index damaged, though that index is
right and is the only trace of the key.

### The Kernel problems: which are the Kernel's, and the one that is a DoS (2026-12-28, 22:15 UTC)

The owner asked the lead to open issues for the Kernel's problems. Of the three findings that looked like
they might be the Kernel's, only one is:
- **The chunked-file takedown is PERSIST'S, not the Kernel's** (part "blobs", run and read). `takedown_of`
  (`src/ask/seats.rs:2140`) matches the notice's hash only against `body.digest` and the row's blind
  digests, so a chunked row (a `stream_id`, no `digest`) gives an empty `of()` and the Kernel concludes
  nothing. Letting `takedown_of` give the target without the digest check made the Kernel hold the notice
  in force in both rooms. 0.13 to 0.16.1 do not change it. A Persist bug, a Persist repair in `src/ask`.
  No Kernel issue.
- **The halt lost by a cut is Persist's and already mended in v63.8.0.** No Kernel issue.
- **A Kernel performance problem IS the Kernel's** (found by part "beside" on the pinned ciris-kernel).
  It is a denial-of-service risk, so its trigger, its scaling and its reproduction are deliberately kept
  out of this file and every pushed file. **The owner asked for an accurate private report to fix it**;
  that report is handed to the owner directly and pushed nowhere. The Kernel's own changelog shows an
  active line of work on this class, so part of the fix may already be in a later Kernel version than the
  one Persist pins; the report says what to check.

### Step 2: 1,069 of 1,095, and nothing left that step 2 can reach with these tests (2026-12-28, 23:00 UTC)

**`ceg-store/step2` has part S's 76eb4fbb** (merged at 3c444261) **and its e34a822c** (merged at
08360190: a second whole run at 214dde61 with the last commits of "keys and fold", "blobs" and "erase",
the same 1,069 and the same 26 by name; it builds with the feature and without it; S runs the whole
suite without the feature now, to show that today's build is unharmed). **By S's run 1,069 of the 1,095 tests
that take an address pass on the new store, every test that takes none passes (3,098 ran, without
`key_walk_needed`), and no test stops at a missing function any more.** Nothing in `src/ask` changes
with it. The 26 others, each by name in `STEP2.md`:
- 12 are SQLite itself (10) or a bare SQLite backend opened beside the engine (2);
- 10 are in `src/ask` and get their arm in step 3;
- 4 are the tables that step 5 takes out (traces and the audit).

Run by the lead on the merge: it builds; the shell's check finds 482 functions, none new,
none twice; `ceg_shell` 14 passed, `agent_records` 34, `ceg_agent_probe` 4, `ceg_traces` 1 and the gate
`host_seams_gate` 5 (features `sqlite test-anchor ceg ceg-under-test cirisgraph cirisaudit scrub`). The
whole suite was run by S, not by the lead.

What came in with it:
- **An agent's notes and graph** (part "agent"): 16 functions of the notes and 6 of the graph, all 35
  tests of the group; 47 planted mistakes, each caught (the first run missed two, keys left behind by a
  damaged note or edge; the test counts keys now). A replaced or deleted value is in no file when the
  call returns, without a tidying; only keys stay until one. One difference from SQLite, by decision: of
  two edges with the same time the lower id comes first (SQLite's words leave it open; no caller relies
  on it).
- **What a host is told of its store, by one door** (part S): `Engine::store_news()` gives whether facts
  were lost and which answers were given under `GoOn`, how many statements are served around damaged
  receipts, and the files of bytes that nothing names. A folder of a newer Persist is refused with words
  for a person. With every read on `Stop`, a node whose genesis is seeded did not open at all in the
  state "records lost". **Withdrawn on the owner's word of 29 December: the node opens and serves, and
  says so loudly** (below).
- **Traces and the audit, as decided** (part "keys and fold"): the batch door takes a trace with "0
  inserted" and no error; `Engine::keep_trace_local` refuses by name before anything is done;
  `Engine::keeps_tables()` lets a host ask. Announced peers, routes and their prunes are written.
- **Damaged receipts** (part "rows"): the one named exception to "damaged is never none". A statement
  whose merged receipts are damaged is served with the receipts it came with; no voice is lost (each is a
  statement of its own); the host can count such statements. Nobody in this crate decides by receipts
  (read, not run).
- Purges page by page for a peer (part "erase", `Stop` in the table), and three more reads of blobs for
  the side-by-side test (part "blobs").

**Of the 25 tests that open one store twice, none means two processes** (part S's count, corrected): 13
say "opened again" and pass when the first engine is dropped first (tried in a throwaway copy, 13 of 13);
12 put two nodes or persons on one store to save a second. One other test,
`two_agents_on_one_sqlite_file`, is named for two processes; it passes in one process and does not show
what its name says.

**Not tested on the new backend, by anyone:** a power cut; the writer's lock under threads; the functions
that still answer "not yet", which only Edge's suite or the side-by-side test can ask for. Measured once,
unoptimised, in memory: listing 5,000 routes takes 62 ms where SQLite takes 11 ms.

### The store: the lock's tests assert times; a given-up fact is not damage (2026-12-28, 23:00 UTC)

Merged from part D (a6149c77, 771d0849) and checked by the lead on Linux: **363 tests passed, 0
failed, 20 ignored**; the library with `mistakes` 26 passed; the planted mistakes found; clippy in four
feature sets; the macOS target; fmt; docs. **Box 6: 945,496 bytes, 103,080 left.**
- `readers_do_not_keep_a_writer_out` failed on Windows in 2 of the last 5 runs (78c16078 and 5b612680),
  each time with 0 rounds of reads. **It is the test's fault, not the store's** (part D, by the test's
  own code and by a run of both cases): a reader counts a round when its reads are done, so four readers
  that the lock kept out would still print 4 when the writer stops. A 0 is only possible if no reader
  had begun when the 60 changes were over. Readers held back in the lock gave "4 rounds" here; reader
  threads that begin 400 ms late gave "0 rounds". Why four threads begin that late on the Windows runner
  is not known. The test in c1e4f9e5 starts the changes when each reader has finished a round. A new
  test prints for each reader when it ran and when its first reads came back, so the next Windows run
  shows it directly.
- **A writer that never stops does not keep readers out, on Windows either: measured** (the fork's
  run of c1e4f9e5, 2026-12-29). With one writer that makes changes without a pause for a second, each
  of four readers got 42,000 to 55,000 reads through the index and 460,000 to 1,120,000 through the
  log on Windows; the longest wait of one read was **93 ms on Windows and 267 ms on the Intel Mac**,
  against 6 ms on Linux. On the Mac the four readers' longest waits are nearly equal, which looks like
  one stop for all of them while other tests ran beside it. So the hand-over below is not needed for
  now. The failure of the old test was the test's fault, as part D argued: the rewritten one passes on
  both, and on Windows one reader had done 13 rounds before the slowest had done its third, so threads
  do begin very unevenly there. By the code: the first waiting reader holds the
  gate's turn, so the writer's next change comes after it, on every system; a reader that still waits
  for the turn itself has no order. **Handing over to every waiting reader was tried and is not built:**
  it costs 10 % of the puts a second with one reader, 36 % with four, and 68 % with four readers on a
  loaded machine (20,000 rows, real folder, release build). If Windows shows long waits, the form to try
  is a hand-over only to a reader that has waited longer than about 50 ms.
- New, `a_writer_that_never_stops_does_not_keep_readers_out`: one writer without a pause, four readers;
  in one second about 4,000 changes and 50,000 to 74,000 reads for each reader. It fails when readers
  really are kept out; it stays green with the standard library's lock in place of our gate, and its
  docs say so. The store's docs say that neither direction is bounded by design.
- `Store::check` called an index wrong for a key that the log had given up by `tidy_facts(true)`, so a
  caller might have thrown away the only index that still names it (found by part G in the tool, where
  it had the same fault). It is counted in `Checked.given_up` now and is no difference.
- `Unrecorded::Nothing` means "nobody looked", not "there is none": where the store itself cannot tell
  of a loss, nobody looks for files without a record either.
- `facts-indexed` is never taken back. So a store whose lost keys were all written anew still says that
  facts were lost. Taking it back belongs to the decision about "this is repaired", which is not made.
- The tool `ceg-store check` ends with 0 for a store that is sound today and has said that facts were
  lost; the warning stands in its text. Decided by the lead.

**Part E, not merged yet** (82d0d116 on 5b612680; its next commit takes c1e4f9e5): no fault found in the
store; 362 passed there. New: a cut after every operation of an open that finds facts lost, 89 hurts,
13,302 cuts, none silent; with the telling taken out of the open it fails. Its list of 43 breakages is
a file now (`tests/proof_breakages.py`). The limit that stays for "gone without a word": damaged last
commits of the last segment that the index has not seen. The full proof run starts on c1e4f9e5's code
when its short rounds are through.

**The fork, 5b612680:** the Intel Mac green (354 passed); Windows 350 passed and 1 failed, the test
above. The unit tests with the mistakes, a new step: 26 of 26 on the Mac, 23 of 23 on Windows (three are
for Unix only). `tests/log_folder.rs` passes in a real folder on both: a log begun anew leaves nothing of
the old one, and with a removed file still open elsewhere the open named the right files without a
record and did not say "not known".

**The fork, 012df3ba (2026-12-29, tests only on c1e4f9e5):** the Intel Mac is green (365 passed).
**Windows is red by one test, and it is the test's fault:** `proof_size::every_function_is_measured`
looks for a line end in a source file, and git on Windows checks files out with other line ends.
Mended by the lead for all such tests at once: `ceg-store/.gitattributes` keeps one kind of line end.
41d1b3f1, which runs there now, has the same line and will be red by it. The new test that prints
when each reader ran shows it directly on Windows: the readers BEGIN 42 to 369 ms after the changes
began, and once running each has the index at once. So it is the late start of threads there and not
the lock. The arm64 Mac got no runner for the sixth commit in a row.

**The fork, c1e4f9e5 (2026-12-29):** green on Windows (355 passed) and on the Intel Mac (358 passed);
the planted mistakes 13 of 13; clippy clean; 41 and 53 minutes. `store_gap` and `log_folder` pass on
both in a real folder. The kills: 12 kills with about 570 confirmed commits all there and no half
commit on either system. The arm64 Mac got no runner again. Next: 012df3ba (tests only).

**The fork, 731774b2:** green on Windows (337 passed) and on the Intel Mac (340 passed; the planted
mistakes 13 of 13; clippy clean). The arm64 Mac got no runner again; its last result is f127b14d. On the
Intel Mac, with nothing beside it no put waits more than 9.3 ms; beside the file's other tests up to 238
ms with 1 to 5 reads meanwhile. So the long puts there are four processors shared with other tests, not
the store's locks.

### More of today's Persist, for the owner (2026-12-28, 23:00 UTC)

- **The check of code units was shut on purpose in v62** (found by part "rows"; commit 763fc718 of
  2026-11-30; the notes in `FSD/archive/v62_release/` say "nothing beyond the attested build loads"). No
  release from v61.0.0 to v63.8.0 has `admission_unit_receipt` or `admission_unit_runnable`. **No hole
  is shown.** One question: does every host still refuse all code beyond its attested build? One
  tidy-up: the comments in `edition2/receipts.rs`, `admission_unit.rs` and the table text at
  `payloads.rs:559` describe the check as if it were there. Not tried: whether a whole `admission:unit`
  row gets through the door and the Kernel today.
- **The chunked-file takedown, sharper** (part "blobs"). Part 1, in `takedown_of`: match the notice's
  hash against the file's checked manifest too; a node that lacks the manifest waits and does not say
  no. **Open rule, before part 2:** a notice cites one hash. If it is the manifest's, does it reach the
  whole file? If it is one chunk's, that chunk only or the whole file? A chunk that another file shares
  needs a word too. Part 2, in `execute` (`src/ask/takedown.rs:327`): today one tombstone for the cited
  hash; if a notice reaches the whole file it has to name the manifest and every chunk. Part 1 alone
  would do harm: the manifest deleted and every chunk left on the disk (read, not run). We found no
  text for the rule in the Kernel's wire map or in Persist's code; the Constitution was not searched.

- **Two functions of `edition2` that nothing calls** (found by part S from the compiler's list of
  calls; the lead searched the tag's `src` and found the same; only read, nothing run). In v63.8.0
  `occurrence::withdraw_proposal` and `typed::put_revocation_statement` are private and have no
  caller. The compiler does not say so, because the crate has allowed dead code since v62.0.0 ("the
  old model's deletion left helpers nothing reaches; they are removed in v62.1"). A comment in
  `ingest.rs` still names the first as the door that judges the withdrawal of an eviction. **Not
  established:** whether the withdrawal of an open proposal to evict is judged somewhere else today.
  Three functions of the store are reached only through these two, so the new backend does not write
  them. This is `edition2`'s and the owner's; nothing here changes it.

- **More functions of today's code that nothing calls** (found by part "blobs"; the lead searched the
  tag for each name and found the same; only read, nothing run). In v63.8.0:
  `Engine::check_bytes_concluded` is private and its name stands once; `edition2::fold::hold_bytes` and
  `release_bytes` stand only in their definitions and in docs; no door leads to `evict_scope_blobs`;
  two docs of `src/fountain` name `Engine::sweep_consent_decay_once`, and there is no such function.
  What that means for what a node does today is the owner's question, and the lead told the owner
  directly; it is not written here. For the refactor: the two reads behind the first are written on
  the new store all the same and tested through the two writers, since no door leads to them; fountain
  content is refused by name; and "reachable from a public function" in the sorting above still counts
  public functions that nobody calls, so part S adds that column.

- **No trace of an agent in a room is ever taken** (found by part "agent"; RUN on SQLite and on the
  new store, test `tests/ceg_room_traces.rs` on `ceg-store/s2-agent`). `Engine::receive_and_persist`
  takes agents' traces. A readable trace placed in a room (a community, affiliations) is held as a
  statement, and then `admission::owner_of` is asked, whose whole body is an error on every backend
  ("not carried by this directory"). The sender gets a store error, which means "try later", every
  time, and can try for ever. One such trace spoils its batch: on SQLite the events of the public
  traces beside it are not written; sent again without it they are. The repair is in `owner_of` or in
  `ingest.rs`; nothing here changes either. Only read: the tables of families, communities,
  occurrences and their revocations have no writer that any door calls; older stores can hold rows,
  so the mover of step 4 has to decide about them.
  For the refactor: of nine store functions on that way one is ever asked, and it answers the empty
  list on both stores; the other eight stay unwritten, and the test fails on both stores the day
  somebody mends `owner_of`. **The rule for the rest of the 49 from now on: before a function is
  written, something is sent through its door on SQLite, and it is written only if that reaches it.**

- **Three more, from sending something through each door on SQLite** (part "agent";
  `tests/ceg_doors_2.rs` and `design/ceg-store/step2/DOORS-2.md` on `ceg-store/s2-agent`; nothing
  mended):
  1. `Engine::delegations_to` answers "none" for a key to which a delegation is held (run: the
     owner's binding, both voices held). It reads the table of the time before v62.
  2. `Engine::community_dek_set_retain_past_epochs` keeps the number it is given (run); nothing in
     the crate reads that number (read).
  3. `edition2::store::lookup_by_id` serves nothing for any id (run for two rows);
     `served_anonymously` behind it is one line that answers none.
  For the refactor: the new store answers as SQLite does in each case. Of the twelve functions of
  that group eight are reached and are written, two are reached and answer "none" on SQLite always,
  three are reached by no door and stay unwritten.

### A tidying drops a run of zeros without a word (found by part E; 2026-12-28, 23:40 UTC)

**The full proof run is not started.** Part E's case for a segment that is gone found a fault in the
log's tidying. Confirmed by the lead: E's three new tests, run on the code of c1e4f9e5, each fail.
- A run of zeros that begins and ends at record borders, mostly a whole segment whose blocks were lost,
  is dropped by a tidying. While the index is kept its content reads "damaged". Once the index is made
  again nothing says it ever was there.
- Facts: `tidy_facts(false)`, which promises to stop at damage, answers "done" and writes no
  `facts-indexed`; with the index made again the fact reads "none", `facts_lost` is false and the damage
  list is empty. Statements: three of 20 are gone after `tidy`, and nothing is said.
- Where: `src/log/tidy.rs`, in `part` and in `live`, the arm for zeros. It is older than c1e4f9e5.
- Why the arm is there: the walk tells a record without a sound head as damage and writes zeros over it,
  so that no erasure misses it; a later tidying may drop what was told. Zeros from lost blocks look the
  same, and nobody was told of them, since an open with a kept index does not read old segments.
- How likely: it needs zeros from a record border to a record border. **One single record that became
  zeros is enough** (part E corrected its first "mostly a whole segment"). One zeroed sector of 512
  bytes amid small records was told as damage at all 6 places part E tried.
- **Only a tidying loses zeros without a word** (part E, zeros over whole records in each segment but
  the last of both logs, 255 disks for each history). An open with the index kept says nothing, for it
  does not read there, and each thing reads "damaged". The index made again tells always. An erasure's
  search works and leaves no text. Tidied and then the index made again: never told, and something was
  missing on 133 of 165 disks for statements and on 36 of 90 for facts.
- Statements are told only by the first open that makes the index again; a later one says nothing. For
  facts `facts_lost` tells always. Whether once is enough for statements is part B's and part D's to say.
- What holds (part E, 97 cuts, each opened with and without the index): segments that are gone or have
  no header are given up as designed, with `facts-indexed`, `given_up` counted exactly, and `facts_lost`
  once the index is made again.

The repair is part B's, the store's side part D's. The lead's conditions: no tidying drops bytes that
cannot be read without either stopping with "damaged" or telling the caller before the drop, and for
facts the durable mark comes first; which zeros are not damage is said exactly; one rule in every reader
of a segment; a wipe that the walk made on purpose neither blocks tidying for ever nor is told twice as
new; how a host hears which statements are lost. Four tests are in the tree, ignored with the
reason, until the repair (run by the lead: each fails); then part E takes the ignores off and starts the full run.

**Decided again (2026-12-29, 00:20 UTC): part B's form, not the simple one.** The lead had decided for
"zeros always stop a tidying of facts" on part D's proposal; part B had built a better form before that
message reached it, and part D ran the case that was the simple form's price on it.
- **Wherever the log writes over bytes without a sound head it writes a sound record of a new kind,
  "nothing can be read here".** Bare zeros are then always damage, and stop a tidying.
- Among statements a tidying keeps the 40-byte head of such a record, so every open that makes the
  index again is told that something is missing there, though not which number. Among facts a tidying
  goes past one: it is written only where a value was to go, or by a walk whose loss the store writes
  down.
- **The false alarm does not happen:** a fact with a damaged head written anew, then tidied: `facts_lost`
  stays false with all keys there (run by part D). No question to the index is needed.
- "Damaged" from a tidying means stop and tell an operator; no code goes on "with leave" by itself.
- Nothing is released, so a new kind of record on the disk is free; an older program would tell it as
  damage and leave it.
- Not built yet into `step1`: part B's first push of it has not its second repair (below).

**Two more faults, found while that was repaired:**
- **An open can destroy a live statement** (found by part B in its own code; in `step1` since B10). An
  open without an index does an old erasure again if its END record is damaged by one bit; where the
  segment was tidied since, the places are those of the old file, and the walk writes over what lies
  there now. Shown by a test: a row nobody erased reads "damaged" after the open, for good. One test met
  it once in some 120,000 disks. Repaired by part B, not pushed: an erasure is done again only if nothing
  sound is behind it, and in a tidied segment nothing is written over where a sound record lies.
- **`Store::check` writes on a damaged store** (found by part D in its own code; feature `check`). Its
  docs say it changes nothing. With the index kept, the walk under it writes over a damaged place, and a
  tidying then drops the fact without a word. With the index damaged it also empties the index file.
  Measured by part G on 1,092 hurt disks: it changed 99 of them. The repair is a walk that only reads,
  and a way to read a damaged index without emptying it. **Decided: `Store::check` changes no file of
  the store, the index included**, tested on the same disks.
- **The tool was safe all the time** (part G; corrects what stood here before). None of its four
  commands (`list`, `show`, `check`, `export`) changes a store: all files are opened for reading only
  and every write is kept in memory. Tested and merged (4fd674f4): 16,380 commands on 1,092 hurt disks,
  every byte, name and time of change compared, none changed; the store's own open changed 1,062 of the
  same disks, so the test is not empty; six ways to let a write through were each caught. So the fault
  is in the library's function alone, which part E's harness calls: part E says which of its proofs
  called it on a hurt disk before what they then asserted.

All three repairs go into one branch of part B's, which the lead merges once; then part E takes its
ignores off and starts the full run.

- **Nobody tidies a node today** (part D searched step 2's backend and its parts' branches: no call).
  So a node on the new store gives no space back after erasures: the bytes are zeroed, the files do
  not shrink. Who tidies a node, and when, is not designed; it belongs to the small disk of step 4 at
  the latest. Whoever writes it takes "damaged" as "stop and tell an operator".

### Edge's suite on the new store, a first time (the Edge session; 2026-12-28, 23:42 UTC)

Run once by the Edge session, on `ceg-store/step2` at 4ff2008d with `ceg-under-test`, debug build, its
branch `store-doors` in a trial checkout: **228 passed, 6 failed, 11 ignored** (the 11 are ignored on
SQLite too), 259 s.
- **5 of the 6 stop at one function that is not written: `put_dial_hints`**, behind
  `Engine::record_dial_hints`. No test of Persist with an address reaches it, so the count of 1,069 did
  not show it. With it `dial_hints_for`, `list_dial_hints` and `remove_dial_hints` answer "not yet".
- The sixth is Edge's to change: it reads the size of the SQLite file, which is not where the new store
  is. Edge asks for a door that says what a store takes on disk. `Engine::store_space` is that door and
  answers "not yet" on the new store.
- No test was refused for a second open of one store. None of the graph, traces or audit functions is
  reached by this suite.
- **The same commit on SQLite, same checkout and machine: 234 passed, 0 failed, 11 ignored.** So
  `v63.8.0` itself changes nothing that this suite sees, and the six are the new store's.
- **A gate reading costs the same on both stores** (Edge's timed test of a file in parts, two runs on
  each, debug builds): `may_receive_blob` about 1.4 to 1.5 s for each call on SQLite and on the new
  store, `owed_blobs` 1.2 s, `may_offer_blob` 1.4 to 1.6 s, `may_serve_blob` 0.45 s; all store time 1,358
  and 1,450 s on SQLite, 1,451 and 1,438 s on the new store. **So where the time of a reading goes is
  above the backend: the new store by itself will not make Edge's eight slow file tests pass.** That is
  step 3's work (rooms kept ready) and, in part, the Kernel's. Edge tries next whether its debug builds
  leave the rule crate and Persist unoptimised.

**What is not written yet, sorted (part S, 2026-12-29; `design/ceg-store/step2/NOT-YET-DOORS.md`).**
349 of the 482 functions of the store's traits still answer "not yet"; that is 346 different names.
The rule so far was "written when a test reaches it", and Edge's run showed what that misses. Part S
sorted them by the compiler's own list of calls, not by a search for names, and checked the method
against a run (it finds 77 of the 81 functions the tests reach; the other four are called by tests
alone):

| group | names | what happens |
|---|---|---|
| called by nothing but another backend's own functions | 282 | left; step 5 takes most of them out |
| called, but from no door (`pub` function of `Engine`, `ask`, `present`, `edition2`) | 15 | left |
| **reachable from a door** | **49** | written, or refused by name with a reason; never left as "not yet" |

Of the 49, Edge's adapter names one, the dial hints' writer, which Edge met. "Reachable" is a way
through the code; it does not say that a host takes it. A host can also call the traits themselves; the
seven that Edge's adapter names there are all written.

The 49, as decided by the lead:
- **On the way of a node's own work, written first.** Nine on the way of `receive_and_persist` (who an
  occurrence belongs to, the keys of a community and a family at admission, the lists of identity
  occurrences): part "agent". Whether bytes may be served (two fold reads) and the two scope blobs:
  part "blobs". The three for skipped accords on the feed from a peer: part "rows". A held row that is
  dropped, which has a way from a door after all, and the trace purge on a takedown: part "erase".
  **No test that takes an address goes down these ways today**; each part writes that test first, sees
  it pass on SQLite and stop on the new store.
- **Other doors, written after those:** the four dial hints (done), seven reads and writes about
  attestations, key editions, withdrawals and hard cases, and the five rules for blackholes.
- **Refused by name, not written (16):** four about traces, two about detection events, four about
  aggregation tiers, five about fountain content, one about the storage budget. They get an error a
  host can read ("this store keeps no ..."), not "not yet", and a host can ask beforehand. They are
  what step 5 takes out. **For the owner: the new store does not keep these.** Part "blobs" says
  whether a node needs fountain content by itself; if it does, that group is written instead.

So **"1,069 of 1,095" said less than it seemed**: the tests with an address do not reach about 45
functions that a node's own doors can reach. Step 2 is done when these are written or refused, each
with a test through its door on both stores.

**Today's build is unharmed** (part S): the whole suite on plain SQLite, without the feature, 3,016 of
3,016 at e34a822c; the first such run since the tag. `ceg-store/step2` is at 3338e4e5: 08360190 had test
files that did not build with `ceg` alone and one that broke clippy without it (the library was not
affected); the lead had built only the library in two sets. Now all targets are built in three sets
(`sqlite`, with `ceg`, with `ceg ceg-under-test`) before a merge is pushed.

For the tags, from Edge's build on `v63.8.0`:
- Edge pins CIRISVerify v27.0.0 and Persist v27.4.0; with both there are two copies of two crates. Edge
  moves its pin with tag A.
- **A host that builds Persist with `ceg` in a debug or test build gets the index's library with its
  debug checks, and slow**, unless it repeats the two `[profile.dev.package...]` entries in its own
  `Cargo.toml`: such entries count only in the top crate. To be said at the feature in `Cargo.toml` and
  in the notes of tag B.

### The 1,000,000 steps beside SQLite have begun (part "beside"; 2026-12-29, 00:09 UTC)

Side A is SQLite in memory, side B the new store in a folder, built from `ceg-store/step2` at 08360190
with nothing left out. 25 steps a second on two worlds at a time; expected to end between 07:30 and
08:30 UTC. The counts and the file to resume from are pushed every 100,000 steps.
- Before it, each of 104 planted differences was found with the new store on side B, within 1 to 4,584
  steps. 46 of them prove less: they show that the run makes the read and then says something, not that
  one particular mistake would be caught.
- One difference met and allowed, the one decided before in a second form: a statement written and
  dropped in one step, and the next at the same instant gets the dropped place in SQLite and one
  microsecond more in the new store. The allowance has two exact forms now; near misses fail.
- In the worlds: files whole and in chunks with seven kinds of fault, takedowns and purges of a blob or
  a chunk through the engine, receipts of custody, rooms with two heads, private rooms with their keys,
  grants and MLS messages; 122 reads.
- **Not reached, so nothing is shown for them:** an agent's notes and graph, traces, the accord, builds
  and file trees, live streams, the content master, forwarded grants, the dial hints. No power cut.
- **What it counts for:** the backend's code at 08360190. Three repairs go into the store crate and two
  groups of functions into the backend after it; a shorter run of 100,000 steps on the commit named for
  tag B comes on top.

**The door that says what a store takes on disk answers on the new store** (part "blobs", a8e03451;
`Engine::store_space`; not merged yet). A put that has returned is counted, with no call before: the
number is the lengths of the store's files. The index grows in steps that can come at any put (mostly
some 100 KB, sometimes a third of itself), so the growth is never less than the bytes put and can be a
step more: 1.20 MB of rows took 1.84 MB. "Free inside" is 0 and means "not known" there, since erased
text keeps its room until a tidying and nothing tidies a node. The first call after an open takes 0.12
s for 100,000 pieces, every later one under 0.1 ms, with no lock. Six planted mistakes caught, two of
them only after a new test of a race.

**Edge's test needs another door** (the Edge session, 2026-12-29, measured on SQLite). Its test of
the limit for strangers holds what the limit counted against how much the store grew, within a factor
of two. `store_space` counts the files with SQLite's log, which holds a page once for every commit:
it grew 5.2 MB where the rows' pages grew 1.6 MB, and the test fails. The right door is
`Engine::storage_summary()`, field `total_disk_bytes`, which answers "not yet" on the new store; part
"blobs" writes it. Decided: on the new store it is the lengths of the store's files, since the log
there is the content and nothing is held twice; fields that speak of SQL tables are empty. **Not
known:** whether the growth on the new store stays inside Edge's band every time, since rows take less
there than SQLite's pages and the index grows in steps; the part runs Edge's shape ten times first.

The dial hints are written (part "agent", 1e53c403; three tests through the engine's doors on both
stores, 600 random calls beside SQLite, 11 planted mistakes caught); part S runs the whole suite before
they are merged, then Edge runs its five again.

### A power cut under the new backend, a first time (part "keys and fold"; 474dd19f, not merged yet)

Run by that part, not by the lead. The backend runs on the store's simulated disk; a cut is made after
every operation on a file, the disk is opened again, and every fact, statement and piece is compared
with "before the call" and "after the call".
- 17 sequences, 87 calls of the backend, 1,885 operations on files, 8 disks after each: 15,216 disks
  opened and compared. The opening itself was cut 104,667 times. 1,888 calls that were cut were made
  again, and each came to its end.
- **No call that had returned was lost, and no state was found that the same call or the next open does
  not mend.**
- 29 planted mistakes (a write left out, two swapped, one split): 28 caught. The one not caught is a
  delete that writes no note; the open removes such a piece anyway.
- One state the maps did not name: a genesis with a held row that brings a new receipt is a put and
  then a change; a cut between them leaves the new statements without the receipt until the same offer
  comes again, and the held statement then stands later in the feed. SQLite does this in one
  transaction. **Open:** whether a follower that has passed that place can miss it, and what finds the
  state if the offer never comes again.
- **Not tested:** a cut between two calls of the backend that each take the lock (a door that puts a
  row and then its fold record), which is where a door can be left half done; the engine's own start;
  a full disk or a failed sync; a real machine without power. The first two are that part's next work.

### After lost records a node keeps serving, and says so loudly: the owner's word (2026-12-29, 00:50 UTC)

The lead had asked whether a node that lost records should refuse to start or keep serving what is
left, and had recommended to refuse. **The owner decided otherwise:**

> Can you keep serving but note the issue loudly? The agent is designed to take that signal, needs to
> be registered in server. A disk error should not take down the whole system, the agent is meant to be
> able to judge the evidence and severity but the store needs to expose the data to make that happen.

It fits the issue's own rule: the store keeps and finds, and decides nothing. Until now every read in
the state "records lost" stopped, and a node whose genesis is seeded did not open at all. That is the
lead's choice and it is withdrawn. What follows:

1. **The node opens and serves.** In the state "records lost" no read stops and no write stops. A read
   answers from what is left.
2. **No answer that may be wrong is given unseen.** Each one is counted by the name of the read, and
   the signal has gone out before the first of them returns.
3. **The store exposes what an agent needs to judge, as data and not as a sentence in a log:**
   - what the store knows of the loss: which file, which place, how many bytes; the records that stand
     sound before and behind it and their times, which give the time in which the lost records were
     written; where an index from before the damage still names keys in that place, which kinds of
     fact they were and how many;
   - **for each read, which way a wrong "none" errs:** it lets through what a lost record forbade (a
     takedown, a tombstone, a revocation, a hold, a halt), or it holds back what a lost record allowed
     (a key, a grant), or it is only a hint (a dial hint). This is the severity;
   - whether the lost kind can be made again from the statements the store still holds, or was only in
     this device's facts;
   - how many answers of each read were given since, and when the first was.
4. **A door for the signal that a host registers**, beside `Engine::store_news()` which a host asks:
   it is called at the open if the open found a loss or damage, and again when a read meets new
   damage; whoever registers late is told at once what was told before. The server registers it and
   hands it to the agent. Its exact form is settled with the Edge session, which knows the host's side.
5. **A record whose value is damaged while its key is known** is not this state. A read of that key
   says "damaged", for it knows. For a list the direction decides (corrected on a finding of part
   "agent": the versions of an agent's record are evidence, and if the damaged one is a forgetting and
   the list served the rest, what a person had forgotten would count again): **where a missing entry
   would let something through, the list of that one key says "damaged" too; lists to show, hints, and
   lists where a missing entry only holds back serve the rest.** Both are counted and told. An error
   for one record takes no system down. Where the key alone carries the meaning (a tombstone, a hold),
   a damaged record still counts as there.
   **The news names a remedy as data where there is one:** for each kind of lost or damaged record,
   what makes it again and by which door (an agent's notes: a full sync of the agent's graph).
6. **What can be made again is made again.** A fact that follows from statements (a fold record, a
   latch) should not be answered "none, perhaps wrongly" when the statements that made it are still in
   the store. Which kinds those are is asked of every part; making them again at the open is work
   after the signal, not before it.
7. **The state does not end by itself.** The note in the store is durable and the news goes on saying
   it. How it ends after the agent or the owner has judged (a judgement kept beside the evidence, not
   in place of it) is not designed.

**The risk this accepts, said once plainly:** while a node serves in that state, a lost record that
forbade something forbids it no longer, and the node cannot know which. The signal names that class
apart from the others so that an agent can act on it first.

What changes in the tests: "no read says none where a fact may be lost" becomes "no such answer
without the count and the signal"; a node whose genesis is seeded opens in the state; part E's proof of
"nothing is lost without a word" is unchanged, since the word is what the signal carries.

### The repairs are merged; what the proof learned about itself (2026-12-29, 01:20 UTC)

**Merged into `step1`:** part B's one branch (f9260684) and part C's index that leaves its file alone
(6a38bf77). Run by the lead on the two merges together
(41d1b3f1), on Linux: **388 passed, 0 failed, 20 ignored**; the planted mistakes 6 and 7; the library's
tests with the mistakes; clippy in four sets (two of them run again in a fresh folder, since they had
ended without checking anything); the macOS target; fmt; docs; size 947,768 bytes, **100,808 left** of
the megabyte. Three of part E's four tests about zeros run without the ignore and pass, and the fourth
is now a case of another test; part B's tests for its own fault pass.

What part B reports of its own fault (an open that destroys a sound row), run by it:
- In the code since B10. The smallest disk: one wrong bit in the END record of an old erasure, the
  segment it wrote to tidied since, no index. It strikes only if a record now begins exactly where one
  of the old places ended: 1 of 88 lengths of the first text in its test. That is why the random test
  met it so seldom, and when it did, the rows it hit were already erased.
- Three tests meet it every time now. Two rules, each with a planted mistake that is caught: an
  erasure is done again only if nothing sound stands behind it; in a tidied segment nothing is written
  over where a sound record lies.
- What else an open does again, from reading: the overwritings of a change, the word of a tidying,
  erasures after an old file came back, an erasure's record, loose pieces. None uses an old place in a
  tidied file.
- Larger runs on the merged code, all clean: 240,000 and 120,000 and 60,000 simulated disks in three
  random tests.
- Zeros: every reader's answer to bare zeros and to the new record is listed and tested; the new record
  stays one head of 40 bytes through four tidyings and is told at every index made from the log.
  **Rests on reading until part D's push:** that the loss is written down before the log writes over
  the place (part D has it with a cut at every operation: 515 disks, all with the word).

**A second way a check wrote** (found by part C): when changes are not flushed and a read needs room
in the cache, the index's library writes pages to the file. So a check could change the file of a
sound store. With the new switch that write is refused and the page stays in memory.

**Part E's harness was partly blind, and E found it.** One of its tests asked for 2,000 disks for a
workload that had grown past 1,000 operations, so nearly every operation got only two disks: the one
that lost all it may and the one that lost nothing. Mixed disks were not looked at. It came out
because a planted mistake that was once caught was no longer caught. **Withdrawn: every number in this
plan about disks that keep no syncs from that test, the sentence "of 11,903 disks 15 do not open and
none fails at a later call" among them.** Measured anew on c1e4f9e5 with at least four disks for each
operation: 21 of 5,359 do not open by themselves; all of them open with the setting that begins a lost
log anew. Asked of part S: with which setting a node opens, since by the owner's word a node opens and
says what it lost.

**Why the proof did not meet part B's fault**, in part E's words: its test of hurts took "damaged" or
"not there" for any statement as fine and asked only facts and pieces whether they were gone; the hurts
were at every 301st byte and not aimed at records; and the wrong write needs an old place to end
exactly where a record begins. A new test flips a bit in every record's head, mark, fields and body,
with erasures, tidyings and changed facts, and asks that a wrong bit takes nothing but what it is in.
On the code before the repair it meets the fault: 4 cases in 7,653 bits. Part E goes through its other
proofs with the same question: where is a whole class of answers taken as fine.

**One more small fault from that test, for part B:** an open tells the index of a row before it does an
undone erasure again, so the first open shows an erased row without its keys and the next index made
shows it with them. Nothing is lost; two opens of one disk must say the same.

**What the writing check touched in the proof:** 44 of 600 disks of one test of flipped bits, and the
later opens of one test of a lost segment. What those asserted after the check is not shown for a
store that nobody checked. The proof now compares the log's files around every check.

**The final commit for the 9-hour run is not named yet.** It waits for: part D's check that changes
no file; part E's harness and new tests; the tool taught the new record; and what the owner's rule
asks of the store (the next section).

### Tag A: the change is made (part "erase"; `ceg-store/doors-a` at 17f7ff13)

The branch is `v63.8.0`, the doors as Edge pins them, and one change; four files, nothing of the new
store, nothing in `src/ask`. Measured by that part on its machine:
- SQL statements for one chunk: 73 before (21 in begin, 52 in finish), 44 now, against 45 for the
  tag's adopt. `finish` keeps what begin found of the chunk list, and begin reads the file's row once
  and not four times. The lead had asked for the first only; it was not enough by itself.
- Begin plus finish against adopt: 0.94 to 0.98 for chunks of 512 KiB (1.32 to 1.50 before). For
  chunks of 64 KiB in a release build still 1.11 to 1.17; Persist cuts files at 512 KiB.
- The rule: trusted from begin are only the positions at which the list names the id, since a stream
  has one list for good (pinned by a test); everything that can change is asked again. A stale begin
  can make `finish` ask in vain and can never make it keep a blob. Six planted mistakes caught, "trust
  begin after a takedown" among them.
- The whole suite on the branch, by that part: 2,537 passed, 0 failed.
**The whole suite by the lead** (17f7ff13, `sqlite test-anchor`, a debug build, 2026-12-29):
**2,542 passed, 0 failed, 27 ignored** (2,538 in the run, and the four of one file run again);
clippy on all targets clean. In the run itself that file, `server_writes_62_10`, ended by a stack
overflow in
`sqlite_a_device_grant_lands_reads_back_and_is_revoked` with the default stack of 2 MiB; with the
stack that the organisation's CI sets (64 MiB) all four pass, with 8 MiB too, and alone with the
default stack the test passes twice. The change does not touch that path (in `src/engine.rs` it adds
the line that names the new module, no more). So it is today's depth of a debug build and not the
doors; part "erase" saw the same once in `ask_moderation`. The baseline of 2,407 was counted before
the doors' own tests and others came in.
**Edge's first look on its own machine** (4 cores, the multi-part file test alone, in turn): with the
tag's adopt 6, 0, 2, 0, 0 of 8 receivers had the whole file in time; with the doors and this change
8, 3, 7 of 8; the doors' own times fell from about 50 and 50 to 90 ms to 25 to 39 and 59 to 72 ms. Edge
calls it a lean and no more: both sit at the test's limit and the machine was not steady. Its note
that 63.8.0 might be a tenth slower than 63.6.2 is withdrawn.
**Left for A:** Edge's paired run on CI's machines with this commit (six rounds on three machines,
the order swapped; it is with CI now). Then the pull request and the tag are the owner's to ask for.

### What the owner's rule asks of the store, and what the parts found on the way (2026-12-29, 01:45 UTC)

Within an hour of the owner's word every part had looked at its own code under it. What came back:

**Three places where a node did not keep serving, or would have destroyed what an agent is to judge:**
- **A node does not start on a disk where one of the two logs is lost whole** (part S; part E's 21 of
  5,359 disks that keep no syncs). The backend opens without the store's setting that begins a lost log
  anew, and the open's error is "damaged" with no word about the way on. But that setting **removes the
  lost log's files, also what could still be read by hand, and for the statements' log forgets every
  erasure**; a node that always set it would destroy the evidence before anybody looked. Parts S and E
  both stopped there and asked. **Decided: nothing of a lost log is removed without a judgement.** The
  store sets the files aside inside its folder, tells where they lie, and has a call to remove them;
  the error gets a name of its own. The price, to be said in plain words: files set aside may hold text
  that an erasure can no longer reach, until somebody removes them. Until this is built the node does
  not start on such a disk: known, and against the owner's word.
- **One bad block in the index stops a running store** (part D, run: 300 rows, one wrong bit). A check
  or any ordinary read that meets it gets no answer, every later question fails, a put is refused, and
  the store must be opened again. Nothing is lost, for the index is only a cache. **Decided: the store
  makes its index again in place when the index gives an error**; reads and changes wait and then get
  their answer; it is told; twice in a row, then it stops with a named error.
- **A question deleted on doubt** (part "blobs", in its own code): where facts were lost and a takedown
  named a blob without a row, the first question removed the file, though the row may only have been
  lost. Mended: a question takes nothing. And on a withdrawal a lost link answered "no other file has
  this chunk" and the chunk went; decided: in that state the read looks into the manifests that are
  held, and only where the other file's manifest is lost too does it go on, delete and count.

**The best news: lost facts can be named.** An index from before the damage knows the kind, key and
place of every fact, so it can say exactly which ones lay in a lost place; today that is thrown away
when the index is made again. **Decided (part D's proposal): the names are taken out of the old index
before it is made again and put back into the new one**, so that each lost fact reads "damaged" key by
key and the store need not say "something is lost, nobody knows what" while the old index could still
be read. No keys in a note beside the store, since a key may be secret and a later delete would have to
reach a second place. Part C: the index gives this today (119 ms for 1,000,000 facts), with limits:
it knows nothing behind its last flush, so an empty answer is "not known", never "nothing lost".
**Being checked first:** the index cannot name a lost deletion, and by part C's reading an older value
could come back when the index is made again if its record is sound. If that is so it is a fault in
`step1` today.
Further, each its own commit: the kind of each loss and a hole's two sound neighbours with their times;
a lasting note that statements were lost; a door that lists all losses of a running store. 100,808
bytes are left of the megabyte; the cost of each is asked for before it is built.

**The engine's start** (part "keys and fold", run). Facts lost: the genesis is statements, the start
finds it and puts no second one. **Statements damaged: a node with a root of its own finds no genesis
and the start puts the built-in one; when the right one comes again both are in force.** Decided: where
statements are damaged and no bundle in force can be read, the built-in one is put only if every
damaged voice the index still names is of that bundle, or the owner's held acceptance names it; else
nothing is put, the node opens without a root and says so first of all. A node without a root trusts
nothing and goes on; one with a wrong root trusts the wrong people.

**The one place where going on makes something new** (parts S and "blobs"). Without its content master
a node still holds, serves and takes in every statement, everything public, and sealed bytes of others.
It cannot open its own private words and files from before, for good, nor what others wrapped for its
key pair, whose private halves are sealed under the master. **Decided by the lead under the owner's
rule: a new master and a new key pair are made, counted, and named first of all in the signal**;
nothing is written over; if the old record is ever restored the news says there are two; the news says
that peers wrap for the old pair until they learn the new one. It is built so that waiting for a
judgement instead is one switch. **For the owner to overrule if wanted.**

**Lost tombstones** (part "erase"; run on both stores unless said). Erased text is in no file of the
node and stays so. But a peer's copy can be taken in again and served:
- after a steward's purge it comes back, and nothing mends it by itself: the held notice has only a
  hash of its list;
- after a takedown it comes back until the next sweep, which carries the takedown out again;
- a withdrawal holds, since it is a held statement (read for large files);
- **worst: tombstones lost under a header that is still there.** The steward's execute and the sweep
  both stop at the header, "done", and no door mends it. An agent can see it: the header's count is
  not the number of tombstones.
The news will list such purges and name the remedy where there is one. The mend itself (a purge
executed again under a header writes the missing tombstones) needs a change in `src/ask` and is step
3's. Carrying a purge out twice is harmless (run). A list of tombstones with a damaged one stays an
error, by the corrected rule.

**The signal's form: a channel** (part S's proposal; it fits what the Edge session reads as Edge's own
form to a host: a registered name, a place and a time, no payload). `Engine::store_signals()` gives a
receiver; several may be taken at any time; a message is small (the open found a loss; the first answer
of a direction that may be wrong; a damaged record of a kind not met before; something the store
mended by itself); no code of a host runs in the store; the evidence stays in `Engine::store_news()`
alone. The host holds the engine itself, so it registers with Persist and nothing of Edge lies between;
Edge takes a receiver of its own to count it.

**Doors that a power cut leaves half done for good, in today's Persist too** (part "keys and fold": 24
doors of the engine on the simulated disk, 3,360 disks, 55 states between "before" and "after"):
- a node's own key: cut between the record and the read model, the call says "registered" when asked
  again and writes nothing, and the node never finds its own key (run on SQLite too). The lead asked
  for a mend of this one on both stores, since it strikes at a node's first start;
- a trace's bytes without the note of their row, which a withdrawal then leaves (run on SQLite too);
- a takedown cut after its tombstone keeps the bytes, withheld; only `purge_finalize` ends it, and
  nothing calls that (read on SQLite).
Not cut yet: eight groups of doors that can make more than one kind of write.

**For step 3, from the Edge session's measurements (the same on both stores):**
- **About 900 of 1,200 gate readings for one file are a "not yet" that the store had already given,
  word for word.** Edge asks again when the store's mark moves and once a second, and on a store that
  takes a row a second the mark always moves. One ask of `may_receive_blob` costs about 105 ms of
  optimised work on a few hundred rows. What is needed: a way to learn cheaply that an earlier "not
  yet" still stands (an answer that names what it waits for would do), and a profile of where the 105
  ms go. With optimised dependencies the timed test halves and 7 of 12 still fail.
- A mark in a gate's answer that it rests on a span with losses and errs toward letting through, so
  that a host can hold instead of serve; whether a node should hold then is the owner's.
- A purge executed again under a header that is there writes the missing tombstones.

**Smaller results of the hour:**
- `Engine::storage_summary()` answers on the new store (part "blobs"). Edge's shape (160 rows of 80
  new keys) on a new store, ten times: 1,576,064 to 1,596,544 bytes, inside Edge's band; in a store of
  up to 1,200 rows as low as 6 % above the band's floor; in a store of thousands of rows about 2 of 75
  times a step of the index carries it over the top. Told to Edge as it is.
- The 1,000,000 steps: 102,950 done at 01:06 UTC with no difference, 4.6 million reads of each side;
  now expected to end between 09:30 and 10:00 UTC. One planted difference of 105 had not been found
  (a read that only ever compared "no" with "no"); the test is mended.
- Part E's new fault about an erased row's keys is gone with part B's repair; no commit was needed.
- **The 9-hour proof run moves:** it waits for the changes above that alter what an open and a running
  store do. Until then part E runs about an hour on each commit that is named.

### Wrong answers given in silence after a loss: three found, and why a count at the store is the place (2026-12-29, 01:50 UTC)

Part "beside" wrote the group of worlds the lead had asked for: at the end of a world the new store's
side is killed, up to three places in its log of facts are spoilt, the index is removed, and it is
opened again; then every read is asked once on both sides. An unequal answer counts as told only if
the store's news moved with it or the answer names the loss. On `step2` at 3338e4e5, under the old
rule (a read stops), about 1,000 unequal answers in four worlds were told. **Three were not:**
1. **A failed read is shown as "concluded".** `row_state` in `src/federation/edition2/verdict.rs`
   turns an error of its second look into "waits on nothing", and a key record that SQLite holds as
   waiting for a key is answered as concluded (4 of 279 rows in one world). Traced: the read of a
   row's tombstones errs, and line 247 turns the error into "none". **This is in the tag too: there
   any failed read of the tombstones does it, on SQLite as well** (read; SQLite was not made to fail).
2. `Engine::list_waiting` answers the empty list where SQLite has two rows. Traced: the same read and
   the same error, turned into "leave this row out" at `src/ask/list_owed.rs:436`.
3. **A row that SQLite has dropped is still held and shown on the device** (a self claim), and the
   store's news says nothing. Traced: the withdrawal sweep that a host starts after each start fails
   on that row three times, returns "ok" with a count of failures, and tries again at each sweep,
   for ever, since the state does not end. **The gate refuses the row** (`may_receive` gives an error
   for every key, where SQLite says no). The door behind the gate, `Engine::statement_for_peer`,
   hands the bare statement out to any key; by its own text it is no gate.
   Part "erase" corrected its table: **a withdrawal holds only once its cut has gone through.**
What it means: **code above the store swallows a read's error today**, so a signal raised by whoever
gets the error would not be enough. Under the owner's rule the read answers from what is left and the
count rises in the store's own read, before anything above can turn the answer into something else.
Part "beside" runs the group first on the commit with the new rule. **The list for the whole crate**
is `tests/beside/SWALLOWED.md` on `ceg-store/s2-beside`: 89 places in 30 files turn the error of an
awaited call into an answer without a word, and 23 more log it and go on. It reads text, not types,
and judges nothing; some of the 89 read no store. It is for the owner and for step 3.

**The gate under the new rule.** `may_receive` fails closed today only because the read stops. The
lead wrote here that the gate must say no from the held withdrawal alone; that was wrong, see the
section of 02:40 UTC below. The test is "nobody gets the words".

**One rule more, the lead's, for the owner to overrule (2026-12-29, 02:20 UTC): a deletion that
cannot be undone and rests on an answer which may be wrong waits and is told; everything else goes
on.** The node keeps serving, and the agent keeps the power to judge, which a deletion would take
from it. The case that asked for it (part "erase", run on both stores): a person withdraws their
words and says "keep my own copy"; if that "keep" is among the lost records, the next sweep cuts the
person's own words for good on a device that has left the list. Today's stop on that one read
prevents it, and the same stop is what keeps withdrawn rows alive. Under the rule the person's own
copy is not cut while its "keep" may be lost; the row is counted by a name of its own with the remedy
"ask the person again"; the withdrawal towards others goes on. Whether the backend can tell that one
question apart without a change in `src/ask` is being read; if not, step 2 holds the whole cut of
such a row and the gate carries the privacy until step 3.

**What can be lost apart** (part "erase", run): a purge of 20 records with each of its 35 blocks
zeroed in turn. With the index kept nothing is lost. With the index gone too, 16 of 35 leave the
header with tombstones missing. So the worst case is the usual one exactly when the index has to be
made again. The evidence for it is one call that lists each purge to look at, what is wrong with it,
and the remedy as data.

**The engine's start** (part "keys and fold", real starts, 7 planted mistakes caught): where another
root's genesis is damaged, nothing is put, the node goes on, and when the right one comes again it
alone is in force. Two gaps, both in what the store can tell today: the second start puts the
built-in genesis, because damage without a name is known only to the open that reads it (closed when
the store's lasting notes are in); and a genesis that is the very last commit, lost with the index,
is cut off like an unfinished write without a word (the store's named limit).
**A mend of today's engine, for every store, with the lead's yes** (one commit by itself, c56ab200,
nine lines in `src/engine.rs`): where a power cut fell between the two writes of a node's own key,
the record was held and nobody could look the key up, for good. Now the next start finishes it. Run
on SQLite and the new store; not on Postgres.

**Group 2 is written** (part "agent", fe7e4fa5): eight functions that a door reaches, two that
answer "none" as SQLite always does. 303 functions are left as "not yet".


**Part E's commit is merged** (dd07cddd): no test of the proof is ignored for a known fault any more.
Its aimed test (one wrong bit in four parts of every record, and its sector as zeros and as noise)
found 4 losses in 7,653 hurts before part B's repair and **0 in 11,729 after it**.

### Four commits merged, one held back; a lost deletion does not come back; a lost log is set aside without a rename (2026-12-29, 02:40 UTC)

Merged into `step1`: part E's dd07cddd, part B's e5f96ff4, part C's dc8a7c94, part G's 65980b6b.
**The lead's whole check on that merge (19347148): 403 passed, 0 failed, 20 ignored; the planted
mistakes; clippy in four sets, each rechecked; the build for the Mac; fmt; docs; the size: with the
store 1,238,568, without 290,384, so 948,184 bytes, and 100,392 are left of 1,048,576.**
**Part D's 776a411b is held back.** The lead merged all five first, and the whole check of the merge
failed in one test that part E had just taken the ignore off:
`where_syncs_are_not_kept_nothing_wrong_is_served`, "a second open was not as the first" on 19 of
5,359 disks of a volume that keeps no syncs. By three more runs: without part D's commit it passes,
with part B's alone it passes, with only part D's on part E's it fails. Part D's change in the code
is small: the open's first look for lost facts now only reads, so that the note is written before
anything is written over. Parts D and E settle whether the change has a fault or the two opens now
differ rightly. **What this shows about the method:** each part had run its own whole suite green;
the fault was only between two of them. So the lead's check of every merge stays, and no part's
count stands for a merge.
- **`Store::check` changes no file** (part D; **not merged yet**): on part G's 1,092 hurt disks, 0
  changed, asserted. A damaged index is named and its file left as it was. A running store is not
  usable after a check that met a damaged index; it must be opened again. Until this is merged,
  `Store::check` in `step1` still empties the file of a damaged index (38 of part G's 1,533 disks).
- **A fact that was deleted does not come back**, the lead's fear of an hour ago. Answered twice and
  apart: by part D on 2,053 disks (its test file comes with its commit) (keys deleted, replaced and put anew over several segments with a
  tidying in between; then segments gone, records as zeros, wrong bits; the index kept and made
  again; and the power cut at every third operation with a record lost as well), and by part C from
  the index's side. The log writes over the old value before the deletion is confirmed, so nothing
  sound is left to come back. Both tests fail when the writing over is taken out. **The limit:** with
  two faults at once it can come back (the disk gives back what was written over, and the deletion
  is lost too); the open says then that facts were lost. Not covered: a volume that keeps no syncs.
- **An erasure that was still to be done is done by the open**, before anybody is told of anything
  (part B). Before, the first open showed such a row without its keys and the second with them.
- **The tool knows the record of kind 8** (part G): "nothing can be read here", counted as damage;
  bare zeros are "lost"; a commit with a hole in it is now checked, which it was not at all before.
  Its test that no command changes a store now runs 22,995 commands on 1,533 disks.
- **The index left alone, on real files too** (part C), for the fork's run on Windows. And a lost
  deletion after a tidying has moved the fact: 8,008 disks, the old value never came back. Part C's
  commit also gives the index one walk over every fact of every space, which part D needs to take
  the names of lost facts out of an old index.

**A lost log is set aside, and nothing is renamed** (part B's proposal; decided yes). A log begun anew
already goes on behind the lost one's numbers, so no name is ever used twice. The files stay where
they are; one small note per log, written twice, says which segments are set aside, and it is written
before the new log begins, so there is nothing a power cut could halve. No read, erasure or tidying
touches them. Every open says which log and which files. One call removes them after a judgement,
and nothing in the store makes that call. The store's own error names a log lost whole. Conditions
set by the lead, each with a test: the note itself lost must never make the store set the NEW log
aside; a cut at every operation; the tool and the check name the files and change none.
**What a node tells the agent then:** which log; which files are set aside; and, for statements,
that no earlier erasure is known any more, so an erased statement that comes in again is taken as
new, and the files set aside may hold text that no erasure reaches.

**For each loss, its kind and its two sound neighbours** (part B builds): for statements each
neighbour has its number and the time the caller gave; **a fact's record has no time in it**, so for
facts the neighbours are two numbers of statements, kept in a field of the commit's end that is
unused today. A tidying writes facts anew, so for those it says when they were last written.

**The halt holds after a loss** (part "rows", run): a node that lost its halt latch stays halted,
because since v63.8.0 the door reads the held halt statements first. Nothing has to be built. Three
cases let a halt through (read; two are being run): the halt's signer has no seat in the bundle in
force and the fold record is lost too; a halt set by the old host verb, for which there is no
statement; the statement damaged as well.

**The writer's lock under threads: no fault found** (part "rows"): 8 threads, 36 kinds of writes,
the turns with the lock counted, and the same writes in that order on SQLite give the same answer
for every write and read. The lock taken away from each of 35 functions is found each time. The
price for a small write, median: 0.4 ms alone, 2.4 ms beside 8 threads of small writes, 18.4 ms
beside 8 threads writing blobs of 1 MiB (release, 4 cores). One of its tests fails by timing and is
being mended.

**A lost content key** (part "blobs", run): a new master and a new pair, nothing written over; if the
old one is brought back there are two and the node goes on with the new one. **Peers learn the new
pair only when the host signs this device's next identity row**; nothing in Persist does that by
itself, so the signal's remedy says it. The other way, to wait for a judgement, is one switch and
has not been run yet; it is being run.

### Kernel 0.16.2 is tagged and stands still: what it means for the refactor (the owner's word, 2026-12-29, 02:30 UTC)

The owner told the lead that the Kernel is at a stopping point for the refactor to be put on:
`kernel-v0.16.2`. What the lead read and ran:
- Persist's tag `v63.8.0`, on which steps 1 and 2 stand, pins the Kernel at `kernel-v0.12.3`. Persist's
  `main` is that tag; no 63.9.0 is tagged.
- **The new store and the new backend do not name the Kernel anywhere** (read: no use in `ceg-store/`
  nor in `src/store/ceg/`).
- **A trial build of step 2's library against `kernel-v0.16.2`** (run in a throwaway copy, features
  `sqlite test-anchor ceg`, nothing committed): 12 errors in the compiler's first pass, 11 in
  `src/ask/moderation.rs` and 1 in `src/present/seat.rs`, none anywhere else. A first pass can hide
  later errors, so it is "at least 12, in two files".
- So steps 1 and 2 do not hang on the Kernel's version, and tags A and B are not touched. Bringing
  Persist to Kernel 0.16 is in `src/ask`, which the issue gives to 63.9.0 and tells the refactor to
  leave alone until step 3. **The lead's reading, for the owner to correct:** step 2 stays on
  `v63.8.0`; when 63.9.0 is out, step 2 is put on it, and the trial says that touches two files
  that step 2 does not change. If the refactor is to carry the move to Kernel 0.16.2 itself, that is
  a new piece of work in `src/ask` and the owner has to say so.
- **Begun now, since the Kernel stands still:** a reading part, "kernel" (`ceg-store/s3-kernel`),
  writes `design/ceg-store/step3/KERNEL-0.16.2.md`: every place where Persist hands rows to the
  Kernel; what each function of Kernel 0.16.2 asks for (which rows, all or a part, in which order,
  which members); what changed from 0.12.3; and for each ask what the new store would have to keep
  ready. It changes no code. It is the base for step 3, "rooms kept ready".

### A fault in the index that can end the host's process; the 19 disks explained (2026-12-29, 02:40 UTC)

**The index's two heads** (part E; `src/index/blocks.rs`; a test that is ignored until the repair).
The index's file has two heads. If the newer one is damaged the open takes the older one. The blocks
that the older one names may have been written over since, each with a right sum, so nothing
notices, and the engine of the index is given a mix of two states. One wrong bit in a head, at each
operation of 20 workloads, about 46,700 opens: **31 panics inside the engine that came out of the
store's call; 1 abort of the process**, on the same disk each time it is opened; 89 gave an index
that is not the log's, most of them told nowhere. The log is whole every time. Not shown: how often
a real disk does this; it needs damage in 512 bytes of the file and writes to the index since its
last sync. **This is against the owner's rule that a disk error does not take the system down, and
it is the first work of part C now.** Asked for: the engine is never given anything but one state
the index once had; where the open cannot be sure, the index is made again from the log and says
so; no panic of the engine comes out of the store (part D, for a running store too); and what a
power cut in the middle of a head's write costs then, which is the common and harmless case. The
long run waits for it.

**The 19 disks.** Part D's commit is right. It uncovers a fault in the order of the log's walk: the
walk tells the index where an old value of a key lies, and only afterwards does what an unfinished
commit asked for, which writes over that very value. So the index names a place its own open has
emptied: the key reads "damaged" at the first open and "none" at the second. No wrong value is
served. It needs a volume that lost the writing over of an old value, a torn last commit, and damage
between (read, not tested on a volume that keeps syncs). Part B repairs it as it repaired the same
order for erasures: the open does the writing over before anybody is told. Then part D's commit and
part E's new test go in. Part E also found that in this case the key is really lost and no open says
so; the log can tell it, and will.

**The person's own copy** (part "erase"; decided, all in the backend). The backend can tell the
question "did the person say keep?" from the others, but not whether the device has left the list,
and the question is asked for every withdrawal by its author on every node. So an error for each
such question would mean that no author's withdrawal is cut on that node ever again. Built instead:
the named error only for a key among the lost names, where they are known; without names, only for
the target of a withdrawal that was held before the loss was first seen; and the person's answer
ends it. For a withdrawal that comes later, "none" is true and the cut goes on.
**The lead's sentence about the gate was wrong:** `may_receive` does not ask about withdrawals, on
SQLite either (run by "erase": the author and their device are answered yes before and after, a
stranger no). A held withdrawal withholds the words from everybody, also while its cut waits. The
bare statement is handed to whoever asks by row, before and after. So the test for the new rule is
"nobody gets the words", on both stores. For step 3: to say no for the row itself.

**A shared chunk waits too** (part "blobs", run with a real withdrawal through the engine): in the
state, a chunk that a held manifest of a public file lists is left, counted and told; the lead's
earlier "the chunk goes" is withdrawn. Three cases: the second file's stream is still known, the
chunk stays; no link of it is left, the chunk waits; its manifest is lost too, the chunk goes. A
takedown that names the chunk itself takes it all the same, for that is no guess.

**The content key, both ways run** (part "blobs"). With "wait for a judgement": the node opens and
serves what is not sealed, and with the old master brought back everything reads again. But two
things were found by running it. `Engine::put_edition2_statement` answers that a private note is
held while its words are not kept, since the failure to seal goes only into the log. **Run on
SQLite at v63.8.0 with no record lost** (`tests/private_note_not_sealed.rs` on `ceg-store/s2-blobs`):
the content key is recorded as the hardware's and the machine has no such hardware, as after a
node's file was moved to another machine; the writer is answered word for word as for a note whose
words were kept; the row is kept and its words are in no file; with the key back they do not come by
themselves, and the same note put again with its words keeps them. And no door of the engine leads
to bringing a master back, and nobody makes a copy of it today. So "a new master and a new pair"
stays as built. Of the keys made after losses the newest is the last by its number, never by its
time, so that a clock set back cannot bring an older key into use again.

**The fork, 41d1b3f1:** green on the arm64 Mac (the first result there since f127b14d, 383 passed)
and on the Intel Mac; Windows red by the one known line end. The test that no tool command changes a
store takes 29, 54 and 66 seconds on the three. 8df4f1db runs there now.

**Edge's whole library suite on the new store** (`step2` at 2bf8ca38, one run on one machine):
2,690 passed, 12 failed, 20 ignored. The file of unwritten functions held one name,
`storage_summary`, which is written and comes with the next commit. The 12: ten of the slow receipt
group, which fail on SQLite too when the suite runs whole; that one size test; and one test that
passes alone on both stores eight times of eight. It says nothing about speed, two processes, lost
records or a power cut. **The paired run for tag A is two measures** (Edge's point): Persist's own
numbers are the door alone; CI's table is the whole doors path against the whole adopt path.

**The repair of the two heads, decided (part C; built as 06a45424, not merged until four tests are
changed).** The cause is narrower than the lead read it: the engine writes over blocks only after it
has gone over to its next commit. So: when it goes over, both places get that head, and the second
copy is synced before the flush goes on; an open that finds two different heads makes them the same
first. Whichever head is damaged, the other is the same state. A damaged head then costs nothing
that was flushed. **The price: one more sync in each flush**, three for two (a flush of 5 commits
here: 1.15 to 1.28 ms against 1.05 to 1.18 ms; a phone not measured). Part E's test with its full
round: 75,504 opens, nothing wrong. Part C's own test: 6,280 of 16,758 opens wrong before, none of
17,214 now. It rests on syncs being kept and on one bit of the engine's own head; a test fails if a
later version moves that bit. Conditions set: what happens on a volume that keeps no syncs (counted,
and a named limit if an abort is still possible there); the engine's version pinned exactly; a
panic of the engine at an open caught and told.

**The first find of the part "kernel"** (read): four questions that Kernel 0.16.2 puts to Persist
(`room_locked`, `election_counts`, `election_stands` and `family_lone_stands` of `CutSpec`) have
answers built in, so today's Persist compiles against 0.16.2 without answering them, and by the
Kernel's words every community then reads as locked. The 12 errors of the trial build do not show
it. It is for whoever brings Persist to Kernel 0.16; the page lists every ask of that kind.

**The power cut in the last door groups, and in the open that finds a loss** (part "keys and fold",
c55b9e81, run): 13 more doors, each cut on a store where all is well and on one that lost facts of
its own, 1,908 disks, both stores coming to the same ends. And the open that finds the loss, cut
behind each operation: 16,272 disks; no cut makes the store say later that nothing is lost.
**Corrected by that part:** "37 of the 80 doors are cut" was wrong; 37 are test cases. By the
compiler's list 80 functions of `Engine` reach more than one writing function and 24 of them were
cut. Of the other 56, by reading: 7 have writes of their own and were not cut (`begin_blob` among
them), 3 are sweeps never cut themselves, and the rest are the start by another name, one statement
put through a door that was cut, or reads that can write on the way. The 7 and the 3 are being cut.
**What stays half done for good, in code that every store shares** (run on the new store, and **run
on SQLite at the tag too**, `tests/grant_row_cut.rs` on `ceg-store/s2-keys`; two comments in the
source promise the opposite): a device is added and the power goes between the wrap
of a note's key and the signed row of the grant: nothing signs that row any more, so the device gets
the note from this node and other nodes do not hear of the grant. A device that was asked to leave
holds its grants back in memory until its person answers; any start before the answer loses them.
One mend would serve both, a sweep that signs a row for each wrap this node made and no row names;
it is written as a proposal and not built, since it is not step 2's. Harmless: a half login stays
beside the new one; a line in the file cache's list whose bytes are gone.

**The first answer of the part "kernel"** (c69968f on `ceg-store/s3-kernel`; the calls from the
compiler's data, the rows read from the source). What Persist reads today when nothing is kept
ready: every ask about a room first reads every roster row of every room to find the founding row,
then every delegation, membership and objection row of every room to find those that name the room
only in their payload; nearly all of moderation, MLS, a room's file heads, consent to send, routes
and two scorings read a summary of every held row; and what a member who left still has in a room
is found by all that member wrote in each content family, in every room. This is what step 3,
"rooms kept ready", takes away.

### What Kernel 0.16.2 asks of a store: the page is written (2026-12-29, 03:10 UTC)

`design/ceg-store/step3/KERNEL-0.16.2.md` on `ceg-store/s3-kernel` at 8dbe328 (part "kernel"; no code
changed). Run: the calls from Persist into the Kernel and the members of a row each Kernel function
can reach, from the compilers' own data; every quoted sentence looked up by a script. Read: all the
rest. What step 3 builds on:
1. No Kernel function has a page, a "since" or a limit. The only bounds are a causal past, and a
   room, a person or a key.
2. The Kernel waits only for a row that a given row, or the question, names. A row nobody names (a
   removal beside, an objection, a revocation) gives a wrong answer with no sign. **So what is kept
   ready must be whole, or say that it is not.**
3. The new backend's list `roster` already gives a room's founding row and membership rows under
   one key; `src/ask` does not use it, and reads every roster row of every room. Markers about one
   issuer, a node's routes and consent to send are of the same kind and need nothing kept ready.
4. The store's room key exists and is empty today. With the room in front it would give every ask
   about a room in one read. Three things no room prefix gives: the persons behind keys; the rows
   about one item alone; and rows that do not say their room (followers of another row, Welcomes,
   leaf vouches), for which a fact of the device has to be kept.
5. **For whoever brings Persist to Kernel 0.16:** 22 trait methods are new at 0.16.2 with an answer
   built in, and Persist answers none, so it compiles without them. Most of them close (every
   community reads as locked, none can elect). Six give a wrong answer without a word; the page
   names them. The Kernel has a check of its own for the first three, proposed as the first test.
   Two families are new and Persist's list of seat families has neither. The Kernel's own table of
   rows to present is well behind 0.16.2; the page says for each line where it is from.
Not found out: how many rows real rooms hold; whether every withdrawal says its room in its own
bytes (being read now).

### The halt after a loss, corrected by runs (part "rows", 2026-12-29, 03:00 UTC)

"A node that lost its latch stays halted" holds when only the latch is lost. Run in
`tests/halt_lost.rs`: **where the halt's signer has no seat any more and the latch and the fold
record are both lost, the node goes on; and where the halt's statement is damaged and the latch is
lost too, the node goes on.** Decided: the news names "this node holds N signed halts of this accord
that are not applied", with their row ids, since the statements are held and the agent can judge at
once; the news names the family of a damaged statement, which the index still knows when the text
is gone, first for the families whose loss lets something through; and the line of `fold_state` in
the table is "lets through". The old host verb that sets a halt without a statement is called only
by the Python door; a halt set that way leaves nothing a lost latch can be made from.
**A second way to a deletion on doubt, with no lost fact at all:** a damaged statement's row reads
as gone, so the words or the file it still names could be deleted when another row that names the
same bytes is withdrawn. The lead's rule covers it: such a deletion waits and is told; the index
knows the row, so the backend asks before it deletes.

### The names of lost facts are taken along (part D; merged 2026-12-29, 03:15 UTC)

**The lead's whole check on the merge of part D's 310b6b1f (7aefef22): 418 passed, 0 failed, 21
ignored (one more ignored: part E's test of the index's two heads, until part C's repair is in); the
planted mistakes; clippy in four sets; the build for the Mac; fmt; docs; the size 957,312 bytes.**

An index that is made again takes the names of the lost facts along. Each lost fact stays in every
list and reads "damaged", at every later open; it can be written anew and deleted. So after damage
an answer is exact key by key, and the open's word "facts lost" is left for what no index can name:
the index gone or unreadable; records behind the place up to which it was flushed; the last segment
gone or shorter, and facts begun anew; the note of the end lost. A new rule version no longer turns
it on. The power cut at every operation of four such opens: about 12,000 opens; wherever a name was
missing the open said so. Ten breaks on purpose, nine seen to fail after the tests were made
stronger three times; the tenth showed a flush too many, taken out. **The price: about 9,100 bytes;
91,264 are left of 1,048,576**, with part B's contract, part C's heads, the index made again in
place, the note for lost statements and the door for all losses still to come. Each part gives its
estimate before it builds. With part D's work in, `Store::check` changed 0 of part G's 1,533 hurt
disks; it was 38.

### After the merge of part D's work: what is still open in the store (2026-12-29, 03:25 UTC)

`step1` is at ebdfd613: part D's branch and part G's tool on it, checked by the lead (above).
- **Open in it, found by part E with five workloads where its plain run asks one:** on 2 of 27,004
  disks of a volume that keeps no syncs, a second open differs from the first: an erased row is
  under its keys from the second open on (23 without any repair). The case: an erasure is the last
  commit, its end torn, an empty file of the next segment behind it, what was kept damaged. Nothing
  is lost; what is served changes. Part B mends it with its repair of the walk. Part E took back
  its earlier "this needs no commit", and its short round asks five workloads from now on.
- **Part B's repair of the walk, built, not merged** (832 bytes): a value that was written over had
  something newer behind it, so the walk tells the index that what is older than both no longer
  holds. On its way it found a worse case than part E's: with the commit between whole, today's
  code names the first of three values of a key **and serves it**, on a volume that keeps no syncs
  that lost its writing over and the end of the log.
- **Naming a lost fact without an index: decided yes** (part B, about 3.6 KB by a trial): the walk
  remembers each fact that was written over until something newer for its key comes; what is left at
  the end has lost its last word and is told with its key. It closes the one loss nothing tells of
  today. Limits: not after a tidying gave that segment up; a key deleted last whose deletion is lost
  is told the same way.
- **The lost log set aside, its own error, kind and neighbours, the number in the facts: built by
  part B, not merged**: 8.3 KB with the walk's repair, where 3 to 5 were estimated; about 6 KB are
  for setting aside, because the open finds out by itself what is whose when the note is lost.
- **The index's two heads: the rule corrected by part E's count.** Of 121 bad opens 33 were a mix of
  two states (all the panics), and 88 had nothing written to the index since: the older state was
  whole and wrong all the same, because the log had gone on. So the rule is "the newest confirmed
  state, or none". Part C's repair makes both heads the same state and so meets it; part E ran it
  merged on its own tree: 75,504 opens, 80,000 disks with a flipped bit, 32,626 power cuts, nothing
  wrong. Not tested yet: both heads damaged at once.
- **The bytes:** 957,312 now. With part B's 8.3 KB and 3.6 KB about 79 KB are left, before part C's
  heads, the index made again in place, the note for lost statements and the door for all losses.

**From the backend, decided the same hour:**
- The person's own copy waits as decided (part "erase", built). A limit: a second loss is not told
  apart from the first; part D is asked for a lasting count of losses.
- Words that are withdrawn are not deleted while a damaged row may still need the same bytes (part
  "blobs"; decided yes); a takedown or a purge goes through. The bytes are named in the news.
- **Run on both stores** (part "erase"): while a withdrawal's cut waits, nobody is given the words;
  the bare row (an age claim was tried) is sent whole by `statement_for_peer` to its author and to a
  stranger, and after the cut nobody gets it.
- **The stack** (part "erase", debug builds): in one moderation test with the default stack of
  2 MiB and 35 tests at once, the new store overflows in 17 of 26 runs and SQLite in none. The
  overflow is in the signature check of a row that is read again, not in the store's code; forced
  to forget, that test needs just under 2 MiB on SQLite and at most 128 KiB more on the new store.
  The release build, which a host ships, is being measured with the repository's own test for it.

**A question from the part "kernel" for whoever keeps the Constitution's text** (CC 2.1, CC 2.4.1.1):
must a withdrawal, a receipt, a window row and an objection be placed where the row they name is?
Every row states its placement at the door, but nothing found says that such a row is placed with
the row it names, and the Kernel says a signer may keep a row and its withdrawal at `self`. If they
must, the store needs no fact for them; if not, it keeps (row, room) taken from the row they name.
The page's last part (1950e9d) sorts every family into three groups by this.

**The comparison beside SQLite, under a preview of the owner's rule** (part "beside"; every read let
go on by a test switch, on `step2` at 3338e4e5, so it runs again on part S's commit). The two
answers that were wrong in silence under the old rule no longer are, and the withdrawn row of one
world is dropped at the open as on SQLite. After one more sweep no world had a statement that only
one side holds. **Still wrong in silence: 11 answers in 12 worlds, all "not there" for something
that is lost**, from nine reads that have no line in the table yet: the head and the chunks of a
stream, and the reads of a blob's row. They hold back and give nothing away. Part "blobs" gives them
their lines; part S's test of the table's completeness has to catch such a read by itself.
**About today's Persist, with a control on SQLite before the kill:** `may_receive` can say yes for a
row whose withdrawal is held, until the withdrawal is carried out; then the row is gone and the gate
says no. By reading: withdrawals that come through `ask::admit` or `put_statement` do not cut at
once; `Engine::put_edition2_statement` does. So the comparison asserts "nothing is given away that
SQLite refused before the kill", and "nobody is given the words". Whether the gate should refuse
the row from the held withdrawal alone is for the owner, and a change in `src/ask`.
The 1,000,000 steps: 272,000 at 03:17 UTC with no difference; the end is now about 11:45 UTC.

**The list of shut-out peers after a loss: it serves the rest and tells** (decided 2026-12-29, 03:25
UTC, with the Edge session's answer). Nothing in today's Edge calls that list or anything of its
module, in product code or tests; the trait's text describes an older Edge. For a caller to come,
Edge's adapter turns nearly every error of the engine into "ask again later", so a caller that
cannot read the list would have no list, and that shuts out nobody. So the list answers with every
rule that can be read; each damaged rule is counted by the read's name and named by its identity in
the news, with the remedy as data; the read's direction in the table is "lets through". A single
key that is damaged reads "damaged", as everywhere. **The lesson for step 3's forms of a list: where
all a caller can do with an error is to go without the list, an error protects nothing.**
**From the Edge session, the same hour:** Edge has no dependency of its own on the Kernel; it comes
through Persist. Whether the matched major sits on Kernel 0.16, and so whether Persist 63.9.0 comes
before the second tag or after, is the owner's; Edge is putting it to the owner with the release
order. A test of Edge that reads Persist's set of accords failed twice in Edge's CI; the cause was
in Edge and is mended there. The paired table: two of five machines done.

**One damaged statement is enough to lose bytes for good, with no fact lost** (part "rows", run on
the new store, `tests/ceg_damaged_row.rs` on `ceg-store/s2-rows`; 2026-12-29, 03:25 UTC). Two rows
name the same bytes, one is damaged and reads as gone, the other is withdrawn: the bytes are
deleted. Run in three cases: two files; a message with hidden words and a file row that states
their digest; two messages with the same hidden words. The rule decided for it: the delete asks
whether a damaged statement may still need the bytes, and only a notice whose basis is not a
withdrawal's lets the delete through (a withdrawal writes a tombstone too, so "a tombstone names
the bytes" was not enough). The test is red on purpose until the call is in `delete_blob`; part S
takes no commit on which it is red.
**A halt that is held and not applied has no door** (part "rows", run): the usual door does not
bring it back, since it judges under the holders of today and refuses again; the crate's own
function with the roster of the older bundle that seats the signer does, and the halt then stands
after a checkpoint and an open. Neither `Engine` nor the Python door has this. None is built: who
may apply a halt is not the store's to say. The news names the halts and says that no door of the
engine applies them. **A question for the owner.**

### The check tells of a wrong place again; the index made again in a running store is designed (2026-12-29, 03:45 UTC)

**Merged and checked by the lead: part D's d70393c8.** 419 passed, 0 failed, 21 ignored; the planted
mistakes; clippy in four sets; the Mac; fmt; docs; **954,176 bytes, 94,400 left** (3,120 fewer than
before: a sorted list in place of two sets).
- Part G's question, from reading only, was right: on a store that had said its facts are indexed,
  `Store::check` passed over a wrong place in the index, and part D's own test had asserted that as
  right. Now a fact counts as given up only if its place has length 0 or its segment's file is gone.
- Part D corrected a report of its own: a run it had named as done had been cut off by its time
  limit; run again whole, with the lead's count.

**Decided for the index made again in a running store (part D builds it; nothing built yet):**
- It is noticed at every question to the index and every change of it: an error, or a panic that is
  caught. Whoever notices takes the log and the index alone, looks whether somebody did it
  meanwhile, writes down what is lost if the facts have a hole, makes the index from the log, and
  the call that met it is asked again. A change whose commit is in the log already is not written
  again.
- **Twice, then stop, with an error of its own, `Error::IndexBroken`** (a change of the contract;
  yes). Every call that needs the index then answers that; the host's process goes on; what does
  not need the index goes on answering. The count starts again after a flush that succeeded, and
  when the host asks through one door, so that an agent that has judged can say "try now" without
  a restart.
- The news of it: a list in memory, each entry with a kind a program can sort.
- **A limit nobody can lift:** a panic where the host is built to abort on a panic, or during
  another panic, ends the process. In the docs of parts C and D in the same words.
- **The index is tied to its log by the log's random number** (yes; 200 to 400 bytes): an index of
  another store is then made again without taking names, which closes the one limit of "the names
  are taken along".
- Estimates, as guesses: made again in place 4,000 to 7,000 bytes; the note for lost statements 500
  to 1,500; the door for all losses 2,500 to 5,000; a lasting count of losses 1,000 to 2,000.

### A row that waits is withheld at once; green on three systems; the room state after a lost master (2026-12-29, 03:50 UTC)

**A correction to the lead's rule "a deletion on doubt waits", found by the part "beside" before the
commit went in.** As built, a row withdrawn before a loss, whose cut had not run, waited for its
person's word, and while it waited the gate answered for it as before the cut. For rows whose
content is in the row itself that would keep them given out until somebody answers. **The rule, said
so that this cannot be read into it: what waits is the deletion of the bytes, since only that cannot
be undone; withholding the row from others deletes nothing, so it happens at once.** A row that
waits is in the state of a row whose person answered "keep": cut for the others, the bytes kept. It
waits only where the row is this node's own person's; elsewhere there is no answer to lose and the
cut goes through as ever; where the node cannot tell, as its own. The part "erase" first runs on
SQLite what a kept copy answers today, then builds it; part S takes the earlier commit only with
this one. The comparison counts by family how often the gate gives a row that waits; it has to be 0.

**The fork: 8df4f1db is green on all three systems, the first commit that is** (run 52432877498):
arm64 Mac 384 passed, Intel Mac 384, Windows 381, 0 failed on each; the planted mistakes and clippy
clean on each. The size test passes on Windows with the line endings pinned by the attribute alone.
The lock's three and the kills pass everywhere; no commit was ever cut off half. One step that may
fail did, on all three, as expected: the gate alone. ebdfd613 runs now; 4daeba44 is named after it.

**The room state of a device whose content master was lost** (part S, run for the software key,
`tests/ceg_lost_keys.rs`): `Engine::open_mls_state` answers with an error; nothing is written or
removed, the file is the same byte for byte, and with the old master brought back it opens with
everything in it. It never answers "this node is not in the group". So the device is added to its
rooms again, or the old master is brought back. The error's words speak of missing hardware today;
it gets a kind of its own that says the master was made anew. Read, not run: a hardware master. The
room state is a file of its own beside this store; this store's news says nothing of damage there.
The newest key is told by the number of the newest statement when it was made, then the time; one
gap is written down (two losses with no statement between, the clock set back, the older restored).

**The comparison:** 302,682 steps in 292 worlds, no difference (03:40 UTC); the end between 10:30
and 11:45 UTC.

### The backend with "keep serving and say so" is named; more doors cut (2026-12-29, 04:00 UTC)

**Part S names 1dc11798 for `ceg-store/step2`.** In it: the new `lost.rs`, the news and the signals;
no read stops; each answer that may be wrong is counted in the store's own read and signalled
before it goes out; new keys are named first by a signal of their own; a deletion for good waits
(the function is there, nobody calls it yet). By part S, alone on its machine: 1,100 of the 1,126
tests that take an address pass, 3,178 of 3,204 of all; the 26 that fail are the names known (12
SQLite's own, 10 in `src/ask`, 4 tables of step 5); 18 planted mistakes, each caught; clippy in
three sets. The table's completeness is a test now; it knew eight of the nine silent reads the
comparison found, as "not sorted yet", and missed one for a named reason. The lead merged it (the
tree is that commit's tree exactly) and runs the whole suite on the new store itself before the
push.

**The part "keys and fold": 34 of the 80 functions are cut now** (96392089; the 7 with writes of
their own and the 3 sweeps; 6,036 disks; 4 planted mistakes caught). `begin_blob` ends the same on
both stores. Run:
- The sweep of withdrawals cuts nothing after a start until the host has said its device's keys;
  then all bytes are gone, from every state. A host that never says them ends none of these.
- A person's own words are sealed under a drawn key that is written down last. After a cut before
  that, the first sealed bytes stay for good and nobody can open them; asked again the door seals
  anew and the words are read. On both stores. They take room and tell nobody anything.
By following the source, not run: 20 reads write on their way (a content key where there is none;
under which row old bytes came; marks on grants); three hand-out reads carry all that follows an
admission, for statements that waited for a proof; **and the read of an accord's history sets the
halt's latch where a halt is held and was never applied.** That last one meets what the part "rows"
ran (a held halt has no door); the two parts settle it by a run. These reads are being cut.

**The halt and the read of an accord's history, settled by a run from each of the two parts on both
stores** (`tests/halt_history.rs`; 2026-12-29, 04:00 UTC). Both statements were true, of different
cases. Every question about an accord asks "which halt stands", and that applies a held halt which
the latch lacks; it applies what the usual door would apply and no more.
1. Latch lost, the signer has a seat in the bundle in force: the first read puts the halt in force,
   also after another start. **The halt's time counts from that read.**
2. A halt held and never judged (a cut behind the door's first write): the same.
3. The signer without a seat, only the latch lost: the same, by the record that it was judged.
4. The signer without a seat, latch and that record lost: listed as "not in force here"; no latch is
   written; **the node goes on**, and no door brings it back.
5. The statement damaged and the latch lost: **the node goes on**; the halt is not listed.
So the list of halts that are not applied names case 4 only, and the news says, for cases 1 to 3,
that a halt was put in force again at a read and that its time counts from then. Of the three file
rows the comparison saw given while their withdrawal waited: one seen with its bytes in the row, two
inferred. The comparison: 320,000 steps, no difference.

### The proof now sees a served old value: 16 of 27,004 disks on the store as it is (2026-12-29, 04:10 UTC)

Part E's second reader takes, for each key, its last record with a sound head; no other value may
be served. On a volume that keeps no syncs, five workloads, 27,004 disks (its commit 82ac12b6d on
`ceg-store/e-proof`; not run by the lead):
- **the store's code as it is in `step1`: 16 disks serve an old value, with no damage told.**
- with part B's branch for the walk, not merged: 4 disks. On it the erased row's keys are right in
  all 16 cases and no second open differs from the first.
- The four: the key's last record has a whole value and a torn mark, half of which arrived. The log
  reads a damaged mark over a whole body as "not written over" and serves the value. **The bar: a
  mark that is neither all zeros nor sound is never read so without a word; the key is told and
  reads "damaged"; the body stays.** Part B weighs the way.
Also run by part E, on the code as it is:
- The power cut in the open that takes the names of lost facts along, and again in the open after
  it: 4,716 opens, 447 first cuts while the third file was there. Every lost fact reads "damaged" or
  the open says that facts are lost; no sound fact is touched; the file never stays.
- No sound head in the index at all: 11,685 opens; the index is made again at the first open each
  time, and told.
- Part G's find on the check: confirmed, 3 of 3 before the mend, all told after it.
- **Against its own test:** the aimed hurts had become blind to one fault with 3 workloads, and 8
  did not show it either. The test takes a workload that does now, its breakage is seen to fail
  again, and the short round takes 40.
**The final hash is named only when these are in, each checked by the lead:** part B's walk, the
lost fact named without an index, the lost log set aside, and the torn mark; part C's two heads
with the tie to the log; part D's index made again in a running store.

**The agent's reads after damage** (part "agent", 5586dc91 on `ceg-store/s2-agent`; 189 of 189 of its
tests, 18 planted mistakes caught; the whole suite not run). The list of shut-out peers and the
other lists serve the rest and name what is damaged. **Decided: four reads answer "none" for a
damaged key and not "damaged"** (the note asked by its row, the feed, the origin, the view), and a
damaged edge is written anew, because an error there kept the agent from its own mending for good.
Conditions: each such answer is counted and signalled; the mending is proved (after a full sync or
a put the key reads whole and the news no longer names it). A damaged node stays an error. Not
designed, under "how the state ends": a door that drops one damaged record. Being run before it is
told as a fact: whether a forgotten thing comes back where the row of the forgetting is dropped.

**The row that waits, as it is built now** (part "erase"; 2026-12-29, 04:15 UTC). What a kept copy
answers on SQLite was run first, and the lead's test "a row that waits answers as a kept row does on
SQLite" was the wrong one; the result of that run is told to the owner. The rule on the new store:
**a row that waits is given to nobody until the answer.** After the answer "keep" it is an ordinary
kept row and answers as SQLite does; step 2 does not change that, since it is `src/ask` and the
comparison beside SQLite must stay equal there.
**The stack, closed:** in the release profile a host ships there is no difference between the
stores: the reads need 95 KiB on both, the deepest moderation test 414 KiB on both; all tests at
once pass at 448 and 512 KiB on each. The overflow seen is a matter of debug builds.
**For tag A:** no power cut of the doors had been run on SQLite; the part "erase" planted mistakes
and counted SQL for it. The first cuts are those of the part "keys and fold" on SQLite
(`tests/halves_on_sqlite.rs`): a start changes nothing, and asked again the door completes.

### What the 1,000,000 steps stand for, and the lead's run of the suite on the new store (2026-12-29, 04:20 UTC)

**The comparison:** 400,621 steps in 385 worlds, no difference (04:14 UTC); the end about 07:45 UTC
on a quiet machine. **It stands for one commit:** `ceg-store/step2` at 08360190, SQLite and the new
store of that same commit. So it says nothing about the 86 commits from there to 4d4c2aa0 (31 files
in `src` and `ceg-store`, 7,520 lines added), **and it cannot see a change that alters both sides
alike.** The commit that goes to a tag gets a run of its own: first the case files, the planted
differences and the group with lost facts, then new seeds from 1,001; and, counted apart, the old
tests on about 50 seeds picked for rare steps. 6 to 10 hours; a better number after 20,000 steps.
The keep file cannot start a new run from the hardest worlds: no world differed, and a seed gives
the same world only with the same tests.

**`ceg-store/step2` is at 4d4c2aa0 = part S's 1dc11798** (the tree is the same). The lead's own run
of every test file but `key_walk_needed` on the new store, with `sqlite test-anchor ceg
ceg-under-test`, by plain `cargo test` with the stack the organisation's CI sets: **2,704 passed, 24
failed, 26 ignored; all 24 are among part S's 26 known names** (compared by name with
`design/ceg-store/step2/tests/take-an-address-and-fail.tsv`); the other two need the feature
`cirisaudit`, which this run did not build. The first time the lead ran the backend's whole suite.
Also on it, by the lead: `cargo check --features sqlite`; clippy over all targets with `-D warnings`
in three sets of features (with `ceg ceg-under-test`, with `ceg`, without `ceg`); `shell.py check`
(482 functions wanted, 0 new, 0 twice). Named to Edge at 04:20 UTC. The comparison builds the next
named commit, not this one, since nine reads still answer in silence on it.

**The delete that waits is built for bytes** (part "blobs", 8d52cb4f on `ceg-store/s2-blobs`; its own
tests green, 11 planted mistakes caught; the whole suite not run on it). Withdrawn words wait for a
damaged row; a takedown or a purge goes through; a header that is lost or damaged says nothing and
the bytes stay. Three ends of the wait, run through the engine: judged; the row comes again and has
them; it comes again withdrawn too, and they go. One list of bytes that were left, and one call
that carries a judgement out and takes only what is in the list. Found by asking of each read "does
its none delete?": the head of a stream says whose the file is, and with that one record lost a
stranger's row that names the stream could, once withdrawn, delete the producer's file; that waits
now too. **That question becomes a column of the table for every part.**
**Decided for a lost record that a row received its words:** the delete waits where the store has
the names of its lost facts and this record is among them, and also where facts are lost that no
index can name and a held, whole row states the digest without a record; with the names known and
this record not among them, and with no loss said, it deletes as today. The cost taken: in the
state that cannot name its losses, a stranger who quotes a digest holds a deletion up; the words go
to nobody meanwhile, are listed, and are counted under a name of their own.

**WITHDRAWN the same hour, by the owner's word (below): the store makes no replacement key by
itself.** What follows is kept as the record of what was decided first.
**A damaged content master is treated like a lost one** (decided by the lead 2026-12-29, 04:25 UTC;
the owner's word on new keys is still asked for, and one switch turns both). With the names of lost
facts taken along, a lost master is now most often a record that is known and reads "damaged", not
one that is missing; for that case the code gave an error, so the node could seal nothing: no
private words, no pair, no agent records. That is a node taken down by one bad record, which the
owner's rule forbids. So: a new master and pair at a place of their own, nothing written over, the
signal first, the news telling "not found" from "there and cannot be read", the same way back.
Conditions: the record is read a second time from the file before "damaged" is believed; if an
older master reads whole again at a later open, the news says so at every open until somebody
acts; tests through the engine for the master and the pair.

### The owner: a lost master key is the app's decision; two merges; 63.9.0 is pushed as a branch (2026-12-29, 05:05 UTC)

**The owner's words, 2026-12-29:** "My concern with your question is it should be an app decision.
Perhaps the key needs to be inserted?" and "How often would JUST that be lost vs other records? Is
this a data loss or data tampering probability?" **So, for a content master (and the pair under it)
that is lost or damaged:**
1. The store makes no replacement key by itself. A node that never sealed anything and has no loss
   said still gets its first master as today.
2. It keeps serving all that does not need the key, and says so: the signal first, then the news.
3. What needs the key answers an error of its own kind that says why and what the host can do.
4. The host decides, by doors of the engine: put the old key back from a copy it kept, or order a
   new one. With a new one, what was sealed before stays closed and the room state is joined again.
5. The news carries what tells an accident from a hand, since a checksum cannot: whether the master
   is the only fact found lost or one of many, where its record lies and whether its neighbours are
   sound, and the kind of the damage.
As read in the source: the store makes the master itself at the first use, from the device's
hardware root where one is reachable, else a software key written into the store's own table; no
door hands a copy out, and the docs say there is no seed file and no third root. With a hardware
root a lost record loses nothing (read, not run). With a software key there is nothing to put back
unless a copy was kept; a root that the host supplies would be a change to that design, the
owner's. Asked of part S, not built: the cost of keeping the master's record at two places.

**Merged and checked by the lead, both pushed:**
- **Part C's c59b2949, the index's two heads** (`step1` at 007e410d): 428 passed, 0 failed, 22
  ignored; 955,080 bytes. Both heads get the same state at every flush; a panic of redb at the open
  ends as an index made again; redb is pinned exactly. Part C measured 957,400 bytes on the same
  code; the two measures are being reconciled. A named limit: the index alone, on a volume that
  keeps few syncs, 823,899 disks with a damaged head: 0 wrong indexes, 1 panic in closing (a
  smaller run before: 1 wrong index in 16,806). Accepted only if the store gives no wrong answer
  there; part E runs those disks through the store.
- **Part D's 953effed, the index made again in a running store**, on top: **435 passed, 0 failed,
  23 ignored; the planted mistakes; clippy in four sets; the Mac; fmt; docs; 973,320 bytes, 75,256
  left.** By part D: each of 509 calls of the index broken once by an error and once by a panic; a
  change that meets a broken index under 2,046 power cuts and 2,016 disk errors is there once or
  not at all, and there if it was confirmed; 11 breaks on purpose, 9 seen, one a precaution taken
  out, one not seen and written down. A making takes 0.2 s for 20,000 rows and 13.1 s for
  1,000,000; changes and the reads that need the index wait that long. It cost 18,224 bytes where
  4,000 to 7,000 were guessed; reads are asked again too (about 5,100 of it), kept on purpose.
  **From now on a part measures with a trial before it names a number.**
**Left for step 1:** part B's four (the walk, the lost fact named without an index, the lost log set
aside, the torn mark); the tie of the index to its log; the note for lost statements and the door
for all losses. The lead plans with 35,000 to 40,000 bytes left at the end.

**Persist 63.9.0 is pushed as the branch `v63.9.0-kernel16`** (82beaad3: two commits on `v63.8.0`,
127 files, the Kernel pinned at kernel-v0.16.2; not tagged, and the owner says one more change is
coming). Merged on paper by the lead, nothing built: `ceg-store/doors-a` merges without a conflict;
`ceg-store/step2` conflicts in two files (`src/engine.rs`, `tests/ask_moderation.rs`); the store's
traits gain one function, `streams_of_manifest`, with one migration on the SQLite side. A new part,
"on 63.9" (`ceg-store/s2-on-639`), makes the merge as a trial, writes that function for the new
backend, runs both suites and reads whether 63.9.0 answers the Kernel's 22 new trait methods.
`ceg-store/step2` itself stays on `v63.8.0` until the tag or the owner's word.

### A lost log of facts that opens as "all is well"; the keys rule is built; reports of twelve (2026-12-29, 05:25 UTC)

**A HOLE, found by part S by a run from above the store, open:** damage from near the beginning of
the facts' log into its LAST commit, with the index gone: the open cuts all of it as "never
confirmed"; `facts_lost` is false, no damage is told, 0 facts. With whole commits behind the damage
the store does tell. Nothing above the store can mend it. In S's test the node took itself for one
that never had a content master. **The bar, given to parts B and D: a log that had confirmed facts
and lost them never opens as "all is well"; where the store cannot know that what it cuts was never
confirmed, it says so, lastingly.** Asked before the build: a cheap second witness of the confirmed
length (so that an ordinary power cut with the index gone need not say "may be lost"); how often the
state comes up on each kind of volume; the same for the log of statements. Part E: make the disk by
hand on ca99dc40, say why neither `proof_hurt` nor `proof_best_effort` met it, and the aimed test.
**Tag B waits for this.**

**The owner's rule for the keys is built by part S (16967b89, whole run under way, not named):**
nothing is made unasked; what needs the key answers `ContentKeyMissing`; `Signal::KeyMissing` right
behind the open; `News::keys_missing` (not found / there and not readable / under another master);
the host's doors `Engine::bring_back_content_master(row)` and `Engine::make_new_content_keys()`;
`Engine::evidence_of_missing_keys()` (how many facts read whole, which others do not and whether in
the same file, records lost or not). The damaged record is read twice before it is believed. A
device that never sealed anything, on a store that lost facts, is asked too. Not there yet: whether
the direct neighbours are whole and the kind of the damage (both wait for part B's `Damage`).
- **A correction of the section above:** "no door hands a copy out" holds for Python only. In Rust a
  host can read the master's row, with the key, through the engine's public backend. So putting a
  kept key back works today, if the host kept that row.
- Hardware root (run with a stand-in key, not with hardware): where a held pair opens under the
  hardware's key, the record is written again without anybody's word and told as mended; where the
  pair is missing too, the host is asked.
- Asked of part S: opening tries every master the node holds (as it does for the pairs), so that an
  old key put back AFTER a new one was ordered opens the old words again; sealing uses the one that
  counts. A second copy of the master's record (421 bytes, the pair 1,944): not now.

**The measure of the size moves with the folder's path** (part C found it: the sources' paths are in
the program, for a panic's message): one commit gave 957,400 to 958,024 bytes in four folders. Part
C's own growths, restated on one folder: the two heads 904 bytes (as the lead measured), the tie 576
(not 736). Part C commits the repair (`--remap-path-prefix`), after which three folders are 16 bytes
apart; the budget is restated from that number. Until then: growths on one machine in one folder,
and for the budget the larger size.
**Decided, part C: the sum over the block table, written always and checked only where the volume
promises nothing: YES** (5,264 bytes by a trial). Where syncs are kept nothing changes. Not closed
by it: a drive that lies and still says it synced.

**Step 2, reported by the parts, not run by the lead:**
- "erase" 743d8920: a row that waits is withheld from the open on, before any sweep, at the gate and
  at both doors, with `src/ask` untouched; only on the person's own device (how the node tells is
  written in `ERASE.md`); where the names of lost facts are known nothing waits; twelve planted
  mistakes caught.
- "rows" with "blobs": the four cases of a damaged row whose bytes must not be deleted are green. No
  part merges another part's branch as a whole from now on; single commits are named to part S.
- "keys and fold" 69fe5c54: the news line and signal for a halt put in force again (cases 1 to 3);
  the reads that write, cut on 684 disks; 40 of the 80 functions are cut, 15 reads that write left.
  To run again on S's commit: a look at old words on a node without its key makes nothing.
- "agent" da11b731: its tests of forgetting run on SQLite and on the new store with the same
  answers (`AGENT.md`, section 14). A damaged note after a change of owner: the news is to name the
  consequence and the host's way out; the mend itself is for the sync, step 3.
- "beside": 501,013 steps in 480 worlds, no difference, 22,301,904 reads of each side (side B
  08360190); the end about 07:40 UTC.
**The fork, ebdfd613:** Intel Mac 414 passed, Windows 411 passed, 0 failed on each; the arm64 Mac
had no runner (one re-run asked). `index_left` on real files passed on Windows for the first time.
One kill hit the middle of a large commit and the open cut it off cleanly (the first count above 0).
The Intel job took 75 of its 120 minutes: to be split in two before it reaches the limit. Next:
4daeba44 (running), then 51a3f1ab.

### The log's fixes are in; the tool; the fork's job in two halves (2026-12-29, 05:40 UTC)

**Merged and checked by the lead, pushed: part B's 552f2624 (`step1` at 49c005d1)**, on top of part
C's two heads, part D's index made again in a running store and part G's tool. One conflict, in
`tests/proof_size/with.rs`, both sides kept. **The whole check: 450 passed, 0 failed, 23 ignored; the
planted mistakes; clippy in four sets; the Mac; fmt; docs; 987,192 bytes, 61,384 left** (13,872 more
than before it; part B measured 13,808).
- The walk's repair: an old value that is still to be overwritten is not named by the index; the
  last erasure is done also where the segment behind it is lost.
- The torn mark: a statement or a fact whose mark is neither all zeros nor sound is damaged, also if
  its body is whole; told with its id or key, never served, the bytes stay. The price, accepted: one
  wrong bit in the 16 bytes of a live record's mark costs that record, and it is told.
- A fact whose last word is lost is told of by the record before it, with its key (`Harm::LastWord`,
  `Damage.fact`); a damage says its kind and what stands sound next to it; the next statement's
  number is in the facts' commits.
- The files of a lost log are set aside and the open answers `Error::Lost`; `Store::remove_aside`;
  `Log::salts` for the tie.
- By part B, not run by the lead: part E's judges taken from 82ac12b6, CUTS=10000: 0 older values
  served on 27,004 disks (16 before the repair, 4 before the torn mark); six breaks on purpose, all
  caught, two of them only after the tests were extended; long runs of `log_twice`, `log_powercut`
  and `log_sim` in release clean. Part E runs its judges itself on 49c005d1 and merges them in.
- Asked of part B: the walk's memory (at most 362 MB more for 1,000,000 facts all written anew;
  2.1 s): when the walk runs and what bounds it. A bar from "blobs", which deletes by the names: the
  names of lost facts are complete or the store says that they are not.
- Part B tried the result without part D's `lost::mend`: the tests named pass without it. Part D
  decides whether it goes.
**Part G's 34cd7fb4 (merged as 158161d8):** the tool says why an index does not open; it makes none
in the store's folder. It cannot say that an index broke while a store ran: that lives in the
running store's memory. A lasting count of index makings: on the list for after the tag.
**The fork's workflow runs the tests in two halves on each system (891421a0):** A `proof_*`,
`store_*`, `log_*`; B the unit tests, `index_*`, `sim_*`, `tool_*`, `check_*` and the other steps;
both fail on a test file that would run in neither. Checked on Linux (42 and 23 programs, the whole
65; the stray-file step fails with one planted); the first run on the fork, of 49c005d1, tests it.
**Left for step 1:** the hole of a lost log of facts that opens as "all is well" (parts B and D);
the tie of the index to its log; the sum over the block table; the repair of the size's measure;
the note for lost statements and the door for all losses; part E's judges merged in. With the tie
(576), the sum (5,264) and what the hole and the notes cost, the lead still plans with 35,000 to
40,000 bytes left.

### The owner: pull requests once Persist tags; the whole refactor; the hole's repair decided (2026-12-29, 06:05 UTC)

**The owner's words, 2026-12-29:** "Once persist tags you can start your PRs. Push through the full
refactor, open issues as required on others." So:
- **Pull requests** are opened by the lead, and only after the tag `v63.9.0` is there (at 06:00 UTC
  it is not; the branch `v63.9.0-kernel16` stands at 82beaad3). The parts open none. The order:
  (1) the doors for Edge; (2) the store functions that nothing calls (step 5, first line); (3) the
  new store behind its feature, when its conditions are met; then steps 3 to 5.
- **Issues on other repositories** are opened by the lead where the work needs an answer or a
  change there. Not in an issue: anything about another component's speed (the owner's word of
  before stands: that report is private), and no data of a real node.
- **New parts, begun now:** "doors on 63.9" (part P, `ceg-store/doors-a-on-639`: the doors merged
  with 63.9.0, read against what 63.9.0 changes without a conflict, the whole suite, the pull
  request's text); "step 5a" (`ceg-store/s5-uncalled`: the count by name in Persist, Edge, Server
  and, for the Python door, the Agent; the removal; its text); "step 4" (`ceg-store/s4-move`: the
  design of the move first, then the build); "step 3" (`ceg-store/s3-rooms`: what 63.9.0 does
  today, the two measures of the issue on both stores, the list of counts wanted from a real node
  as numbers only, the design and its parts, and the draft of the question for the Constitution's
  keeper).

**The hole (a log that lost confirmed commits and opens as "all is well") is wider, and its repair
is decided.** By part E on ca99dc40: 888 of 888 disks with the index gone are silent (store closed,
volume keeps its syncs, damage from some record of the last segment to the end; facts and
statements; 1 to 14 commits; zeros, noise, a shorter file, or one bit in each record); with the
index kept, 0 of 888. Part E had met it for the last commit alone and written it down as a limit.
**A rule from it: a limit that is written down gets the question "how far does it reach" asked and
answered beside it.** The repair, built by part B with part D:
1. A second witness: one small file in which each log writes, after every commit's sync, how far
   it is confirmed (two places in turn, not synced by itself; exact and safe after a close and at
   the end of an open). An open takes the later of the index's place and the witness's. Nothing
   before it is ever cut: the bytes stay and the walk tells the damage at every open.
2. Two signs that need no witness and cost no read (part G found them in the tool and ran 3,000
   logs and 6,000 power cuts, with no false alarm): the end of a commit, readable in the bytes to
   cut, whose commit began behind the cut place; a fact's record there that names an older value
   inside the bytes to cut.
3. Exactly one torn commit at the end is decided by the witness: confirmed and now damaged is told;
   not confirmed is a power cut and nothing is said.
4. The limit that stays, named and counted: a power cut takes the witness's last seconds, the
   commits of those seconds are damaged before the next open ends, and there is no index.
The names of lost facts: a method on `Damage` says "this may have taken facts it does not name".
An old file of the facts' log brought back by hand is deleted by the next open as a tidied segment
that came back: asked of part B whether the two can be told apart; if not, the rule is "bring files
back only into a copy", and the tool says it.

**Merged and checked by the lead, pushed: `step1` at b6b34a43** = part C's d96aa365 (the size's
measure is the same in every folder and on every machine; the tie), part D's ec2a156c (the making
of an index is told before it begins; `Opening.index_broke`), part G's a84a3849 (the tool sees
where an open would cut off confirmed commits; files set aside). Three small conflicts, both sides
kept. **One whole check on the three together: 459 passed, 0 failed, 23 ignored; the planted
mistakes; clippy in four sets; the Mac; fmt; docs. Size by the repaired measure: 987,688 bytes,
60,888 left.** Part C runs the measure at the same commit on its machine. Part C's sum over the
block table costs 1,264 bytes and not 5,264; it comes next.

**From the Edge session, read at its tag v47.10.1:** Edge calls only
`statement_for_peer_by_statement`, at one place; the by-row `statement_for_peer` nowhere. Edge does
not call `set_local_device_keys` outside tests: whether a node is told its device's keys is the
host's doing. On the part-to-part time of the doors: the new path takes no step more; each step is
4 to 6% longer there, evenly; Persist's commits cost nothing on the old path. Read by the lead at
17f7ff13, for after the tag: `finish` asks for the part's place again from the store and not from
the kept rows (about eight loads of a row for one part) and binds the manifest to its head twice;
a statement that is already proven is not verified again.
**The trial of step 2 on 63.9.0 (first report):** two files in conflict, as on paper. What merged
without a conflict and was wrong: an old argument to a changed function (the compiler found it);
63.9.0 makes the stream a part of the key of a manifest's links and the new backend kept only the
first stream (no compiler says it; mended on the trial); tests of step 2 that held answers which
63.9.0 changes on purpose. So every branch that goes onto 63.9.0 is READ against what 63.9.0
changes, not only merged.
**"Beside":** 601,186 steps in 575 worlds, no difference (side B 08360190).

### Step 2 goes onto 63.9.0; Edge's suite passes; the doors read against 63.9.0 (2026-12-29, 06:15 UTC)

**The trial of step 2 on 63.9.0 has ended** (`ceg-store/s2-on-639` at 6e032ead, 63.9.0 taken at
82beaad3; the page is `design/ceg-store/step2/ON-63.9.md`). By that part, not run by the lead:
SQLite alone 2,657 of 2,657; the new store 2,781 of 2,805, the 24 all among the known 26 (the other
two are not in that build). `src/ask` and `tests/ask_moderation.rs` are 63.9.0's to the letter.
Twelve places where 63.9.0 changes an answer on purpose: three in the new backend, found by
reading, each now with a test that fails with the fault planted; nine in tests of step 2. Read: the
whole diff of `src/store`, the migrations, three files of `src/federation`, parts of four files of
`src/ask`. NOT read: the rest of `src/ask`, `src/present`, `edition2`; that reading is its next
work. Of the Kernel's 22 new trait methods 63.9.0 answers 21, and the one left has a default that
gives the same answer.
**How step 2 moves:** part S names one more commit on `v63.8.0`, the last there; the lead merges it
into `ceg-store/step2` with the whole check; "on 63.9" merges that onto 63.9.0, mends what does not
fit and runs both suites; the lead checks it and moves `ceg-store/step2` to it. From then on every
part of step 2 works on 63.9.0.
**Open from it, with "blobs":** one manifest in two streams, the facts of the second stream lost:
a withdrawal of the first file then deletes bytes that the second file needs. The owner's rule
decides it (such a deletion waits and is told); "blobs" runs the case on its head.
A key's form changed in the new backend (the stream is part of it): no conversion is owed, since no
store of the new kind exists outside tests. From the first release that has it, such a change needs
a conversion or a new rule number.

**Edge's own suite on the new backend passes** (the Edge session, on `ceg-store/step2` 4d4c2aa0,
one machine, a debug build): the store suite 234 passed, 0 failed, 11 ignored; the whole library
2,688 passed, with 14 failures that are not the store's (8 slow file tests that fail there on
SQLite too; 6 that lost their test program by that session's own slip and passed in the first run).
Its not-yet file holds only `@address` lines. Not run: Windows, macOS, release, more than one
process on one store. **This is the first time the third box of the issue's step 2 is met.**

**The doors on 63.9.0** (part P, `ceg-store/doors-a-on-639`, merged with 82beaad3 without a
conflict): 63.9.0 lets `put_chunk` refuse a large file that is taken down, and `begin_blob` gave two
answers that were wrong beside it: "already held" for a chunk still held inside the window of a
takedown, and a wait without an end after a takedown that destroyed the bytes and the list. Both
are now the refusal that `put_file_chunk` gives. "One manifest, one stream" is assumed by none of
the doors (read through each). Two new tests, each break caught. The whole suite there is still to
run. Asked of Edge: what its side does with that refusal.
**The fork, 4daeba44:** Intel Mac 414 passed, Windows 411 passed, 0 failed on each; the arm64 Mac
had no runner. 49c005d1 is running there, the first run on the workflow in two halves.
**Merged:** part G's 43923af5, words only (`step1` at 03ab3d0d; the tool's tests, clippy, fmt, docs).
**"Beside":** 700,186 steps in 668 worlds, no difference.
**A correction of a fact told earlier:** hidden words that wait for the record which proves their
writer are forgotten by a start (run on both stores). For a row of a room, `disclosures_wanted_since`
lists the row and a host that asks can fetch the words from a peer; for a person's own row the list
leaves it out. Asked of Edge: when it asks that list.

### Step 4, moving a store over: the design is in and the build begins; step 5's count (2026-12-29, 06:23 UTC)

**The design** is `design/ceg-store/step4/MOVE.md` on `ceg-store/s4-move` (fa9b10cc), read whole by
the lead. In short: the host runs the move at its start, before it opens an engine, and nobody else
can use either store meanwhile. The old store is the one in use until one commit writes a mark into
it; a release that does not know the mark refuses such a file (run on 63.9.0). Until the mark the
new folder is only a copy, and whoever opens the old store again wipes the copy first, since a
half-made copy is the one real way for erased text to stay. All is compared before the mark: each
line of each moved table both ways, then every read of the store for every argument there is. After
the mark the old file is emptied before the node serves. Run so far, on one cloud machine:
statements moved and 19 reads compared at 2,000, 17,000 and 100,000 rows without a difference,
cursors of the feed included; 14 s for 17,000 rows and about 91 s for 100,000. Not tried: a kill, a
power cut, a full disk, a read-only root, a phone, Windows, a Mac.

**The lead's word on its questions:**
- *The 46 tables that are not the store's own* (the agent's work, the lens, the audit): the engine
  never uses two files. The host says which groups it still uses through this engine. A group still
  in use: no move, and the call says what it waits for. A group no longer in use: its rows stay in
  the old file, counted and told, and do not stop the move.
- *No way back after the mark*: the issue's "one way". Added: a rehearsal, the same call without the
  mark, so that a node can be tried before any node passes the mark.
- *The 58 tables without a writer*: split by who reads. One that something reads stops the move
  until it has a place. One that nothing reads or writes changes no answer: counted, told, left.
- *A damaged row in the old store*: by itself the move stops and the old store serves on, with the
  damage told as data (table, id, kind, what losing it means). The app may then order "go on
  without these, by name"; what was left out is a known loss in the new store, told at every open.
  Nothing is left out unasked. This follows the owner's two rulings.
- *The host waits and serves nothing meanwhile*; *the small file with the mark stays*; *layer 3
  (the readings above the store) is on in the product*, measured before any switch is proposed.
- The three walks that are asked from 100 rows and not from all are a limit that is written down:
  the page says how far it reaches, the starts are chosen by shape, and a long form asks all.
**Who builds:** the step 4 session builds the steps, and first of all a look that writes nothing
(the old file opened read-only; table names and numbers only), which a node's owner can run. The
"line of SQLite, as a fact" for each space is written by the part of step 2 that owns the space,
once step 2 stands on 63.9.0. Layer 2 is "beside"'s, after its last run. The two functions it needs
from the store crate go behind a feature `mover` that is not in the default set.
**For step 5's list:** the release without SQLite cannot read the mark. It opens a folder that says
"in use" and refuses a folder that says "a copy", and an SQLite file without a folder, with the
name of the release that moves.
**Open with the owner:** whether one process for each store is enough (the lead recommends it; the
move is built on it).

**Step 5, the functions that nothing calls** (`ceg-store/s5-uncalled`, counted on 63.9.0 at
82beaad3 by that part): the two traits have 351 functions; 158 go, 193 stay. With the issue's own
scope the same counter gives 179 against the issue's 177, so the difference is the scope. Ten more
are called only by the Server's `main`, which pins an old Persist; they go in a last commit of
their own, so that it can be left out. Postgres is still in 63.9.0, so each removal is made in both
backends.

**The measure of the size holds on two machines** (part C at b6b34a43, the same bytes): the store
is 987,688 bytes; 60,888 are left.

### A halt has to arrive; what each question answers for a large file under a takedown (2026-12-29, 06:26 UTC)

**A rule for step 2: damage to the record of halts must never make a node refuse a halt.**
63.9.0 settles the halts of an accord before it keeps a halt, a row about one, or a bundle
(`src/ask/admit.rs`: `settle_halts` stands before the put; read by the lead on 82beaad3; in 63.8.0
the put came first). That reads the record of the halts. With the new store's fact for it
unreadable, the read is an error, the statement door refuses, and nothing mends it, since every
write reads first (run by hand by "on 63.9"). "Keys and fold" owns that space and builds, in the
backend and without a change in `src/ask`: the halt is kept, the record is written anew, and the
loss is told in the news with its data. Before it builds it says what the record holds that the
held statements do not, and to which side each loss leans; the safe side is "the halt stands".

**What Persist's questions answer for a part of a large file under a takedown** (run by part P on
82beaad3, pinned as the test `answers_for_a_large_file`): from the moment the notice is held,
`may_offer_file_blob` answers `wait_row`, and `no_file_row` once the bytes are destroyed. The
audience's `may_receive` answers yes for the row, `blob_range` gives what is held, `may_serve` is
`Undecided` for every chunked row at all times, and `may_offer_blob` by a chunk's digest alone
answers `no_file_row` at all times. So a caller that serves parts has to ask `may_offer_file_blob`.
Asked of Edge: which of the two its path asks.
**The doors:** the refusal for a file that is taken down is a reason, `NotKept::TakenDown`, final,
from `begin_blob` and from `finish`, and not an error: Edge takes every error for "the store cannot
answer now" and asks again. `row_withdrawn` from the write of a small file is mapped to the reason
`Withdrawn` for the same cause. Part P's first whole run, before this change: 2,525 passed, 18
skipped, feature `sqlite`.

**"On 63.9", after its first report:** one mistake of its own merge, mended with a test (63.9.0's
sweep of takedowns answers Ok and lists a failure as skipped; the news must read that list); three
lines of the table of reads on a store with lost records are with their owners to look at; both
suites run again with `CIRIS_PERSIST_CHECK_KEPT_SETS=1`, which the CI sets and its first runs did
not. **"Keys and fold":** 43 of its 80 functions are cut; the new keys in one write were cut again
and hold; an eviction on a store that lost facts freed nothing and wrote two statements at every
pass (brought in by ce9293e8, with "blobs" to mend, and part S's last commit waits for it).

### `v63.9.0` is tagged; the sum of the sums is in (2026-12-29, 06:46 UTC)

**Persist `v63.9.0` is out**: commit 240124d0, and `main` stands on it. It is the merge of the
branch at 82beaad3 into `main`, and its tree is that commit's to the letter (the lead looked: the
diff is empty). So what the parts read and ran on 82beaad3 holds on the tag. The owner's word was
"Once persist tags you can start your PRs". The repository has no template for a pull request and
no branch for a next release, so the base is `main`, and the version is the maintainer's.
**The order of the pull requests:** 1. the doors for files (part P, `ceg-store/doors-a-on-639`),
when its whole suite has run on the tag with the reason `NotKept::TakenDown` in it; 2. the
functions that nothing calls (`ceg-store/s5-uncalled`); 3. the new store behind its feature, when
step 1's proof run and step 2's boxes are met. Each is opened by the lead, on the part's word and
the lead's own look.

**Merged: part C's 8322ba5c**, a sum of all the block sums in the head. An open compares them only
where the volume says that it keeps few syncs; elsewhere nothing is read. The lead's whole check:
461 passed, 0 failed, 23 ignored; the mistakes; clippy in four sets; the mac target; fmt; docs.
**The store is 988,936 bytes; 59,640 are left.** By that part, not run by the lead: 410,427 disks
that keep few syncs, with a damaged head: no wrong index. Some of them gave the error "damaged" in
a later read, and the store makes the index again then; that is such a volume and a damaged head
together, not a rate of a sound disk.

### The record of halts: kept twice; the look before a move runs; reports at the tag (2026-12-29, 06:53 UTC)

**The record of an accord's halts** (the rule "a halt has to arrive", second form). "Keys and
fold" read what the record holds that the held statements do not: the time that ran, the fuse in
force when the halt latched, that it latched at all, a counted confirmation, a counted
resumption, and the name of a halt whose row is not held. Beginning the record anew leans to "the
halt stands" for some of these and away from it for others. So "nothing written down" is not the
answer for a damaged record, and the lead's first word is withdrawn. What is built in the new
backend, with no change in `src/ask`:
- the record is kept twice; one copy damaged: the other answers, nothing is lost, it is told;
- both damaged: a halt stands under a fixed name that is no row, until the host clears it. This is
  the owner's to accept, and it is behind one function;
- a damaged fold record of the accord's families answers "none", counted and told;
- a test damages every fact of a node, one at a time, and then lets a halt arrive.

**Step 4:** the look that writes nothing runs (`ceg-store/s4-move` 031d10fb, the example
`look_before_move`; 9 tests, 24 planted mistakes caught; not run on a real node, Windows or a
Mac). Beside a running node SQLite's reader marks change, as with every reader. The two functions
for the store crate are at 0121ce17, behind the feature `mover`, for part B to read before a
merge. Of the 58 tables without a writer, 12 are still read and stop a move, 46 are read by
nobody. **Decided:** for every table that is left in the old file and can hold text, the host says
in the call "delete" or "keep, and I answer for erasing in them"; there is no default. Part C read
the design for the index: count rows and not puts for a flush, 8 MB of cache for the copy, and the
file's length doubles though its use of a disk grows evenly.
**Layer 2 of the move** is "beside"'s, as product code on a branch `ceg-store/s4-answers`, after
its run on step 2's last commit.

**Reports at the tag, by the parts and not run by the lead:**
- Part P merged the tag into `ceg-store/doors-a-on-639`. The whole suite without the doors: 2,494
  passed, 18 skipped. `owed_files` under a reversed takedown ran: the file is left out while the
  notice stands and listed again after the ruling that reverses it. Eight breaks for the reason
  `TakenDown`, all caught. The suite on the final code is running; no pull request before it ends.
- Part E (`ceg-store/e-proof` dcfc5193): its judges pass on b6b34a43 (an older value served: 0 of
  27,004 disks); an index that breaks while the store runs, a cut at every operation: 40,560
  disks, nothing wrong; few syncs through the store: 220,512 disks, no wrong or older value. The
  long form of the disk-error run has no clean result yet.
- "Beside": 800,527 steps in 763 worlds, no difference.
- "Agent" (0cb013fc): after new content keys nothing was found by its name, since the names carry
  the master; mended: the names are made anew before the new master is kept. Its suite: 3,219 of
  3,247, with two failures that are not on the known list and are part S's and "blobs"' to mend.
**Merged:** part C's 21372d48 (a measure, ignored, and one sentence in PROOF.md; nothing in src).

### Step 3's design is in and reviewed; part E's judges are in step1; a rule for every run (2026-12-29, 07:20 UTC)

**A rule for every part: one build folder for each worktree.** "Erase" found that cargo linked a
test of one branch with the library of a trial in a folder that two worktrees shared, without a
word. Part P then found that every whole-suite number it had sent for the doors came from such a
folder, counts none of them, and runs everything again from nothing (about two hours). No pull
request for the doors before that run. The lead's own runs of `step1` and `step2` each have a
folder of their own (looked).

**Merged: part E's 75546726**, its judges (few syncs, a broken index, names, faults), with the two
tests for the open that says all is well ignored until part B's repair. The lead's whole check: 469
passed, 0 failed, 28 ignored; the mistakes; clippy in four sets; the mac target; fmt; docs; 988,936
bytes. `step1` is at f78a9b2f. Part E's page on a volume that says it keeps syncs and does not:
17 of about 8,600 disks had an index that is a mix of two times; no wrong or older value on any.
**Part D:** the tie is written and tested (an index of another store: made again, told, no name
taken); it costs 2,120 bytes and needs five lines in the log's file, which part D commits by the
lead's word. `lost::mend` is out; 360 bytes came back. **Part B** has not reported since 552f2624;
the repair of the hole, and three questions from parts D and S, are with it.

**Step 3: the design** is `design/ceg-store/step3/ROOMS.md` on `ceg-store/s3-kernel`. An answer
notes which rooms, keys, rows and root it rests on, and is dropped only when a row touches one of
them; the marks are worked out in `src/ask`, the same over both stores; nothing that step 3 keeps
goes to the disk. Measured there on one machine, a room of 3,000: one message 5.6 to 6.3 ms;
`room_tips_of` 404 ms, and 17 ms when it runs under the read door.
**Decided by the lead:**
- The Kernel's `Held` is NOT built now. This departs from the issue's words. The reasons: a
  message is not among the rows a room's seats are read from; `Held` borrows its rows, which
  Persist cannot keep beside it without unsafe code; and the issue itself says that the gain past
  the fold comes from keeping answers. The counts of real rooms say whether it ever pays.
- `room_tips_of` under the read door goes up as a small pull request of its own:
  `ceg-store/s3-tips` f4ad7cb7 (the tag and one commit; read by the lead). Its whole suite runs first.
- The first half of #1391 (a signer's proven keys kept) is step 3's part I, with a branch and a
  pull request of its own. SQLite gets only the default of the room lists.
- An eviction that was cut: the order stays (the node signs that it holds nothing, then deletes),
  and the work is finished at an open.
**Reviewed by "rows"** (`design/ceg-store/step2/ROOMS_REVIEW.md` on `ceg-store/s2-rows`): the idea
holds; the table of what a row touches has six holes, each with a scene run at the tag. They are
mended in the page before part A is built.
**The question to the Constitution** on where a withdrawal or an objection is placed is open as
CIRISAI/CIRISConstitution#333; until it is answered a row touches the room it states and the room
of the row it names.

**The doors and Edge:** Edge asks `Engine::may_offer_file_blob` before every blob and stops at
anything but `go` (read by its lead). The test `answers_for_a_large_file` gets a line for
`file_plan` and for `file_blobs_of`, since Edge's path rests on what they answer. A count by the
Edge lead on the old and the new file path: the doors run no more proofs and read no more rows
than the old path; the time is in the gates, which is step 3's work.
**Step 5:** 150 functions go; 7 more that nothing calls stay, because `evidence/cc_impl.tsv` names
them; 194 stay.
**Step 4:** the move of statements runs with a kill at each of its 69 steps; its tests are being
made stronger and it is not finished. Tables of an earlier form that are read only behind a
function that is an error on every backend do not stop a move.
**"Beside":** 901,846 steps in 860 worlds, no difference.

### What step 5 waits for, read; what stays because a document names it (2026-12-29, 07:29 UTC)

**The two that the issue names as "waits for" are open pull requests, not merged** (read by the lead):
- CIRISAI/CIRISServer#1148, "0.7.11: one agent can run on several of its owner's devices". It pins
  Persist 63.8.0 and Edge 47.11.0.
- CIRISAI/CIRISAgent#1513, "3.2.0: one agent in several places keeps the same memory, settings and
  consent". Identity, consent, settings and memory become signed records through
  `Engine::agent_graph_*` and `agent_record_*`. Measurements, audit, summaries, adapters and models
  stay in the agent's own tables. It is active only with ciris-server 0.7.11.
- Its page `FSD/CEG_NATIVE_AGENT.md`: a place is "a home with its own store and its own key", and
  the node runs in the agent's process. Several processes on one store are there only as
  processes that share one PostgreSQL.
**What follows:**
- Step 5's "the agent's and lens's tables" is not only a matter of waiting: what stays in the
  agent's own tables has no way into records. Step 4's rule answers "the move waits" for every
  home that runs an agent until those tables have another home. This is told to the owner.
- One process for a store: the lead goes on with it, as the lock has it. The owner has the
  question and can say otherwise.
- **Corrected at 07:35 UTC:** a second process does open a home's store today. The Server's
  command line does it for `config set` and `config get` (`open_engine_for_cli`,
  `src/compose.rs:3463` at `next/0.7.10`; read by the lead), beside a running node, and
  `src/graph_config.rs` counts on that. With the new store such a command would get "another
  process holds the store". What it should do then is asked in CIRISAI/CIRISServer#1163. Step 4's
  move counts on such a process coming while it runs.
- **The hosts use nearly every group of the 46 tables** (step 5's search for names in the Agent's
  `main` and the Server's `next/0.7.10`; nothing run): traces, audit, secrets, tickets,
  certificates, revocations, the agent's work and telemetry are called through the Python doors of
  `Engine`. The Agent imports only `ciris_server`, which hosts Persist's own `Engine` class. So the
  Python surface cannot leave while those doors are called. `Engine::receive_and_persist` has a
  caller in the Server.

**Step 5, the functions nothing calls.** A function stays where a document of this repository
names it as a protection, as evidence, or as the means of a rule, whether anything calls it or not:
`evidence/cc_impl.tsv` (7), `docs/THREAT_MODEL.md` (4, and one that the first of them calls), the
specifications in `FSD/` outside the archive (13, with what they need). Of 351 functions in the two
traits about 135 go; the exact numbers come with that part's report. The branch is
`ceg-store/s5-uncalled`. The new backend then need not have 164 of its 483.

**Step 4, the move of statements** is built (`ceg-store/s4-move`, d1044b06): look, hold the old
file alone, copy, compare every line both ways on the store opened anew, the mark, empty the old
file; a rehearsal does all but the mark. Ran by that part: a kill at each of 96 steps, and each time
exactly one store was in use with every answer; 16 of 16 planted mistakes caught. A store with a
row in any table of facts is refused by name, so no real node can be moved with it yet. Not done:
a power cut, a full disk, a read-only root, 100,000 rows, the facts, the pieces. Part G accepts the
change of its guard for the feature `mover` (4d98be1e).

**The doors:** a second test, `answers_for_a_shared_chunk`, pins what each question answers for a
chunk that two files in two rooms share when one of them is taken down (f7c4f587). The whole suite
from a clean folder: `sqlite` 2,531 passed, 18 skipped, none failed; the other sets are running.

### Side by side: 1,001,414 steps without a difference; the hole's repair is built; one test failed on a Mac (2026-12-29, 07:45 UTC)

**Step 2's box "1,000,000 steps without a difference" is met once**, by "beside" (not run by the
lead): 1,001,414 steps in 955 worlds, 44,687,524 reads of each side, no difference, after 7 h 35 min.
- Side A is SQLite in memory, side B the new store on disk, both at 08360190 (on v63.8.0). It
  stands for that commit and no later one, and it cannot see a change that alters both sides alike.
- Allowed, by name: "after an open the new store cannot say what changed before it" 66,010 times;
  "a place in the feed twice" 20 times. The new store was opened again 273 times and killed 221 times.
- Says little: `held_rows` and `mls_welcome_counts` never had an answer with something in it.
- NOT reached: builds, file trees, the accord, forwarded grants, the agent's graph. A separate run
  of 20,000 steps with them found no difference, with few steps of each.
- The numbers and the lines of all worlds: `tests/beside/long/2026-12-29/` on `ceg-store/s2-beside`.
- The final run is on the commit on the tag, with new seeds and real weight for what was not reached.

**The hole (an open that says all is well after confirmed commits were lost): the repair is built**
by part B, not pushed yet. Its witness is a file `confirmed`; part E's two tests show 0 silent
disks where it was all of them. A fault of the log was found and mended with it: after a segment
that ends in damage, a second open did an erasure once more. Still being built: a statements log
that is gone whole is told at every open until the host ends it. The walk's memory, measured by
part B for 1,000,000 facts: 1 MB where none was written anew, 17 MB for one in ten, 380 MB for all.

**One test failed once on the fork's arm64 Mac**, on 4daeba44:
`a_reader_that_comes_back_at_once_does_not_stop_the_log`, 446 changes in 5 s where 1,000 are
asked. It passed minutes later in the same job, and on 49c005d1 on all three systems; the code is
the same, so the pass shows nothing. Part B has it: the cause first, a test that makes the order
certain, and no change of the limit before that. 49c005d1 on the split workflow: Intel 445 and
Windows 442 passed, none failed; arm64's second half passed, its first is running.

**The halts' record is built** by "keys and fold" (`ceg-store/s2-keys`, 8442c1b1): kept twice; where
both copies are damaged a halt stands under a fixed name until the host ends it, behind one
function. One change follows: a read error that passes is answered for that question and not
written down. **"Agent":** a renaming of names that was cut is told at every open (28d15b04).
**Step 2 on the tag** ("on 63.9", its runs): SQLite 2,657 of 2,657; the new store 3,257 of 3,284
with the known ones. A test file of step 2 had no arm for Postgres; mended there.
**The doors:** their test file did not build where Postgres is built in; mended (c24a4636); every
set runs again from nothing.

### Step 2's last commit on v63.8.0 is merged; step 2 stands on the tag; the repair's gap (2026-12-29, 08:48 UTC)

**`ceg-store/step2` is at 5af66abc:** part S's e02aff66, the last commit on v63.8.0, and 84ee84bf
on it (two arms for Postgres in one test file).
- The lead's check of that tree, a build folder made from nothing, `sqlite test-anchor ceg
  ceg-under-test`, every test file but `key_walk_needed`: 2,777 passed, 24 failed, 27 ignored. The
  24 are all on `design/ceg-store/step2/tests/take-an-address-and-fail.tsv`, by name; the list's
  other two are not built in that set. `cargo check` with SQLite alone; clippy in three sets;
  `shell.py check`: 482 wanted, 0 new, 0 twice. Not run by the lead: Postgres, Python.
- Part S's own whole run: 3,299 tests, 3,271 pass, the 26 of the list; two ran out of time beside
  its planted mistakes and pass alone.
**Step 2 on the tag** ("on 63.9", `ceg-store/s2-on-639` at 2cf9b238, its runs): SQLite 2,657 of
2,657; the new store 2,784 of 2,808 and, with more features, 3,257 of 3,284, the rest known by
name; without the new store, with Postgres 16 and Python, 4,130 of 4,130; the anchor's files on
Postgres 412 of 412. The new store with Postgres is compiled and not run. It merges 5af66abc next;
part S then makes the first commit on the tag on that head (its 45ce2115: "agent" 28d15b04, the
halts' record, "blobs" 7c5f9d50), and "beside" runs the final million on it.
**"Beside", the final run, agreed:** 1,000,000 steps, new seeds, both sides on disk, with real
shares for what the first run did not reach (the accord 3.5%, builds and trees 3.2%, the agent's
graph 4.3%, grants 2.6%, MLS 2.5%, files 9.8%); 40 worlds of lost facts apart. A trial of 100,000
steps runs on 5af66abc now and is reported as a trial.

**The hole's repair** is pushed by part B (`ceg-store/b-log`, d44c7a14; not merged): the witness is
the file `confirmed`, three places for each log; +4,256 bytes. Part E tried it: 0 of 1,776 closed
disks silent (888 of 888 without an index before), no alarm on 8,544 ordinary power cuts.
- **A gap, to mend before the merge:** if two of the three places are hurt after a clean close and
  the old first one is left, it reads as "nothing was confirmed", and every commit goes without a
  word. A hurt witness must not be worse than none.
- **The limit reaches further than one commit:** as many commits as the word lags behind, and the
  word waits for no sync. The lead does not accept a reach that the system's page cache sets:
  part B bounds it by a number of commits or seconds that the store controls.
- Part G's tool agrees with the store on every disk of its simulator (`ceg-store/g-tool`,
  26ec6ba1, on d44c7a14): of 20,000 logs damaged up to their end, 852 are told by nobody, all
  within the limit above. It takes part B's next hash as its base.
**Decided: a whole statement is never called "damaged".** Where the index was given up and a
reader holds a place from before a tidying, `Store::read` answers `IndexBroken`. Part D changed it.
**Merged into step1** (d592d907): part E's 86b86736, with few syncs at full size. 220,512 disks
that say `BestEffort`: nothing wrong, missing or untold. 217,688 that say `Synced` and lie: no
wrong or older value; 309 mixed indexes that no open tells of, a row too many on 140 of them, a
row missing on none; `Store::check` finds 309 of 309. The lead's check: 469 passed, 0 failed, 29
ignored. **Staged, in the lead's check:** step 4's mover for the crate (621e46b2; read by the lead).
**The fork:** 49c005d1 is green on all six jobs: arm64 445 passed, Intel 445, Windows 442, none
failed. The one failure on arm64 was on the commit before, in a test of the turns; part B has it.

**The halts' record:** a read error that passes answers "a halt stands" for that question and
writes nothing; an error that is still there at the next open counts as damage (43a1b19f). The
door's own write does nothing while the error lasts, so that a halt arrives.
**Step 5:** of 351 functions 132 go, 37 stay because a document names them, 182 stay. Of 186
Python doors 111 have a caller in a host, 4 only in tests, 71 none; the 71 are for a later pull
request.
**Step 4:** "go on without these, by name" is built: naming a row never loses it; only a row that
is damaged and named is left out, and it is told at each open. 3,589 power cuts under the files of
both stores, all well; 38 of 38 planted mistakes caught. Persist's whole suite on it is running.
**The doors:** the test for a chunk that two files share also has a peer who is in both rooms
(b3749bc8). The Edge lead mends how its adapter chooses the stream that the file gate is asked for.
A scene it met (the same bytes posted as two files under two stream ids) is run on both stores by "blobs".
**Step 3:** part A is built in another form than the table: a reading notes each question it puts
to the store, and a changed row ends the readings whose question it can answer. Each hole of the
review gets a scene and a planted mistake. The suite on `ceg-store/s3-tips` runs.

### The tie and the witness are in step1; the mover is not; an older copy of the index (2026-12-29, 09:33 UTC)

**`ceg-store/step1` is at 6a94a791:** part D's 3796cf0a, with part B's d44c7a14 in it.
- The lead's whole check: 482 passed, 0 failed, 29 ignored; the mistakes; clippy in four sets; the
  mac target; fmt; docs. Size 995,704 bytes, 52,872 left.
- In it: an index of another store's log is seen and made again (`Broke::OtherLog`); `Store::read`
  answers `IndexBroken`, never "damaged", where the index was given up; a note that stays for lost
  statements; the witness `confirmed`.
**A correction to the section before:** the mover (621e46b2) was staged and never committed. Part
B's reading found two faults that the lead's reading had not: it wiped a host's own files in the
store's folder, and a foreign folder there stopped every later wipe. Step 4's new head (fe7582cb)
takes the store's files by a list of names and tells of the others. One name is missing from that
list already (`statements-lost`, new with this merge), so the list gets a guard that goes red when
the store gets a new file. It merges after part B has read it.

**The witness, mended by part B** (commits to come on this head):
- A close, a flush and the end of an open write the word into all three places, with syncs.
- **The bound is 32 commits** of a log, by a sync of the store: about 3 syncs more in 100. After a
  power cut the best word is at most 32 commits behind; with two places hurt as well, 64.
- **There is no bound in time**, since the store has no clock. Part E measured without the bound:
  the word reaches the disk every 30.8 s on Linux, whatever the rate (36 to 30,946 commits behind).
  So the host calls `Store::flush` when nothing was written for a while. Persist's shell does that.
- A log lost with all its files is told at every open until its files set aside are removed.
**An older copy of the store's own index** (found by part E; a backup program makes one): 30 of
7,200 such mixes were wrong without a word, 4 with a statement not found. Part C found the two
causes in the log and mends them without a new number: 0 of 7,320 wrong; 144 bytes.
- A folder copied file by file while the store works: of 28,320, none wrong without a word at all;
  134 told only when asked. **No such copy is a backup.** A way to back up a running node is a
  question for step 4 or after.
**The Mac's test:** by part B's reading the turns promise no bound, only a likelihood. A writer
that is coming must get its turn before a reader that comes back: the test first, then the mend.

**Step 2 on the tag:** "on 63.9" has merged 5af66abc (d1083fef6); its whole suites run.
- The rule of the start is built (10c7c6dbb): no root in force and statements lost: the built-in
  root is not put by the store; the start writes down what it found, and only a root ends it.
- The same bytes posted as two files: a fault up to v63.8.0, mended in v63.9.0 (#1394). Both stores
  keep the second file on the tag. The test goes onto the branch on the tag.
- One test of step 2 is not steady (`the_cache_of_file_lists`): the test's fault, a minute that
  ends between its two runs. Mended for the first commit on the tag.
**"Beside":** the final run is agreed. A fifth thing is not compared as it stands: nodes shut out
at one instant have no promised order in SQLite.
**Step 3:** the review says part A holds (080ec76a). One line of its page is wrong (a stub for a
row that is not held ends no reading); step 3 closes it. A program that counts what real rooms
hold is written; it opens the store read-only and prints counts only.
**Pull requests wait for:** the doors' last sets (part P: `rest` 4,020 of 4,020 with a Postgres
server, `sqlite` 2,533, `test-anchor` 2,624; five sets to come); step 3's suite on
`ceg-store/s3-tips`; step 5a's Postgres tests, the build of Edge on it, and the library's size.

### Decided: where a gate's kept answer may promise that it still holds (2026-12-29, 09:36 UTC)

Step 3's part D gives each gate's answer a value that says whether it still holds (`still_good`).
The Edge lead's condition is that `true` is a promise.
- The file gates read six things beside rows: whether a blob is here, the rows it came under,
  erasures and whether they are finished, kept stubs, sealed copies, a stream's manifests and
  chunks. On SQLite and Postgres none of them moves a count (read by step 3).
- **No migration with triggers** in 63.x for that: both stores leave, and it costs a row for each
  blob and chunk on today's path. **And no promise kept by hand** in the doors: one forgotten
  write breaks it in silence, and it does not see a second process.
- **So:** on SQLite and Postgres a gate that rests only on rows may promise; a file gate's value
  always says "ask again", as Edge does today, and a test pins that. On the new store every such
  change is a commit of one process through one function; the store notes a kind and a key there,
  and the file gates promise. Step 3 fixes the form with "rows" and "blobs"; they build it on the
  tag after the first commit there.
- A value that rests on the clock carries the instant until which it holds.
**Part A for a pull request** is 080ec76a with 5b814991: the store answers in one read what is
behind a row, and writes no kept stub for a row that goes nowhere (63.9.0 writes one). It touches
the store traits, so step 5a's pull request goes first and part A is rebased on it.
**From the Edge lead, for a small pull request after the doors':** the door for a peer's statement
compares the row id the sender wrote; Edge books an arrival by the statement id. Part P proposes
how the door says, or checks, the statement id of what it kept.
**The same bytes posted as two files:** the end of one posting leaves the other whole, on both
stores, whichever ends first ("blobs", `tests/same_file_two_rooms.rs`, for the branch on the tag).

### Step1 with the tool, the proof's new tests and the door for losses; a rule for planted mistakes (2026-12-29, 10:43 UTC)

**`ceg-store/step1` is at 752b963b.** Three merges since 6a94a791, each with the lead's whole check:
- part G's 2b98fd4d (c23e7a87): the tool tells of an index of another store. 485 passed.
- part E's bbdc84b4 (479c2e25): the index of another store at every cut; copies of a store at
  other moments; the end of a log with its witness. 491 passed.
- part D's 1aadf085 (752b963b): `Store::losses()` says all that was lost and writes nothing; a
  fact whose last word is lost keeps its name and reads "damaged". 493 passed, 0 failed, 28
  ignored. **Size 1,001,712 bytes, 46,864 left.**
  Judged by the lead: where the record that said "deleted" is itself destroyed and no index is
  left, a deleted fact reads "damaged". No value comes back by this.
It rests there for part B's mends of the witness. Part C's change and the mover follow.

**A rule for every part, from part E:** one of its planted mistakes had been seen to fail and was
no longer found, because the same workloads no longer drew such a disk. So:
- all planted mistakes run again on each commit that is named for a merge or a tag, and each that
  is not found is reported by name;
- each plant's test runs on the sound code first, in the same run: a test that fails for another
  reason must not read as "seen";
- a plant that no longer fits the source is named, not skipped.
Parts E, G, step 3 and step 4 have made theirs one script each. Part E's 60: 53 seen, 7 not, none
a fault of the store. Part G's 69, part P's 42 and the mover's 23: all seen.

**The host's duty for the witness costs too much as a full flush.** Part S built it (a flush 2
seconds after the last write) and measured: with 17,000 statements held, 113 KB are written for
a burst of one statement of 3 KB. Part B is asked for a smaller call that brings up only the word.
**Edge names a row by its bytes before the door**, with `statement_id_of`, not `ids_of`: a voice
of a genesis bundle has no row id (run by "erase" on SQLite at the tag). Persist adds a test and a
sentence in the docs; no door and no field changes.
**One test of 63.9.0 cannot run twice on one Postgres database** (it posts a file of fixed bytes).
Two sessions lost a set to it; each set gets an empty database now, as in CI.
**Pull requests still wait for:** the doors' last sets (`rest` 4,020 and `core` 3,485 passed
with a server); step 3's last sets on `ceg-store/s3-tips`; step 5a's size and planted failures.

## Step1 with the wipe, the count of losses and the witness's mends; proofs kept as facts (12:36 UTC)

**Step1, each merge after the lead's whole check on Linux:**

- 804b58d3: the mover's files from step 4's 192bfcef (`src/files/mover.rs`: `wipe`, `wipe_folder`,
  `free_space_for`). 504 passed. The list `is_the_stores` names every file a store makes; a new
  file name of the store goes into it, and a test fails if one is forgotten. An earlier form
  (621e46b2) was staged by the lead and taken out again before any commit: part B's reading found
  that it wiped a host's own files in the store's folder.
- 5481388b: part E's d3222fe1 and part G's d2186a3a, tests only. 504 passed.
- cb547586: part D's 8e977b33 (losses are counted: `Counts { facts, statements }`; a number higher
  than the one seen before means that something more was lost) and part G's dcb661cf (after a wipe,
  files that a power cut brings back empty are no sign of a store). 507 passed. 1,005,760 bytes,
  42,816 left.
- 0ae321b9: part B's dbaf382b (the witness's mends, below). 518 passed, 0 failed, 27 ignored.
  1,010,592 bytes, 37,984 left. Merged knowing that part B's long runs on it still run.

**Two more rules for every part,** beside the one on planted mistakes:

- An exception in a test or a comparison is as narrow as its case, and it is counted.
- Every set of Postgres tests gets an empty database of its own, as CI gives it.
  (`postgres_a_quarantine_keeps_the_members_rows_from_every_peer` cannot run twice on one
  database: CIRISAI/CIRISPersist#1405.)

**The witness, part B's dbaf382b:** a close, `Store::flush` and the end of an open write the word
into all three places. Between them the word is written every 32 commits. `Store::note_the_end()`
is the small call for a host: two syncs and 192 bytes, the index left alone, nothing if all is
noted already. A log that was lost with all its files is told at every open until it is put
aside. All readers together pass a waiting writer 8 times at most; the test counts at the lock
and no longer asks for 1,000 changes in 5 s, which depended on the machine's load.

**Still to come into step1, in this order:** part C's change for an older copy of the index
(d4c40d5d, on top of part B's hash); part D's cef52097 and its three additions (`words_missed`,
the log begun anew, part C's member of `Broke`); part G's f1ff5004 (a wipe that was cut short);
then all planted mistakes of parts B, C, D, E and G on that one hash; then the fork.

**Step 2, corrections and decisions:**

- "No stub is kept of a row that is not held" is NOT in the first commit on the tag. 63.9.0's
  SQLite keeps the stub, and step 2 answers as SQLite does. It goes with step 3's part A
  (4e10680b, on `ceg-store/s3-kernel` as 02936b449). The lead's earlier order was wrong.
- The head of "on 63.9" is 6a0833f8 on `ceg-store/s2-on-639`. Run at 7ce3e853: SQLite 2,671 of
  2,671; the new store 2,856 of 2,881, with 24 known and one that "erase" mends; Postgres 4,144
  of 4,145, the one being #1405.
- **A statement's proof is kept as a fact.** "Beside" removed the file `index` alone and three
  answers changed with nothing told: the new store had the proofs in the index only, and a proof
  made again can come out otherwise than when it was first made. SQLite keeps them in a table.
  The form: one fact for each proven statement, key = rules + statement id, about 96 bytes,
  written with the next commit of facts, or 2 s after the last write, or at the close; no sync
  more. The limit: a proof made in the last 2 s before the process is killed is made again.
  The test: 40 worlds with only the index gone, every read equal, the news empty.
- "Beside", second 40 worlds with lost facts: 246,791 reads; every unequal answer was told. Two
  findings are with "blobs": bytes that SQLite has deleted are still there after a lost fact, and
  a blob whose bytes are not found where SQLite has them, not told at that moment.
- "Erase" 3ae9969a: a damaged header of a withdrawal's cut is made again from its key and the
  held withdrawal. The same for a steward's purge and a takedown comes after the first commit on
  the tag; the header then says "not finished".
- "Keys and fold" 8d9507a7: on a start without a root in force the store looks through its whole
  log, so the start's rule rests on `losses()` and not on an earlier start's note.

**Step 3:** a gate's answer that rests on files may promise only `rows_unchanged()`, for an
answer that is not a go; a go is never kept. On Postgres every value says "ask again".

**Edge:** names every row by `federation::edition2::receipts::statement_id_of` before the door
(fork main c215d18e, store-doors 48d33c0b). No door and no field of Persist changes for it.

**Step 4:** all 45 planted mistakes of the move seen on a4440a21. Persist's part waits for
part S's first commit on the tag.

## The first pull request is being made ready; three decisions (12:41 UTC)

**The pull requests, in this order:** the store's functions that nothing calls (step 5a); the
doors for Edge (part P); `room_tips_of` (step 3); then step 3's part A on top of 5a.

**Step 5a, the first:** 126 functions go, not 132. Six are still called by the Server's `main`
(`src/communities.rs` and tests); the issue's words are "that nothing calls ... in Persist, Edge
or Server", so they stay until the Server's side answers (CIRISAI/CIRISServer#1164). The branch
for the pull request is `ceg-store/s5-uncalled-126`: 3ddc72dd plus one commit in `design/`.

- Run by step 5a on the code with all 132 out: SQLite whole suite 2,584 of 2,585 (one at its
  time limit under load; alone it passes); clippy in every set of the matrix; the gates; Edge
  47.11.0 builds on it. The whole SQLite suite runs once more on the 126 before the pull request.
- Read by the lead: outside `design/` 101 lines are truly new (words in docs, the sizes of five
  lists, the scan I288 with a planted pair, the generator of the double). The rest is taken out
  or moved. 16 of the names that sound like a protection or evidence were looked up in the tag's
  documents: none is named there.
- The Server's branch `test/0711-cand` does not build on 63.9.0, with or without this change, at
  two places; both are in CIRISAI/CIRISServer#1164 with what to write instead.

**Decided, step 2: the record of a steward's purge or a takedown that is damaged** is made again
from the held notice and says "not finished". The act is carried out once more; that deletes
only while the act is in force. `purges_to_look_at()` names it with the ids of the rows it
deleted. No new door. A lost record does the same already. The difference to SQLite that stays:
a row that came back while the act was not in force, and that the act covers again, is deleted
here and kept, withheld, in SQLite. "Beside" names and counts it. Built after the first commit
on the tag.

**Decided, the final million of "beside":** the run prints for each gate how often both stores
said yes, no and wait, and names a gate whose yes was never compared. The trial million asked
the gates only for the stores' own node, which never signs a receipt, so it compared refusals
and waits and most likely never a yes. The same count for every door with more than one kind of
answer.

**Measured by part E on real ext4, with part B's bound:** the word is at most 31 commits behind
at 1, 10, 100 and 735 commits a second (it was 36, 308, 3,075 and 30,946). Through a quiet time
of 12 s without the host's call it stays 28 behind; with `Store::note_the_end()` 2 s after the
last write it is 0. So the host's call is part of the design, and part S's timer makes it.

## The first pull request is open: the doors for Edge (13:06 UTC)

**CIRISAI/CIRISPersist#1406**, from `ceg-store/doors-a-on-639` at 30acacc5 against `main`
(240124d0, the tag v63.9.0). Four new files and two lines of `src/engine.rs`.

- Run by part P on the tag, none failed: `sqlite` 2,533; `test-anchor` 2,624; the anchor's files
  on Postgres 412; `rest` 4,020; `core` 3,485; `secrets` 3,535; `cirisaudit` 3,522; `cirisgraph`
  3,582; `telemetry` 3,616; each Postgres set on an empty database. 42 planted faults, 42 found.
  The tag without the doors: `sqlite` 2,494, and the same table of answers for a large file.
- Run by the lead on the head, in a folder of its own: `tests/piece_doors.rs` 39 of 39; clippy on
  all targets with the features of the test-anchor leg. `src/engine/piece_doors.rs` read whole.
- Not run before the CI: macOS, Windows, iOS, Android, the wheels, the benches.
- The branch does not move unless the CI or a reviewer asks for a change.
- Edge's paired run on this head (today's Edge on the tag; the same Edge on this head; the fork's
  `store-doors` on this head) follows as a comment on the pull request.

This came before step 5a, which was to be first: the doors were ready first, and the two touch
no file in common. Step 5a's whole SQLite suite on the 126 still runs.

## Two pull requests are open; step1 has the fix for an older copy of the index (13:41 UTC)

**Open against `main`:**

- CIRISAI/CIRISPersist#1406, the doors for Edge, head 30acacc5.
- CIRISAI/CIRISPersist#1407, 126 functions of the two store traits that nothing calls, head
  61d3b543 on `ceg-store/s5-uncalled-126`. Run by step 5a on this code: the whole SQLite suite,
  2,585 of 2,585. By the lead from a clean checkout: `cargo check --all-targets` with the
  features of the test-anchor leg, and the 1,178 library tests. The Postgres runs on this code
  follow as a comment.
- Neither names one of the 126 in an added line, and the three branches (with `room_tips_of`)
  share no file.
- Next: `room_tips_of` (`ceg-store/s3-tips`, f4ad7cb7; every leg green at step 3, both plants
  found) as soon as its text is written; then step 3's part A on top of #1407.

**Step1, each merge after the lead's whole check:**

- ba82dbad: part C's 7cd066f5 (the word of a tidying is kept when its segment is tidied; an index
  that is older than the log says so, `Broke::Older`, and is made again; a guard in `settle`),
  part G's db17b30e (the tool says how far a log is confirmed and in how many of three places),
  part D's cef52097 (a full disk: a new loss is told and listed, the count can miss it).
  526 passed, 0 failed, 26 ignored. 1,011,360 bytes, 37,216 left.
- 84743ea8: two scripts of planted mistakes set their own build folder and remove it. No Rust
  file changed, so the check was not run again.

**A rule for every script of planted mistakes:** the build folder is set in the script and
removed by it. A library with a planted mistake left in a shared folder makes a sound suite red;
the sound library left there makes a planted mistake read as not found.

**A new store was slow, and why:** since the tie (752b963b) making a new store on a disk took
233 ms in an optimised build, 5 ms before. The look at the salts before an open tried 65,536
file names in a folder with no facts. Found by "keys and fold" by measuring, placed by part B by
counting the files opened (230 before, 65,864 after). The mend (6.2 ms) is on part B's branch and
comes with its next hash. A used store that has lost all files of its facts still pays the look.

**The host's call, measured by part S:** `note_the_end()` 2 s after the last write writes 96
bytes in 0.3 to 1.3 ms, with 100 and with 17,000 statements held. The flush it replaces wrote 73
to 781 KB. Not measured on a phone.

**The statement id, measured by part P** (optimised, one call): `statement_id_of` 1.2 to 1.5 us
for an ordinary statement of 4 KB and 0.63 to 0.80 ms at 904 KB; `ids_of` about three times
that. Edge calls the first on every row it takes in.

**Still to come into step1 before the fork runs one commit:** part B's hash (the mend above,
four new tests, part E's narrower line), part D's three additions, part E's push.

## Three pull requests are open; step1 has the listing of a folder that looks new (15:10 UTC)

**Open against `main`:**

- CIRISAI/CIRISPersist#1406, the doors for Edge, head 30acacc5: every check of the CI passed,
  no conflict. It waits for a review and the owner's merge.
- CIRISAI/CIRISPersist#1407, 126 uncalled functions, head 61d3b543: every Linux, Android and
  wasm check passed. Two macOS jobs got no runner from GitHub and were cancelled; they are run
  again once. Step 5a on this code, Postgres on empty databases: the library 1,284 of 1,284,
  the test-anchor files 412 of 412.
- CIRISAI/CIRISPersist#1408, `room_tips_of` over the kept rows, head f4ad7cb7; its CI runs.
  Asked again in a room of 3,000: 62 ms before and 2.7 ms now where the member wrote 400,
  439 ms and 20 ms where the member wrote all. The issue's mark of 1 ms is not reached; that
  needs the answer itself kept for the room, a later part of step 3.
- The review bot of the repository reviewed #1408 (no finding) and met its limit of use on the
  other two.

**Next pull requests, in this order:**

- After #1406: the docs for the statement id, a test of the scene, and the cut of a withdrawn
  file boxed inside its door (its future was 28,888 bytes under the device's keys, 184 now).
  Branch `ceg-store/statement-id-named`, 6d735446.
- After #1407: step 3's part A, branch `ceg-store/s3-part-a` at 1f1d73b5, made by the lead from
  four commits of `ceg-store/s3-kernel` on top of #1407's head; its tree is the one step 3's
  suite runs on. And 30 Python doors that nothing calls, branch `ceg-store/s5-python-doors`:
  of 71 without a caller 41 stay (a document, the agent's coming use, the package's own
  exports, doors newer than v63.0.0).

**Step1, each merge after the lead's whole check:**

- ec56dcdb: part B's 9c2ecbcb, a new store is made in milliseconds again. 532 passed.
- 13906640 and 6d6e1d23: part D's 61698a36 (words that were missed, a log begun anew and a
  lost note are counted; a fault in the count mended) and part E's a9c62aea (the lists of a
  copied folder compared too: 0 silent of 28,320 and of 14,400). 536 passed.
- this merge: part B's 13a8c8d8, a folder with later segments is no new store. 538 passed,
  0 failed, 27 ignored. 1,012,032 bytes, 36,544 left.
- Part B's planted mistakes on 9c2ecbcb gave no result (its disk was full and the script went
  on); they run again on 13a8c8d8, 70 of them. Its 44,656 disks without syncs: 0 wrong.

**Still to come into step1 before the fork runs one commit:** part D's decision for a folder
where only a note of the store is left; then everybody's planted mistakes on that one commit.

**Decided:**

- A fact that nothing reads once #1407 is in is moved all the same (step 4). Four kinds of reads
  go with #1407; the move compares those facts line by line instead, over every space by a loop.
- "Erase"'s helper for a device's own reading stays one way for every store: five engine doors
  get one allocation more on SQLite and Postgres. Condition: the whole SQLite suite and the
  test-anchor files on Postgres run on the commit part S names.
- The order of two halts in `halt_id` is not kept when an error passes between a door's question
  and its write: accepted as a limit, with a test that the node stays halted by the other.
- "Beside" makes leaf vouches for its worlds by hand, so that a Welcome's and a Commit's yes are
  compared with vouched leaves and with a vouch that has ended.

**For step 5, later:** `ci.yml`, `.config/nextest.toml` and `scripts/ci_feature_matrix.py` name
tests of `substrate_machine`; the file is gone since the v62 work, and nothing answers to the
filter.

## All three pull requests are green; step 2 has a candidate on the tag (16:36 UTC)

**Pull requests, all green in the CI and with no conflict; they wait for the owner's merge:**

- CIRISAI/CIRISPersist#1406 (doors), #1407 (126 uncalled functions), #1408 (`room_tips_of`).
- #1407: two macOS jobs got no runner in the first attempt; run again once, both passed. Its
  numbers on Postgres, clippy and the size (1,505,696 bytes less in the wheel's library) are on
  the pull request as a comment.
- #1408's text says why "nothing kept" fell too, counted (144 of 400 proofs made again by
  v63.9.0 in that scene, none now), and that this holds where the question is asked alone.

**Branches made ready for the next pull requests:**

- `ceg-store/statement-id-named` at 51b2a4ca (after #1406): docs for the statement id; the cut
  of a withdrawn file boxed inside its door; and `begin_blob` says a takedown for every blob of
  the file before a byte is sent (Edge asked; three small reads more for a chunk).
- `ceg-store/s3-part-a` at 03fd349b (after #1407): step 3's part A, five commits picked by the
  lead from `ceg-store/s3-kernel`; its tree is the one step 3's suite runs on (82718f84).
- `ceg-store/s5-python-doors` (after #1407, not begun): 30 Python doors with no caller.

**Step 2:** part S's candidate for the first commit on the tag is 35674644 on
`ceg-store/s2-shell`: "blobs"' two mends, "rows"' proofs kept as facts, "erase", "agent",
"keys and fold", step1 at 0c119b37. Not named: its list runs (about four hours). Plants on it
so far: "erase" 71 of 71, "keys and fold" 52 of 52; "rows" 92 of 92 and "blobs" 43 of 43 on
their own heads. Step1's later commits come as the second commit on the tag.

**Step1, each merge after the lead's whole check:**

- a26fd2b3: `tests/mover.rs` is `tests/store_mover.rs` (the fork's workflow takes test files
  by the beginning of their names).
- 4323d514: part D's 4f6d52d5, a folder where only a note of the store is left is no new store.
  540 passed.
- part B's 6991f548 and part D's c85c0f88: where only the note of the statements is left, the
  facts are told as gone too; a test that a close, a flush and `note_the_end` each leave the
  word safe (a planted mistake in the flush had not been seen). 542 passed, 0 failed,
  27 ignored. 1,012,256 bytes, 36,320 left.
- part E's a8d8d1be: a script and PROOF.md only.
- Of 128 combinations of lost files only the empty folder opens as new without a word.

**The fork on a26fd2b3:** Windows green whole (528 passed), the Intel Mac's first half green
(362 passed); the counts of opened files are the same on both and as on Linux; the wipe's
tests pass on both. The arm64 Mac and the Intel Mac's second half got no runner and are queued
again once.

**Open before a hash is named for the tag's planted mistakes:** part B's own runs on 6991f548,
and its numbers for how long a small change waits beside readers with the new lock (one run on
the Intel Mac had a single long wait; Windows had none).

**Step 3, read and not run:** 127 of the 244 public async doors of `Engine` can come to a row
on a way that no read door covers (`design/ceg-store/step3/OUTSIDE.md` on
`ceg-store/s3-kernel`). The one to measure first is `owed_files`, which Edge asks.

## The megabyte holds for a program that aborts on a panic (16:50 UTC)

- Part E found that redb panics once in a plain test run, on Linux, macOS and Windows alike, when
  it opens an index file that is a mix of two times. The store catches it, throws the index away
  and makes it again. Nothing catches it in a program built with `panic = "abort"`.
- The size of box 6 is measured with `--profile small`, which says `panic = "abort"`. Measured
  by the lead on 3d9a8b14 with unwinding: 1,152,040 bytes, 103,464 over the megabyte
  (1,012,256 with abort).
- The hosts that are known unwind: Persist's release profile (Cargo.toml:1086) and the Server's
  (its Cargo.toml says so for a reason of its own, the Windows 7 build). Edge sets no profile.
- So: the box holds as the issue words it ("a binary built for size"); PROOF.md says both
  numbers; the Server's library before and after is measured in step 5. Step 2's pull request
  says in its text that the host must unwind. To tell the owner.
- An open that finds the facts' first segment and both notes gone tries 65,536 names of files,
  more than once: 281 ms on a real folder, where a sound open takes 2.3 ms. It ends in
  `Error::Lost`. Not for the first named hash; part B lists the folder once after it, with the
  counts of `log_opens` as its test.
- TAKEN BACK by part E: "the opens got dearer" (2.5 ms against 1.8 and so on) was noise from
  measuring one store after the other. Measured in turn, ten rounds, on 8df4f1db, 0c119b37 and
  4323d514: an open with an index 0.41, 0.42, 0.42 ms; without one 1.60, 1.72, 1.68 ms. Nothing
  to look for. The 65,536 names stand: they are the whole difference in `proof_best_effort`.
  Part E's rule from it: times are compared only in turn.

## Step 2's box is not met word for word: 26 tests with a store address fail (16:59 UTC)

The issue's box: "Every test that takes a store address also runs on this one, and passes."
On the candidate 35674644, by part S's whole run (3,441 run, 3,415 passed): 1,224 of 1,250
tests with a store address pass. All 26 that fail take a store address. They had been called
"the known ones", which only meant "the same names as before". None is known; they are:

- **Ten in `src/ask`, open.** They test what the new store must do (words shared with a device,
  a room, a family; a withdrawal that cuts), but ask the engine for its SQLite backend by name.
  Decided: an arm in the test code, as a commit of its own that touches only code under
  `#[cfg(test)]`; the bodies stay; each file is seen to fail on the new store by a planted
  mistake of the part that owns the behaviour.
- **Two that open a bare SQLite backend on the engine's address, open.** The same mend.
- **Ten about SQLite's own file** (tables, query plans, upgrades): a counted exception, by name.
  The check is red if one of them passes on the new store.
- **Four on tables that the new store does not keep** (step 5 takes them out): a counted
  exception, by name. The pull request says what a host gets that calls those functions.
- `key_walk_needed` was too slow for the run's limit; it takes an address and is run apart.

So the pull request of step 2 is opened on the head where the twelve pass, and its text says
"N tests take a store address, N-14 pass, 14 by name". The candidate's hash does not move.

**Also since the last section:**

- CIRISAI/CIRISPersist#1409, opened by the lead: `list_purge_bundles_since` fails for a
  steward's purge carried out by today's door (met by "erase", read by the lead at v63.9.0).
- "Erase": the damaged header of a takedown and of a steward's purge is made again from the
  held notice (1fc9378b, for the second commit on the tag); 80 planted mistakes now.
- Part C: in a build that aborts on a panic the index's sum is compared at every open, so the
  file that makes redb panic is refused before redb reads it (one expression; decided yes).
  Of the 140 KB that unwinding costs, redb's code is 93 KB.
- "Rows", next on its own branch: the note of changed facts first. The keys of a room
  ((room, family) and (room, author), not `Reading.room`) wait for step 3's part C, their only
  reader: by "rows"' own lines they do not bring `room_tips_of` under 1 ms, part C does.
- Plants on the candidate: "erase" 71 of 71, "keys and fold" 52 of 52, "blobs" 43 of 43,
  "rows" 92 of 92, "agent" 149 of 149. "Keys and fold"'s whole run: SQLite 2,856 of 2,856.
- Edge's three legs (62 of 72 rounds, six machines): #1406's head against the tag, ratio 0.987
  (0.97 to 1.01). On the pull request as a comment.

## Box 6 in plain words; the fork's run of a26fd2b3 (17:10 UTC)

- **Box 6, as PROOF.md's table says it now:** in a program that aborts on a panic the store adds
  1,012,256 bytes: under 1 MiB by 36 KB and over 1,000,000 by 12 KB. In a program that unwinds,
  as the hosts that are known do: 1,152,040 bytes, 103 KB over. For the hosts we know, box 6 is
  not met. Told to the owner in those words.
- Part C's change for a program that aborts (the index's sum compared at every open) is decided
  and on its way; part E's test `what_a_volume_that_lies_costs` now asks for 0 panics that come
  through, and the catch taken out is seen to fail there (65 breakages in its list).
- **The fork on a26fd2b3, attempt 2:** Windows whole green (528), the Intel Mac whole green
  (533), the arm64 Mac's first half green (362); its second half got no runner twice. No test
  failed. Untested on arm64: the lock's unit tests in their repaired form. So the workflow runs
  the library's own tests in both halves now (7bec04fa), and that commit runs on the fork once.
- The counts of `log_opens` are the same on Linux, Windows and both Macs.

## Step1's hash is named for the planted mistakes: 7fd41462 (17:39 UTC)

- **7fd414629c9c2915b47ed8265c9f7a9960215e6b.** The lead's whole check on it, Linux: 542 passed,
  0 failed, 27 ignored; the mistakes; the library with mistakes; clippy in four sets; the mac
  target; fmt; docs. 1,012,128 bytes in a program that aborts on a panic, 36,448 left.
- In it since the last section: part C's 92f446d2 (a program that a panic ends compares the
  index's sums at every open; tried once with `panic = "abort"`: without the line it ended at
  both starts, with it it opened) and part E's 89305fda (0 panics come through where a volume
  lies; box 6 as it is).
- **The lock stays at 8.** Part B measured the rules in turn in one program, beside the code
  before the lock: a single small change waits no longer (a fact 0.39 / 0.79 / 1.2 ms usual,
  99%, longest, against 0.40 / 0.75 / 1.1 with no limit); waits of 100 to 400 ms come under
  every rule with two processors and long time slices. Not tested: a real phone or a Mac.
- **Running on it now:** the plants of parts B (73), C (77), D (56), E (65) and G (77), each
  with the sound code first; part E's long run after its plants. Part B's runs with power cuts
  on 6991f548 are still going; if anything is found the hash moves.
- **After the plants:** the fork runs this hash once (`ci/` branch of its own); part S merges
  it into the second commit of step 2 on the tag.
- The fork runs 7bec04fa meanwhile, for the lock's unit tests on the arm64 Mac.

## The first open after the rule changed takes 90 s for a million statements (17:56 UTC)

Measured by "rows" on step 2's backend (a release build without link-time optimisation,
4 processors; ROWS.md 19):

- The first open after the rule's version changed: 17,000 statements 0.6 to 0.7 s (4 ms when
  the rule is the same); 1,000,000 statements 84 to 95 s (3 ms when it is the same). No answer
  meanwhile. Killed after 30 s, the next open goes on where it was. Not run: a power cut there,
  a phone, a slow disk.
- Verify's rule changes cost exactly this today on the new store: `PROOF_RULES` is in the same
  version number, and it moved twice between 63.4.0 and 63.9.0.
- Two ways out, neither built: (a) the version holds a fingerprint of what the rule really takes
  from Verify, so that an update that leaves it alone makes nothing again; its danger is an
  index that is wrong in silence. (b) In `ceg-store/`: the old index goes on answering while
  the new one is made beside it; costs bytes of the box and twice the index's room for a while.
- Asked before a choice: what today's SQLite store does at the same event, measured in turn;
  where the 90 microseconds a statement go (are kept proofs made again?); and what a test of
  (a) would be that checks the fingerprint and does not trust it.
- Decided: the keys of a room come in the same release as the next change of Verify's rules,
  so they cost no open of their own. To tell the owner; step 2's pull request says the number.

**Since the last section:**

- Plants on step1's named hash 7fd41462: part G 77 of 77. Part G also ran the tool on 1,772
  disks of the volume that lies, in a build that unwinds and in one that aborts: no process
  ended; in the abort build part C's sums refuse the file before redb reads it.
- Part B's runs with power cuts on its last code: 44,656 disks, 0 wrong.
- Step 2's candidate 35674644: SQLite whole 3,152 of 3,152. "Beside" on it: the 16 worlds with
  leftover bytes all pass; 2,604,894 reads on each side beside 463 kills, no difference; after
  5 kills a lost proof was not there again though every read was equal (being looked into).
- The shell opens with `begin_lost_anew`, so an engine on a folder that has lost all but a note
  opens, serves and tells the loss at every open (read; its test is written).
- For the second commit: the arm for the ten tests in `src/ask` (test code only), the two in
  `tests/`, the refusals for tables the new store does not keep with their table and test
  (`archive_audit_range` and `delete_traces_older_than` become errors), "erase" to its head
  (a damaged members' removal says no; a sweep that fails is in the news and done by the next).
- "Rows" has built the note of changed facts on its own branch (23 plants found); nobody reads
  it yet.

## A full disk stopped the store for good: step1's hash moves (18:30 UTC)

**Run by "erase", an engine on the new store, the disk full from before the start:** the engine
starts, answers reads and tells its loss. The first write gets "the disk is full". Every write
after it gets "the store was stopped by an earlier error", also when there is room again, until
the store is opened anew. Reads go on. Read, not run: on a full disk a mere read may bring the
stop about, since proofs made by a read are written 2 seconds later.

That is against the owner's rule (a disk error does not take down the whole system): a phone's
disk is full now and then.

**Where it comes from** (found by part S, read by the lead at 7fd41462): `Chain::append` takes
back a write that did not fit and sets `intact`; `or_stop` in `log/mod.rs` stops at any error
and never looks at it.

**Decided:**

1. Step1, part B: where the error is `Full` and the chain is `intact`, the log does not stop;
   each of the three places judged by itself. Part D: the store above the log, and a way to
   ask the store whether it is stopped and why. Part E: the test on a volume that is really
   full gets "room again, the next write is taken by the same store". Part C: what the index
   does when its own write finds no room.
2. Step1's hash moves. The plants on 7fd41462 (G 77 of 77, C 90 of 90 runs, D 56 of 56; B and
   E running) stand for 7fd41462; all run again on the new hash. The fork does not run
   7fd41462.
3. Step 2's second commit takes the new step1, "stopped for writes, since when, why" in the
   news, and the shell's test with a write that is taken without a new start.
4. The third commit: the log opened anew in place after an error that is not `Full`.

**Also found by "erase" in its own code, in the candidate 35674644:** a node that had lost
records and then started for the first time with a full disk did not start. Mended (the note of
the loss is held in memory and written with the next change), with a test, in the second commit.
And a second loss is told apart from the first: a row whose word "keep" may be lost waits for
its person's word.

**The candidate 35674644 so far:** the new store 3,415 of 3,441 with the 26 listed; SQLite
3,152 of 3,152; Postgres `test-anchor-pg` 412 of 412; 20 of 20 runs of `ceg_last_cuts`; clippy
in three sets. The arm for the ten tests (dfefeefe) and the 23 lines in `src/engine.rs` are
read by the lead and accepted.

**The fork on 7bec04fa:** the Intel Mac and Windows whole green; the counts of `log_opens` the
same on Linux, Windows and the Intel Mac; the arm64 Mac got no runner again, its repeat queued.

## The full disk, the whole of it (18:58 UTC)

What the parts ran after the first finding. None of it is in step1 yet.

**Reads.** A full disk stops no read: text, feed, fact and the losses were right all the time
(part D, a real volume of 16 MB and the simulator).

**Today's stop is safe.** On 7fd41462 part E let the disk run full at each operation: 2,695
refusals, the store stopped after nearly all of them, and no data wrong on 62,068 disks of a
power cut in and after the refusal.

**The log.** Not stopping where the error is `Full` and the chain is `intact` is right over 971
full operations one after the other (part D) and makes the really full volume go on (part E).
It is not enough. Three calls write more than one record, and a later record can be the one
without room:

- `put_piece`: the log keeps a fact that the index was never told of;
- `remove_piece`: the call says "the disk is full" and the piece is gone;
- `tidy_facts`: still stops the store.

The rule given to parts B and D: a call of several steps that is refused takes back what its
first steps did, or tells the index and the caller what they did.

**The index.** Its write without room is a clean error, and its file stays sound. But the store
took the error for "broken", deleted the file with its proofs and made it again, up to seven
times by a read alone; after the tries a read by id got "the index is broken", also with room
again (part C: 3 of 9 runs). Agreed: the index gets `open_again()` (the same file, at its last
flush); the store calls that for `Full`, does not use up its tries, and tries again by itself.
Reads before proofs: rather a small index made once than a read refused.

**The start.** On a disk without a free byte an engine starts with a loss known before and
with a loss found now. With the index gone it does not start: making the index needs room (17
MB for 17,000 statements). SQLite opens on a full disk and reads. Ordered: the error says by
name what is missing and how many bytes. Asked, not ordered: a start with the index in memory
for a small store.

**The shell.** It never calls `index_try_again()` by itself; a read that needs a broken index
gets an error. For errors other than `Full` the shell tries again itself with a pause, in the
third commit.

**Erasing.** On a disk without a free byte nobody can erase: each erasure needs some bytes for
its record. Asked of part B: a small reserve for erasures, its cost before anything is built.

**The measure of the round:** part E's three tests on `ceg-store/e-proof` 4110973f
(`proof_full::at_every_operation_a_full_disk_refuses_and_no_more`,
`proof_full::a_full_disk_refuses_and_the_store_goes_on`,
`proof_system::a_volume_that_is_really_full`) run un-ignored and green.

**Step 2 meanwhile:** "erase" is at ece03fbf: the test through the engine's doors in the open
that finds the loss; and a fault of its own mended (the sweep read no header of a members'
removal, so a damaged one was never made again). Part S's arm for the ten tests of `src/ask`
and the two with a second handle passes on the new store. Part S's plants on the candidate:
43 found of 44, one not planted, mended and to be run alone.

**The fork:** the arm64 Mac got no runner for 7bec04fa in both tries. The lock's two tests
have not run there in their mended form.

## Step 2's first commit is named (19:04 UTC)

`35674644dea6836092f148114fc0666910cce63c` on `ceg-store/s2-shell`, on the tag v63.9.0, with
step1 at 0c119b37. Checked by the lead on the hash: the tag is its ancestor; `src/ask` is the
same as in the tag; outside `src/store/ceg` it changes 16 files of `src`.

Run on this hash by part S: the new store 3,415 of 3,441; of the tests that take a store
address 1,225 of 1,251 pass, and the 26 are open (ten in `src/ask`, two with a second handle,
ten on SQLite's own file, four on tables the new store does not keep); SQLite 3,152 of 3,152;
Postgres 16 `test-anchor-pg` 412 of 412; 20 of 20 runs of `ceg_last_cuts`; clippy in three
sets. Planted mistakes, all found: the shell 44, "rows" 92, "keys and fold" 52, "blobs" 43,
"erase" 71, "agent" 149 and 13.

Not run: Postgres' other sets, Python, a model's features, a phone, a real loss of power, a
hardware key.

Its three faults, for which no pull request is opened on it: a node that lost records and
starts for the first time on a full disk does not start; after a full disk no write is taken
until a new start; a store without its index does not open without room for one. The pull
request is opened on the second commit, which waits for step1's new hash.

## The full disk: what is in this round and what is next (19:14 UTC)

**In this round (step1's new hash):**

- The log goes on after a write without room (part B, f7bbc532 on `ceg-store/b-log`: about
  2,000 random refusals on the same log; 122 refusals with a power cut at each step, 10,500
  disks). `Full` out of a sync still stops the log.
- The three calls of several records: `begin_piece` hands over what is in the log with the
  error; `remove_piece` frees the file first only where the piece is at least 2 KB, a smaller
  one is refused whole; `tidy_facts` no longer stops the store.
- A reserve for erasures: a file `reserve` of 64 KB that only erasures and removals may cut
  when there is no room. Erasing gives no room back to the disk; the reserve makes about 300
  erasures possible on a disk that stays full, it does not make room.
- The index is opened again and not deleted (part C, e80aa434 on `ceg-store/c-index`):
  after a refused flush with 0 bytes free it is at its last flush with answers and proofs
  right, and with room it is flushed, nothing deleted.
- The open's error says how many bytes the index needs.
- Part B's plants on 7fd41462: 73 of 73.

**Limits of this round, to be written in PROOF.md and in step 2's pull request:**

- Where the sync itself finds no room the index's file is emptied and the index is made again.
- "Answers throughout a full disk" holds where the rows since the last flush fit the index's
  cache: with 1 MB and 8 MB in 24 of 24 tries, with 0 and 64 KB in none, and at 1,000,000 rows
  not for a commit of 100 rows. Then reads by id get "the disk is full" until there is room,
  and come back by themselves.
- A store whose index has to be made and whose disk has no room for it does not start. A new
  version of the rule on a full disk starts where the new index fits the room the old one
  gave back (8 of 8 stores); where it needs more it does not start.
- btrfs and ZFS, which want room even to write over what is there: not tried.

**Next, a round of its own before step 4's pull request:** the index's blocks keep in memory
what the file refuses, up to a bound, and write it out when there is room (part C's way). One
mend for the start without room, the rows that do not fit the cache, and redb's latch. Not in
this round because it is at the lowest layer, and no node's data is on this store before
step 4.

**Bytes:** 1,016,912 with the three parts' first pushes (31,664 left of the megabyte, abort
build); 1,157,896 with unwinding. The reserve and part D's rest come on top.

## The three pull requests were reviewed (19:47 UTC)

By the repository's side, as comments on each. All three go in together after CIRISServer
0.7.11 is tagged; the reviewer merges them. Nothing is pushed to them by us.

- **#1408** (`room_tips_of` over kept rows): nothing to change.
- **#1406** (doors for Edge): read in full; its 39 tests run on SQLite alone, and the reviewer
  runs the main cases on Postgres itself.
- **#1407** (126 functions): "a switch must go with what it switches". Two of the 126 are the
  only reader of a setting that stays (`screen_inline_body` for `perceptual_hash_matcher`;
  `community_dek_retain_past_epochs` for `community_dek_set_retain_past_epochs`), and
  `put_scope_blob` stays while `evict_scope_blobs` goes. The reviewer takes the settings out
  at the merge (CIRISPersist#1411).

**What our count missed, and the rule from now on.** The rule "a function that a document
names stays" was applied by name. A protection that a document describes in words, without
the function's name, was not found. And "no caller" has two meanings: the work moved
elsewhere, or it was never connected again. For everything that step 5 takes out:

1. each function that limits, checks, screens, expires, evicts or deletes, by what its body
   does: where the work is done today, or since which release nothing does it;
2. each function or setting that stays and whose only reader or counterpart goes;
3. each sentence in `FSD/` and `docs/` that promises a check, a limit or a deletion in words,
   and which function is its means today.

Step 5a does this for the 126 now; the list goes on #1407 as a comment before the merge.

**Search.** GitHub's code search does not reach CIRISEdge and CIRISLens from our sessions (0
even for a word that is there). Counts for those two stand only from a checkout. Checked from
checkouts by the lead: none of the 126 is named in CIRISEdge `1bb0b27` or CIRISLens `cc033dd`.
CIRISLens calls Persist's Python doors and pins 5.5.5; of step 5a's 30 doors it calls one,
`list_tasks`, which stays: 29 go.

**Step 3, a change of its own on main:** on SQLite the gate for a chunk reads the manifest
with `get_blob`, and `owed_files` asks `has_blob` once for each chunk; both count the read in
a write on the one writing connection. A read that does not count comes first, in two commits,
measured before against after. Nobody decides by the counter today (read: Persist, Server,
Agent, Edge, Lens). For a file's gates it is the file's own change that ends a kept answer,
not any row of its room.

**Step1's plants on 7fd41462, all in:** G 77 of 77, C 90 of 90 runs, D 56 of 56, B 73 of 73,
E 64 of 65. The one not found (Z4) was a test gone blind, not a fault of the store: it rested
on one chosen workload that no longer held the case. Mended on `ceg-store/e-proof`.

## The reserve belongs to erasures; what the recheck of the 126 gave (20:10 UTC)

### The full disk: where the round stands

- **Part E's three tests are green without a demand changed**, first on 96119d02 in a scratch merge: 2,809
  operations with 2,749 refusals; the long form with 12 workloads, 16,711 operations and 16,339 refusals;
  8,088 disks of a power cut; a volume that is really full, in three sizes.
- **Part B, 0d58354a** (on 7fd41462, with part D's 2fc00d3f): `begin_piece` hands over what is in the log
  together with the error, so the index is always told; `remove_piece` frees the file first only where the
  piece is of 2 KB or more; `tidy_facts` no longer stops the log; "full" out of a sync still stops it. And
  the reserve: a file `reserve` of 64 KB, written and synced, of which only an erasure, an erased voice, a
  deleted fact and `remove_piece` may cut 8 KB and try again. `log_opens` counts with it: a new store 55 by
  the look and 112 by its open, the next 36 and 73. Not merged: its suite, size, cuts and plants were stopped
  for the change below.
- **Part E tested the reserve from what is promised** (`tests/proof_reserve.rs`, 23b958d9 and 7889d86e on
  `ceg-store/e-proof`, asked of the store with its index). What holds, without a free byte: 169 rows of two
  voices, 233 single voices, 409 facts and all 60 small pieces erased, then the next refused whole; a put, a
  new fact, a mixed change and a new piece refused with the reserve at its length; the erased text in no
  file; 4,740 disks of a cut at every step; somebody else taking the room at 268 places; tmpfs and ext4 with
  256 rows.
- **What did not hold: the case it is built for.** A phone with a full disk keeps getting messages. An
  erasure cut 8 KB and used some 200 bytes, and the next messages took the rest:

  | messages that keep coming | erasures until refused | messages taken meanwhile |
  |---|---|---|
  | none | 169 | 0 |
  | of 60 bytes | 8 | 202 |
  | of 600 bytes | 15 | 63 |
  | of 4,000 bytes | 49 | 8 |

- **The rule, decided by the lead: the reserve belongs to erasures, also indirectly.**
  1. A change that adds (a put, a new fact, a new piece, the adding half of a mixed change) first makes the
     reserve whole if it is not. Without room for that it is refused with "the disk is full" and nothing of
     it is written.
  2. An erasure that cut the reserve gives back what its record did not use, once the record is safe.
  3. `tidy` and `tidy_facts` neither need the reserve whole nor use it: they are what brings room back
     (part B's decision, taken).

  So the promise is one sentence: a full disk takes no new message until there is room, and erasing works.
  What follows from it and goes into PROOF.md: where the reserve is not whole, a disk with less than 64 KB
  free refuses also a message of 60 bytes, while the system says that there is some room. The store says how
  many bytes are missing. Another app can still take the room between the cut and the record.
- **The measure is part E's, red on 0d58354a:** `messages_that_keep_coming_take_nothing_from_erasures`
  (exactly as many erasures as with none coming, and not one message taken; today 27, 22 and 21 against 169)
  and `what_adds_makes_the_reserve_whole_first` (the reserve at 40 KB and 10 KB free: a message, a fact, a
  piece and a mixed change refused; with room the reserve's file is written before the change's own record).
- **Part D's side is pushed** on `ceg-store/d-store`, with 0d58354a, part C's b55083e4 and part E's 505f9c66
  in it. A full disk does not cost the index: it is opened again and told the rest, the proofs of the last
  flush are kept, no try is used up. Where the rest does not fit the cache nothing is deleted; what needs the
  index says `Error::Full`, never "not held"; `Store::read` with a known place goes on; the index is back at
  the next call with room. `Store::trouble()` gives `stopped`, `no_index`, `room_at_least`, `no_room` and
  `reserve`, and never waits. `Error::NoRoomForIndex { at_least }` where an open cannot make the index. A new
  rule on a disk without a free byte started, from 3 to 3,000 rows. What still stops the store: every error
  that is not "full"; "full" out of a sync; and, by reading only, the word `facts-moving` at an open that has
  no room for the index.
- **Corrected at 20:14 UTC: "a new rule on a full disk starts in 8 of 8 stores" was luck.** Part C put its
  seeds through the one place and ran `SHIFT` 0 to 5. Counted over 216 stores: 199 start with a new rule and
  0 bytes free; the other 17 lacked 4 to 20 KB, though nothing had been added, for a close cuts the end off
  the old file. The open then says `NoRoomForIndex`, the log is unharmed, and with a little room it opens.
  So the sentence for PROOF.md and for the pull request is: a new rule on a disk without a free byte starts
  in most stores (199 of 216), and where it does not, the open names the bytes and nothing is lost.
  **Made exact at 20:46 UTC by part D: it is the size that decides, not chance.** Every number of rows from
  1 to 3,000 tried: 2,506 start and 494 do not, in bands (201 to 214 rows, 595 to 636, 1,568 to 1,700, 1,801
  to 1,905, 2,001 to 2,200; rows put by the hundred, small segments; another way of filling may move the
  bands). So a count of samples depends on which sizes were picked. Each of the 494 said `NoRoomForIndex`
  and opened with exactly that many bytes free, with every row. One of each band is in the test for good.
  The sentence is now: "a new rule on a disk without a free byte starts for about five sizes of store in
  six; where it does not, the open names the bytes, and with exactly that many it opens with every row." The same
  run found three more of part C's tests resting on one seed (`index_cuts`, `index_full`, `index_heads`);
  none was a fault of the index, all are widened and hold with `SHIFT` 0 to 5. Known disks that are not
  shifted, said in the tests: `index_no_syncs`'s 453 and `index_heads`' `a_panic_in_closing`.
- **`SHIFT`** moves every seed of the tests by one number (505f9c66). All of `store_*` goes through that one
  place, but `store_mover` and the measurements. The plants run once plain and once with `SHIFT=1`.
- **From here:** part B pushes the rule with its tests red first; part D takes it in and runs the suite and
  all plants, plain and shifted; the lead merges the four parts, runs the whole check and names the hash.

### Step 5: what the recheck of the 126 gave for our own work

- **The Python doors: 29 go, 42 stay, of 71.** CIRISLens calls one of the thirty that were to go,
  `list_tasks`. `ceg-store/s5-python-doors` begins after #1407 is merged.
- **The new store has the same three switches with half their pair** (`put_scope_blob` written and
  `evict_scope_blobs` "not yet"; `KEEP_EPOCHS` written and its one reader among the 126; a matcher kept that
  only `screen_inline_body` asked). They go in both stores at once, after the merge of #1407. The fact space
  53 is not used again.
- **For the Server's adoption of the new store**, into the issue that goes with step 2's pull request:
  1. the older reads of a person's devices (`list_identity_occurrences_active` and its family) answer "not
     yet" there. CIRISServer's `signer_acts_for` uses them at six places; `signer_is_owner` beside it already
     asks `ask::seats::person_of_key`. The six move the same way. Inside Persist two live places ask the old
     reads, both in the trace ingest (`human_of`, `writer_principal`); the difference to decide is that the
     newer reading gives nothing where there is not exactly one person, and the old one falls back to the key
     itself;
  2. `Engine::takedown_sweep` has to run on a tick: the new store tries a purge that failed again there, and
     makes a damaged record of a takedown again at the first sweep after a start. The Server tracks the port
     of takedown in CIRISServer#1035 and #910;
  3. lens-core's retention calls `delete_traces_older_than` and plans `archive_audit_range`, which are errors
     on the new store. **Corrected at 20:45 UTC by a checkout:** that holds for a host that carries lens-core,
     which is the Server's `main` (65defb9, Persist v61.4.4, `crates/ciris-lens-core/src/retention/`). The
     0.7.11 candidate (`test/0711-cand`, 2c366ca) has no `crates/` folder and calls none of
     `delete_traces_older_than`, `archive_audit_range`, `prune_audit_chain`, `run_retention`,
     `archive_expired`. The pull request says which hosts call them;
  4. the upkeep tick (followed at 20:20 UTC, read by the lead on 35674644 and on the Server's
     `test/0711-cand`): `EngineMaintenance` has a third kind `Ceg` under the feature, and the enum is not
     `non_exhaustive`, so a host that matches on it needs an arm when it switches the feature on. And on
     step 2's first commit `maintain()` is "not yet": the Server would log a warning every 15 minutes and no
     upkeep would run, so the room of erased and replaced records would not be given back. **That is mended
     in step 2, not only said:** part S makes `maintain()` do the store's own upkeep (`tidy_facts` always,
     `tidy` where there is room, a skip named on a full disk) and answer with a report.
- What else the recheck lists goes to the owner by the lead. What is posted on #1407 is decided there.

### Edge

The order of its two questions stays: "may this peer have the row" first, "is the blob held" last. With the
other order a peer that may not have a row could tell from the answer when this node holds its blob. The
repeats of "wait, not held" are met in Edge's wire: the answer is kept by peer, row and blob, and given again
without asking the store until this node holds the blob or a short time has passed. That needs nothing from
Persist. Edge measures its chunked test once more with a store in a file; a node in the field has a file.

### The three pull requests at 20:09 UTC

#1406, #1407 and #1408 are open, green and clean at 30acacc5, 61d3b543 and f4ad7cb7. The reviewer merges the
three after CIRISServer 0.7.11 is tagged. Nothing is pushed to them.

## The open after a change of Verify's rules: way (a) with three guards (20:22 UTC)

"Rows" measured the three things that were asked before a choice (ROWS.md 20 and 21; 1,000,000 statements,
the open of the whole Engine, in turn on one machine):

- **Today's store at the same event.** After `PROOF_RULES` moved SQLite opens in 1.9 s, as at any open, and
  makes nothing again; it pays at the reads (the first read of a row proves it again: 5.3 ms instead of 0.14
  to 0.16, once). The new store pays that too (4.9 ms) and 90 s for the index on top. But SQLite has the
  event in another form: when a release reads its columns from the statements anew (`index_v`), the open
  does it before anybody is served: 463 s for a million against our 90; at 17,000, 1.1 s against 0.8 s.
- **Where the 86 s go:** the index's own inserts in redb 70 s; the rule reads the statement 12 s; the
  flushes 2.3 s; the log's reads 1.9 s. One of four processors works. No signature is proven at the open.
  More memory for the index does not help (8, 64 and 256 MB: 89 to 91 s; 1 GB: 68 s).
- **What the rule takes from Verify:** the decoder, `family_id`, one look into the registry, one constant
  and one small function. The decoder did change between 26.1.0 and 27.0.0, so a fingerprint of families
  and addresses alone would have missed it. And the same danger is there without Verify: a change of
  `address_of` or `names_of` in Persist that leaves REVISION alone is noticed by nothing today.

**Decided: (a), with three guards. Not (b) now.** (b), the old index answering while the new one is made,
costs bytes of a box that has 27,000 left and twice the index's room for a while. With (a) the index is made
again only when the way to find statements changes, which is ours to decide.

- `PROOF_RULES` leaves the index's version. Kept proofs end by themselves when the rules move; a test shows
  that no proof of the old rules is given out and that the open takes the ordinary time.
- Guard 1: some 100,000 statements from a fixed seed are read by the rule, and one hash of all readings is
  compared with a hash that belongs to REVISION. It runs in every suite.
- Guard 2: a hash of the source text of what the rule takes; red until somebody has looked. It fails where
  the source is not found.
- Guard 3: at an open, some hundred held statements are taken from the log, read by the rule and looked for
  in the index; where one is missing the index is made again and the host gets a signal. Under 5 ms warm.
- Built by "rows" on its branch; into step 2's second commit if it is green when step1's hash is named,
  else the third.

Two more findings of the same run:

- **An Engine with a million statements needs seconds to open on both stores,** whatever the release: not in
  the system's cache 15.8 s on SQLite and 3.3 s on the new store, in the cache 1.9 s and 1.7 s. The 105 ms
  that were agreed are the store's own open. Something at the Engine's start reads every statement once;
  "rows" finds which call. The pull request states both numbers.
- Memory of the process with a million statements: SQLite 1.0 to 1.1 GB, the new store 33 MB.
- For part C after the hash: 70 of the 86 s are redb's inserts on one processor. Whether sorting before the
  inserts helps is to try. It is also the time to make an index that was lost.

The note of changed facts on "rows"' 5a385bd8: 2,922 of 2,946 tests with the 24 known (they ask for SQLite
itself), 115 plants all found.

## Step 3: what Edge's times in one process do and do not say (20:30 UTC)

- **Part A:** the suite is through on every leg on tree 82718f84 (fixtures 9, secrets 3,507, cirisaudit
  3,494, cirisgraph 3,554 with 22 skipped, telemetry 3,588 with 22 skipped). Plants `door`: 8 of 16 run, all
  found; the rest are running.
- **Edge measured the same chunked test with stores in memory and in a file** (12 stores, 6 chunks, dev
  build, by turns): means 32.0, 28.4 and 34.1 s in memory; 33.3, 31.4, 30.6 and 33.5 s in a file. No
  difference inside the spread. So the time there is work, not the wait for memory's one connection.
- **Read by step 3 and by the lead on v63.9.0:** what Persist keeps between questions is kept for the
  PROCESS, for the two newest states of all its stores together (`SHARED_SCANS_MAX = 2` in
  `src/ask/rows.rs`, `KEPT_CONTEXTS_MAX = 2` in `src/ask/audience.rs`; it was 8 until v62.6.1, #1330, and
  came down because every generation is a copy of the whole store). Edge's test has twelve stores in one
  process, so they throw out each other's kept rows and contexts and most questions begin from nothing. A
  node has one store in its process. **So Edge's 1.6 s for a gate say little about a node.**
- **Decided: no build before the number.** Step 3's measure in Edge's setting (the gate door by door, how
  many processors are busy, in memory and in a file, before and after the uncounted read) gets a third run
  with the two limits raised. If the gate's time falls by more than half: "two states for each store", as a
  small pull request of its own after part A, where a process with one store keeps exactly what it keeps
  today, the number of stores kept has a bound, and a kept state is told by the store's identity. If less:
  nothing is built. The two commits of the uncounted read stand either way, without a promised time.
- **Edge's repeats, counted by Edge:** of the repeated "wait, not held", serving a peer's want was 4 and 5
  in two runs; Edge's own search for candidates was 203 and 188. Edge asks less on its side. For "is peer P
  in the audience of row R" it can ask `ask::audience::may_receive` (public, and no more than that
  question; the context is loaded once until a statement is stored or removed). `holders_of` answers
  `NoManifest` until the manifest is held, by the rule that a receipt names a digest and not the file row;
  after it `Nodes`.

## The upkeep tick is built; the reserve's rule is built (20:45 UTC)

- **Part S, the upkeep tick** (`src/store/ceg/upkeep.rs` on its branch, against step1 7fd41462; nothing in
  `src/engine.rs`): `maintain()` no longer answers "not yet". It looks at 4 segments of statements a call
  and goes on at the next, none where nothing was erased since the last round; it tidies where a quarter or
  more is dead, and the facts where at least 4 MB can be gained. `vacuum_substrate()` does all at once.
  Measured with small segments: 2,000 rows of 1 KB, 1,500 erased, 300 facts replaced ten times: 4.18 MB
  before, 1.93 MB after, in 4 calls; then a call does nothing. 1,000,000 statements of 3 KB are some 50
  segments: 13 calls (calculated). A full disk answers Ok with `free_space_low` and the bytes. Damage stops
  that segment only, with `News::unfinished` and `Signal::Unfinished`. Six plants, all found.
  **What stays for good:** up to one segment (64 MB) of dead room at the end of the statements, and up to a
  quarter of each other segment. So a small store does not get smaller; erased text is written over all the
  same. Of the four kinds that expire on SQLite the new store keeps one: a key that ended 180 days ago
  loses its line in the read model. Still wanted: freeing on a full disk (with step1's new hash), and how
  long a change waits beside a tidying of one segment.
- **"Erase", 1399788dd:** `Signal::PurgeMadeAgain` when a damaged header of a takedown is made again and at
  each start after it; `News::purges_made_again` until the host says `Engine::purge_was_looked_at(notice)`.
  98 plants found. The first sweep of a start reads each members' removal once: 0.65 and 2.0 ms with 1,000
  and 10,000 headers without removals, 12 and 115 ms where all are removals; later sweeps under 2 ms. A
  fault of the code found by its own test and mended: a lost log told at each open moved the note each time.
- **"Beside", 50 worlds with losses:** 310,184 answers compared three times, 290 unequal at the end,
  nothing given to anybody who may not have it. Its test called 23 of them untold in four worlds; each kind
  was read and is told by the store's news; the test's rules are mended. That the mended rules fit is not
  shown until the new run is through.
- **Part B, ea49cda8: the reserve belongs to erasures, also indirectly.** Part E's measure un-ignored and
  green by part B's run: 168 erasures without messages and 168 with messages of 60, 600 and 4,000 bytes
  coming, not one message, fact or piece taken. `tidy`, `tidy_facts` and `remove_piece` fill the reserve at
  the end of the same call. Not merged: the suite, size, cuts and 98 plants run on it. Three limits named by
  part B: the first tidying of facts needs 532 free bytes for its note; a piece begun before the disk was
  full goes on writing without asking the log; the tests count single bytes where a real disk gives blocks.
  Asked: the note written early; a begun piece's writes refused while the reserve is not whole, unless they
  are under the writer's lock already; part E's real volumes again on the new head.
- **Part C, 4ccc413e** (with ea49cda8 in): plants with `SHIFT=1`: 96 of 98 runs seen. The two not found, by
  name: "the sums of a new group take no room before its blocks" was met at 1 of 700 amounts of room, and
  its test now counts the room (seen with SHIFT 0 to 4); "zeros are written over sums that count" is no
  mistake any more since e80aa434 and is gone with the line that guarded against it (two lines in
  `src/index/blocks.rs`, read by the lead).
- **Part G, 407242b0:** the tool knows the file `reserve` (how much of 65,536 bytes is left; no length is a
  fault); four new plants, 81 in all; three of its tests rested on one workload and are widened.
- **Size, by part B, each apart:** aborting on a panic 1,019,616 on 0d58354a (28,960 left of the megabyte);
  unwinding 1,160,888. What ea49cda8 has comes with its run.

## Part D on ea49cda8; plants that did not run (20:46 UTC)

- **Part D, 0af2bd664** on `ceg-store/d-store`, with part B's ea49cda8 in. `Error::Full` where a change is
  refused because the reserve cannot be made whole; `trouble().reserve_missing` gives the bytes the reserve
  lacks, apart from `no_index` with `room_at_least`; a test has each without the other. Found with it and
  repaired: after `tidy`, `trouble()` still told the old number. The store's own writes: a proof with its
  flush is taken with the reserve used up and leaves it as it was, to the byte (run); notes and index do not
  go through the log (read).
- **Said by part D itself: its plants on 85efb6ee did not run.** Three of its own and four of the proof's
  (B1, B2, B3, O3) no longer fitted the code after the full-disk change, and the scripts stop before the
  first one then. So nothing was proven by plants on that commit. All seven fit again, in a commit of their
  own, and run on 0af2bd664 plain and with `SHIFT=1`. The run that counts is on the hash.
- **The full run on 85efb6ee:** 570 passed, 1 failed, 28 ignored. The one is part G's
  `tool_sim::a_wrong_bit_is_found`: a wrong bit in the file `reserve` is not seen by `check`, and by the
  design nothing in that file means anything, so the test needs one narrow, counted exception for that name.
  Cargo stops at the first test file that fails, so the documentation tests are not in that number.
- **Size:** the store adds 1,020,608 bytes on 0af2bd664 in the build that aborts; 27,968 left.

## The reserve: the two limits are closed, and measured by part E (21:05 UTC)

- **Part B, 2c3262c3** on `ceg-store/b-log` is the head the parts take in. Not merged: the whole suite, the
  size, the power cuts and 101 plants (plain and with `SHIFT=1`) run on it.
  - A piece's writes of bytes were not under the writer's lock. Now a write to a piece asks a mark in
    memory and is refused with `Full` while the reserve is not whole. Red first; then 384 erasures without
    pieces and 384 with three pieces writing on in between, not a byte taken.
  - The note of the first tidying of facts cannot be written ahead (an `own-first` with something in it is
    a sign of a used store). So where whole segments of facts can go and there is no room for the note,
    `tidy_facts` writes it with room from the reserve and gives it back in the same call. Taken by the lead
    with three conditions: only where whole segments go in that call; a power cut at every step tested; a
    plant for "takes from the reserve where nothing can go".
  - **The rule in one sentence, for PROOF.md: the reserve is spent only on what gives room back or takes
    text away.**
- **Part E on 2c3262c3, all un-ignored:** the measure 168 erasures with and without messages, facts and
  pieces coming, none taken. `a_piece_that_was_begun_takes_nothing_from_erasures`: 168 of 168, the pieces
  took room 0 times. A write let through BEFORE the cut whose bytes arrive after it, forced by a test of
  its own: 12 of 12 took their own 777 bytes and no more; the erasure was taken each time. **Decided: the
  mark is not asked under the cut for this tag; that case is a limit in PROOF.md.** The first tidying on a
  disk without a free byte: the facts' files went from 152,544 to 49,204 bytes and the reserve is as it
  was. Real volumes, eight runs each: tmpfs 293; ext4 with 1 KB blocks 252; ext4 with 4 KB blocks 202 to
  256, mostly 256, also without messages; no message taken in any run.
- **Part C, 28581846** (with 2c3262c3 and part D's 0af2bd66 in): why a new rule on a full disk starts by
  size: redb makes its file longer in steps that about double (39, 71, 275, 547 blocks of 4 KB), and a
  close cuts a few free blocks off the last step; where the new index ends on the same step as the old one
  it lacks what the close cut off (8 to 40 KB). A flush after `open_again` makes safe what was told since:
  48 of 48 disks. 85 plants in 98 runs wait for the hash.
- **Part G:** on 407242b0, 81 planted and 81 found, plain and with `SHIFT=1`. The exception for the file
  `reserve` in `tool_sim::a_wrong_bit_is_found` is counted now (the bits of one file; widened to a second
  file and taken away, the test failed both ways). Its next head 96bbbc86 has 2c3262c3 in and is not
  pushed until its runs are through.
- **The rule for plants scripts is in at parts B, C, D, E and G:** every plant is tried, the run ends with
  one counted line, and it exits with an error unless all were found. Parts B, E and G said that their
  scripts had stopped at the first plant that did not fit; part C's had stopped before any ran.
- **Step 3, part A:** plants `door` 15 of 16 found on tree 82718f84; `wide` not found. The code was right
  and a test was missing: `a_row_between_brings_a_removed_key_back` (a removed key's message with an old
  time goes on from a row nobody has yet; that row comes and goes on from the removal; the key is back in
  the room). Picked onto `ceg-store/s3-part-a` by the lead: 9bbd4f39e, tree 7415e232, one test file changed.
  fmt, clippy, the file's tests and all 16 plants run on that tree; not the whole suite again, since `src`
  is the same to the byte. The pull request goes up stacked on #1407's branch when those are through and
  the lead has read the diff.

## A store that did not open on a full disk; what an open may take from the reserve (21:27 UTC)

- **Found by a condition of the lead, mended by part B (code at 1b6cf9e1, moving once more):** after a power
  cut at a bad moment, a store on a disk that was still full did not open. Two ways to it: between the two
  copies of the note `own-first` (the open wants to write the second copy again and has no room; now the
  copy that makes the file longer is written first); and, old and not of this round, while the header of a
  new segment is on its way (3 disks of 6,660).
- **One more use of the reserve, taken by the lead:** an open that could not be finished without room takes
  it from the reserve, for a store that does not open can erase nothing. The rule is now: **"The reserve is
  spent only on what takes text away or gives room back in the same call, and on an open that could not be
  finished without it."** An open takes once: 17 cases, each opened 100 times without a free byte; in 15
  the first open took from the reserve, at most 1,024 bytes after giving back; the other 99 took nothing.
- **Part C, by reading, and right:** where the open ended a first round in `Full` and began over, what the
  first round found and mended was not found again by the second, so a damage could go untold. Part B
  mends it by having no second round: each single step of the open that needs room gets it from the reserve
  and is tried again by itself. A test red first. The cause (an open used the reserve) goes in with it. So
  the code moves once more, and part B's long runs begin once, on that commit.
- **Asked of the log by part B:** `every_cut_opens_on_a_full_disk`, 13,320 disks plain, 14,600 and 13,736
  with `SHIFT` 1 and 2, all open.
- **Asked of the store with its index by part E, from the promise** (`proof_full::
  after_every_cut_it_opens_on_a_full_disk`, on 1b6cf9e1): four mixed workloads cut after every operation,
  the opening cut too, no free byte, with the index as it is and with it gone: 62,420 disks. Each opens and
  reads right; or says `NoRoomForIndex` (with the index in place only in a first open, in a making, before
  the index's first flush); or, the third by name, `Full` for a new store with at most a header in its
  files. On real volumes, 135 such disks: 117 open, 18 have no room for the index, on tmpfs and ext4 alike.
  A hundred opens on a disk that stays full: the reserve shorter by 0.
- **Corrected by part E: "opens with exactly that many bytes" holds only for the case part D measured** (a
  new rule, with the old index there to measure by). Where the index is gone: of 938 stores not one opened
  with the bytes `NoRoomForIndex` had named; 927 took up to 8 KB more, 11 up to 24 KB; and with the named
  bytes free it named the same number again, so a host that frees just what it is told goes round in a
  circle. **To mend, part D:** the open always names more than is free at that moment, and a host's loop
  that frees what was named ends in an open within a stated number of rounds. The texts say "at the least".

## The open on a full disk: no second round, ten steps, and the bytes an open names (21:40 UTC)

- **Part B, shown red first and mended (no hash named yet; it names one when part D's change is in, so that
  every part runs once):** with the open that began over, 21 of the 39 opens that took from the reserve told
  something else than the same open with room (40 bytes cut off and nothing told; or told twice). Now there
  is no second round: each step of the open that needs room gets it from the reserve and is tried again by
  itself. Compared field by field with an open with room: 78,764, 85,538 and 81,398 disks (`SHIFT` 0, 1,
  2), of them 6,129 opens that took from the reserve, 6,089 with something to tell: 0 differences.
  - One open cuts the reserve once at the most, by 8 KB, and gives back what it did not need; at the most
    1,748 bytes were gone for good. The next open takes nothing. `Opening::used_reserve` says it happened.
  - **A tenth step** (part B corrected its count: nine and a tenth, not eight and a ninth): the first test
    saw only two of nine steps when each was taken out. A wider net (every file of the log lost, empty or
    short, on a full disk, about 190,000 disks) found a tenth that was missed: where the end of a log is
    damaged the open begins a segment behind it, and on a full disk that store did not open. Mended. Each of
    the ten is now seen when it is taken out; they are in the plants as ten (117 plants in all, 73 + 44).
    PROOF.md says how they were found and that whoever adds a step must see that test red first.
- **Part D, built, not pushed:**
  - `NoRoomForIndex { at_least }` always names more than was free. A host that frees exactly what is named
    and opens again gets there after 3 times at the most (960 stores without an index, `SHIFT` 0 to 5), and
    is asked for at the most 4.9 times what it takes. The step is 2.5 times what was free, 5 times if that
    was not enough. Limit, measured: rows naming up to 8 others; one naming 16 takes a fourth time.
  - Two faults of its own, found by reading and then by a test, mended: an open on a full disk deleted a
    sound index when what the log had more did not fit the index's cache; and an open that had to write down
    a loss for the first time was refused with `Full`. Now the note of a loss takes its room from the
    reserve. 4,560 opens after cuts, 3,420 on hurt disks: all open, the damage told, the content as with room.
  - What still does not open, for PROOF.md: an index never flushed or to be made, without room. By reading
    only, to be made tests: a loss to write down with nothing left of the reserve; a fact whose last word is
    lost while the rest does not fit the cache.
- **The whole suite on all parts together, part C's 82a1c2c1** (B 2c3262c3, D 0af2bd66, E 505f9c66, G
  407242b0): 584 passed, 0 failed, 29 ignored. Not in it: what parts B and D changed after.
- **Size:** part D before its last change 1,023,336, 25,240 left of 1,048,576. Under 20,000 left nothing
  more goes in before something goes out.
- **Step 2, the wait beside the upkeep** (part S, 2ce3d5532; one run, release build, 1,000,000 rows of 3 KB,
  a put each millisecond): the longest wait of a put 0.29 s at the first `maintain()`, 0.12 s and 0.08 s at
  the next two; 0.23 s once with nothing beside; SQLite's `maintain()` with its VACUUM on as many rows
  30.2 s, all of the call. The one part over 100 ms is a step of `Store::tidy_facts` (0.26 s), which holds
  the log for the whole step: step 1's, after the hash. Not measured: a read's wait, files not in memory, a
  phone.

## Part A read by the lead; one finding holds its pull request (22:20 UTC)

- **Read:** the diff from 61d3b543 to 9bbd4f39e: `ask/touches.rs` whole, all of the changes to `ask/rows.rs`,
  `ask/seats.rs`, `ask/seats/kept_sets.rs`, both stores, the index reads and the check of SQLite's doors; of
  the tests the names and what each says, not each line. Each selector was held against what a change says
  of itself; no question was found whose answer a change does not tell.
- **Finding 1, holds the pull request:** `Reads.facts` (a fact beside the rows was read: a blob, a
  tombstone, a seal, a stream's list) is set at 23 functions of the SQLite store and nothing reads it. A
  kept seat reading that read such a fact stands until a ROW touches it. The stub and "was it erased" are
  covered (a stub comes only with a row that goes; the other is not kept). For the other 21 nothing shows
  that a kept reading never reads one. Before part A the same was so, but any seat row ended every reading
  within moments; now such a reading can stand for good. Asked of step 3: count first which facts the kept
  readings read; if the stub alone, a reading that read a fact is not kept (as with `unsettled`), with a
  plant; if more, the list before any change.
- **Finding 2, small:** `first_row_stating` asks rows by their bytes and is noted as a fact; it is a
  question about rows that no change tells of, so it is good for one state. Only `ask/blobs.rs` calls it.
- **A change of behaviour inside part A, to be said in its text and held by the new store too:**
  `purge_drop_tombstoned_row` writes a stub only of a row that goes. Told to part S for step 2.
- **Plants on tree 7415e232:** 15 of 16 in the run of all; `put` not found there, because the script did
  not run the library's own tests, where its test that does not depend on timing lives. Script mended; the
  run of all 16 is repeated. With finding 1 the tree moves by a few lines: suite and plants run on the new
  tree, and the pull request opens on that, stacked on #1407's branch.

## Decided: the two newest states for each store, after part A (22:10 UTC)

- **Edge's own check** (its main 85f71a0a on v63.9.0, 4 cores, two runs each): the same live test with 1, 2
  and 4 rooms in one process (3, 6, 12 memory stores), 3 MB in chunks until a device is whole: 3.5 to 4.0 s,
  7.4 to 9.4 s, 14.1 to 20.6 s. Processor time of the process for each room: 8.8 s, 14.8 s, 21.4 s. The same
  work costs 2.4 times the processor with four rooms in the process. Its CI runs four tests at once (48
  stores in one process), and there no chunked file has become whole on any commit.
- **Decided by that number:** Persist keeps the two newest states for each store and not for the process, as
  a small pull request of its own after part A. Before the build, step 3's run with the two limits raised
  must bring the cost for a room back near that of one room: that shows the cause. Then the design to the
  lead before any code: a store known by its identity; a bound on stores; a bound on memory (the limit went
  from 8 to 2 in v62.6.1, #1330, because each state is a copy of what was read of a whole store); one store
  keeps exactly what it keeps today.
- **What a node pays is the one-room number:** one node has one store. Every file time from Edge's live tests
  before this was from four rooms in one process.
- **Edge's repeats** came from a second file in its test room that no node holds (the store answered "no
  holders" 94 times and Edge searched all the same). Edge now takes an empty list as the answer: 3 MB in
  chunks 25.2 s to 17.4 s in the four-room setting; searches in a chunked run 81 to 10.
- **Step 2, "rows":** way (a) with its three guards is built on be6fe0db (on part S's 856eaab6). With a
  million statements and another `PROOF_RULES` the open takes 2.2 s where it took 90 s. With the real
  Verify's decoder put back, both hashes turn red. Not well yet: the look at an open took 13 to 120 ms on a
  busy machine (limit 5 ms). Three tests fail on part S's 856eaab6 alone (`ceg_last_cuts` twice,
  `ceg_read_cuts` once): part S's before the second commit. What reads everything at an Engine's start:
  SQLite's `PRAGMA optimize` at every open; the new store's `unreadable_bundles` on a node without a root
  in force.
- **Part G on 96bbbc86:** 81 planted, 81 found, plain and with `SHIFT=1`; the whole suite 581 passed, 0
  failed, 29 ignored.

## Side by side on full disks and in loss worlds, on "erase"'s 1399788dd (22:25 UTC)

Step 1's mend for the full disk is not in that commit.

- **20 worlds of 600 steps, 60 of them on full disks** (every read, a start, erasures and a kill in the
  stretch): 16 equal to the end; 4 fail on the known fault (the store stays stopped after a refused write
  though there is room again), which step 1's new hash mends. A start on the full disk opens on both sides
  in all 20. Reads on the full disk: 151,643 equal, 61,505 not compared (one side had done a step the
  other had not).
- **Reads without an answer on a full disk:** the new store 27, of which SQLite could not answer 25 either;
  2 on the new store alone, both `has_blob`: to part S. SQLite could not answer 2,950 reads that the new
  store answered, for it notes when a blob was read.
- In 8 worlds the new store erased at its start on the full disk what a withdrawal still owed; SQLite had no
  room for it.
- **To mend in the second commit:** a refused step moved the new store's generation (696 times) and its
  list of changes named the refused row (662). A reader that keeps answers takes such a row for one that
  went and makes every answer again. The generation moves only where something was written; a test and a
  plant; "beside" then counts it as a difference.
- **50 loss worlds** (seeds 6201+ and 6301+): 48 passed; the 2 others were read answer by answer: no fault
  of the store, but three kinds needed a new rule in the test (`WithoutItsSub`, `CutMadeAgain`,
  `seal_recipients` told by `damaged SEAL`). So "the rules fit" is still not shown; 50 further worlds run.
  In the one world that met a purge carried out again, the news named it each time `purges_to_look_at()`
  did.

## One head for step 1 is near; the lead's reading of the change (22:50 UTC)

**Part B says `90a25589` is its head for the hash.** In it: part B's own code (a full disk does not stop the log; the reserve; the
open on a full disk), part D's `c4fbeee9`, part C's `82a1c2c1`, part G's `96bbbc86`, part E's tests with the ignores off but for
those that need `FULL_DIR`. Reported by part B, not run by the lead: the whole suite 611 passed, 0 failed, 30 ignored; clippy with
all features and with none, fmt, docs and wasm32 clean. **Size over the empty program: 1,025,472 bytes in the build that aborts,
23,104 left of 1,048,576; 1,168,648 with unwinding.** That is over the mark of 20,000 left, and close to it: nothing more goes in
after this round before something goes out.

**Part E merged part D's `c4fbeee9` and part B's `90a25589` under its own branch**, resolved the list of breakages that three parts
had changed, and took the ignores off. If its suite is green, that head holds all parts and is what the lead takes into
`ceg-store/step1`.

Reported by the parts on the heads before it:

- Part G on `f7d8153c`: "81 planted, 81 found, 0 that did not fit, 0 not run", plain and with `SHIFT=1`.
- Part E with `SHIFT=1` on part B's `96119d02`: 68 planted, **66 found, 2 not found**, 0 that did not fit, 0 not run. Both rested on
  luck and were found in the plain runs. T1 ("a torn mark says that nothing was overwritten") waited for a rare disk among 6,000;
  now `a_text_whose_mark_is_torn_is_not_served` makes the torn marks, all 128 ways. L2 ("a panic of redb in an open is not caught")
  had two workloads where such a panic comes about 0.7 times in one; it has ten. Both are found with `SHIFT` 0 and 1 now. This is
  what the shifted run is for.
- Part E, four breakages for the reserve's rule, all seen: what adds takes room though the reserve is not whole; what an erasure
  did not need is not given back; it is not there for erasures; a begun piece does not ask. 72 in its list.
- Part E on part D's kind of disk (a power cut, then the log damaged, then no free byte), 1,257 disks: 677 tell and show the same as
  with room; 533 `NoRoomForIndex`; 43 open, and a read says "the disk is full"; 4 `Full`. None tells other damage, shows other
  content or hides a loss. Every one of 938 used stores without an index opened at the second try with what `NoRoomForIndex` named.

**The lead read the whole source change `7fd41462..90a25589`** (19 files, 854 lines in, 165 out). Read, not run: the reserve's rule
in `log/reserve.rs` and its three uses (`Adds`, `Erases`, `Neither`); `or_stop` with `intact`; the piece's two results
(`begin_piece`, `put_piece`); `remove_piece` with `makes_room`; the note of `tidy_facts` with room from the reserve; `open_again`
and the wait in `store/again.rs`; `more_than`, which is always more than was free; the sums of a group taking their room before its
first block in `index/blocks.rs`.

**One question holds the hash.** An open that ends with `NoRoomForIndex` or `Full` after the log was opened drops what that open
found and mended: where the index's own open finds no room and the log is opened once to count rows; where names are lost and
what the log has more does not fit; and where the making finds no room. The losses are written down before, so `facts_lost` stays.
What the reading does not show is whether the open that follows with room tells the same damage as an open of the same disk with
room at once. Asked of parts D and E: a test on the 533 and the 4, red first if it is red. Green, it goes in as a test alone.

A limit for PROOF.md, from the reading: two plain syncs are left in the log's open; where a file system says "no room" at a sync
there, the open ends with an error and is not tried with room from the reserve.

## Step 2 and step 3 at 22:50 UTC

**Part S is at `6e6a5094b`.** The three tests that failed are green: the scene "records lost" was a folder with only the note
`facts-lost`, which since part D's change rightly means that all is lost; the tests were wrong. Part S now runs the whole suite
after each merge. The new store writes a stub of an erased row only where it held the row
(`a_row_that_is_not_held_gets_no_stub` in `tests/ceg_erase.rs`).

**A rule for the second commit: a read does not fail because its own book-keeping cannot be written.** Side by side on full disks,
`file_bytes` and `has_blob` could not answer on the new store, because they write a time of use or remove bytes first. Each such
read gets a test on a full disk and a planted mistake.

**Step 3, part A, tree `7415e232`:** "16 planted, 16 found, 0 that did not fit, 0 not run", one run; 21 tests pass with nothing
planted. Each of the 16 is found by a test of its own that does not depend on timing. The count of which of the 23 places that
set `facts` a kept reading reaches runs over the whole `test-anchor` suite; the pull request waits for it.

**Edge** runs its live tests one room at a time behind a lock for the whole process, four seeds in turn, with the reason written
in the test. With one room the two chunked tests in which the first answer is lost are whole at 33.5 to 34.9 s (35 s is Edge's own
timer). Its file times are from one room from now on: under 4 s for 3 MB to two devices. Its rule stands: an empty list of holders
is believed, but for a peer under this node's own key.

## The hash waits for two mends; the lead's check on `90a25589` (23:25 UTC)

**The lead's whole check on `90a25589`** (part B's head, with parts C, D and G in it), run by the lead: `cargo test --no-fail-fast`
598 passed, 0 failed, 30 ignored; the planted mistakes of the simulator under `--features mistakes` pass; clippy in four sets, the
check for the Mac target, fmt and docs pass; **size 1,025,472 bytes over the empty program (1,315,856 less 290,384), 23,104 left.**
The suite's one number is 598 with that command; the 13 more that part B counts are the planted mistakes under their own command.

**Mend 1: what an open found and mended is told by the next open that succeeds, if this one does not.** The lead's question from
reading was answered by a test of part E, `proof_full::what_a_refused_open_found_is_told_by_the_next`, and it is red: of 1,626
opens that were refused for want of room (1,598 `NoRoomForIndex`, 28 `Full`), 754 tell less at the next open with room than an
open with room at once. Never different: what is read, `facts_lost`, `statements_lost`, `loose`, `aside`, `unrecorded`,
`index_made_again`. So no data is wrong; evidence of damage is dropped: a note that was hurt and mended, the bytes cut from a
torn tail (60), why the index broke (20), and in 2 cases that a log was begun anew. `counts` differs with the first in 476.

Decided: it is written down in a note of the store, right after the log's open returns, at every place where the store opens the
log, and once more where the open is about to give an error for what is known only later. It is taken away only at the end of an
open that succeeds. Not carried by the error: a process on a full disk is the one most likely to be killed before anybody reads
an error. A kill anywhere behind the log's open loses nothing then either, which was a gap before this round.

Part B answered by runs on `90a25589` what the next open can no longer find (90,328 opens): the bytes cut (6,962 times, told
again never); an `End` of the last segment where only the index knew that more was there (1,918; told again with the same index in
1,896, without it never); two cases of `Segment` by reading; and `BegunAnew` in one case, told once by design (syncs not kept, the
first segment gone, the facts with a header and nothing else: a first open that was cut short leaves just that). What the next
open finds again by itself: a segment gone in the middle or noted (9,008, all told again), a header that cannot be read (2,192).
**One exception is accepted and goes into PROOF.md:** if the log's own open ends in an error after the end was cut off, the number
of bytes cut is lost.

Part C changed the index for it (`e31545f0`, two commits): no room to begin an index is no error of opening it; it is a stopped
index that covers nothing, and its `reset` says `Full` until there is room. So the store no longer opens the log only to count
rows. Part E pushed the merge of all parts, `0642e48df` (600 passed, 0 failed on the merge under it; the red test ignored with
its reason). Part D builds on it. Part E widens the test: a kill right behind the refused open, an error that is not for want of
room, the `End` that only the index knew.

**Mend 2: an open that made the next open impossible, where syncs are not kept.** Part B's power cuts in quantity on `90a25589`
found it: 3 of 45,066 disks, all one disk. The headers of the tidied copy of segment 1, of segment 2 and of the facts had not
arrived; the first open finished the tidying and deleted the old copy of segment 1, and with it the last header that held the
number every checksum needs. The next open said "the log of statements is lost whole" though the records were there. The fault is
old: the commit named before, and `6991f548`, do the same with that disk. The mend: the file `confirmed` has that number in each
of its words; where no header says it the log tries those, and a sound record has to prove it. About 15 lines, 368 bytes.

Decided: into this hash, on top of part D's head. Conditions: the disk as a made scene that fails on `90a25589`; tests that it
brings back nothing that was given up or erased (a log begun anew whose new headers are gone while `confirmed` still has a word
of the old number; no erased text after a tidying with all headers gone; a number that no sound record proves is not used); the
six tests that made a lost log by wiping headers changed without being made weaker; and a store read in full this way tells the
host that headers were lost.

**The size.** With mend 2, 22,736 bytes are left before mend 1's note. The mark of 20,000 binds what is added for comfort or
speed, not the mend of a fault; the limit of 1,048,576 binds everything. Under the mark, nothing else goes in before something
goes out.

**For after the hash:** one number in `Opening` for the mends that are told to nobody today (one of two copies of a note or a
header, a word of `confirmed` in one of its three places, the last commit written once more). Part B's guess: 200 to 400 bytes.
A copy torn by a power cut and one with a wrong bit look the same, so 1 after a power cut is normal and a number at every open
is not.

## A third mend, and the rule made whole (23:45 UTC)

Part E's wider test is on `ceg-store/e-proof` at `17f841573` (tests and PROOF.md alone).

**Mend 3: a kill in an open can cost confirmed statements that are whole, and nothing says so.** Test
`proof_full::a_kill_in_the_open_that_cuts_the_end_takes_nothing_confirmed`, red. Three things at once: the last confirmed commit
is damaged; behind it lies the torn end of another; the process is killed between two operations of the open that cuts that end
off. Smallest case: statements 1 and 2, then 3, 4 and 5 in one commit, all confirmed; the power goes in 6; 60 bytes hurt at 3.
An open at once keeps 4 and 5. Killed in that open, the next one has neither, with `damage` empty and `statements_lost` false.
The torn end is what says that the commit before it was confirmed; the open cuts it off and only later writes that word. 67 made
disks, 5,349 opens after a kill, 24 did it. The fault is old. Part B mends it in this hash, red first, and goes through every
place in the log's open that cuts, overwrites or deletes: **an open destroys no witness before its word is safe.**

**Mend 1 is wider than a refused open.** A kill or a power cut in an open loses what it found too, also with room and no fault.
How many next opens told all: refused once, twice, or once and killed behind it, 374 of 648 each; no room and killed in it 488
of 648, a power cut in it 497 of 648; room and killed in it 834 of 1,236, a power cut in it 807 of 1,236; a sync that fails 301
of 421; a short write 298 of 394. Missing as before: `damage` (notes), `cut`, why the index broke, `counts`.

**So the rule, for the log and the store alike: nothing an open finds is mended, cut, deleted or made again before it is written
down, and it is told by the next open that succeeds.** The note is written before the first write that mends. The log tells of a
cut before it is made, as it does of a hurt note: the exception that was accepted for the bytes cut is gone. Why the index broke
is written down before the index is reset or made again. An item that is written down and then found again is one item. An open
that finds nothing writes nothing.

Counted by name and not red: 26 times names of lost facts or pieces that only the index had were gone after a kill, a cut or an
error in the remaking of the index; `facts_lost` said so each time, and no value was other.

Wanted before the hash is named: part E's test with `FULL=1`; and the kill at every place of an open for a smaller set of disks,
not one place chosen for each disk, or a made scene for each window that part B's list names.

## Step 3: the count of the facts; a door for one owed file (23:25 UTC)

**Part A is at `7a8ab2f32` on `ceg-store/s3-part-a`, tree `dc2a40f9`.** The count over the whole `test-anchor` suite (2,600
passed, 18 skipped, with counting added): 37,384 readings were to be kept; 1,866 of them had read a fact beside the rows, and it
was `purge_row_stub` in every one. No other of the 23 functions. 1,272 were not to be kept already. So: `put` does not keep a
reading that read a fact; `purge_row_stub` notes nothing, for a stub is written only of a row that goes, in the same transaction,
and is never deleted, and a row that goes ends every kept reading; `first_row_stating` goes through the door that is good for one
state; `Change::len` counts the rooms and the families over. On Postgres this rests on reading the calls, not on a count. The
lead read the commit and picked it. The pull request waits for the whole suite on that tree (about five and a half hours) and
all 17 planted mistakes in one counted line.

**Edge's times, one room, old path against the doors, in turn** (24 devices each, 3 MB in chunks): `main` on Persist v63.9.0
least 3.90, middle 4.29, most 5.04 s; the doors 3.78, 4.68, 5.67 s; one blob 2.11 against 2.12 s. The doors cost nothing that one
run can show. About 1.6 s of each is Edge's own wait: it cannot know when a file becomes owed but by `Engine::owed_files`, which
is a scan.

**Planned, after part A and after the states for each store, each a small pull request:** the uncounted read; then, if a measure
shows that it pays, the scan leaving out the rows whose blob is held before it loads any row; then `owed_file` for one row, the
scan's loop body as one function that the scan calls; then, for a row just admitted, the held file rows for which "owed" or
"holders" may have changed, or "all" where that cannot be told. "Owed" and "can be pulled now" are two questions in the store: a
receipt of another node changes the holders and not "owed", and a content grant changes neither.

## Step 2 at 23:25 UTC

**Part S is at `75ba0ef33`.** On `6e6a5094b`: 3,451 of 3,467 pass; 14 fail by name (10 for SQLite itself, 4 on tables not kept);
the other 2 compared with SQLite, which at v63.9.0 still writes a stub for a row not held, and are mended. Built: a refused
change moves nothing (`a_refused_change_moves_nothing`: 90 sizes of free room, four kinds of change); a read does not fail
because its note cannot be written, with the table "What a read writes" in STEP2.md. The first content key of a device stays an
error: a key that is not kept would be lost with all that is sealed under it.

**Decided: whoever closes a purge does not ask the lenient question.** On a full disk "are these bytes held" answers no where
their removal could not be finished, which is right for giving them. But "final" says that the bytes are gone. So the new store
has a strict question too, "is nothing of them left", in which an unfinished removal is "still there"; the close of a purge asks
that one, writes no "final" and gives no error, and the next sweep or the upkeep tries again. On SQLite the question does not
arise in this form: there the read fails on a full disk and the close with it.

**"Beside", 50 further loss worlds** (on `1399788dd`): all pass, 0 untold; 311,843 answers compared three times; 47,318
questions about withdrawn rows at the gate, 0 given away. Unequal after the open 352, after two takedown sweeps 411, each told by
the answer itself, by the news that name the function, or by `purges_to_look_at()`. Not shown: the three rules made after the run
before were not used in these worlds, and a members' removal carried out once more was not met in 150 worlds. Ordered: a scene
that makes each of those cases, with a planted difference that the rule must not cover.

## The note is built; no exception by name; the size (23:58 UTC)

**Part D's note is built** (`ae98382b4` on `ceg-store/d-store`, merged by part E as `bcec3326f`): a file `not-told`, written
before the log writes over anything, once more right after the log is open, and once more when the open gives any error. Items
are only added at its end, each with a checksum. The next open that succeeds tells each once and takes the file away.
**After a refused open, once, twice in a row, and once with a kill behind it, the next open tells all: 648 of 648 each** (374
before the note). The count of losses was a fault of its own: one lost note was counted up to three times; it counts once.

**No exception by name.** Part E's test counted four after a kill, a power cut or a failed sync in an open: how much was cut off
(47), why the index was given up (68), fewer losses counted than there are (70), a damage told without its neighbours (8). All
four are red from now on, and so is what the walk over the log finds once the index is safe past it (19 of 134 kills in a made
scene). The rule: the next open that succeeds tells the same as an open that was not disturbed. **Where the note cannot be
written, also not with room from the reserve, the open does not mend and gives `Full`**, so the next open finds it again.

**Part C's index looks before it changes** (`9f0f822c` on `ceg-store/c-index`): until an open has found the index's file of use,
nothing in that file changes: the engine's head is kept in memory, a write of a block is refused, a damaged file is not emptied.
So the store can write down why an index is given up before the index is gone. Read by the lead, both files; found sound. Asked:
how often the two guards fired over the cut tests (it must be 0), since they are a claim about the engine; the number of sound
indexes that cuts cost (321 of 13,548 before); what the open gives where accepting finds no room.

**Part B's first mend is pushed** (`32bd629d` on `ceg-store/b-log`): the lost number. Stricter than proposed: the newest word of
`confirmed`, only if a second place says the same number, and only if a sound record proves it. 228 mixes of old and new words:
a lost log never comes back. The power cuts again: 45,091 disks where syncs are not kept, 0 second opens unlike the first. For
the other two (the kill that costs confirmed statements; the cut told before it is made) part B builds a test that kills the
open after each operation on disks with every kind of hurt.

**The size.** 1,032,760 bytes with the note (15,816 left); with part C's change 1,033,440, **15,136 left**; part B's first mend
is 368 more. This is under the mark of 20,000, and it is let in because it mends faults. **After the hash nothing goes into step
1 before a round for size**: the twenty largest functions of the build that `proof_size` measures, and what `Store::open`
(15 KB) says twice.

## Step 2 at 23:58 UTC

**"Rows": way (a) is done** (`76efc1ef` on part S's `75ba0ef3`): "126 planted, 126 found, 0 not found, 0 that did not fit, 0 not
run"; the suite 2,972 of 2,984, the 12 known. The look at an open takes 12 statements: at 1,000,000 it is 4.0 to 6.6 ms, the
middle 4.9, and 10 to 25 ms where the files are not in memory. **It is a weak net:** the chance that one open misses a change
that reads 1 in 10 of the statements otherwise is 28 %, 1 in 100 is 89 %, 1 in 1,000 is 99 %. The two hashes at test time are
the guard. Ordered as a commit of its own: a look beside the work after the open, 1,000 statements by chance from the log's
files, which also follows a long list to its end and finds a statement that the index does not hold; a finding is told, the
store keeps serving, and the index is made again at the next open. With it the miss at 1 in 1,000 is 37 % for one open.

The whole Engine at 1,000,000 statements: with a root in force 17 to 26 ms, without one 1.5 to 1.9 s. Two kinds of node are
large and without a root: one opened before genesis, and one whose bundle is damaged or lost.

**"Beside": the made scenes found two things.** A rule that was too narrow (`CutMadeAgain`: a cut's header can also be written
anew whole, with a later instant). And a step never taken: the worlds never carried out a members' removal, so **the first
million did not compare it**. It is in the worlds now on both sides. Ordered before the final million: a count, for every
function the new backend answers itself and every kind of step, of how often the worlds call it and compare its answers, with
every zero by name; and for the steps that erase, how often they in fact removed something.

On the full disk (part S's `16a2609f7`, 20 worlds): the new store alone leaves no read without an answer, and a refused step
moves neither the generation nor the list of changes.

## Behind the round for size: two questions for the index; the look as a pass (00:03 UTC, 30 December)

**First on the list behind the round for size, not in this hash:** two questions of the store that "rows" needs so that a look
can follow a list of any length with one look each: `is_under(key, number)` and `is_namer(row, number)`. Tried by "rows" on
`5c32c934`: 2,656 bytes, 34 lines, no change of a file format. Today a key's list can only be read from its newest entry down,
in one go and under the index's lock: to the end of a family of 1,000,000 that is about a second, and a put waits all that time.
Until they are in, a look leaves a list undecided beyond 8 entries, and the text of step 2 says how many statements that is.

**The look beside the work is a pass, not a sample, and it is paid once for each build.** A note of the device says which build
has looked: the crate's version, the rules of the proofs and the two hash files. The first open under another build writes
"under way"; the pass goes over the log from a mark, beside the work and at the next open, at a pace that makes no put or read
wait; it writes "done" when every statement has been looked at. After "done" by its own build an open looks at nothing, also
not for the 5 ms. A statement that cannot be decided keeps the note at "under way". A finding is told, the store keeps serving,
the index is made again at the next open, and the note goes back to "under way".

## Rule 8: a test that counts asserts a floor; part D's head for part B (00:16 UTC, 30 December)

**Part D's head for part B to go on top: `771673e82`** on `ceg-store/d-store`, with the stricter rule built, part C's `look` and
part E's `bcec3326f` merged. Why an index was given up is written down before its file is touched; what the walk over the log
will find is written down before the index is told of it; neighbours, statement and key are kept with each item. Where the note
cannot be written the open ends with `Full` (or `NoRoomForIndex` where there is no index) and has mended nothing. A limit: the
note holds 48 KB, some 400 damages; a killed open can leave those beyond that untold. On part E's wide test, before part D's
last small mends: all told after 514 refused opens, after 1,151 kills, and without room; left 3 of 1,151 power cuts and 2 of
345 failed syncs, which by reading are the log's and so part B's. **Size: 1,035,080, 13,496 left**; with unwinding 1,178,416.

**One of part D's tests was empty.** `store_full::full_from_each_operation_on` healed the disk after each step, which also took
away a fault that had not come yet: behind the open it met no refusal, and the 90 to 100 it printed were all from the open.
Repaired it meets 3,340 refusals, and it found a fault at once (a new store that was never flushed made its index again on a
full disk; mended). Part E's 2,663 refusals are another test and were real.

**Rule 8, for all parts: a test that counts cases asserts a floor for its count.** Where a test is about "N refusals", "N cuts",
"N kills", "N rows removed", the test itself fails if the thing it is about happened fewer times than a number written in it. A
printed number is not a check. The same for a step in a random world that can do nothing. Every part goes through its own tests
that count before the hash, or before its next named commit, and sends the lead the tests that got a floor and any that turned
out thin or empty.

**Step 3's part A needs it.** Its random worlds assert only that some reading was kept, and its race does not count how often a
reader and the writer met. Floors come as tests alone, after the suite. The floor the pull request's sentence rests on: a room
asked again after a row of the seat law was stored, and nothing gathered anew. It is counted in a process of its own over the
same worlds step for step; a sister test shows each such reading was right. It must be 0 on the code before part A, and 0 with
the plant `all`.

## From Edge's runners (00:16 UTC)

Edge's figures for the doors, from its own CI on its branch (the doors on `30acacc5`, live tests one room at a time): 3 MB in
chunks until every device is whole 2.9 / 3.4 / 3.7 s on Linux and 2.9 / 3.6 / 4.5 s on Windows (least, middle, most; 64 devices
each); one blob 1.8 to 2.1 s; no piece twice.

A line in those logs, not a failure: "blocking task cancelled by runtime shutdown" (`src/host/rt.rs`), 21 to 26 times a job. By
reading: a task still asks the store while the runtime is dropped; the closure is never started; `dispatch_blocking` panics, as
its own words say. The store's reads and writes both go this way, and so does the new backend. A write is one closure, so it
is whole or was never begun, and no caller is told "done" for a write that was not made. Asked of Edge: which of its loops
still ask, and whether it has an orderly stop. Asked of part S: one test on the new backend with writes queued while the
runtime is dropped.

## Step 2: closing a purge (00:19 UTC, 30 December)

Part S's head `5d2f771d3` on `ceg-store/s2-shell`; on `75ba0ef33` 3,458 of 3,472 pass and the 14 that fail are the 14 by name.
**"Final" is not written while bytes lie there:** the store's close of a purge first tries the removal, and if bytes are left
the purge stays open, with no error. Read by the lead. Its plants on that head: "5 planted, 4 found"; the test for the fifth
was too thin and is written anew.

Found with it, and decided:
- **Nobody asks again by itself.** The host's call to close a purge gets an answer that looks done while the header is not
  final. Decided: the store keeps a small record that a close was asked and left open, also over a new start; the takedown
  sweep's list holds those purges too, so the sweep asks the Kernel's side again; the store never writes "final" on its own. A
  host that runs no sweep asks again itself. A line for the Server goes into the adoption issue.
- **A withdrawal's header says final before its bytes are deleted**, on SQLite too by part S's reading. `src/ask` stays as it
  is in step 2. On the new store the removal is on the list of unfinished removals before or with that header, so bytes left
  by a kill or a refused delete are given to nobody, the upkeep takes them, and the news names them. Whether the order changes
  is for step 3.
- A delete that the disk refused was told to nobody; now the news has it.

All 24 callers of `has_blob` ask the lenient question: 9 keep what comes, 9 tell what is here, 6 delete.

## Rule 8, second half: a counting test is seen to fail without its damage (00:31 UTC, 30 December)

Part G took the damage out of each of its 13 counting tests, one at a time (every disk whole, no cut, no wrong bit). Twelve
failed, as they must. **The thirteenth passed:** `an_index_after_a_power_cut_is_right` counted the wrong thing, and it had been
reported as good. It now counts the indexes that the cut left behind the log and demands more than a quarter (1,008 to 1,081
of 1,500). One branch of another test never happened (0 of 6,000) and is a failure now. Two thin counts got a made disk each.
Part G's head: `052625507` on `ceg-store/g-tool`, on part D's `771673e82`; plants on the hash.

**For all parts: every test that counts is seen to fail once with its damage taken out**: the power cut, the full disk, the
kill, the failing sync, the wrong bit, the refused write, the removal. It must fail at its floor, not pass with a smaller
number. Each part's list for rule 8 says for each counting test: floor, and whether it fails without its damage.

Part C's answers on its `look` (`e453fe9f`, tests and words on `9f0f822c`): 202,204 opens of a file that was there, and in none
was a guard the reason an index was refused; a new test holds the claim about the engine (about 4,400 kills, each next look
takes the index). Sound indexes that cuts cost: 307 of 13,548, as before the change. **A limit, behind the round for size:** the
store writes a head of the index at every open; on a file system that wants room to write over what is there, a full disk
makes the store give up a sound index, make it again and tell it, at every open while the disk stays full. Not tried on such a
file system.

Edge's log line is explained: all six cases come from tests that return without stopping their wire; a node that stops in
order drops its tasks and cannot reach it. No issue.

## The strict wide test; "more, and true of the disk" (01:08 UTC, 30 December)

Part E's `213feb69b` on `ceg-store/e-proof` is part D's `771673e8` with the wide test made strict: no exception by name, red
also where the next open tells MORE, and `EVERY=1` ends the open at each of its operations. **4,941 of 5,329.** After a refusal,
all three ways: 500 of 500 each, nothing differs.

**The rule made exact:**
- What is read is the same, always.
- Less told than the undisturbed open: red, always.
- After a refusal or a kill nothing is torn, so the next open tells the same, not more. More there is a loss counted twice or
  an open that destroyed something before its word was safe.
- After a power cut or a failed sync in the open, the open's own writes can be torn. More is allowed there only where the test
  finds it true of the disk as the cut left it, by a look that does not go through the store's open, in one counted line.

**What is left, by part E's table** (3,829 opens that were not refused): more losses counted 269 (112 after a kill), `facts_lost`
34, a reason for the index 22, a damage that was not there 21; fewer bytes cut 94; and, once or twice each, damage missing, a
loss not counted, `statements_lost`. **What is read differed once**: it is part B's kill fault (mend 3), not a new one. The open
behind a disturbed open took the last confirmed statement for a torn commit and cut it off, and told nobody; its bytes were
hurt already. On that disk: 45 of 916 disturbed opens on `213feb69`, **0 of 1,247 on part B's `95181893`**. A second disk (a
failed sync): `statements_lost` and a loss not counted 42 of 1,470 against 0 of 2,122 on part B's head; fewer bytes cut still
26 there. All of it is asked again on the merged head; part D merges the two heads.

Corrected: the kill behind the flush of the index was 3 of 118 operations, not 19 of 134 (the test counted the store's close);
mended with `771673e8`.

**Rule 8 found two more.** Part E's `a_tidying_removes_what_no_erasure_reaches` never met the text it is about, and passed. No
finding: since B10 the open writes over a text that nobody can name, so none is left for a tidying. The test is real now under
the name `a_text_that_nobody_can_name_is_in_no_file`: 330 such texts met on 3,620 hurt disks, 0 after the open, 0 disks with
any text after erasing every row; seen to fail both ways. And the harness itself now counts the disks on which the damage is
really there, and refuses a report without it, so every test on the harness has that floor.

Step 3: the floors are in part A's branch (`878bd9c1d` on `ceg-store/s3-part-a`, tree `009fff2d`, tests alone, picked by the
lead after reading). A room asked again after a row of the seat law was stored and answered from what was kept: 40 times in two
worlds, 0 on the code before part A. The race's floor rests on time; 40 runs on one and two cores decide whether the test has
to make its meeting.

## What an open found is told at least once (01:23 UTC, 30 December)

Part E found the operation behind 26 cases of "fewer bytes cut" on part B's own head: no fault of the log's. They are the last
two operations of an open that succeeds (134 and 135 of 136), where the open takes its note away **before it has returned**. A
kill there, and the host never got what the open was about to tell, and the next open has no note. It is the small end of a
likelier thing: a host that dies in its start right after the open has passed the news to nobody.

**Decided: the note is not taken away inside the open.** It is taken away with the first change the host makes that is safe
after that open, or at an orderly close. Until then every open tells its items again; a repeat is the same item (kind, file,
place). So what an open found is told at least once. Part D builds it on top of the merge with part B's head, red first with
part E's kill at those two operations, if it costs under 300 bytes. Part E's test leaves no operation of the open out.

"More, and true of the disk" is in part E's wide test: of 171 opens that told more after a power cut or an error, 23 are true
of the disk as the cut left it. The other 148 are not, mostly one loss counted twice, and fail the test: part D's.

Part C's rule 8, both halves (`ebc1429e` on `ceg-store/c-index`, tests and words only): no fault of the index came out of it.
Empty were `index_cuts::a_fault_is_an_error` (a failing read met once, a wrong bit never) and
`index_threads::a_sync_that_fails_under_readers` (no reader ever answered beside the sync). A dozen tests counted cuts and not
cuts that lost something. Every counting test of the index now fails with its damage taken out. The head that cannot be written
on a full disk is as before part C's `look`, by the same test on `ae98382b`.

A kept call stream is not in this plan. Edge says the owner approved it on Edge's side; the lead has asked the owner for his
word on Persist's side and has given Edge a sketch of the doors, not agreed and not built. The layout of its signed rows is the
Constitution's and the Kernel's.

## Step 2: what the first million did not compare (02:05 UTC, 30 December)

"Beside" had the compiler count every call in both stores' processes (about 54,000 steps so far, no difference). **The new
store answers 191 functions of the store's traits itself. The worlds call 124 of them and 67 never.** So the issue's box
("every read compared: 1,000,000 steps without a difference") was not met by the first million. Never called, and reachable by
a host: the agent's records (13 functions: the worlds put nodes of an agent's graph, but the answer is "not an agent" each
time, so no record is written); the graph's queries; a device that is asked to go silent; content keys and grants at rest (5);
signed routes (4), shut-out nodes whose time is over, the upkeep (3); parts of the fold (3). The rest look like what is not
kept or has no caller, and each is named in the table.

Steps that run and seldom do something (about 36,000 steps): members' removal 5 of 182, takedown 12 of 258, takedown sweep 5
of 98, a cut of a file's bytes 9 of 210; purges 104 of 170, finalize 60 of 390.

**Decided:** all of these groups go into the worlds, the agent's records too (a world in which the device is an agent with an
owner). Every kind of erasing step gets a floor as a share of its steps. **The final million counts only with the table beside
it:** each of the 191 called and compared in it, or named as not kept, as having no caller, or as compared by another test
that is named. The first million is described as what it was: 124 of 191. The three lists (this table, part S's list of what
is not kept, step 5's list of what goes) must say the same.

Step 3, part A: the race's floors do not rest on the machine: 40 runs alone on one and on two cores, the least 108 meetings
against a floor of 30 and 463 kept readings against 200. Not tried: cores busy with other work. The suite so far on the tree
before the last test change: `test-anchor` 2,600, `test-anchor-pg` 412, `core` 3,458, `rest` 3,993, benches 72, fixtures 9, no
failure.

Part C looked whether its plants still fit: 4 of 93 did not after the last day's changes, and are aimed anew. Every part
rehearses its plants before the hash.

## Step 2: a purge left open, a withdrawal cut short, a runtime that ends (02:08 UTC, 30 December)

Part S's head `b026ca578` on `ceg-store/s2-shell`; on `d641f952a` 3,474 of 3,488 pass, the 14 by name fail. The only change
outside `src/store/ceg` since `5d2f771d3` is 21 lines in the new backend's arm of `Engine::withdrawal_sweep`; read by the lead.

- **A purge left open is closed by the next sweep.** A note beside the purge, written where the close finds bytes or the disk
  refuses the delete; the sweep's list holds it; the Kernel's side decides again; the note goes in the same change as "final".
  Tested 8 times left open, with and without a new start, 4 of them lifted. To come: the lifted notice compared with SQLite side
  by side, not by reading.
- **A withdrawal cut short.** The lead's wording could not be built: the header names all addresses, also those another row
  keeps, and which go is judged by the Kernel's side after it. Built instead, and taken: a note in the same change as the
  header; after a kill the bytes are given to nobody, the news names the unfinished cut, and the withdrawal sweep carries it
  out. **One correction ordered:** a note goes when its own withdrawal was settled in that sweep, not when the whole sweep had
  no failure (today a withdrawal that was skipped or waits loses its note, and one that fails for ever keeps all notes).
- **A runtime that ends leaves no write half.** 100 writes cancelled, over 250 done though nobody heard the answer, none half,
  none lost, the lock free at once. A closure that already waits for a thread is run to its end before the drop returns; only
  what is asked later never begins. Five calls are several whole writes in several closures, named in STEP2.md.
- For the Server, two sentences for the adoption issue: run the takedown sweep and the withdrawal sweep on a tick and at each
  start; that `purge_finalize` returned without an error does not say that the purge is final, the header does.

## Part B's two mends are in one head with parts D and E; the lead's reading of the log (02:16 UTC, 30 December)

**`e0e770fbe` on `ceg-store/b-log`** holds part D's `309ebcf94` and part E's `b51fa1e02`, and both of part B's mends:

- **A kill in the open costs no confirmed statement any more.** Before the end is cut off, the last commit is written once more,
  then its word in the places of `confirmed`, with room from the reserve; if there is none, the open says `Full` and has cut
  nothing. Part E's test is green and no longer ignored.
- **The list "an open destroys no witness before its word is safe" is in `src/log/mod.rs`**: each place that cuts, overwrites
  or deletes, what it witnessed, and where that is safe before. Four were faults, all old: the torn end; a damaged erasure cut
  before it was said again; the same said again with one commit for each voice; the old file of a tidying deleted before its
  word was said again. A new test (`log_killed`) was red for them, about 1,800 of 53,976 kills; with the mends 0 of 851,304, and
  0 of 729,525 with full disks and syncs not kept (part B's runs, before the merges; about 90,000 kills each since, green).
- **The cut is told first**, as `Harm::Cut` with file, place and bytes, before it is made. Two tellings are one if file and
  place are the same.

Part E's strict wide test on it, by part B: 5,628 of 5,630; the 2 are a damage without its neighbours, not looked into yet.
Size: 1,033,400 with abort, **15,176 left**; 1,180,928 with unwinding; part B took 4,896 bytes out (a sort of two names).
Plants rehearsed: 138, all fit, 3 aimed anew. Rule 8, both halves: every counting test of the log fails without its damage;
none was empty, two were thin and are raised.

**Read by the lead, not run:** the whole diff of `src/log` from `90a25589` to `e0e770fbe`. The order in the open is what the list
says, and the two names without a sort come out in the same order as with it. Two questions asked by number: how many syncs an
open makes where an end is cut (up to five now, where there was one), and how much a walk over all of the log holds in memory
for rows that were erased.

**The open's times are measured again on the merged head** (part E): after a clean close, after a kill with a torn end, after a
power cut, and with a note left by an earlier open; with the syncs counted. Box 1 says under 50 ms after a clean close or a
kill. If that no longer holds, the owner hears it before the hash.

Still to come before the hash: the 2 of 5,630; part D's change that the note is not taken away inside the open; parts C's and
G's heads merged; part E's whole run on the result; then the lead's reading of the store's part and the whole check.

## The lead's reading of the store's part; the 2 of 5,630 (02:22 UTC, 30 December)

**The at-least-once change is in already**: part D's `309ebcf94`, inside part B's `e0e770fbe`, keeps `not-told` until the log
has moved after an open or the store was closed in order; part E's test for it is green there (by part B).

**The 2 of 5,630 are more told, and true** (part B): one scene, a hole that has a neighbour before it and none after it; the
open that was stopped had itself written a commit behind that hole, so the next open rightly tells a neighbour after it. So
the rule is corrected on one point: after a kill as after a cut, what is told beyond the undisturbed open must be true of the
disk as the stopped open left it, checked by a look that does not go through the store's open. One loss counted twice, a
neighbour that was told and is gone, and less told, stay red.

**Read by the lead, not run:** the store's part on `e0e770fbe` against `90a25589`: `found.rs` whole, and the diff of `mod.rs`,
`again.rs`, `change.rs` and `lost.rs`. Nothing found that stops the hash. The note is written before the log mends, again
after the log is open, again with what the walk will find before the index goes past it, and before the index is reset; a
repeated open that fails writes nothing new, so the reserve is not eaten by repeats; on a full disk a note of a loss that
cannot be written ends the open, where it used to leave an empty file. Three small things asked, words only: what a wrong
byte in `not-told` costs, in PROOF.md's limits; a comment where a file's name is written with one byte for its length; and
that "the first change that is safe" in the words is "once the log has moved" in the code.

Part B's `23cc13642` (tests and one line of PROOF.md on `e0e770fbe`): a third of its 16 new plants had not been seen; a test
written for it sees it. Part E assembles the head from part B's, part C's and part G's.

For the round for size, from part B, not tried: the hash maps of the log and the store (six places, some 1.7 KB for our own
types); the largest functions of the log are `open_saying` 16.5 KB, the walk 12.4 KB and `Chain::open` 9.7 KB.

## The assembled head, and one fault that holds the hash (02:28 UTC, 30 December)

**The assembled head is `50dae163f`** on `ceg-store/e-proof`: part B's `23cc13642`, part C's `2ba4fd377`, part G's
`80343d4b9` and part E's tests; part D's `309ebcf94` is inside part B's. Checked by the lead: all five are ancestors of it.

**Part E's strict test on it** (its runs):

| what | result |
|---|---|
| one place of each open | the same after 5,630 of 5,630; 9 told more, 9 of them true |
| every operation of each open, 6 disks | the same after 116,074 of 116,208 |
| told again until the host goes on | 544 of 544 |

**The 134 are one fault: one loss counted twice.** An open writes the mark of a lost end, cuts the segment back and is
killed; the next open finds the same loss at another place and writes a second mark. What is told as damage is one item;
the count of lost statements is 2 for good. Nothing is lost by it and nothing hidden, and an app judges by that count.
**The hash waits for its mend** (part D): a mark that the walk makes for a damage that the note has takes the note's mark;
a test for statements and for facts, a planted mistake for each place where a mark is made, the bytes it costs.

Read by the lead, not run: what changed in `src` between `e0e770fbe` and `50dae163f` (the tool's three files,
`sim/harness.rs`, `sim/mod.rs`). Asked of part E: why the harness's floor for "the damage was there" went from one disk
in ten to one in twenty.

From now on the strict test at every operation runs on every head (3 min 41 s on 6 disks), and on more disks before the hash.

## Three more changes go into the head before the hash (02:59 UTC, 30 December)

The hash waits for part D's mend of the loss counted twice. Three small changes go in beside it, each a commit of its own on
top of the assembled head `50dae163f`; part E takes them into the next head.

**Part G, the tool** (its runs: "88 planted, 88 found, 0 that did not fit, 0 not run", plain and with `SHIFT=1`, on
`80343d4b9`; no file of the tool differs between its newest branch and the assembled head, checked by the lead):
 - the tool did not know `statements-lost`: where nothing in the files shows a past loss of statements any more, `check`
   would say "sound" and not a word. It gets the note and the last line that facts have, exit code unchanged. Red first.
 - one loss is one fault in `check`: the tool takes the store's own rule for "the same" (part D gives it behind the feature
   `check`), not a second one of its own.
 - a fault of the tool, found by its own test on the merge and mended: for a log whose headers are all lost, `export` gave
   0 lines where the store serves 45.

**Part B, the log**, measured by part B:

| syncs of one open of the log, with an index / without | `90a25589` | `e0e770fbe` | with (a) |
|---|---|---|---|
| clean end | 2 / 4 | 2 / 4 | 2 / 4 |
| torn end, the log's word is current | 3 / 4 | 5 / 7 | 4 / 6 |
| torn end, the word is behind (the usual case after a kill) | 5 / 6 | 6 / 8 | 5 / 7 |

The store adds one sync for `not-told` before the cut (by reading).

| the most memory a walk from the beginning holds, 1,000,000 statements, 100,000 erased | `90a25589` | `e0e770fbe` | with (b) |
|---|---|---|---|
| none erased | 3.3 MB | 3.3 MB | 3.3 MB |
| rows erased soon after they came | 3.3 MB | 3.5 MB | 3.5 MB |
| rows erased all at the end | 3.3 MB | 16.9 MB | 16.9 MB |
| single voices erased soon after | 3.3 MB | 16.9 MB | 3.5 MB |
| single voices erased at the end | 3.3 MB | 16.9 MB | 16.9 MB |

 - (a) the word that was written and synced before the cut is not written and synced again at the end: one sync fewer
   wherever an end is cut. Yes, before the hash; the table of syncs becomes a test with ceilings.
 - (b) the empty entry of a single erased voice goes with its last voice. Yes, before the hash.
 - **A limit, new with the third mend:** a walk from the beginning holds about 140 bytes for each erased statement from its
   mark to its record. An ordinary open does not walk from the beginning; an open that makes its index again on a store
   where 100,000 of 1,000,000 were erased late holds some 14 MB more than before. Asked of part B: the smallest form of an
   entry and what it costs in the size build; now if small, else the first item behind the round for size.

**Part D's mend of the loss counted twice is in: `e10196c6b`** on `ceg-store/d-store`, on top of `50dae163f`. One function,
`lost::mark_as_noted`, asks the note by `found::same` in every place where a mark is made (five). It was the same fault for
facts. Read by the lead, not run: nothing wrong found. By part D's runs: the strict test at every operation tells the same
after 116,208 of 116,208; its own test `store_full::a_loss_whose_place_has_moved_counts_once` (91 of 111 and 92 of 117
kills fell behind the cut, floor 5) was seen red without the mend for statements; **not yet for facts**. Size with everything
merged: 1,033,816, so 14,760 left; 1,181,264 unwinding. The at-least-once change alone had cost 1,056 bytes.

Asked before the hash, tests and plants only: the facts' side seen red; a plant for the sixth place (`distrust`); a test
that the count stays when the note is gone and the index is made again; the 14 tests of power cuts that do not count
whether the cut took anything. Part E's floor for "told more, and true" (20) is not met any more: the measured numbers
first, then the floor.

What rested on part D's empty test, in PROOF.md: "The open store goes on with everything that needs no room, and with room
it takes the next change: not opened anew, no index made, proofs kept". Two other tests held it too (103 amounts of room;
2,663 refusals). "No index made" was not true for a new store that was never flushed; the repaired test found that.

**Part B's two changes and a smaller entry are in: `515ecfc23`** on `ceg-store/b-log`, on top of `50dae163f` (part B's
runs): (a) `log_killed` whole, plain 94,370 kills and with `SHIFT=1` 102,715, 0 wrong; `log_opens::the_syncs_of_an_open`
holds the ceilings and was seen red before (a). (b) `log_memory::a_walk_from_the_beginning`, seen red before it. A tidying
leaves no erased voice without its record: `log_tidying::a_tidying_leaves_no_erased_voice_without_its_record`, floor 10.
Size after the three: 1,033,672, so 14,904 left (without part D's mend).

**A stated limit of this hash: the memory of a walk from the beginning.** An entry is 109 bytes now (was 157). With
1,000,000 statements and 100,000 erased late the walk holds 13.6 MB (3.3 MB before the mends), with 125,000 it is 25.5 MB,
for the table doubles. The issue's box (under 16 MB at an 8 MB cache) holds for an ordinary open, as it is measured. It
does not hold for an open that makes its index again on such a store. Who walks from the beginning (by part B's reading):
an open that has to make its index, twice; an index that broke while the store runs, twice; `Store::losses`; `check` and
the tool. A tidying and an ordinary open do not. Behind the round for size, first: a shorter key, sixteen bytes of a hash
keyed with the log's salt (not eight: two rows that meet would make a loss that nobody is told).

The walk's time, three runs of each in turn, a disk in memory (part B): none erased 218 to 227 ms on `90a25589` and 208 to
228 ms now; a tenth erased soon after 235 to 258 ms and 254 to 277 ms.

**Part G's second change is in: `9b73950c2`** on `ceg-store/g-tool`, with part D's `e10196c6b` merged in: `check` asks
`store::is_one_loss`; 94 plants in all. So the next head is part G's `9b73950c2` and part B's `515ecfc23` merged on
`ceg-store/e-proof`; part E assembles it.

**The lead's whole check on `50dae163f`, RUN, as an early look** (the one that counts runs on the final head):
`cargo test --no-fail-fast` 627 passed, 0 failed, 30 ignored; the tests with planted-mistake hooks; clippy on four feature
sets; the mac target; fmt; docs; the size build: the store adds 1,033,400 bytes, so 15,176 left. All ok.

## Box 1's times hold on the assembled head (03:01 UTC, 30 December)

Measured by part E: 1,000,000 rows of 4,500 bytes, nine opens of each kind, `7fd41462` and `50dae163` in turn on a quiet
machine, each with a store of its own. Least / middle / most, in ms. Warm: the machine stayed up. Cold: the system's cache
dropped, as after a power cut.

| the process before | warm, old | warm, new | syncs old, new | cold, old | cold, new | most memory, new |
|---|---|---|---|---|---|---|
| closed the store | 2.7 / 4.1 / 4.5 | 2.6 / 3.6 / 4.9 | 7, 7 | 15 / 17 / 27 | 12 / 19 / 31 | 14,632 KB |
| killed | 20 / 25 / 30 | 19 / 23 / 26 | 9, 8 | 80 / 90 / 131 | 74 / 88 / 106 | 14,896 KB |
| killed, last commit torn | 21 / 28 / 51 | 20 / 23 / 36 | 12, 12 | 72 / 89 / 98 | 69 / 88 / 131 | 14,924 KB |
| the same, killed again when the open had returned (the note is there) | 23 / 31 / 35 | 22 / 28 / 32 | 8, 7 | 63 / 100 / 185 | 86 / 95 / 115 | 14,936 KB |

 - Under 50 ms after a kill, on a machine that stays up: holds; every new open was under 37 ms.
 - Cold: the middle is 88 to 95 ms, under the 105 ms that the owner took; single ones up to 131 ms.
 - Memory: under 16,384 KB everywhere, with about 1.4 MB to spare.
 - Limits: a middle sync took 0.25 ms on that machine (some took 8), so a phone pays more for the twelve. A log hurt in
   several places was not timed, nor a power cut that also lost the last word in `confirmed`. These numbers are before part
   B's change (a), which takes one sync out where an end is cut; they are measured again on the next head.
 - It is a test now: `proof_million::a_million_rows_with_a_torn_end`.

The harness's floor for "the damage was there" is back at one disk in ten; the one report that had fallen under it (a kill
and then a cut, both doing something, on 63 of 899 disks) asks for its own number. A flipped bit counts when a read comes
to it: 495 of 600, where the report had said 600 of 600.

## The source freezes; rule 1 made exact (03:04 UTC, 30 December)

**The assembled head is now `a9d0fe1c2`** on `ceg-store/e-proof`: part B's `515ecfc23`, part C's `2ba4fd377`, part D's
`e10196c6b` and part G's `9b73950c2` are all in it (checked by the lead). One thing is missing: part B's `1bee6ee5a`, a
comment in `chain.rs` (no open that cuts begins a segment; counted by part B over 88,627 and 97,664 such opens).

**From the head with that comment on, `ceg-store/src` is frozen for all parts**: no line and no comment, also not in
`src/sim` and `src/bin`, unless a test goes red; then the lead names a new head. Tests, plants and PROOF.md may come on top.

**Rule 1, made exact**: a part's plants and long runs count for the hash if
`git diff <the head they ran on> <the hash> -- ceg-store/src <that part's own test files and its plants script>` is empty.
Each part names the two hashes with its counted line; the lead runs the diff. So the plants (part B's 142 alone take 3 to
4 hours) begin on the frozen head and need not wait for the hash.

**The hash** is the frozen head plus the tests that parts D and E still add. It is named when part E's strict test at
every operation, the suites and the lead's own whole check are green on it.

Read by the lead, not run: part B's three commits on `50dae163f` ((a), (b), the smaller entry). The sync that (a) takes out
is left out only where this same open has written and synced the word before the cut.

## The freeze moves: a second loss that nobody was told of (03:07 UTC, 30 December)

The frozen head was `dd783455d` (`a9d0fe1c2` plus part B's comment; checked by the lead: against `a9d0fe1c2` only that
comment, one test file and PROOF.md differ), then `902e80700` with part C's two plants aimed anew. **It is not the head for
the plants any more.**

**Part D found a fault with the test the lead had asked for (the count when the note is gone).** Where syncs are not kept,
after a close in order, an open took the word `closed` away before it wrote down what it found. Killed between the two,
the next open knew nothing of a lost end of the log: damage empty, counts 0. Mended on `a9274e591` (`ceg-store/d-store`,
`src/store/mod.rs`, `distrust` and `read_closed`): the word is read, the note is written, then the index goes, then the
word. Read by the lead, not run.

**One more question on the same function, open:** when the log's open in `distrust` ends with another error than a lost
log (no room left also in the reserve; a read or write that fails), the function goes on, deletes the index and takes the
word away, though nothing was written down. Asked of part D: the scene made and run; if red, every error there ends the
open with the index and the word as they were; and a list of every place where an open deletes or takes away a file, with
the note that is written before it on every path, the error paths too. Asked of part B the same list for the log, of part C
for the index, of part G what the tool says of the word `closed`.

**Part E's strict test at every operation did not see part D's fault.** Asked: which of its disks have a store closed in
order on a volume that does not keep syncs with an end lost after the close; if none, that is a line of its own in the
table, seen red on `dd783455d`.

Part D's other points (its runs): the facts' side of the loss counted twice is seen red; statements and facts are tests of
their own with their own floors; three plants that no test can see are out with the reason; twelve tests of power cuts
count whether the cut took anything (21 to 99 in a hundred) and fail below one disk in ten. Size: 1,033,960, so 14,616 left.

**Rule 1's diff, with part G's addition:** `git diff <the head a part ran on> <the hash> -- ceg-store/src
ceg-store/Cargo.toml ceg-store/Cargo.lock ceg-store/tests/store_common <the test files its runs use>` is empty. No plants
begin before part E names the head with part D's final `src`.

**The open question is answered: the hole is real** (part C tried it, a throwaway test on `902e80700`, not committed): a
close in order, a sound index, syncs not kept, one failing read, write or sync of the log inside `distrust`, and the index
is deleted with nothing written down while the open says Ok: 67 of 207 faults. Where syncs are kept the index's file never
went before `not-told` was written, in 8 kinds of start and some 1,500 faults. Part D mends it: every error there is the
open's error, the index and the word stay. Part C's test becomes a test of the tree in a file of its own, seen red first.

**Two more things for the same round of `src`:**
 - *A word that is there is meant, whatever the volume promises now* (the lead's reading, put to part D with the scene to
   make): on a volume that keeps syncs `distrust` does not ask the word `closed` and takes it away all the same; a folder
   closed on a volume without syncs and opened on one with them would lose its only witness unread.
 - *The tool was silent where `closed` is the only word left* (part G, made stores on `a9274e591`): the log and `confirmed`
   older and no index, or the index older too: the open tells a lost end, `check` said "what was checked is sound", exit 0.
   Part G adds some 20 lines in `src/bin` on part D's `store::closed_at` behind the feature `check`.

Part C's test is written: `tests/index_kept_until_noted.rs` (`9321eadd` on `ceg-store/c-index`), ignored with its reason
until part D's mend is in. Red on `902e80700` (part C's runs): one error 268 of 3,219 opens; two errors 659 of 3,342; an
error and a kill 1,140 of 49,739 disks; where syncs are kept 0. Its exceptions are counted and bounded.

## Step 2: a withdrawal's note goes by its own withdrawal (03:17 UTC, 30 December)

Part S, `ee3eafa18` on `ceg-store/s2-shell` (its runs: 3,476 of 3,490 on `6bb141950`, the 14 by name fail): the note of a
withdrawal goes only if it was there when the sweep began and its own withdrawal was settled in this sweep; any other stays
and is told. Read by the lead: the changed lines in `src/engine.rs`. Outside `src/store/ceg` the branch changes only
`src/engine.rs` and two test modules in `src/ask` (checked). Plants: "2 planted, 2 found, 0 that did not fit, 0 not run".
Asked: what happens to a note whose withdrawal was settled in an earlier sweep when the write of "done" was refused then.

**A known limit of step 2, closed in step 3** (found by part S): a withdrawal writes its header and deletes the bytes in a
second step; the words get a tombstone, the bytes get none. If the withdrawal's own statement is damaged between the two,
and no peer has mended it yet, the file's bytes are served again. `Engine::damaged_statements` names the damage. Step 3
gives the bytes their tombstone in the same change as the header (`execute_cut`), a small pull request of its own.

The pass of "rows" (a look at every statement, once for each build, beside the work) belongs in the second commit when
"rows" reports it done with its plants and numbers.

## The log's error paths (03:22 UTC, 30 December)

Part B, `9cbf6831b` on `ceg-store/b-log` (`902e80700` with a test and PROOF.md, `src` untouched), its runs:
`log_killed::an_error_in_an_open_takes_no_witness_along`: on the damaged disks of the kill test one call fails with an I/O
error (not "full"): `say`, each write, sync, truncate and delete, and some of the opens, reads and sizes; the next open,
also after a power cut, shows and tells the same. 8,336 opens ended with the error, 0 wrong; with `KILLS=20` 52,016, 0
wrong. Seen red with an error swallowed in four places. Every failed write, sync, cut and deletion ends the open there,
with two named exceptions (the word that lags behind a commit said again; the reserve), and no witness was lost in any case.

Two reads whose error nobody heard, found by it; no witness is lost by either. Decided: both are mended now, in the same
round as part D's change, each one line: a damaged segment goes on as before, any other error ends the open.
 - `walk_chain`: whether the segments before the index's place are there;
 - `Chain::open`: the segment before an empty last one.

Step 3, part A (its runs): six legs of the suite done with no failure; the last two end near 04:00 UTC; then the 17 plants
on tree `009fff2d`. The counted line and the final text are expected near 06:00 UTC; the pull request waits for them.

## Part D's round on `distrust` is done; what goes into the head for the plants (03:25 UTC, 30 December)

**Part D's last `src` is `c33705545`** (on `ceg-store/d-store`). Read by the lead, not run: the whole of `distrust` as it is
now. Both holes were real and seen red first (part D's runs):
 - every error of the log's open in `distrust` is the open's error, and the index and the word stay. Part D's
   `an_error_leaves_the_word_of_a_close`: 614 opens failed, each time the next told and counted the same as one without an
   error. Part C's `index_kept_until_noted` (failing reads too): 6,623 opens with errors, 44,224 kills, 0 wrong.
 - a word of a close is asked wherever it is found, whatever the volume promises now. Its price: an old `closed` that
   somebody put back costs a sound index.
 - `store::closed_at` behind the feature `check`, for the tool.
Size: 1,034,152, so 14,424 left; 1,181,136 unwinding. The round cost 192 bytes.

**The list of every place where an open deletes, takes away or shortens a file** (a to m, by part D) goes into PROOF.md,
each with the note that is written before it and the test that holds it. One does not hold wholly and is a stated limit of
this hash: a block found broken while the index is told what the log has more makes the index empty its own file at once;
killed right there, the next open says "damaged" and not where, and the names that only it had are gone, with `facts_lost`
true. Nothing is silent. A mark in its place is on the list behind the round for size.

**Part E's strict test at every operation, 11 disks, on `dd783455d`** (its run): the same after 247,720 of 247,722; no loss
counted twice; 378 told more, 378 of them true. The 2 are a new kind, after a power cut only: a lost log is begun anew, the
power goes before the new file is synced, and the next open sets that file aside, 1,024 bytes of zeros, as if it were the
lost log's. Nothing is lost or hidden. Decided: no change of the source (a lost log's file that the volume gave back as
zeros looks the same, and there its length is a witness); the test counts this kind apart with a ceiling; one sentence in
PROOF.md. Floors from the measurement: plain 5 (measured 9), at every operation 200 (measured 378).

**The head for the plants** is made of part D's head, part B's two lines, part G's lines for `closed`, part C's test with
its ignores off, and part E's floors. Part E names it after its strict test has run on it once more, and not before the
test has a line for "closed in order, syncs not kept, an end lost", which would have seen both of part D's faults.

Part C, `1f047a4f` on `ceg-store/c-index` (part D's `c33705545` plus two files, no `src`; its runs):
`index_kept_until_noted` with its ignores off, 3 passed, 0 wrong, `SHIFT` 0 to 2; both plants seen. 95 plants in 110 runs.

**The lead's whole check on `a9d0fe1c2`, RUN, as an early look** (before part D's round on `distrust`): `cargo test
--no-fail-fast` 633 passed, 0 failed, 31 ignored; the tests with planted-mistake hooks; clippy on four feature sets; the
mac target; fmt; docs; the size build: the store adds 1,034,120 bytes, so 14,456 left. All ok. The one that counts runs on
the hash.

## The last pieces before the freeze (03:40 UTC, 30 December)

**Part G, `08ca2deec` on `ceg-store/g-tool`** (three commits on part D's `58a016c8d`; its runs): where a log ends before the
word of the close, `check` opens the log once more with that word, as the store does, and the lost end is one fault, exit 1.
Red first: `a_log_that_is_older_than_the_close` goes through 48 combinations; the old tool was wrong in exactly 6. On a
volume that keeps syncs the tool and the open agree in all 48. 98 plants.

**Part D, `a0a397b4d` on `ceg-store/d-store`** (`ceg-store/src` the same as on `c33705545`, checked by the lead; its runs):
`store_full::a_read_that_fails_is_not_taken_for_nothing`: every open of a file, every size, every read and every list of
names fails once, 2,323 openings on six disks; a failing read of `closed`, `not-told` or the marks ends the open with the
error every time; the next open told the same all 2,323 times. Floors; three plants found. 100 plants. The table a to m
is in PROOF.md.

**Decided, stays as it is:** one failing read of the index makes it an index not to be used; it is made again from the log
and that is told (`index_broke: Io`). By the owner's rule the store keeps serving and says it. Its cost is a stated limit:
the proofs are gone, which the host makes again, and making the index takes 13 s at 1,000,000 rows. Behind the round for
size: the read tried once more before the index is given up.

Kept call streams: Edge's side is on its fork (`f7d32d87`; the proposed Constitution text on `drafts/kept-call-streams`
there). Nothing is built in Persist; it waits for the owner's word.

## The log's two reads are in; all pieces for the head are there (03:41 UTC, 30 December)

**Part B, `1a283f810` on `ceg-store/b-log`** (on `902e80700`; its runs): two reads whose error nobody heard now end the open
(or the walk behind it) with the error; a damaged segment goes on as before. Each red before: `a_look_for_a_lost_segment_
that_fails_is_an_error`, `a_look_at_the_segment_before_an_empty_one_that_fails_is_an_error`. The big error test reaches
both (58 and 14 of its faults; 250 and 52 with `KILLS=20`): 8,390 opens end with the error, 52,300 with `KILLS=20`, 0 wrong.
146 plants.

| size build | abort | unwind | left |
|---|---|---|---|
| `902e80700`'s `src` | 1,034,120 | 1,181,120 | 14,456 |
| the first read | 1,034,696 | 1,181,040 | 13,880 |
| the second read | 1,034,760 | 1,181,088 | 13,816 |

(Without part D's round on `distrust`, which cost 192 bytes on its side.)

So the head for the plants is: part D `a0a397b4d` or newer, part B `1a283f810`, part G `08ca2deec`, part C `1f047a4f`,
and part E's floors and its new line for a store closed in order where syncs are not kept.

## THE FROZEN HEAD: `90f5ab74a` (03:54 UTC, 30 December)

**`90f5ab74a855ecc1418d5890b60dfa0fe59cf1e2` on `ceg-store/e-proof`.** Checked by the lead: parts B `1a283f810`, C
`1f047a4f7`, D `a0a397b4d` and G `08ca2deec` are ancestors of it. From it on `ceg-store/src`, the Cargo files,
`tests/store_common` and the shared test files are frozen. Everybody's plants and long runs begin on it. Against
`a9d0fe1c2` (the lead's last whole check) `src` differs in five files: the tool's two, `chain.rs`, `walk.rs` and
`store/mod.rs`. **Read by the lead, not run: all of it.**

On exactly this head, by part E's runs:

| the strict test | result |
|---|---|
| every operation of the open, 11 disks | the same after 247,722 of 247,722; 380 told more, 380 true (378 more bytes cut, 2 the empty file set aside) |
| closed in order, syncs not kept, an end lost, every operation | the same after 25,924 of 25,924 |
| told again until the host goes on | green |

**The blind spot of the strict test is closed.** Not one of its disks had been closed in order; it cut a store at work. The
new test `closed_in_order_and_an_end_lost_is_told_however_the_open_ends` was red on `dd783455d`'s source in 510 of 28,968
(it finds part D's fault, also after a plain refusal with nothing in the reserve) and is green on the mend.

Open, tests only: the word of a close on a volume that keeps syncs with a power cut in the first open there (a folder that
was moved) told otherwise in 66 of 32,006 and was left out of the test with its reason. The lead wants it asked, not left
out: more is allowed if it is true of the disk, less is red; all 66 judged by the look.

**The hash** is this head plus what is still added in tests, scripts and PROOF.md. It is named when part E's strict test,
its suite and the lead's whole check are green on it.

## After the freeze: one test red at its own floor; the pass of "rows" (04:11 UTC, 30 December)

**One test is red on the frozen head `90f5ab74a`, and it is the test:** part C's `index_kept_until_noted::nor_do_two` fails
at its floor, 6 of 6 runs. It asked for 20 opens where the first of two errors came before the store asked for its index
and the open went on. With part B's two reads there are none: such an error ends the open (480 of 480 with one error;
1,105 of 1,105 as the first of two). The test now asserts that. So the hash gets one more commit of part C, tests only
(`ce8cb356` and what follows on `ceg-store/c-index`): the printed line right (of 3,825 opens where only the first error
came, 3,822 ended with it and 3 went on), and the ones that went on asserted: the error came after the index was asked for,
and the open told of it. Part C's plants begin again on that commit. Whoever runs the whole suite on `90f5ab74a` meets this
one red test.

**Step 2, the pass of "rows" beside the work** (`39ea55689` on `ceg-store/s2-rows`; its runs): after its own first open a
build goes over every statement of the log once, from a kept mark. One missing: the host is told, the store goes on
serving, the next open makes the index again.

| in memory, a put every 6 ms, one chat of ten writers | 17,000 statements | 1,000,000 statements |
|---|---|---|
| time of the pass | 2.4 s | 232 s |
| read | 166 MB | 20 GB |
| undecided | none | 978,086 |
| longest wait of a put, with / without | 16 to 22 ms / 8 to 11 ms | 53 ms / 38 ms |

One put waited 503 ms in a first run of 15 minutes and not again in two runs of 240 s; not explained yet. Not measured: a
slow disk, a phone, a store of many chats.

Decided by the lead: a list is read 20,000 deep once in a pass (a phone's store is decided whole); with something
undecided the note says "well but for N" and this build does not look again, if N is where a host reads it; no pass after
an index that this build made again, and the note says "made again", not "well". Still asked before part S takes it: the
three plants by name, the one switch seen to fail, the 503 ms pinned down, a store of many chats of 3,000, one run on a
real disk. The store's two questions that would decide the huge chat stay behind step 1's round for size.

**Step 2, part S `e9200f24f`** (its runs): a withdrawal's note whose "done" could not be written goes at the next sweep, run
with and without a new start; the host reads it in `News::unfinished`. Decided by the lead: a sweep carries out only what
was asked for. A purge whose end the host never asked for is not ended by a sweep, also where a withdrawal's refused
delete names the same bytes; read by the lead in `src/engine.rs`: SQLite's sweep ends no purge by itself. The scene is to
be run on both stores.

## A stated limit of this hash: a loss counted once more on Windows, in one corner (04:17 UTC, 30 December)

Part E asked the case it had left out, in full (its runs, on `90f5ab74a`): a store closed in order where syncs are not
kept, opened on a volume that keeps them, the power cut at every operation of that open, on disks where a deletion can
come back.

| of 51,156 power cuts | |
|---|---|
| told the same | 50,238 |
| more, and true | 838 |
| one loss counted once more | 80 |
| less | 0 |

Where a deletion holds when it returns: 52,140 of 52,140 the same.

The 80 are one kind: the stopped open marked the lost end and deleted the index; the power went; the index is back; the
next open marks "the log ends before what the index has seen", which is the same lost end. So the facts' losses count 3
where they are 2, and `facts_lost` stays true though the names are known. What is read is right, no damage is left out.

**Decided by the lead: `src` stays, the freeze holds.** The count is too high and never too low; a mend sits in `distrust`
and the marks, where each of the last three rounds found something new. **Read by the lead in `src/files/system.rs`: on
Windows `sync_folder` does nothing, so there a deletion is as safe as the file system makes it by itself. The limit is the
Windows build of this store, in that corner,** and PROOF.md says it with that word. The test `tests/proof_moved.rs` asks
that all are the same where a deletion holds, counts the 838 with a floor and the 80 in their exact shape with a ceiling,
and is red for anything less or untrue in another shape. Behind the round for size: the lost end of a log is one loss,
whoever says it; the mark "names are lost" goes when the names are known.

**Box 1's times on the frozen head** (part E, in turn with `50dae163`, nine each, middle, ms, old then new): closed 3.2,
3.4 warm and 15.5, 15.0 cold; killed 19.8, 21.6 and 83.5, 81.0; torn 23.4, 23.6 and 84.2, 81.0; torn and opened before
24.1, 26.3 and 85.6, 83.2. Most memory 14,912 KB. No difference beyond the noise.

Part C's head for the hash: `9990f0ae` and one line of PROOF.md on top. Its test now asserts that an open which goes on
from an error tells of it; one named exception of exactly 4 (the last sync of taking `not-told` away, which
`found::forget` drops on purpose: the host is told once more). 96 plants in 111 runs.

## Step 2: a sweep ends only what was asked for, also for a purge made again (04:30 UTC, 30 December)

Part S, `99399078f` (its runs): the note that lets a sweep end a purge is written only where the host's
`Engine::purge_finalize` failed in the store with something other than a refusal, or where its close found bytes still
there. A withdrawal's refused delete opens no purge. Scene `a_purge_that_nobody_asked_to_end_is_ended_by_no_sweep`; six
plants found. Read by the lead, not run: the Ceg arm of `purge_finalize_at` in `src/engine.rs`.

**Decided by the lead, as a default that the owner can turn:** the same rule for a purge whose header was damaged. A small
record "its end was asked for, and allowed" is written when the host asked and the Kernel's side let it, before the first
delete. Header damaged and record there: the sweep carries it out again. No record and nothing lost where it would be:
nobody asked, nothing is deleted. Where nobody can know: no sweep ends it; the bytes stay withheld by the takedown; it is
named to the host until the host asks for the end. To delete is for ever, to wait is not, and a host may hold the end of a
purge back (CIRISPersist#1081). The Server's adoption issue gets the line: ask for the end of every purge that is not
final, not once only.

The pass of "rows" is in part S's head and not named for the second commit until "rows" has answered what was asked.

## The lead's whole check on the frozen head `90f5ab74a`, RUN (04:31 UTC, 30 December)

| step | result |
|---|---|
| `cargo test --no-fail-fast` | 646 passed, **1 failed**, 31 ignored |
| the tests with planted-mistake hooks; the library with them | ok |
| clippy on four feature sets | ok |
| the mac target, fmt, docs | ok |
| the size build | the store adds **1,034,808** bytes; **13,768 left** of 1,048,576 |

The one that failed is `index_kept_until_noted::nor_do_two`, at its own floor, as written above; part C's `9990f0ae`
mends the test, and `src` is the same. So this is not yet the check that counts: that one runs on the hash, with part C's
commit in it, and has to be green whole.

## The freeze said once more, wider; one last change to a shared test file (04:38 UTC, 30 December)

Part B ran the whole suite on `90f5ab74a` and got what the lead got: 646 passed, `nor_do_two` failed, 31 ignored; the
size 1,034,808. Its cause, by elimination: part B's own two reads; an early error ends the open now.

Two changes of part D to `tests/store_full.rs` came after the frozen head (`cf351fd86`, then `5f5e65de7`: floors for the
kills in the middle and the cuts that took something, in four tests that passed without their damage). Part B's plants
run that file, so by rule 1 they begin on the head that has both. **Decided by the lead:** both go into the hash; four
tests known to be too thin are worse than a second start. Part E merges part D's `ba29b3430` on top of `e5a906a32`, and
that is the last change to a frozen file from anybody.

**Frozen for all parts from that head on:** `ceg-store/src`, the Cargo files, `tests/store_common`, and the test files
`log_*`, `log_common`, `store_names`, `store_lost`, `store_trouble`, `store_full`, `tool_commands`, `tool_common`,
`tool_expected`, `proof_all_is_well`, `proof_reserve`, `proof_full`, `proof_copied`, `proof_broken`, `index_*`. A mend of
a test goes into a new file.

**Part D, rule 8 as one list** (its runs, on `1e40967e9`): the damage was taken out of the simulator one kind at a time;
64 store tests meet a kind by name.

| taken out | tests that fail | that still pass |
|---|---|---|
| the disk is never full | 18 | 1 |
| no operation fails | 14 | 0 |
| no wrong bit | 23 | 0 |
| a kill only when the open was through | 1 | 7 |
| a power cut where all has arrived | 18 | 2 |

**Known, and not held by a number in this hash:** WHERE a cut falls. With every cut moved to the end, 11 store tests still
pass; that they cut at every place is in their loops only. The count belongs in `tests/store_common` and goes with the
round for size, first on the tests' list there.

Part D's suite on `58a016c8d`: 638 passed, 0 failed, 34 ignored; clippy in eight variants, fmt, docs ok.

## A correction to box 1's times: the row called "torn" was a lost end (04:39 UTC, 30 December)

Part E's correction of its own measurement: the row "killed, last commit torn" in the times above (and in the tables of
`50dae163f` and `90f5ab74a`) was not a torn end. 1,000 bytes were cut off the last commit AFTER it was confirmed: that is
a lost end, damage, and the open tells of it. A torn end is what a kill in the middle of a write leaves: a part of a
commit that was never confirmed, which is cut off. Counted on a small store: a torn end takes 10 syncs on `50dae163` and
9 now (so part B's sync less is where it says it is); a lost end 12 and 12. **So the numbers 23 ms warm and 88 ms cold are
those of an open that finds a lost end.** The torn end costs less by its syncs and is being timed at 1,000,000 rows by
itself; the test asserts which of the two it measures.

**The moved folder, held by a test** (`tests/proof_moved.rs`, part E's runs): where a deletion holds, all the same (17,380
of 17,380; 52,140 of 52,140 with `FULL`). Where it can come back: less never; more and true 342 to 346 (floor 250), 838
with `FULL` (floor 600); the one loss too many only in its exact shape, 24 (ceiling 30), 80 with `FULL` (ceiling 100).
Seen to fail three ways; the third only after the test was mended, for a count too low in every open looked the same on
both sides. PROOF.md states the limit with the word Windows.

## The head that part E calls complete: `38dc5c9b9` (04:42 UTC, 30 December)

**`38dc5c9b927ec6fdabcd3a0ca506cc1600941b7d` on `ceg-store/e-proof`.** Checked by the lead: the frozen head `90f5ab74a`
and the newest heads of parts B (`bf6b96b37`), C (`0e535e262`), D (`ba29b3430`) and G are ancestors. Against `90f5ab74a`,
`ceg-store/src`, the Cargo files and `tests/store_common` are the same; seven files differ: PROOF.md,
`tests/index_kept_until_noted.rs`, `tests/index_breakages.py`, `tests/proof_breakages.py`, `tests/proof_million.rs`,
`tests/proof_moved.rs` (new), `tests/store_full.rs`.

On which head each part's plants run: part B on `38dc5c9b9` (146); part C on `9990f0ae` (96 in 111 runs); part D on
`ba29b3430` (100 + 13); part E on `38dc5c9b9` (80); part G on `90f5ab74a` (98). Each counts for the hash by rule 1 if
the files its runs use are the same there; the lead runs that diff for each.

The lead's whole check runs on `38dc5c9b9` now. PROOF.md still changes with numbers, and part B's plants script comes
into the repository after its runs; the hash is named on the head that has those.

## The counted lines for the hash, as they come (from 04:51 UTC, 30 December)

| part | ran on | plain | `SHIFT=1` | rule 1, the lead's own diff against `38dc5c9b9` |
|---|---|---|---|---|
| C, the index | `9990f0ae1` | "96 planted, 96 found, 0 not found, 0 that did not fit, 0 that did not build or whose test did not run, 0 not run"; 111 of 111 runs; 50 of 50 tests pass on the sound code | the same | empty over `src`, the Cargo files, `tests/store_common`, `tests/index_common`, `tests/index_*`, `tests/proof_copied.rs`, `tests/index_breakages.py`; what differs (PROOF.md, `proof_breakages.py`, `proof_million.rs`, `proof_moved.rs`, `store_full.rs`) its script does not name |

Part D's table of rule 8 after its mends (its runs): a kill only when the open was through, 5 fail and 3 pass; a power cut
where all has arrived, 19 and 1. Of the 11 tests that pass with every cut moved to the end, two are meant to cut at the
end; the count to add in the round for size is for nine.

## Step 3, part A: the pull request is open (04:54 UTC, 30 December)

**CIRISAI/CIRISPersist#1412**, head `ceg-store/s3-part-a` `878bd9c1` (tree `009fff2d`), base `ceg-store/s5-uncalled-126`
(#1407). Step 3's counted line, one run on the head's tree: "17 planted, 17 found, 0 that did not fit, 0 not run"; with
none planted 23 tests pass. The whole suite ran on tree `dc2a40f9`, which differs from the head in one test file: ten
legs, no failure. Not seen red: the floor of 20 in `a_reading_stands_while_rows_come_that_it_did_not_ask_for` under the
plant `all`, where the test stops first at another floor; the pull request says so.

Read by the lead before opening, not run: `src/ask/touches.rs` whole; in `src/ask/seats/kept_sets.rs` how a reading is
given out, taken in and ended. Nothing wrong found.

When #1407 is merged: the base becomes `main`, `main` is merged in, the suite and the 17 plants run once more. Next of
step 3, each a small branch from part A's head: the uncounted read, the per-store states, the file doors, the withdrawal's
bytes tombstone.

## The freeze opens once more: an erasure that a kept index never hears of (04:56 UTC, 30 December)

**Found by part B's cuts with shifted seeds** (`log_killed::an_error_in_an_open_takes_no_witness_along`, `SHIFT=3`,
`KILLS=10`, one case; its runs), a fault in `src/log`, small and old:

- the last commit is an erasure, and one bit in the end of its commit is wrong;
- an open sees that and says the erasure once more, in the same place;
- that write stops before its first record is whole, by an error or because the power goes;
- the next open finds no sound record and no sound end there, takes the bytes for a commit that never was, and cuts them
  off.

**What it costs:** an index that is kept and was behind is not told that the statement is erased. Its text is gone all the
time. An index made from the beginning hears of it. In the test made for it, 78 of the places where that write can stop
did it.

**Decided by the lead: it goes in; `src` opens for this one commit and nothing else.** The layer above would take such a
statement for damaged and not for erased, and a damaged statement is what a peer mends. The mend (`05f2691bd` on
`ceg-store/b-log`; read by the lead, not run): `is_like_an_erasure` says yes also to bytes that begin like an erasure,
which only makes the open look through the marks; after a kill in the middle of an erasure the next open may read the
statements once. 48 bytes: 1,034,856, 13,720 left.

Asked of part B before the merge, by a run: what else can stand in that place (zeros, a first byte alone, old bytes mixed
with new), and whether the erasure is said again for each; the test asks that a kept index is told, at every place where
the write can stop; a plant. Asked of part E: whether its strict test compares which statements are erased, and a scene
for it. Asked of part D and part G: what the store and the tool say of such a statement.

**All plants begin again on the new frozen head**, part C's finished 96 too (its lines on `9990f0ae1` for `38dc5c9b9`
stand in the table above as a run that came before). The lead's check on `38dc5c9b9` runs to its end as an early look.

## A correction by a run: what the layer above would have seen (05:01 UTC, 30 December)

The lead had written above that the layer above would take such a statement for damaged, and that a damaged statement is
what a peer mends. **That was the lead's reading, and part D's run says otherwise** (on `src` of `90f5ab74a`: 4 rows, one
voice erased, the record of the erasure cut off, an older `confirmed`, the index from before the erasure):

| what asks | says |
|---|---|
| the log for the text (`statement`, `row`, `read`) | erased, every time; never damaged, never the row without a word. No erased text comes back |
| the index alone (`held`, `voices`, `under`, `feed`, `statements_from`, `proof`) | there and not erased; its proof is still given |
| `Store::losses`, and the open | nothing: no damage, counts 0, `statements_lost` false; the same at the second open |
| `Store::check` (feature `check`), and the tool's `check` | find it: the index has another word on whether it is erased than the log; exit 1 |

It is mended by erasing it again, or by an index made again. Not run: an erasure of a whole row, or over several
segments. Part G made the same scene on a real store: it happens at 78 of 290 places where the write can stop, the second
open said nothing but a cut of 152 bytes; `tests/tool_half_said.rs` (new) holds it, red at those 78 without the mend.

So the reason for the mend is this, and not the one given before: a list that offers what was erased, with its proof,
that nobody is told of and that does not heal, is against the erasure.

Part D, two plants not found of 47 on `ba29b3430`, both the plants and not `src` as far as looked: one took the damage
away in one of the two places an open has it from; the other is seen by part C's test and no longer by the one it names
(asked: why). A rehearsal counts what was found, not what fits.

## The mend for the half-said erasure is final: `6ac1a57da` (05:10 UTC, 30 December)

The lead's question (what else can stand in that place) showed that the first mend was not whole. Part B's table (its
runs; each kind torn in every place, four kinds of damage in the old commit, the edge of a sector in every position):

| left in the place | who makes it | tried | lost before | first mend | `6ac1a57da` |
|---|---|---|---|---|---|
| a first part of the new, then the old; or the file grown to its end | the simulator, a failed write | 29,824 | 2,496 | 0 | 0 |
| sectors by themselves, new or old | the simulator, a real disk | 1,480 | 39 | 14 | 0 |
| a sector that reads as garbage, torn in itself | a real disk only | 1,424 | 960 | 832 | 0 |
| sectors of zeros over old bytes | no file system known; a device may | 1,880 | 1,632 | 1,504 | 1,196 |

**The condition now** (read by the lead in `src/log/chain.rs` and `record.rs`, not run): asked only in the statements'
log and only where something is cut; an open looks through the statements wherever the bytes it cuts off do not begin
like a statement or the word of a tidying, or with zeros. After a kill in the middle of a statement nothing is read; after
one in the middle of an erasure the statements are read once.

**A STATED LIMIT OF THIS HASH: zeros at the beginning of that place.** They look like a commit of which nothing arrived,
which a power cut commonly leaves. Not tested on a real disk. The whole mend, a word in `confirmed` before the open writes
over the place, goes behind the round for size, second on its list.

**Its cost in time is not yet known:** the open after a kill in the middle of an erasure reads the statements once. Part
E times it at 1,000,000 rows as a row of its own; the sentence "under 50 ms after a kill" gets that exception with its
number.

Part B's runs on `6ac1a57da`: `log_killed` with `KILLS=10` for `SHIFT` 0 to 3 and with `KILLS=12` for `SHIFT` 4 to 15,
2,584,204 kills, 0 wrong; all log tests and `store_trouble` green. Size 1,034,872; 13,704 left. 147 plants.
`tests/store_half_said.rs` (new) holds the store's level: `Store::statement` said "erased" also with the fault, only
`Store::held` and the lists said "not erased".

The new frozen head: part E merges `6ac1a57da` and part G's `tests/tool_half_said.rs` on `38dc5c9b9` and names it.

## What the look costs (05:12 UTC, 30 December)

Part B's measurement (its runs; one open of the log, not of the store; 1,000,000 statements, all in the system's cache,
three runs in turn, 60 bytes left behind the end; on a container while a suite ran beside it):

| what a kill left | `38dc5c9b9` | `6ac1a57da` |
|---|---|---|
| nothing | 0.6 to 4.1 ms | 0.9 to 6.1 ms |
| the first part of a statement | 0.6 to 1.0 ms | 0.6 to 1.2 ms |
| the first part of an erasure, texts of 10 bytes, 130 MB in all | 0.6 to 0.8 ms | 171 to 195 ms |
| the same, texts of 1,003 bytes, 1.1 GB in all | 0.7 to 1.0 ms | 373 to 386 ms |

The look reads every segment of the statements from the first to the end, each record whole with its text and its
checksum, once in that open. Not in the cache it is the time to read all statements from the disk, so it grows with the
store. **So "under 50 ms after a kill" has an exception: a kill in the middle of an erasure.** The exception is older than
this mend: `38dc5c9b9` looked too where the first record of the torn erasure had arrived whole and only its end was
missing; the mend makes it hold for more of the stops. Part E times it on a real disk. The word in `confirmed` (behind
the round for size) lets the look go back to where it is needed.

The lead's check on `38dc5c9b9`, an early look only, since that head is superseded: `cargo test --no-fail-fast` 649
passed, 0 failed, 31 ignored.

**The lead's whole check on `38dc5c9b9`, RUN, whole and green** (an early look, since `src` moved after it): 649 passed,
0 failed, 31 ignored; the tests with planted-mistake hooks; clippy on four feature sets; the mac target; fmt; docs; the
size build, the store adds 1,034,808 bytes. So the tests that came on top of the frozen head (`proof_moved`, the floors
in `store_full`, part C's mended test) are green in a whole run. The check that counts runs on the new head.

## Step 2: the purge rule is built; a fault in the pass of "rows" (05:14 UTC, 30 December)

Part S (its runs): `99399078f`, whole suite on the new store, 3,484 of 3,498; only the 14 named exceptions fail. Not named
for the second commit: "rows" found a fault in its own pass, which is in that head: in a store of 333 mixed chats it
forgets its lists and reads them again, 12 hours where minutes are due; no answer is wrong. It is being mended. That is
what the measurement of a store of many chats was asked for.

`41f9b4bd3`: the record "its end was asked for, and allowed" is written after `src/ask` has judged and before the first
byte goes; a refusal writes none; where the disk does not take it the call is an error and nothing is deleted. A damaged
header with the record: the sweep carries it out again, judged anew. Without it: no sweep ends it, every door withholds
the bytes, it is in the news and in `purges_to_look_at` until the host asks. Plants and the suite on it still run.

**A known difference from SQLite, right by the rule:** on the new store a close that a power loss cut is finished by the
next sweep without a second asking, because the host had asked and was let; SQLite waits for the host. It goes into
STEP2.md, into the side-by-side table, and into the pull request's text.

## A line that is the only carrier; and 96 opens that told less (05:20 UTC, 30 December)

**Part D, `52066f830`** (its runs; no `src`, no frozen file). The plant "what the first of two opens finds is forgotten"
was found by no test of the store. The question was whether the line can change nothing since the notes, or whether there
is a scene where it is the only carrier. **There is one:** where syncs are not kept, the first open finds a segment gone,
writes it into `not-told`, then one operation fails before a mark is made; the next open has the damage from the note
only, and only this line makes the mark. Without it: `damage: [Segment log-00000001]` and `statements_lost: false`. Found
by a search over closed stores (each file hurt in 40 ways, any two in 49, every operation of an open failing in three
ways): 516 of 64,595 differ, every one after an error. New file `tests/store_opened_twice.rs`: 495 opens failed, 222 with
nothing but the note; floors; red with the plant. 101 plants.

**Seen by that search in the sound code, both only after an error in the open before:**

- **96 of 55,671:** the open after the error told of the damaged head of a segment and not yet of the hole behind it;
  the open after that told it. The index is kept there, where an undisturbed open deletes it. Less told at one open is
  red by the rule for disturbed opens. **Asked of part D at once, while `src` is open:** what such a kept index answers,
  everything compared with the store opened undisturbed. A wrong answer moves `src` in this round; else it is a stated
  limit with its count and a test.
- 58: a full disk at the first operations made the next open say that `confirmed` is lost, so something may be. Too much,
  not too little.

Part E's strict test has no two hurts at once; part D's space is wider there.

**Step 3, the uncounted read** (its runs): `991a596d`, tree `d2857937`, "13 planted, 13 found, 0 that did not fit, 0 not
run" on SQLite and Postgres; the whole suite runs, some five hours. In: `ask::blobs::has` and the question in
`own_copy_after_withdrawal`; left and named: the questions on whose answer the node signs, stores or cuts. One line has
no plant and the text says why no test reaches it (read in Verify's source, not run).

## A second change of `src` in this round: an index kept after a failed open (05:35 UTC, 30 December)

**Found by part D's search** (its runs), asked for because of the 96: a richer store (22 statements in 11 rows, 7 proofs,
facts changed and deleted, a voice and a row erased, both logs tidied, closed, on a volume that keeps no syncs), each file
hurt in 14 ways (one of them an older version of the file) and pairs of files, one operation of the open failing; 35,962
opens that failed, each compared with the same disk opened undisturbed and with what was really put.

In 2,457 the index is kept where the undisturbed open makes it again.

| those 2,457 | |
|---|---|
| the same, but for proofs | 1,833 |
| statements whose text is gone still listed as damaged or erased (the known row 4) | 619 |
| a deleted fact, where an old file of the facts had come back | 5 |
| a wrong answer | 0 |

**What is wrong is what the open tells:** in 375 of the 2,457 that open tells less than the undisturbed one: the hole
behind the head of a segment, or its end, or both; mostly `statements_lost` false and the count 0 while statements are
lost. `Store::losses` has it if asked. **If the host then closes in order, it stays so for good:** in 241 of the 375 every
later open keeps the index, the damage list is empty and `statements_lost` is false, five opens tried.

**Why:** in `distrust` the index goes where the log's open finds a loss that is new (`evidence.losses().skip(before)`).
After the failed open the loss is in the note already, so it is not new.

**Decided by the lead: it goes in, in the same round as part B's commit.** The mend, one condition: where the word of a
close is still there, no open has got through since, so what is in the note speaks of this index too:
`if !same || closed.is_some() && evidence.losses().any(|d| ..)`. With no word of a close nothing changes. Tried by part D
in a scratch tree: 0 of the 2,457 left, 0 wrong; 352 bytes less (1,034,456 against 1,034,808). A form without
`closed.is_some()` made 8 tests red. Its price: a sound index where a close could not take `not-told` away.

Asked with it: one commit for the line; a new test file, red today, with floors; the search itself in the repository as a
test that runs with `FULL`; two plants; PROOF.md. Asked of part E: why its strict test did not see it, and that kind in a
new file. Asked of part G: what the tool said of that state. Part E names the new frozen head once, with part B's
`6ac1a57da`, part G's `tests/tool_half_said.rs` and part D's final.

## Part A is green in CI; the pieces for the new frozen head (05:53 UTC, 30 December)

**CIRISAI/CIRISPersist#1412** at `878bd9c1`: 28 checks passed, 7 skipped, none failed; mergeable, no conflict with its
base `ceg-store/s5-uncalled-126`. #1406, #1407 and #1408 are open, clean and unmerged.

**The new frozen head of step 1** is not named yet; it waits for part D's final. It will be `38dc5c9b9` plus:

| part | what | `src` |
|---|---|---|
| B | `6ac1a57da` (the half-said erasure) and a PROOF.md commit; whole suite on it 664 passed, 0 failed, 31 ignored (its run) | `src/log/chain.rs`, `src/log/record.rs` |
| D | `52066f830` (`tests/store_opened_twice.rs`) and then its final: the one condition in `distrust`, a test red today, its search as a test | `src/store/mod.rs` |
| C | a fourth test in `index_kept_until_noted`, `nor_does_a_loss_of_the_log`: 45,050 errors, the index gone in 18,788, 0 wrong; green with and without part D's condition, so it does not show that fault; 97 plants in 112 runs | none |
| G | `2dbb6ba8`: `tests/tool_half_said.rs` with three tests; 101 plants | none |
| E | its own new files | none |

Part G on what the tool said of a loss that only the index knows (its runs, on a head before part D's line): `check` exit
1 for statements; one outcome of 78 with exit 0 and a note, 7 facts lost of which no open says anything any more, which is
part D's fault from the facts' side. Its search is to be kept as a test and run again on the new head.

**Three times today a plant showed that one thing is said by two ways** (part C's note has two writers in `open_log`;
part D's damage comes from the walk and from what is written down; the tool tells a place by its own reading and by the
log's walk). Where a thing is said by two ways, a plant takes both, or it proves nothing.

"Rows" (its runs): the fault in its pass is mended (`4df0aad80`: 686 s for 1,067,817 statements in 333 mixed chats, where
12 hours were due). Undecided there: 1,045,856, every one under one key alone, the rows of a family, since `chat` is one
family for all chats; under all other keys all are decided. Asked: the count by the kind of key, where a host reads it.

## Part D's final, and why the strict test did not see it (06:02 UTC, 30 December)

**Part D's final is `2c64c6086`** on `ceg-store/d-store`: `d9160b597` (the one condition in `distrust` and a line of
comment; read by the lead in its place, nothing else of `src`), `88959a5d8` (a new file `tests/store_kept_index.rs` and
plants), `2c64c6086` (PROOF.md). Its runs:

- `a_loss_that_is_noted_takes_the_index_with_it`: four scenes, 622 opens that failed. Red with the old condition: in the
  first scene 161 opens failed, 43 met the loss written down with the index and the word there, all 43 told less, and none
  of the 43 was told by either open after a close.
- `all_of_them` (ignored, `FULL=1`): 79,000 opens that failed. Old condition: 797 tell less, 568 are told by no open after
  a close. Now, `SHIFT` 0, 2 and 3: 0 less, 0 never, 0 wrong.
- The five deleted facts against an old file that came back: the undisturbed open tells of it (the segment gone,
  `facts_lost` true). No silent one.
- 103 plants in its list, 3 new ones found; some 55 of the list were not seen found since the last changes: the counted
  run shows them.

**Why part E's strict test did not see it** (its words): its wide test has such damage but never a store closed in order,
and its closed-in-order test damages only the last segment, where the word no longer fits and the index goes for that. It
was the damage, not the stop: any file that is not the last. New files of part E (its runs):

- `tests/proof_closed.rs`: closed in order, syncs not kept, every file of the log and every note but `closed` hurt in 8
  ways, the open killed or failing; 456 disks, 7,946 stopped opens. Red before the line (34 fewer told for good, 52 fewer
  at the next open, 126 values or lists that are neither those with the index nor those without it); 0 of all three with
  it. **The 126 are open:** part D's sorting found no wrong answer; part E sorts them against what was really put.
- `tests/proof_last_commit.rs`: six kinds of last commit, one wrong bit; red on the `src` of `38dc5c9b9` (40 opens forget
  the erasure), 0 on part B's mend, 828 disks, about 70,000 opens.

Part G keeps its search as `tests/tool_failed_opens.rs` (80 damages, 2,241 folders left by failed opens): red before part
D's line by one scene, the 7 lost facts on a volume with syncs; none for statements.

## The 126 sorted; what an open costs once after a kill in the middle of an erasure (06:10 UTC, 30 December)

**The 126 of part E are no wrong answer** (its sorting, on the code before part D's line): one kind, 42 segments of
statements each gone from a store closed in order where syncs are not kept, 3 stopped opens each. The undisturbed open
makes the index again, so the statements of the lost segment are in no list; after the stopped open the index was kept and
they are still listed, line for line as the undamaged store has them, their text said to be damaged and never given, the
erased ones said to be erased; and the loss is told in all 126. It is row 4 of part D's table with a whole segment gone.
The wrong ones were the other 86 (52 at the next open, 34 for good): fewer losses counted. With the line: 0 of all.
Not asked by part E's test: proofs. That a kept proof is the right one stands on part D's search alone.

**Killed in the middle of an erasure, 1,000,000 rows of 4,500 bytes (4.5 GB)**, part E's runs, 5 each in turn on a quiet
machine with 15 GB of memory, least / middle / most:

| | `38dc5c9b9` | with part B's mend |
|---|---|---|
| the first 60 bytes there, warm | 13.8 / 14.5 / 17.0 ms | 0.92 / 3.49 / 3.84 s |
| the first 60 bytes there, cold | 74.5 / 85.5 / 92.5 ms | 2.65 / 2.82 / 2.92 s |
| all but its end, warm | 1.02 / 3.74 / 3.94 s | 0.95 / 1.16 / 1.17 s |
| all but its end, cold | 3.17 / 3.32 / 3.70 s | 3.14 / 3.29 / 3.53 s |

Once: the open after it takes 21 to 28 ms warm (one of 20 was 522 ms) and 65 to 94 ms cold. Memory at most 14,904 KB. A
commit that had arrived but for its end cost this on `38dc5c9b9` already; the mend makes it so for a first part as well.
**So box 3 reads:** under 50 ms after a kill, except once after a kill in the middle of writing an erasure: then the time
to read all statements, 1 to 4 seconds here for 4.5 GB, more on a slower disk.

**Step 2** (part S's runs): `41f9b4bd3` (the purge rule), whole suite on the new store 3,485 of 3,499, only the 14 named
exceptions fail; its plants 10 of 10; "erase"'s script 101 with one that did not fit and one not found (a change to the
tests had taken away its only case), both mended, the group 20 of 20. Ruled by the lead, as a default the owner can turn,
if it is cheap: the host's newest ask counts; where the host asks for a purge's end again and is refused, the older record
that its end was allowed stands no longer, so that no purge stays in the news for good.

**The host's newest ask counts: built** (part S's word, 06:16 UTC): one write where the refusal comes back, no new kind of
record. `purge_finalize` answers `voided` and the purge stays open: the older allowance is gone, no sweep ends it,
`purge_was_looked_at` puts it away, the host can ask again. Test `the_hosts_newest_question_for_an_end_counts`, seen red
first; three plants. For the Server: `voided` also takes back an earlier allowance.

## The new frozen head is `75893a1dd` (06:25 UTC, 30 December)

**Named by part E:** `75893a1dd61873a3d5fff4c34751092060bf3fbf` on `ceg-store/e-proof`. Looked at by the lead (ancestry and
diffs, no run yet): it holds `38dc5c9b9`, part B's `6ac1a57da`, part C's `6b88c65a4`, part D's `d9160b597`, `2c64c6086`
and `45853c30a`, part G's `d6199969`. Against `38dc5c9b9`, 18 files, all under `ceg-store`:

- `src`: `src/log/chain.rs` (+3 −2), `src/log/record.rs` (+6), `src/store/mod.rs` (+2 −2), nothing else; the Cargo files and
  `tests/store_common` are the same.
- frozen test files that moved before it was named: `tests/log_killed.rs`, `tests/index_kept_until_noted.rs`,
  `tests/proof_million.rs`.
- new test files: `store_half_said`, `store_opened_twice`, `store_kept_index`, `tool_half_said`, `tool_failed_opens`,
  `proof_closed`, `proof_last_commit`.
- the plants' scripts and PROOF.md.

Part E's strict lines (its runs; on `301805b2b`, which is the head but for PROOF.md and `tests/store_kept_index.rs`):
`EVERY` on 11 disks 247,722 of 247,722, 380 told more and all true; told again 544 of 544; closed in order 25,924 of
25,924; `proof_closed` 0 of 7,946 opens tell less; `proof_last_commit` 0; `tool_failed_opens` in full green; the moved
folder with `FULL` 52,140 of 52,140 the same where a deletion is safe, and where it can come back 50,238 the same, 838 more
and true, 80 one lost end counted twice, 0 less. On the head itself: clippy three times clean.

**Not yet run on it:** the lead's whole check (starts now); every part's plants plain and with `SHIFT=1`; the whole
suite; the size; `FULL` of `proof_full` and `proof_reserve`; the five worlds; a real full volume; the long run.

**The freeze holds from here** as it is written above. Of the seven new test files, six are frozen with the head;
`tests/store_kept_index.rs` takes one more commit on top, part D's `3d323f4da` (asked for by the lead: the search asks for
every proof by its number, and whether it is the one of the statement that has it), and is frozen with that. The hash is
this head plus that commit, tests in new files, plants' scripts and PROOF.md.

## The lead's whole check on the frozen head `75893a1dd`: all green (06:57 UTC, 30 December)

**The lead's own run** (`check-step1.sh`, 06:26 to 06:57 UTC): tests ok, 661 passed, 0 failed, 34 ignored; the tests with
the feature `mistakes` ok; the lib with `mistakes` ok; clippy four times ok; the mac target ok; fmt ok; docs ok; size ok:
with the store 1,324,904, without 290,384, so **1,034,520 bytes, 14,056 left** (288 less than `38dc5c9b9`: part B's mend
cost 64, part D's gave 352 back). It is the early look; the check that counts runs on the hash.

**The parts on the same head** (their runs, so far):

| part | what | |
|---|---|---|
| B | cuts: 41,913 disks in 7 workloads where syncs are not kept; `log_killed` 740,170 kills on four seeds; size 1,034,520 | green; 147 plants began at 06:39 |
| C | the lib, all index tests and `proof_copied`, plain and `SHIFT=1`: 96 passed, 0 failed, 10 ignored | green; 97 plants in 112 runs under way |
| D | on `38b0d6af6` (the head with `3d323f4da`): proofs asked on three hosts, 27,304 / 61,568 / 60,084 given, 0 wrong | **one plant not found so far, of 23 run** |
| G | `tool_failed_opens` in full: 2,245 folders, 0 where a loss was known and a later open says nothing | green; 102 plants under way |
| E | the suite, size, `FULL`, the five worlds, 81 plants | under way |

**Part D's plant that was not found:** "what the first of two opens finds is forgotten" (the line `mended`, which was the
only carrier in one scene yesterday). Its guess, not yet shown: since the condition in `distrust`, the open after an error
deletes the index and reads the log from its beginning, and finds by itself what the line carried. It runs its search with
the plant in. Ruled: if the line still carries something, the scene becomes a test and the plant is found; if not, `src`
stays as frozen, the line goes out in the round for size, and the counted line names the plant apart, as one that no
longer has an effect.

## A test red with `FULL` only: an index made again at every open, with a reason that is not true (07:22 UTC, 30 December)

**Found by part E**, which ran `proof_full::what_an_open_told_is_told_again_until_the_host_goes_on` with `FULL=1` for the
first time (its runs; the same on `38dc5c9b9` and `50dae163f`, so it is not new): 4,849 opens had something to tell,
24,245 opens after them, 18 of these tell another reason why the index was given up, on 3 disks. Damage, counts and marks
are the same in all 18.

**The case:** statements in two segments; the first was tidied; then the second, the last, is gone, and `newest-log` and
`confirmed` with it (all three are needed). The log now ends inside a tidied segment and goes on there.
`is_inside_a_tidied` in `src/log/chain.rs` takes every index that covers a place in a tidied segment for one from a
backup, which it is not here. So every open deletes the index, makes it again and says `index_broke: Older`, after a close
in order too, until the log goes on into a new segment. Lists and values are the same at every open and the losses are
told as they should be. The price: an index made again at each of those opens, 109 s at 1,000,000 rows.

**Decided by the lead: `src` stays and the head stands.** Nothing is lost and no answer is wrong; it is a stated limit
with its cost. **The mend is first on the list behind the round for size**, before all others there, because it makes
the store say something that is not so. `tests/proof_full.rs` gets one scene-exact line, the one exception to the freeze:
the reason may be `Older` where, and only where, the last segment of the disk is a tidied one and both notes are gone;
counted, 0 in the plain run, with `FULL` a floor of 1 (so that the test goes red when the mend comes) and a ceiling. Part B
runs again, on the head with that commit, the plants whose test is in that file, and only those.

Asked of part E before PROOF.md's sentence is written: whether a plain power cut where syncs are not kept gets there (the
newest files go together, and notes fall back to an older version); the time for a phone's shape; and a list of every
test that has a `FULL` run, with the head and date of its last one.

**Part C's counted line is in** (its runs, on `75893a1dd`): 97 planted, 97 found, 0 not found, 0 that did not fit, 0 not
run; 112 of 112 runs; plain and with `SHIFT=1`. And a new file `tests/index_hides_a_loss.rs`: part D's scene held by a
second test that shares no helper with it and knows what was lost from the bytes it destroyed; 642 opens failed, 90 with
the loss noted and the index and the word there; red 270 of 270 without part D's condition. It takes two losses: one that
every open sees and one in the middle of the log; that is why part C's earlier disks, with one loss each, did not show it.

**Step 2** (part S's runs): head `7b5f150bd` with the purge rule whole; 3,487 of 3,501 on the new store; "erase" 104 of
104. A takedown lifted after the disk refused the bytes leaves a file with its bytes and without its name (on SQLite both
are gone then); the host is told by `Engine::disclosures_wanted_since` and can give the name again; the order (words
first, each in a write of its own) is that of `src/ask/takedown.rs` on both stores and stays.

## The suite under shifted seeds; rule 9; the test freeze opened once (08:10 UTC, 30 December)

**What happened between 07:20 and 08:10 UTC.** No head is named for the hash. `src` is still that of `75893a1dd`.

1. **Part D's counted run stopped** at 72 of 103 with eight plants not found. One because its line carries nothing any
   more (`mended`, 894,669 of 894,669 whole openings the same with and without it). Three because a test had no teeth,
   held now by `tests/store_unheld.rs`: a full disk uses up the tries of making the index; names of lost facts that had
   no room are not said (the old assertion was "all names, or `facts_lost`" in a scene where `facts_lost` is always
   true); an open store asks for the same number of bytes again. The sound store does all three right. Six more are open.
2. **Part B's plants** needed eight hours on one machine. Its script is in the repository now
   (`ceg-store/tests/log_breakages.py`, `f51929cb7`), and helper sessions run slices of it on machines of their own.
3. **The first helper found the suite red on the sound code under shifts**, three shifts and three tests:
   `store_names` (a floor "more than 10" met with 9 to 12; SHIFT 1, 2, 4), `log_faults` (the running store's index is one
   empty commit of 56 bytes behind the log after a refused first fact; by part B's reading the test's model; old; SHIFT
   4, 5, 6), `store_trouble` (a precondition of the test's setup; SHIFT 3). Until today the whole suite was never run
   under a shift; `SHIFT=1` was run with each part's own plants.
4. **Part E's wide test with `FULL`** on four workloads, run for the first time on the merged state: 318 of 198,322
   stopped opens differ. Six "tell less": the first is one loss counted from two sides (facts 2 undisturbed, 1 after a
   kill in one window, 3 after a later one), nothing untold, old. Of the "more": one cautious ("facts may be lost"), one a
   false alarm that stays (a store hardly begun; "facts are lost" and none was). Part E sorts all 318.
5. **`Older` where the log ends in a tidied segment**: a power cut alone gets there where the names of new files are not
   kept (12 of 14,951 where the host says so; 131 of 13,942 where it says they are kept; 0 where a volume keeps what it
   promises; 0 by the rules of Windows); 0.5 s for each such open at 17,000 rows, 109 s at 1,000,000; it ends after at
   most 14,000 rows. `src` stays; the mend is first behind the round for size.

**Rule 9: the whole suite is green on the sound code under `SHIFT` 0 to 15 before a head is named for the hash**, and
PROOF.md names the shifts it was run under and by whom.

**The freeze of test files is open once, for this and nothing else**, for each part's own test files, until the lead
closes it. `src`, the Cargo files and `tests/store_common` stay as in `75893a1dd`. Each part runs its own files under the
sixteen shifts on `ce1bb09b0`, names every red test as a floor, a precondition, a model or the store, mends the first
three kinds in one commit, and says "16 of 16". Anything that may be the store comes to the lead with its scene and no
mend. Part E merges and names the one head; every counted run is then on it, plain and with `SHIFT=1`.

**Counted lines in so far** (their runs, on `75893a1dd`): part C 97 of 97 in 112 runs, part G 102 of 102, each plain and
with `SHIFT=1`. They stand if rule 1's diff is empty for their files against the one head.

**Behind the round for size, in this order now:** the `Older` mend; one loss is one count; a mark of a loss that was none
can be taken away; then the list as it was.

## `src` moves a third time: names of lost facts that were not written down (08:18 UTC, 30 December)

**Found by part B**, which ran part E's wide test with `FULL` for one damage (the last file of the facts and all notes
gone, the index kept): 51 of 7,126 stopped opens told otherwise than an undisturbed one. Two causes in `src`:

- **(a) `src/log/mod.rs`.** Where the files and notes of a log are gone and only the index knows how far it reached, the
  new log was begun with the same segment number again. If that open is stopped, the next one compares the old index with
  the new file and says that the segment has lost its end, which is false, or counts one loss where the open at once
  counted two. The mend is one line: the new log begins behind what the index has seen.
- **(b) `src/store/found.rs` and `mod.rs`.** `not-told` may already say that an index is being made, left by an open that
  was killed at its very end. If the next open takes names of lost facts from the old index, it does not write them down,
  because the file already says so. Killed after that, the names are gone: the next open says that facts are lost and
  cannot name them. 24 of the 51. It takes two kills and a damage. The mend is one small function.

With both, in part B's run: 7,126 of 7,126 tell the same, and no names are lost. The other 14 kinds of damage have not
been run with them.

**Decided by the lead: both go in.** (b) is what this hash is for: what an open found is told at least once. (a) makes
the store say something false; by itself it would have been a stated limit, but `src` moves anyway, every plant runs
again anyway, and with it the strict test can be exact. Two commits by part B on `ce1bb09b0`, each with a test in a new
file seen red without it; part D reads (b), which is in its files, and puts the scene into its own search.

**Corrected:** the lead had passed on part E's reading that the first of the six "tell less" was one loss counted from
two sides and no fault. Part B's (a) is where the higher count came from.

**The lead's own run under a shift** (the whole suite on the sound code of `75893a1dd`, `SHIFT=1`, plain): 658 passed,
3 failed, 34 ignored. The floor in `store_names`; and two of part E's tests in the plain run: the `Older` case is met
under this shift (4 each in three ways), and the wide test has 12 of 5,510 that count more losses. Its own printed line
"7 times names of lost facts or pieces were gone" is cause (b), counted by the test and let pass.

**The new frozen head** is named by part E when these are in: part B's two commits and its mended `log_faults`, part D's
yes to (b) and its store tests under the shifts (`99bdae839` for `store_names`), every part's "16 of 16", part E's own
wide test green with what is left named and counted, and part B's script `f51929cb7`. Every plant of every part runs
again on it, parts C and G too.

**And (c), from part E's sorting** (271,013 stopped opens on the `src` of `75893a1dd`, 1,166 that differ): about 17 where
the stopped open mends the end of the log before it writes down what it found; the kept index then fits again and the
next open never tells that damage. A reader sees "damaged"; the host that goes by what an open says never hears of it.
That is "told less", and it goes into this round as a third commit, if part B finds it to be what part E says.

Part E's kinds, for what is left after the mends: "may be lost" after the index was deleted and the open stopped before
the new one was there (by far the most; cautious, stays); the false alarm that stays (339 of 1,166, only on a store
hardly begun that lost its only segment of statements; a stated fault, behind the round for size); `Older` (6); more
told that is true of the bytes. A stronger question goes into part E's test for good: every statement and fact that the
store had before it was hurt is there, or reads as damaged, or is covered by "lost", and a stopped open is no worse in
that than an undisturbed one. 12 of 271,013 looked like a silent loss and are none.

**Added to rule 8 (08:32 UTC), from part G:** before a floor is set or lowered, the count is measured with its damage
taken out, under all sixteen shifts; the floor stands above the highest of those and well below the least with the
damage, and both rows of numbers stand in the commit. Part G's floor under `SHIFT=11` ("more than 20 of 400", met with
exactly 20) would have been green at 10 without the damage it counts (8 to 21); the scene was made richer and the floor
put up to 40 (`40d915326`, `tests/tool_sim.rs` only). Part D's floor in `store_names`: `99bdae839`.

## A fact gone without a word, and a gap in every search (08:34 UTC, 30 December)

**Found by part D**, on the sound code with part B's (a) and (b), when asked "is there a third place like (b)?":

- 60 facts in 7 segments, closed in order. One segment of the facts is lost.
- An open makes the index again. It asks the old index for the names of what is lost and writes them down, with the word
  that it has asked. It is killed behind that.
- A second segment of the facts is lost.
- The next open makes the index again and succeeds. It says that no facts are lost, counts 0, and the facts of the second
  segment read as "not there", not as damaged. 52 of 97 kills.

Why, by reading: the names are asked of an index only if the note does not yet say "asked"; the note says so from before
the second loss, so the names of the first loss are taken for all there are. Old by reading; not yet run on `38dc5c9b9`.

**(d), decided: it is mended in this round**, by part D, as a commit of its own with a test seen red without it; part B
reads it from the log's side.

**The gap:** in every search of step 1 all damage is there before the first open. None hurts the store again between a
stopped open and the next one. So:

- **A second search**: hurt, stop, hurt, open. In part D's search, in part E's wide test (by its stronger question,
  against the bytes: every statement and fact from before the first hurt is there, or reads as damaged, or is covered by
  "lost"), and in part B's log tests. Each must be red without (b) and without (d).
- **A list, by reading, today**: every word that an earlier open wrote down and a later one takes as "already known"
  (`asked`, "being made", the names, `closed`, `confirmed`, `newest-log`, `newest-own`, `tidying`, the index's place):
  who trusts it for what, and what a loss between the two opens does. Parts B and D.

The new frozen head waits for (a), (b), (c), (d), that list, every part's sixteen shifts, and part E's wide test green.

**Seen a second way (08:44 UTC):** part E's new test `tests/proof_hurt_twice.rs` (a store hurt, an open stopped, the
store hurt again, then opened; every answer compared with what was put) finds (d) by itself: 180 silent of 15,784 opens
after a second hurt, every one "a fact is not there"; no statement silent, nothing reads otherwise than it was put, no
erased statement back; 0 silent after one hurt alone. Part D's mend must bring all 180 to 0.

**(c), by part B's reading:** the index covers the log up to a place; the end record right before it is damaged and
unconfirmed bytes lie behind it. The undisturbed open finds that the index does not fit, makes it anew and the walk tells
the hole; an open after a stopped one finds the unconfirmed bytes cut, the place is now the end of the file, the same
index fits, and nothing is told. The lead's call: tell it at both, by always asking for a sound end before the index's
place (one small read), if that is small; else part B's way (the cut cannot change the answer, the hole is told at
neither) as a stated limit that `check` covers.

**(e), found by part C under `SHIFT=7` (08:51 UTC):** a flush of the index has returned, the process is killed, and the
next open that compares all sums refuses the sound index. redb sets a shorter length after its sync; the index's layer
cut the file at once, while its own head, which holds the length and the sum of the sums, goes out only with the next
sync. 29 of 6,000 flushes in a work that makes the index longer and shorter all the time. No wrong answer: a sound index
is thrown away, made again (13 s for a million rows), and its proofs are gone; in a program that ends on a panic, on a
volume that keeps syncs. It needs only a kill, no damage. The lead's call: it goes into this move of `src` if it stays
small (`src/index/blocks.rs` only); else a stated limit with a counted exception, behind the round for size.

**(c) settled (08:55 UTC), part B's way:** the answer whether the index fits is asked for the end that the log has after
the cut; three lines in `src/log/chain.rs`. Asking for a sound end before the index's place at every open, the lead's
first wish, would make the index anew at every open for one wrong bit in the last end record. So a **stated limit**:
damage in the last end record before the place that the index covers is told by no open that keeps its index (before
this commit the first open told it once and a later one never); a reader of a damaged record gets "damaged"; `check`
exits 1 and names it. Behind the round for size: such damage is told once, by a word in `not-told` written before the cut.

**Three tests saw a fault today and let it pass:** part E's wide test counted "names of lost facts were gone" and went
on; an assertion of part D's ended in an "or" whose one side was always true; part B's `log_killed` counted "the index
fits again" as better. So every part lists, by reading, every branch in its tests that lets a difference pass, with what
proves each case to be of the kind it is taken for; a number that is only printed is asserted or taken out.

**Part E's wide count with (a) and (b) in (08:54 UTC; `FULL`, 15 damages, 4 workloads, 304,329 stopped opens):** names of
lost facts gone 162 to 0; one loss counted 1, 2 or 3 times 51 to 0; "may be lost" 357 to 35 (most of those were (b), not
caution); the false alarm of a store hardly begun 188; `Older` 20; told less by (c) 19, waiting for its commit; more and
true of the bytes 19; not explained 0; silent 0.

**The lead's own runs of the whole suite on the sound code of `75893a1dd` under shifts (plain, 34 ignored each):**

| `SHIFT` | passed | failed | which |
|---|---|---|---|
| 1 | 658 | 3 | `store_names` (floor); the wide test's two in `proof_full` (the faults (a) and (b), and `Older` met in the plain run) |
| 2 | 659 | 2 | `store_names`; the wide test |
| 3 | 654 | 7 | the wide test's two; `store_trouble` (precondition); `store_deleted::nor_after_a_power_cut` (the test takes a border behind the end of a cut file); `proof_hurt::records_that_became_zeros_are_told_of`, twice (the scene has too few segments of facts); `proof_few_syncs::a_few_syncs_give_no_wrong_answer` |

The last one is not yet sorted and may be the store: a volume that does one sync of three and says so, the power goes,
one bit in a head of the index is wrong; the store uses the index, a list has a statement with it that it has not
without it, neither open tells of a loss, and `check` finds that the index is not the log's. One disk of 1,105. With
parts E and C.

The helper's run under `SHIFT=9` on the same code: 658 passed, 3 failed: the wide test, `log_faults` (the model, since
mended), `index_sim::a_power_cut_leaves_an_earlier_commit_whole` (in one workload no file got shorter).

**State at 09:10 UTC.** `src` gets five small mends in this round: (a) `aea5266be` and (b) `9e1db71f9` are committed on
`ceg-store/b-log` and read by the lead; (c) is written by part B; (d) is being written by part D; (e) by part C if it
stays small. Sizes so far: (a) 80 bytes, (b) 48; 13,928 left under the limit before (c), (d), (e). Because `src` moves,
every counted line runs again on the new head, parts C and G too. The new frozen head is named by part E when these are
in: the five commits, each with a test seen red without it and read by a second part; the lists by reading (words that an
earlier open wrote and a later one trusts; branches in tests that let a difference pass); every part's own test files
green under `SHIFT` 0 to 15 with its floors measured both ways; part E's wide test, its stronger question and the second
hurt green with each kind named and counted; part B's script `f51929cb7`; and what `proof_few_syncs` under `SHIFT=3`
turns out to be.

## (d) is in: a later loss is not covered by the names of an earlier one (09:16 UTC, 30 December)

**Part D's commit `1bf68abca`**, on part B's `0e7e422c6` (which has (a) and (b)); `ceg-store/d-store` is at `2c3862e17`.
Read by the lead, not run by the lead. The note's reader remembers how many damages stood when the index was asked for
names; a loss of facts that stands behind them was not known then. For such a one the index that is there now is asked
as far as it goes and its names are added; where there is none to ask, the names of the note stay and the store says
that facts are lost.

Part D's runs: `tests/store_two_losses.rs` (hurt, stopped, hurt, stopped, open) with `FULL`: 285,792 opens, 0 silent,
0 with fewer names; red without (d) with 363 silent of 17,176, and without (b) with 40 that have fewer names; the same
363 on `38dc5c9b9`, so the fault is not of today. Part E's `proof_hurt_twice`: from 180 silent to 0 of 15,784, and 0 of
16,200 with `SHIFT=1`. One exception, counted: where syncs are not kept, 1,217 of the 285,792 have fewer names than an
undisturbed open and say that facts are lost.

Sizes with (a), (b), (d): 1,035,768; 12,808 left under the limit. (d) costs 1,120 bytes.

**Words that an earlier open wrote and a later one trusts, the store's half (part D, by reading):** ten. Two were (b)
and (d). One is open and stays a stated limit: where the note says that an index is being made and the index that is
there is damaged later, an open can give no reason why the index was given up, or the next one gives none where this
one gave it; no fact, statement or name hangs on it. Three are stated limits already (a hole behind what the index
covers is told by reads and by `check`, not by an open that keeps the index; the note's own damage). The others are
sound, or touch only a count. The log's half is part B's.

**The lead's run under `SHIFT=3`, the case that was not sorted, made small by part E:** an index that the store believes
has a wrong entry: a statement is called "not erased" though the word of its erasure stands in the log before the
index's place, and one list has its row too much. The erased text is not served; all values are right; `check` finds
it; no open tells it. A volume that does one sync of three and says so, a power cut, and one wrong bit in a head of the
index, on one disk of 1,105. Whether it is the store or the stated chance of such a volume is with part C. PROOF.md's
sentence that none of 410,427 disks gave a wrong index does not stand as written.

**Step 2:** all tests of the new store now draw from one place and run under `SHIFT` 0 to 15; "rows" had two red of 51,
neither by the store, mended. A test of hurt, stop, hurt is being written there too. By "rows"' reading, an erasure of an
agent's traces leaves the body of a trace whose statement is damaged, and the call does not say so; the news does. An
erasure that was asked for and could not be done for a row is to be said by the call. There is no cap in that read.

**(c) is pushed** (`8fb342507`, tests `3885dfa30`, 160 bytes), and **(e) is written** (part C: the head with the shorter
length is written and synced, then the file is cut; 64 bytes; two tests in `tests/index_shorter.rs`, red on the old code
with plain seeds; not yet committed).

**(f), found by part B with a second hurt in its own new test (09:20 UTC):** the last commit is a confirmed statement
that the index has; one wrong byte in its end record, the newest word in `confirmed` behind or damaged, and a torn write
behind it. The open found no sound end at the index's place, did not believe the index, and cut the statement off as
never confirmed: it told the bytes it cut, no damage and no loss, and the statement was gone. No stopped open is needed
for it. Old. The mend, in `Chain::open`: nothing that the index has seen is cut off. Decided: it goes into this round as
a commit of its own. A limit that stays: where the last commit is damaged, the only sound words in `confirmed` are older
and no index has it, it is cut off without the word "lost" (1 to 17 of 32,000 opens in part B's test).

**The `SHIFT=3` case sorted (part C, 09:19 UTC): the word of a close that comes back.** Not the index, and not the bit.
The volume does not keep syncs and says so. After a close in order the next session took the word of the close away,
appended the record of an erasure at the end of the log, and blanked the statement in place in an older file. The power
went: the word of the close is back, the record at the end is lost, the change in place is kept. The index's place, the
word of the close and the end of the log agree, so the close is believed, and its index calls the statement not erased
and lists its row. The text is not served. `check` finds it. The lead's default: a stated limit of such a volume, since
no order of writes can make the word of a close safe there against a change in place in an older file; parts B and D say
whether a sound small mend exists and whether any door can serve erased text in that state.

**The store's half of that case, by part D's reading (09:27 UTC):** the lead's sentence holds, "as long as older files
are changed in place". With that index believed, `held`, `voices`, `feed`, `under`, `namers` and `room` call a statement
erased since "not erased", `statements_from` names it and its proof is given; `statement`, `row` and `read` say "erased"
and give no text; no door gives the erased text; a fact changed or deleted since reads as "damaged"; no value older than
the log's is given. An `erase` asked once more, or a `put`, sets it right. Two ways would be sound and neither is small:
never believe an index on such a volume (a new index and all proofs at every open), or write an erasure as a new file. A
stated limit; the read that meets it and gives the index up comes behind the round for size. Part B owes the log's half.

**Step 2: doors that delete, and a statement that cannot be read ("rows", 09:44 UTC).** Seen in a run on the new store:
an agent's traces are erased, one trace's statement is damaged, the call answers `Ok` with zeros and the body is still
held; the news names the statement; when the trace is offered again and the call made once more, the body goes. By
reading only: the withdrawal sweep and the two scans of withdrawn words pass a damaged withdrawal over and count it
nowhere; the takedown sweep tells it; and at the end of a steward's purge a damaged ruling that reversed the purge is
passed over, so the purge counts as standing and its rows and bytes are deleted. Two rules, decided by the lead:
a door that was asked to delete and passes a row over because its statement cannot be read says so in what it returns;
and a delete that rests on "no row says otherwise" does not go on while a row that could say otherwise cannot be read.
"rows" runs the purge's end first and lists every place of that shape; part S mends each with a test seen red and a
plant, before its second commit. The lists that delete nothing follow the earlier decision that a damaged statement
counts as missing; whether a damaged row that withholds or revokes should count as in force is the owner's to say.

**(f) is pushed, and the same commit holds two more (09:46 UTC).** Part B's head `1f0a1ff33` on `ceg-store/b-log` holds
(a), (b), (c), (d), (f) and part D's tests; part C's (e) comes on top. The commit `2ef48bad7` holds three changes, each
named in its message: (f) what the index has seen is not cut off; (c) made whole, since with five times the stopped
opens three more causes of "the index did not fit and fits now" showed: an index does not fit if a sound record goes over
its place, or the place is in a tidied segment or behind the file's end, and else it fits; and (g) on a full disk an
erasure, or the word of a tidying, that was to be said again was cut off after the first try and before the try with the
reserve, and a kill between the two forgot it. The lead has read the `src` of all of it and asked four things of (g) and
(f). Size with (a), (b), (c), (d), (f), (g): 1,035,976, so 12,600 bytes are left; with (e) some 12,536.

**The word of a close that comes back is a stated limit (decided 09:50 UTC).** Parts B and D agree, by reading. What is
changed in place in an older file after a close: a statement that is erased, by row or by voice; an old value of a fact
that is changed or deleted; a damaged place that is written over; the file of a removed piece. With the index of the old
close believed, the statement is called not erased by the calls that ask the index alone, and a read says "erased" and
gives no text; a fact or piece changed since reads as damaged. No door gives the erased text. Part E writes the counted
exception that proves each case from the disk; the read that meets it and gives the index up is behind the round for size.

**The lead's survey on the tree with (a) and (b) only, `SHIFT=4`, whole:** 665 passed, 2 failed, 34 ignored: the wide
test (1 of 5,256: another reason why the index was given up) and the `Older` case. The survey now runs on a local merge of
`1f0a1ff33`, `fd972d46e` and `14bb7ebef` under `SHIFT` 5 to 8 and 4.

**What the reading for branches that let a difference pass has found so far.** Part G: `tool_sim::a_wrong_bit_is_found`
let a bit pass that `check` did not see if a byte within three of it was zero, and was green with the tool made silent
about a damaged mark; it now asks the format, and four plants for the mended branches are found (106 in its list). The
tool reads the log through the library's own open, so on the old code its `export` left a confirmed statement out on the
scene of (f) and exited 0; its scene becomes a test on (f). Part C: `proof_copied` let a copied folder pass if its open
told of anything; asked by kind, 3 of 7,080 folders (six seeds) have own facts gone where only "statements are lost" is
said. Open: the scene is being traced, and whether a power cut on a volume that does not keep the names of new files can
leave the same folder; if only a copy can, it is a stated limit of a copy with a counted exception. Part D: one plant
aimed at a test whose comparison excused 3,987 of 4,309 opens; it aims at another test now. Part E is asked whether its
stronger question asks "covered by lost" by kind.

**Helper 1** left the old head (its last whole table: `SHIFT=10`, 654 passed, 7 failed, all of known kinds but one
precondition in `store_basic`) and runs part D's store tests on `46043ff90` under `SHIFT` 8 to 15; part D runs 0 to 7.


## 30 December, 09:54 to 10:28 UTC, in the order it came

Read to the end: the first paragraph held for two minutes.

**`ceg-store/c-index` at `6aac23b0a`** holds part B's `1f0a1ff33` and part C's (e), `bb2dac8f8`: the head of the index's
file with the shorter length is synced, and then the file is cut (64 bytes; two tests red without it and green with it
under `SHIFT` 0 to 15). The lead has read the `src` of each of the seven; none is run by the lead yet. Against `75893a1dd`
the tree differs in `src/index/blocks.rs`, `src/log/chain.rs`, `src/log/mod.rs`, `src/store/found.rs` and
`src/store/mod.rs`, and in no Cargo file. No head is named: part D's and part G's newest tests are not in it, and each
part's sixteen shifts and plants on it are owed.

**The copied folder, traced by part C.** A tidying of facts writes `newest-own`, which names the new segment, before
`own-first` gives up the old ones. A copy of a running store can hold the old `newest-own` beside the new `own-first`
and no new segment: facts are gone and only "statements are lost" is said. A power cut cannot leave that where syncs of
files that were there are kept (0 of 9,247 cuts behind every operation of the step). Decided: a stated limit of a copy,
with a counted exception proved from the folder. A volume that loses syncs could leave the same with no word at all, by
part C's reading; part E runs it on volumes that keep few syncs, and part B reads whether `own-first` can name the newest
segment. Not decided.

**A host can choose not to believe an index where syncs are not kept, today (part D, by reading):** only `close` writes
the word of a close; a host that drops the store there, with a `flush` before, gets a new index from the log at the next
open. A field in the settings for it would change the contract and waits for after the tag.

**Step 2:** part S's test of a second hurt is green on its base (915 disks, 0 silent) and is no third witness of (d).
Its shifts found no fault of the store. The end of a steward's purge is mended first, as an error inside a call that
deletes where a row that names the act cannot be read. Helper 2 runs half of "beside"'s shifts.

**09:56 UTC: (c) made whole, as pushed in `2ef48bad7`, is wrong, and nothing that ran on a tree with it counts**
(`1f0a1ff33`, `6aac23b0a`, `e265ba4ca`). Its rule asks whether a sound record goes over the index's place, and in an
open that look reads an empty range of the last segment: any place in the last segment fits, so an index that does not
belong would be believed. Found by part B itself when it ran all its files (`log_basic::an_index_that_does_not_fit` is
red with every shift); it had pushed after the tests near the mend only. The lead had read that code and had not seen
it. (a), (b), (d) and (e) stand; (f) and (g) are shown again with the mend, as three commits.

**A rule for every part from here on:** no commit that touches `src` is pushed before all of the part's own test files
have run on it, plain at the least, and its message says so with the counts.

**The fault is used as a plant:** every part says which of its tests go red on the faulty tree. A search that stays
green there does not see an index that is believed though it does not fit.

**(h), proposed by part D for the copied folder (10:00 UTC):** today an index that is given up is asked for the names
of facts only if a loss of facts is known already. In part C's scene none is known, the index goes because of the
statements, and with it the only one that knew those facts. The mend, some four lines in `lost_names`: an index that is
about to go is always asked, and facts that it has and the log has not are named. In a scratch tree `proof_copied` with
six seeds went from 3 silent folders to 0. The lead said yes if the numbers hold: on part D's own base, with a test of
its own, the cost at a million rows, and what an index of another history then names. Where the index is gone too,
nothing can tell it: that stays a stated limit.

**Who saw the fault of `2ef48bad7`.** Part B's `log_basic::an_index_that_does_not_fit`, also in the lead's own run of
the whole suite on a merge with it (`SHIFT=5`). Part G's tests did not: they had an index of another store, by its salt,
and none of another time whose place lies inside a record. It has made that scene a test for both logs (a closed store
is copied, both copies go on, the log of one beside the index of the other): the place inside a record, behind the end,
and by chance at the end of a commit. The tool's `check` named the wrong index even with the fault, for it compares
what is in the index, where the store asks only for its place.

**A limit that is old and now stated (decided 10:02 UTC, on a condition):** the index of another copy of the same store,
whose place happens to be the end of a commit in this log, is believed by the store; `check` tells it. The condition:
part G shows for every door that nothing of another statement or fact is served under a name or number. First on the
list behind the round for size: the index keeps the checksum of the last end record that it covers, so that whether it
fits is a matter of what is there and not of where.

**Step 2, the end of a steward's purge, seen in a run ("rows", 10:08 UTC):** with the ruling that reverses the purge
whole, the end is refused and the bytes stay; with that ruling's statement damaged the call answers `Ok`, and the bytes
and rows are gone; the news names the damaged statement. Part S mends it as an error inside the call.
And 21,000 traces of three agents: after the erasure of one agent 7,000, 0 and 7,000 bodies are left on both stores.

**Old facts where syncs are lost (part E's new test, 10:08 UTC; on a tree with the faulty (c), to be run again):** 40
facts closed on a sound volume, then tidyings and cuts on a volume that keeps one sync of 2, 3, 5 or 9. With every sync
done, 0 of 5,848 disks lose an old fact. Where the volume says that it keeps none, 3,544 of 10,080 disks have an old
fact gone, and 10 of them without the word that facts are lost (a damaged record in the own log is told). Where the
volume lies, 2,087 of 9,040, none without the word. So a tidying moves old facts, and what it moves is as unsafe there as
what is new: a stated limit so far, in words of its own. Asked: the same on a volume that keeps every sync of a file and
not the names of new files, the same for statements, and whether anything old is lost there without a tidying. The ten
are with part D.

**What the store serves with the index of another copy (part G, a run, 10:09 UTC):** nothing of another statement or
fact, ever. What only the other history has reads as damaged. What only this log has reads as if it were not there, and
an erasure of it answers with the count 0 while its text stays, until the index is deleted and made again; `check`
tells it. A stated limit for files that were mixed by hand, with that sentence in it. Whether a volume that loses syncs
can give the same with no copy is asked of part B; if it can, the checksum of the last end record in the index (four
bytes for each log, by part G's reading) is weighed for this round.

**Step 3, the uncounted read, is a pull request: CIRISAI/CIRISPersist#1413** (10:13 UTC), on top of #1412; head
`50fb34050` on `ceg-store/s3-uncounted-read`, the tree `d2857937` that step 3 ran its suite and its 13 plants on
("13 planted, 13 found, 0 that did not fit, 0 not run", SQLite and Postgres 16). The lead applied the four patches,
compared the tree and read the `src` changes; the lead ran nothing. `BlobStorage` gains `chunk_manifest` and
`holds_blob`, both with a default, so the new store of step 2 builds as it is.

**The place alone does not tell that an index belongs to a log (part C's `index_fork`, 10:15 UTC).** Two stores begin
as copies of one and work on apart; the index of one is put beside the log of the other; the salt is the same. Of 2,880
such indexes for each of three shifts, believed and wrong: 728, 676, 693 with the fault of `2ef48bad7`; 24, 25, 15 with
the rule as it was before today, which also says yes where a sound record begins, and an end record begins in the
middle of a commit; and 34, 6, 23 where a commit of this log happens to end at just that place. None of part C's or
part G's earlier tests had an index of another history, so none saw the fault. Decided: the first kind is a fault and is
mended with (c): yes where a sound end record ends at the place or the place is the header's end; no where a sound
record goes over it or a sound record that is no end record ends there; what is left is "nothing sound can be read
before the place". Decided at 10:22 UTC for the second kind: a stated limit for files mixed by hand in this round, unless part B shows
that a volume can give it with no copy. The checksum of the last end record kept in the index (part C, by reading: 300 to
700 bytes, a new field in `Commit`, a contract change for three parts, and a choice about old indexes) is first on the
list behind the size round. If a volume can give it, part C's cheaper way goes in this round, in the store: the index's
newest statement is asked of the log, and a sound record with another id at its place, or one that goes over it, says
that the index is not of this log; it does not see copies that differ only in erasures, facts or moves. (f) and (g)
come as commits of their own.

**`proof_broken` under SHIFT=5** (one disk of 4,791: a short write into the index, the process ends, a later call meets
a damaged record of the index) is red on `75893a1dd` too, so it is older than today's mends. The test hurts bits of the
index by itself; parts E and C say whether the damage met is the test's own.

**Step 2, deletes that rest on "no row says otherwise" ("rows", 10:18 UTC, each seen in a run on the new store):**
three ends delete for good where a row that would stop them is damaged, and delete nothing where it is whole: the end of
a steward's purge, the end of a takedown, and the end of a report that nobody defended. There are two places: a read by
the family's list, and the reads over a notice, which leave a damaged row out though the index still knows it. Decided:
all three are mended before step 2's second commit, as an error of the deleting call; a row that lapses short of its
count where a voice is damaged waits and is told. What the index knows of a damaged row (family, author, signer, target,
the rows it names) it knows only until it is made again; after that only the word that statements are lost is left, and
part S says what a deleting call does then.

**10:27 UTC: (c) by the rule is written and measured (part B, not pushed yet):** on part C's `index_fork`, believed where
no commit ends: 0, 0, 0 of 2,880 (24, 25, 15 with the rule as it was); where a commit ends by chance: 34, 6, 23, the
stated limit. Part G found the place in the middle of a commit kept on `75893a1dd` too: it is old. Decided: part B
pushes the rule, (f) mended and (g) as three commits once the whole suite is green on the head of the three. An end
record holds nothing of its commit's contents (part B), so its checksum would not tell two copies apart; the entry
behind the size round is now "the index keeps a word of the last commit's contents": a checksum over the checksums of
that commit's heads, or the newest statement's id asked of the log. By part B's reading a volume that loses syncs does
not come to the limit without a copy: the first open sees an index whose place is behind the end and makes it again,
and with (f) the log goes on in a new segment. With (f), what is left of a torn commit that only the index knows of
stays and is told as a hole beside the lost end; three tests of `store_full` had "something was cut" as their premise
and part B changed it; part D reads that change and owns it.

**`proof_broken` under SHIFT=5 is the test's own damage (part C, measured):** nine blocks of the index differ from what
the store wrote, each by one bit that the test put there; the store ended by the short write before it had read them.
The stated limit of a damaged block that is found late. Part E mends the test, with the exception proved from the
record of writes and counted.

**Step 2:** "rows" pushed three tests that are red until part S's mend (`7fab071c1`). Two more cases by the same rule,
seen in runs: a row short of its count lapses though one of its voices is damaged; and a cut that rests on a
withdrawal goes on though a row about its signer is damaged. Both wait and are told after the mend.

## 30 December, 10:28 to 15:55 UTC, in the order it came

**Part E's wide test did not see the fault of `2ef48bad7` either** (10:36 UTC: 99,551 of 99,619 the same on the faulty
tree): every index in it is of the same history as its log. So of all searches, only part B's own `log_basic` test and
the two made today (part G's scene, part C's `index_fork`) see an index that is believed though it does not belong.
`proof_broken` is mended in the test: the error is let through only where it names a block that the test itself hurt.
One sentence of PROOF.md was too strong and is put right: a damaged block of the index that only `check` reads is told
by `check` each time and mended by nothing; a read that meets it makes the index anew.

**Part B's three commits are made and not pushed (10:57 UTC); its whole suite runs on their head.** The new rule's
other half, measured in `log_hurt_again`: an index is believed that the rule before did not believe 17 to 47 times in a
run under each of the sixteen shifts, and each time every statement and fact reads as what was put, as damaged, or a
loss of its kind is told. The look that the rule adds costs 71 ms for a full segment of 64 MB only where the end record
before the place is damaged, and nothing on a sound store. The words that the log trusts from an earlier open are
listed; `own-first` is the one that can hide a later loss: where syncs are not kept, a tidying of facts can lose facts
that were on the disk before it, and an open may not say so (a stated limit). Asked before the head is named: when the
bytes of a hole that (f) leaves in the file go, and what an erasure of a row in such a hole answers.

**The whole suite on what stands ((a), (b), (d), (e)), sound code:** `SHIFT=5` (helper 1): 666 passed, 8 failed, 35
ignored; `SHIFT=6` (the lead): 672 passed, 3 failed, 35 ignored. Every red test is one of part E's or a known
precondition of part C's: floors, preconditions, a ceiling of 0 for a known case, and a test that met its own damage.
No test of the log, the index, the store or the tool is red.

**Why (c) and (f) are needed, from a test that is not part B's (part E, 10:59 UTC).** `proof_last_commit` had a blind
spot: its "kept" index had never seen the last commit. Mended, it is red on what stands without (c), (f) and (g) in all
six kinds of last commit: with a put, one wrong bit in the end record of the last commit, `confirmed` one word behind
and a torn write behind it, an open that nothing disturbed cuts the statement off and tells no loss (4 times), and some
250 times after a stopped open. With (c) and (f) it is 0 of all. Part E's files did not see the fault of `2ef48bad7`
either (the lib and 26 files green on the faulty tree); its wide test now has a step with the index of a parted copy,
and a small test of its own (`proof_other_index`) beside part C's `index_fork`.

**(h) is pushed: `ff6cd22ba` on `ceg-store/d-store` (part D, 11:01 UTC), one commit on `262625a53`.** `lost_names` asks
an index that is about to go for the facts that the log no longer has, whatever the reason; and a value that was
overwritten, whose newer one is lost, is no longer taken for a deletion. Part C's strict `proof_copied` on it: 0 of
7,080 folders under each of the sixteen shifts (3 to 16 before), 0 of 28,320 with 24 seeds. 480 bytes; half a second
more at 1,000,000 facts where an index is made again, nothing where it is kept; 4 planted, 4 found. The lead read the
`src` and ran nothing. Open: that no fact is named which is there, where an index is given up and nothing is lost; two
plants of the store that no test finds get a test each or a judgement by hand. The whole suite runs on a local merge
with it (the lead, `SHIFT` 7 to 10; helper 1, 0 to 3), and helper 3 runs the store tests under all sixteen.

**Old data and a tidying where the volume does not keep names (part E, 11:03 UTC, `src` of `262625a53`).** 40 facts and
40 statements are closed on a sound volume; then other hosts work on, with a power cut at every 7th operation. Without
any tidying nothing old is lost on any host. With a tidying: 0 of 1,760 disks where every sync and name is kept; on a
volume that keeps every sync of a file and not the names of new files, and says so, old facts are gone on 566 of 1,888
disks and old statements on 72, and the open says so each time; 90 more do not open without leave. Where one sync of
2, 3 or 9 is kept, 466 to 552 disks have old facts gone, and 12 disks in all say nothing (with part D, to be run again
with (h)). A stated limit in this round, with these numbers. For after the hash, and the owner's to say: a tidying on
such a volume gives up the old files only once an open has seen the new ones, or the store does not tidy there unless
the host asks.

**Which volumes this is about (part E, 11:08 UTC, by reading `src/files/system.rs`):** Linux, macOS, Android and iOS on
their own file systems sync the folder and are called Synced: the limits for lost names do not apply there. Windows is
called Synced on the assumption, stated in the file, that syncing a file keeps its name; no power cut was tried.
BestEffort is said only where a folder could not be synced (some network shares and stores behind FUSE; none was
tried). The simulator's volume never keeps a name: the worst case, so "3 in 10" is no number of a real volume. Part E
adds the row of a volume that loses names and says Synced. With (h) the 12 silent disks are the same 12: the index is
not trusted there (BestEffort and no word of a close) and is deleted unread; part D says whether such an index may
still be asked for names. The 90 disks that do not open without leave say that the log of own facts is lost whole,
though 4 to 7 of its older files are there: `own-first` names a segment whose name was lost. Asked of part B, for
after its push: whether an open could read the files before `own-first` then.

**(h) as pushed in `ff6cd22ba` names too much, and is not taken (part D, 11:12 UTC, found by the lead's question
whether any fact is named that is there).** Where an index is given up and nothing is lost, a fact that was changed
after that index's last flush counted as one that only the index has: the fact reads right, but the note that the index
has names which the log has not is written, and would become a false "facts are lost" later. The test had asked that no
lost fact is missing, and not the other side. The mend is written and a test for the other side with it (192 opens);
part D runs all its files before it pushes. Until the new hash the helpers' runs on `ff6cd22ba` count as a plant only:
which tests see a false alarm.

**(h) counted by part C on a tree of its own (11:15 UTC):** the strict `proof_copied` 0 of 7,080 folders under each of
the sixteen. A new test, `index_given_up`: where nothing of the facts is lost and an index is given up for a new rule,
two damaged heads, a damaged block, a missing segment of statements or a damaged statement, no fact that is there reads
as damaged. With an older index put beside a newer log, 7 disks under one shift name a piece that was removed since and
whose removal the log has tidied away: the price of (h), for a file put back by hand; kept, with a counted exception.
A condition added for (h): an open at which an index named facts that the log has not says so in what it returns; in
those 7 it says nothing and only the read says "damaged".

**Step 2: the deletes that rest on "no row says otherwise" are mended (part S, `37f67bdd2`, 11:16 UTC),** in one
place of the new store: a call that deletes notes every damaged statement that any of its reads met. The three ends
are held back and name the rows; a cut waits where the row that ended its signer's key, or the assent to it, is
damaged; a row with a damaged voice does not lapse; the erasure of an agent's traces erases all it can read and then
answers with an error that names a row. After an index was made again, no purge ends while statements are lost until
the host has said that it looked (`lost_statements_were_looked_at`); decided: a cut by a withdrawal waits for the same
call. A held, damaged statement that is offered again is written back where the offered bytes give the held id
("erase" builds it). Against its first named commit the branch changes, outside the new store's folder, `src/engine.rs`
(two doors behind the feature `ceg`) and two test files of `src/ask` (ten tests that now run on whichever store the
engine has); no rule of `src/ask` moves. A fourth answer for a read, "there and cannot be read", would touch some 15 to
20 places in `src/ask`: not step 2, and the owner's to say.

**Part B's three commits met one red test of 676 before any push (11:22 UTC):** the tool's
`tool_sim::a_log_that_is_older_than_the_close`. In (f) the open no longer handed a lost end on as found, so the tool
said "nothing damaged" where the store tells a loss. Mended; the whole suite runs once more, then the push. The hole
that (f) leaves, by a run: a statement that is still whole there is served through the kept index, and the text of the
others is written over by that same open; an erasure leaves no text (`store_fits_again`). No limit is needed for it.

**The price of (h) is larger than first counted (part C, 11:25 UTC), and (h) is kept.** An older index of the same
store beside the log of now (`index_older`, 1,180 disks for each of the sixteen shifts): on 34 to 176 of them the open
names something that was removed since and whose removal the log has tidied away; it reads as damaged. No fact that is
there reads wrong. Why kept: a folder copied while the store runs has an index of another time than its log; where the
index is the newer one its names are a true loss of the copy, where it is the older one they can be removals, and the
disk is the same for both. A name too many can be judged by a host; a loss without a word cannot. The condition for
(h), in two parts: the open says how many names an index gave that the log has not, and says where that index was older
than a tidying of the log, so that a host knows that each such name is "lost, or removed since".

**What the second word can say (part C, 11:39 UTC, two counts under the sixteen shifts).** With one older index
beside a whole log, every case of the price (1,049) has the index's place for the facts' log in a segment that a
tidying gave up. In folders copied while the store ran (113,280; 32,732 with names that only the index gives) it is
exact in neither direction: 199 have the place given up and each has a true loss; of the others, 1,190 have a removal
among the names and 81 nothing else. So the count of names is required in every case, with the meaning "lost, or
removed since: not known"; "that index was older than a tidying" goes in only if it is near free, as a hint.

**(h) mended is `cfac2d866` on `ceg-store/d-store` (part D, 11:48 UTC), read by the lead.** A fact of which the log
has a newer record behind the index's place, changed or moved, is not one that only the index has; of each such fact a
hash of 8 bytes is kept (the worst case, a million facts all changed: 0.9 s and 37 MB more than an open with no index;
the form before did not end in 8 minutes). `Opening::facts_named` says at every open how many facts an index named
that the log has not; a name means "lost, or removed since that index was written", and a host can take it away again.
The flag "older than a tidying" is left out. Part D's own `an_old_index_comes_back` meets the price under 6 of 16 shifts
and now proves each name. 848 bytes; 1,037,096 with (a), (b), (d), (h). Asked: what the count costs at an open of a
million facts while the note of such names stays. An index that is not trusted is not asked for names in this round:
the disks of part E's tidying scene join the stated limit. To the list: making the index of a million facts anew takes
370 MB; a tool that reads facts from files set aside; a strict test for which things may be missing after a second loss.

**The rest of (d): a second loss in the words of the first (part D, `49e3ac753`).** After a loss was told and written down, a
second loss of facts whose words were the same got no answer of its own: 1,243 of 20,015 opens were silent. A checksum of
the places of all facts in the log now stands beside "asked": 0 of 19,990. The number of names that an index gave is kept in
the note `not-told` and told until the host's first safe change or a close in order, so an open does not walk over all
facts for it (`f35549c3d`).

**Three more mends in the same round.** `bb2dac8f8` (part C, "(e)"): the shorter head of the index is synced before its file
is cut. `321901afd` and `691e259fd` (part B, "(f)" and "(g)"): what the index has seen is not cut off the log, nor what is still
to be said again when there is no room. `c37035332` (part D, "(i)"): a damaged header of a segment of statements says that statements
are lost. `6d8c3fb9c` and `61dca8abe` (part B): the last sound record in a ruined end is not cut off; found by `log_twice` with `SHIFT=10`.

**The price of (h), in part C's words:** "An index of another time than its log, put back by hand or by a copy made while the store
ran: a fact or piece that was removed since is named again and reads as damaged, if the log has no word of its removal. The open
says how many names an index gave that the log has not; whether each was lost or removed is not known. With an older index beside
a whole log, in a work that tidies much, this was so on 3 to 15 of 100 disks."

**The lead's runs of the whole suite on a local merge (`4b6b9ba45`, before (c), (f) and the rest of (d)), ended 13:18 UTC:**
`SHIFT` 8: 675 passed, 5 failed, 36 ignored; 9: 677, 3, 36; 10: 674, 6, 36. The red ones: part E's floors (`proof_full` 194,
1224, 1231, 1409; `proof_hurt` 940), a floor in `index_sim` (190), a wrong model in `index_threads` (143: the new sync of (e) was
not counted), `log_killed` 504 (16 cases of an error in an open; its two cases are proved from the bytes since `5e0497634`), and
`proof_hurt_twice` 206: one disk of 16,264 and one of 16,128 silent. **In both the second hurt was that the file `statements-lost`
was taken away.** That is the same thing that part S found from above the store at 13:40 (`ceg_hurt_again`, `SHIFT=2`, 16 of 895).

**Decided: the note of a loss that is lost itself is a stated limit of this head, and the first mend behind the hash (15:28 UTC).**
The first open told the loss. The mend is known (the open looks whether a segment is missing before the first, or the word stands in a second
place). But every change of the source starts the sixteen shifts and 571 planted mistakes again, and this round has moved the source eight
times already. So the source is closed; what is known goes into the round for size, once.

**The candidate is `b42591d82` (part E, 14:40 UTC),** checked by git by the lead: it holds the heads of parts B, C, D and G, and its `src`, Cargo
files and `tests/store_common` are those of part D's `21a252069`. Against the frozen head `75893a1dd` eight files of `src` changed, 200 lines in, 87 out.
Size 1,038,464, 10,112 bytes left. Part B's 16 of 16 were put together from three runs, and it says so; `KILLS=100` with four shifts: 7,272,827 places,
0 wrong. Part D's planted mistakes: 108, 107 found, 1 not (a test since: `0638a165b`), 0 not fit, 3 without effect. Still a candidate: the counts
for the hash run on it since 15:31 UTC.

**Step 2, 11:16 to 13:53 UTC.** The signature of a held, damaged statement that is offered again is proven on the offered bytes before they are written:
**a statement's id covers its header and payload, not its signature.** The lead had said the opposite; that was wrong. Two more doors that cut
stand under the same guard now ("rows"). Whole suite on `239637e97`: 3,513 of 3,527, the 14 named ones fail. A store that is stopped for writes stays so
until it is opened again. "beside": 121 worlds, 126,921 steps, 5,784,398 reads of each side without a difference that is not known; a damaged statement in a door that deletes: both
stores refuse and nothing goes, and the kind of the error differs (accepted, on the list).

**Step 3.** With one limit on kept states raised (`SHARED_SCANS_MAX`; the other does nothing here), a gate in a process with six stores takes 15 to 20 ms in place of 117 to 167. To
be designed on one page first. The uncounted read (#1413): a gate gains 1 to 2 ms.

**15:28 UTC: the owner asks for everything to be pushed and written down; the Persist side's own session has ended.** Every part was asked to push what it holds and to put a dated part "where it
stands" at the top of its page. `STATE.md` beside this file is the front page from now on; this file stays the journal.

**15:39 to 15:55 UTC.** Another session does the merges, by the owner's word; the lead merges nothing. The five pull requests and #1417 went
together without a conflict in a trial on one machine, and the result compiles with its tests; no test ran on it.

**The note of a loss: wider than it was written, and decided** (part D's run, `OPEN.md` on `ceg-store/d-store`): once the index was made without the
lost records and the note is then lost too, a hole in the middle of a log is said by nothing. It stays a stated limit of this head. The mend
behind it: each note twice, the one that says more counts, and a cut between the two is tried at every operation. A word in the index alone was
weighed and not taken, since anybody may delete an index (parts C and D).

**All parts have pushed what they have and written where they stand:** `ceg-store/e-proof` 3e1fd7b43 (text and scripts only since b42591d82),
`d-store` 58dc1d1d2, `s2-shell` 10d54924f, `s2-beside` 0c2b9963d, `s2-rows` 2fb020585, `s2-erase` 9918ead16. Step 2 begins its merge with step 1's
candidate on `ceg-store/s2-second`. On a full disk the comparison of the two stores is red under four settings; `STATE.md` says which.

**15:58 UTC: stopped, by the owner's word.** Every session was told to stop its runs, to push what it had and to rest. The run on macOS and Windows was
cancelled. No hash is named. `STATE.md` has the table of what each check had done and what is owed; to go on, begin there.

## The way to a tag

**Written on 28 and 29 December and not kept up since. `STATE.md` holds.** The tag `v63.9.0` came on 29 December without the parts named here; the doors (A) are #1406.

Asked by the owner on 2026-12-28. Nothing here is begun: a pull request and a tag are the owner's to ask
for, and both start the organisation's CI.

| | what goes to `main` | it is ready when | what a user of the tag gets |
|---|---|---|---|
| **A. The doors** | `src/engine/piece_doors.rs`, its module line, `tests/piece_doors.rs`, `design/ceg-store/EDGE_DOORS.md`; on SQLite, no new store | now, after one run of the suite on `v63.8.0` | Edge receives a blob in steps and reads a range. Edge's branch `store-doors` passes on them and waits for this tag |
| **B. The new store behind a feature** | the crate `ceg-store/`, `src/store/ceg/`, the features `ceg` and `ceg-under-test`, the third arms in tests, the patch to the CI | step 1's six boxes and step 2's four conditions | nothing changes unless the feature is on; with it a node can run on the new store |
| **C. Persist without SQL** | steps 3 to 5: rooms kept ready, the mover, SQLite taken out | each step's own conditions, not yet written | the refactor as the issue names it |

**What stands between today and A (2026-12-29, 03:50 UTC): the owner's word.** The change is made, the
lead's whole suite on `ceg-store/doors-a` passes (above), and Edge's paired table is in (its CI, run
52428814507; five machines, six rounds each, the order swapped every round; adopt is Edge's main on
`v63.8.0`, doors is Edge's doors branch on 17f7ff13). **Not run by the lead.**
- **By the measure named as main before the run, level:** 473 against 483 of 960 receivers had the
  whole file of several parts in time; no difference that stands out from chance.
- **By the time from part to part, about 8% behind** (1.04 to 1.12), on every machine, slower in 23
  of 30 rounds. On slow machines it was 1.19 before the change and is 1.09 now. So the condition as
  written here, "no slower than adopt", is met by the first measure and **not shown met** by the
  second. It compares the whole doors path with the whole adopt path.
- By Edge's own store timer (one machine, so a proportion): taking the bytes in costs about 5 s of
  summed store time by the doors and about 4 s by adopt, in a run that spends 1,200 to 1,400 s in
  readings of the gate. So the 8% is not in begin, write and finish; Edge keeps it open as its own
  condition for moving its main onto the doors, and does not ask to hold the tag for it.
- The lead's advice: go on. The doors are an addition beside adopt, and the tag moves nobody onto
  them. The pull request and the tag are the owner's to ask for.
As it stood at 00:05 UTC: one change and one run. The receiver keeps
what `begin_blob` found, so that `finish` does not read the chunk list again: Edge's paired runs have the
doors level with the tag's adopt on two fast machines (0.97 and 1.04 of its time) and behind on a slow
one (about 1.19; 38 receivers in time against 51). The part "erase" makes it on a new branch
`ceg-store/doors-a`, which is `v63.8.0` and the doors only, on SQLite, with the rule written first for
what `finish` must still look at again (a takedown or another receiver between begin and finish). Then
the whole suite once on that branch, which nobody has run with the doors on the tag, and Edge's paired
run again. Edge moves its CIRISVerify pin to v27.4.0 with tag A. The pull request and the tag are the
owner's to ask for.

**What stands between today and B, counted (2026-12-28, 23:00 UTC):**
- Step 1: the store's code is merged and checked on Linux. Left: **three repairs in one branch (a
  tidying that drops zeros without a word, an open that can write over a live statement, a check that
  writes)** (above); then part E's full proof run, about 9 hours, on the commit
  that is named as final; the fork's run of that commit on three systems
  (Windows and the Intel Mac are green at c1e4f9e5, 355 and 358 tests; the arm64 Mac has had no runner
  since f127b14d, five commits in a row).
- Step 2 (`ceg-store/step2` at 2bf8ca38, with the dial hints and the door for what a store takes on
  disk): 1,074 of the 1,100 tests that take an address pass (part S's whole run), and the 26 others
  are SQLite's own, in `src/ask`, or tables of step 5. Left: **1,000,000 steps SQLite beside the new store with nothing left
  out (begun 00:09 UTC on 29 December, about 8 hours)**; **the 49 functions reachable from a door that
  still answer "not yet" (about 28 to write, 16 to refuse by name, the dial hints done)**; Edge's `StorePort` suite passes but for the dial hints and one test of Edge's own (228 of 234;
  above); a power cut between two calls of a door, and the engine's start (not tried; a cut inside
  each call is tried, above); the writer's lock on the new backend under threads (being written).
- Not designed: who tidies a node's store and when (nobody does today, so no space comes back).
- **Decided by the owner: after lost records a node keeps serving and says so loudly** (above). To
  build before tag B: no read stops; every answer that may be wrong is counted by read; the data an
  agent needs to judge; the door for the signal. Not designed: how the state ends.
- The owner's word is still open on: whether one process for each store is enough.
- Before B goes to `main`: `design/ceg-store/step2/ci-before-main.patch`, so that the organisation's CI
  builds and tests the feature.

No date: the comparison of 1,000,000 steps against the new store has not begun, and what it finds
decides the rest.

**The matched release, proposed with the Edge session** (nothing decided; numbers and tags are the
owner's). Order both agree on: CIRISVerify; Persist tag A (the doors on SQLite); tag B (the new store
behind a feature); both release candidates together; the two majors on one day. Persist's major is steps
3 to 5; step 3 is in it, so Edge's gate for the eight slow receipt tests hangs on the major, and step 3
alone may not meet it, since one cause of slow readings is the Kernel (above). A store moves by a
conversion the host runs, not in place. Step 2 changes no signature; step 3 changes `src/ask` and the
lead gives Edge the list first. Edge opens no store of its own and opens no second process on one store;
the host is the only place a second opener could be. For tag A: the doors must be no slower than the
tag's adopt for a chunked file, which needs the receiver to keep what `begin_blob` found so `finish` does
not read the chunk list again (Edge measured ~14% when begin and finish are apart; level when in a row).

### The tests in `src/ask` wait for step 3

10 of the 36 tests that only need a third arm are in test modules of `src/ask`
(`content_grants_invariants.rs` 6, `disclosures_invariants.rs` 4). The owner's rule is to leave that
folder alone until step 3, because 63.9.0 changes it at the same time. So 26 get their arm now and 10 in
step 3. Part S's module for tests beside the backend is done (`src/store/ceg/for_tests.rs`, behind
`ceg-under-test`): put, read and delete a fact, erase a row, put a loose piece, damage a held statement
while the store is open, and count. It goes past the backend, so what a part keeps in memory is not
told.
- **Started on 2026-12-28, each from 13ada93c, each with its map first:** "keys and fold"
  (`ceg-store/s2-keys`, `KEYS.md`), "erase" (`ceg-store/s2-erase`, `ERASE.md`), "blobs and sealed"
  (`ceg-store/s2-blobs`, `BLOBS.md`). The part "rows" began its code the same hour. A part asks the
  owner of `spaces.rs` (part S) and of `rule.rs` (the part "rows") directly, and tells the lead after.
- Baseline on SQLite: `sqlite test-anchor` 2,407 of 2,407; all features without Postgres, Python and
  `scrub-ner` 2,807 of 2,807, without `key_walk_needed`.

### Step 2 is done when

- Every test that takes a store address passes on the new store, by the one command, and the list of the
  tests that take none is written down.
- 1,000,000 random steps side by side show no difference, and the test has been seen to find a planted
  difference in each group of reads.
- `StorePort`'s suite in CIRISEdge passes on it.
- The doors for Edge: the same bytes in steps get the same verdict as whole; a wrong hash, a wrong length,
  an `abort`, a drop and a power cut in the middle leave nothing held and nothing loose; a range is the
  same bytes as that part of the whole; after an erasure the bytes are in no file.

### Where step 2's tests run

Linux, in each session's own machine. Nothing runs in the organisation's CI.

**Part S's baseline on SQLite (2026-12-28; 4 cores, 15 GB of memory, features `sqlite test-anchor`, the
only test leg that needs neither Postgres nor Python):** a build from nothing 9 min 14 s; `target/` 40 GB
with the repository's debug setting, which leaves no room for a second feature set; 2,407 tests, of which
2,406 passed in about 10 minutes and one, `key_walk_needed`, runs for more than 13 minutes on a core of
its own. None failed for the network or a missing snapshot. `cargo check --features sqlite` takes 122 s
from nothing and 71 to 86 s after a change.

**So the rule for every part of step 2:** `CARGO_PROFILE_DEV_DEBUG=0` and one target folder; `cargo
check` while writing; then the test files of the group by `--test`; the whole suite once before the
report, with `-E 'not binary(key_walk_needed)'` unless the part touches keys.

Six test files and one test module of the library have a `match` on the list of backends with no `_` arm,
so they do not compile with a third entry. Decided: a third arm under the feature, lines added only. Where
the SQLite arm reaches into SQLite itself, the new arm fails the test with a sentence that says so, and
the test is listed and decided later. Whether macOS and Windows run step 2 in the fork is still open.

## Steps 3 to 5

**Written before they began. `STATE.md` and the pages it names hold.**

They start when step 2 has passed. `src/ask` is left alone until step 3.

| step | parts that can run at once |
|---|---|
| 3. Rooms kept ready | first one part that counts what real rooms hold; then the arena, the per-room answers, and the two timings; and the inside of Edge's receiving door, as a writer into a piece |
| 4. Moving a store over | the mover; the comparison before the old file goes; the phone's shape and the small disk |
| 5. Taking out | the 177 functions with no caller (alone, at any time after the tag); SQLite; the agent's and lens's tables; Python; `federation`, after its callers are counted |

Each step gets its own section here, with branches and owners, when the step before it has passed.

## Tests on other systems: the fork

The fork is `emooreatx/CIRISPersist`, public, so its Actions cost nothing and do not count against the
organisation. It is not a GitHub fork: it holds snapshots, one commit for each run, and no history of Persist.

- Work branches go to CIRISAI as `ceg-store/...` and start nothing there.
- One session cannot hold two repositories of the same name, so the fork has a session of its own (**the
  fork session**). Only that session pushes to the fork. The lead tells it which branch to run.
- `ceg-store/ci/to-fork.sh <branch>` pushes one commit to the fork's `main`: the files of that branch,
  without the organisation's `.github/`, with the one workflow of `ceg-store/ci/fork-workflow.yml` in its
  place. Nothing is forced and no pull request is opened. With a second argument `ci/<name>` it goes to that
  branch of the fork, for two runs at the same time.
- The workflow runs `cargo test` and `cargo clippy` in `ceg-store/` on macOS and Windows.
- Linux is not run there: the sessions' own machines do it. Builds for Android, iOS and `wasm32` are
  checked on Linux too (`cargo check --target ...`), since they need no run.
