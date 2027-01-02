# The CEG store: one row type, shaped for the Kernel

**This is the design as it was written on 2026-12-27, with its measurements, kept as it was.** The store is built since:
what a host needs to know is [README.md](README.md), and how it was built and what was proved of it is [STEP2.md](STEP2.md).

Status then: design with a working sketch and measurements. Nothing in `src/` used it yet.
The task that builds it is CIRISPersist#1389. `bench/` holds everything measured here.

## In short

- Once an agent's memory is CEG statements too, Persist has **one row type**: a signed statement that never
  changes and is named by its own hash. The store can be made for exactly that.
- **The thing we want already has a name: a content-addressed store**, as Git's object store is. What we need
  beside it is small: which rows name a row, and which rows are under a key. The Kernel says what the keys are.
- **Our own log, a borrowed index.** The log holds the statements as they came. The index is a file in redb
  (pure Rust) that holds nothing the log cannot make again. Losing it costs seconds, never data.
- It lost no confirmed row in 101,160 simulated power cuts. What we ship today loses some.
- **The database is not where the time goes.** Of about 5.6 ms for one message, SQLite takes 1.2 ms. Nearly all
  the rest is reading the same keys and signatures again. A new store alone makes that a fifth faster.

## 1. What it is, and what exists

The Kernel "folds a set, not a log: there is no sequence, and the fold is the same in every arrival order"
(CIRISKernel, `CHARACTERISTICS.md`). So what it needs held is a set of rows, each named by its hash and naming
others by theirs. That is a content-addressed store (a Merkle DAG; in CRDT words a grow-only set). The log is
only how the set lies on the disk.

| What | What it is | For us |
|---|---|---|
| **immudb** | A ledger database: a commit log with a Merkle tree and B-tree indexes. It proves that whoever runs it did not rewrite history. | No. Our rows prove themselves, each signed and named by its hash. It is Go, under the Business Source License 1.1, and "never delete" is against our duty to erase. |
| **Git's object store, IPFS blockstores** | The same primitive. | The model to follow. They have no index by key and no erasure. |
| **strfry, nostrdb** (Nostr) | The nearest relatives: one signed event type that never changes, about ten indexes and one table of raw events, over LMDB. In use on relays and phones. | They show that the shape works. C and C++, and LMDB leaves erased text in its file. |
| **iroh-docs** | Signed entries in redb tables, in Rust, on phones. | Shows redb doing this job. |
| **commonware-storage** (`freezer`, `archive`) | Rust stores for values written once, "optimized for minimal memory usage and write amplification". | Close, and worth reading. Marked BETA, tied to its own runtime, with open issues in crash recovery. |
| **fjall** | A log-structured engine in Rust. Writes least of all engines tried. | No. Erased text stays, it holds 20 MB and more, and it has open issues in crash recovery. |
| **LMDB** | A memory-mapped B-tree in C. The fastest reads. | No. Erased text stays. |
| **Turso** | SQLite written again in Rust. | Not yet: open issues that lose data. |
| **SQLite, cut down to four tables** | The most tested engine there is. | The safe fallback. It writes 65 to 104 KB for a row, it is C, and on Linux and macOS our builds use the version the system has. One of those, up to 3.51.2, has a bug in WAL mode that can damage a file; our single writer does not reach it. |
| **redb** | A B-tree store in Rust: one file, checksums, no unsafe C, storage calls that can be replaced. | **As the index only.** Whole rows in it leave erased text in the file. |

What we had already concluded, and what stands: `FSD/FINAL_REFACTOR.md` §0 ("persist is fold, enabled, append",
branch `fsd/final-refactor`) and `FSD/KERNEL_SEAMS.md` §5.4 (one table, one index on the Kernel's keys, branch
`fsd/kernel-seams`).

## 2. What was measured

All on one desktop (NVMe, ext4), rows of 4.5 KB with a composite signature, 100,000 in batches of 64 and then
2,000 with a commit each. Each engine had 8 MB of cache. Other jobs ran beside it, so read times as rough and
sizes as exact. `bench/bench.sh` makes the table again.

| | writes for a row, alone | in batches | file | opens | memory | by id | newest 50 of a room | graph of a room of 14,708 | erased text left, of 50 |
|---|---|---|---|---|---|---|---|---|---|
| today's statement table and its indexes | 225 KB | 183 KB | 716 MB | 3 ms | 8 MB | 7 us | 151 us | 14.7 ms | 0 |
| SQLite with four tables | 104 KB | 65 KB | 548 MB | 1 ms | 8 MB | 7 us | 101 us | 4.1 ms | 0 |
| redb, rows and all | 151 KB | 44 KB | 1,141 MB | 69 ms | 10 MB | 6 us | 85 us | 5.0 ms | **39** |
| LMDB, rows and all | 129 KB | 39 KB | 846 MB | 1 ms | mapped | 4 us | 12 us | 6.3 ms | **23** |
| fjall, rows and all | 52 KB | 9 KB | 634 MB | **576 ms** | 17 to 27 MB | 23 us | 118 us | **223 ms** | **50** |
| **log, index in redb** | **35 KB** | **34 KB** | 637 MB | **2 ms** | **9 MB** | **4 us** | **71 us** | **5.1 ms** | **0** |
| log, index in SQLite | 41 KB | 27 KB | 537 MB | 1 ms | 8 MB | 10 us | 75 us | 7.4 ms | 0 |
| log, every lookup in memory | 5 KB | 5 KB | 489 MB | **742 ms** | **34 MB** | 2 us | 44 us | 0.01 ms | 0 |

Reads are with the pages in the system's cache. Opening is with them dropped.

The index of 102,000 rows is made again from the log in 8 s (redb) or 4 s (SQLite).

**Power cuts.** `bench/powercut.sh` records every write and sync of a small workload and cuts the power after
each one, with later writes there, missing or torn.

| | power cuts | damaged or does not open | confirmed rows lost |
|---|---|---|---|
| SQLite as we set it today (`synchronous=NORMAL`) | 50,160 | 0 | **in 26,910 of them, up to 11 rows** |
| SQLite, `synchronous=FULL` | 52,600 | 0 | 0 |
| redb, rows and all | 32,040 | 125 do not open, all while the file is being made and no row is confirmed yet | 0 |
| **log, index in redb** | **101,160** | **0** | **0** |
| log, index in SQLite | 99,720 | 0 | 0 |

The simulator was tried on six deliberate mistakes in the sketch (no sync, the index first, no checksum, half a
commit, an erasure with no record, the index past an unfinished erasure). It found all six. It does not model a
folder entry that was never synced, nor a drive that lies about a sync.

**Persist 63.8.0 itself**, one public room, one message at a time, an optimised build:

| messages in the room | one message | written for it (3.9 KB) | a member's newest rows (`room_tips_of`) |
|---|---|---|---|
| 100 | 4.7 ms | 189 KB | 4 ms |
| 1,000 | 4.9 ms | 255 KB | 37 ms, and 32 ms when asked again |
| 3,000 | 5.9 ms | 294 KB | 135 ms, and 128 ms when asked again |

Of the 5.6 ms in this range SQLite takes 1.2 ms, in 52 steps and 8 newly prepared statements.
Most of the rest is one step. Reading the statement through Verify (`ask::admit::voice_reading`) took 2.9 ms
where nothing else ran, and one check of a composite signature takes 0.13 ms: the signer's keys are gathered,
their records checked and the statement checked again for each statement. That can be put right without a new
store. Hashing a statement takes 2.3 us and decoding it 0.2 us.

**Size.** An engine adds little: SQLite 1.1 MB, redb 0.7 MB (built for size). The native library of the released
Server 0.7.9 is 125.6 MB. By the symbols of a debug build Persist is about 28% of the Server's code, and what
names SQLite or Postgres about 16%. So the package gets smaller by the code that goes, not by the engine.

**Code.** `src/` has about 335,000 lines that are not tests: 35,000 for Postgres, 37,000 for SQLite. 152 tables,
311 indexes. The directory and blob traits have 348 functions. The statement layer (`ask`, `present`,
`edition2`) uses 99 of them, the rest of `src/` 65 more. **177 have no caller** outside the store and its tests,
neither here nor in Edge 47.10.1 nor in the Server's 0.7.10 branch (counted by name).

## 3. The design

### 3.1 What is kept

1. **Statements**, byte for byte as they came. A row signed by several people is several statements.
2. **Bytes** a statement stands for: files, pictures, and the private text held apart from its statement.
3. **This device's own facts**, which nothing else can give back: its keys and what is sealed under them, the
   state of encrypted groups, when a statement was first held, a halt's latch, what was erased and why.

Everything else (who is in a room, what stands, what is owed) is worked out from the statements and can be
thrown away at any time.

### 3.2 On the disk

    <store>/lock
    <store>/log-00000001 ...    statements and this device's own facts, in order of arrival
    <store>/index               redb; can be deleted at any time
    <store>/bytes/..            one file for each large piece, named by its hash

A record of the log is `magic, kind, state, last, length, checksums`, then the statement's id, the row's id,
when it was first held, and the statement. `bench/src/ceg.rs` is a working version and says at the top why each
step is safe. The real one differs in these points:

- **Names and keys are not in the record.** They come from the statement, by the Kernel's rule. A new rule makes
  the index again and leaves the log alone.
- **Segments** of a fixed size, so that old ones can be written anew without what may go.
- **Own facts are records too**, put and deleted under a space and a key. A value that is replaced is overwritten
  at once where it is a secret. They have segments of their own, since they change often and need tidying.
- **Errors, not panics.** After a failed sync the store stops, reads the log again and only then goes on.

It needs only what `ciris:node/storage` has (open, read, write, sync, truncate, size, delete, free space,
durability). There is no rename and no listing there, so nothing may depend on either: segments are numbered,
and pieces of bytes are known from the log.

### 3.3 The index

A row's number in order of arrival stands for it everywhere, 8 bytes in place of 32.

| table | answers |
|---|---|
| number → place in the log, row id, first held | the feed, in order of arrival |
| row id → numbers | a row and its voices; ids in order of hash, for comparing sets with a peer |
| statement id → number | is it held already |
| named row id, number | who names it |
| key, number | the rows under a key |
| missing row id, number | who waits for it |
| number → proof, and the rules it was made under | a new Verify release makes each proof once more, as `PROOF_RULES` does |
| space, key → place in the log | this device's own facts |

The keys are those of `RowSelector` today (`src/federation/edition2/index_reads.rs`) and of the `edition2_rows_*`
functions: subject, signer, author with family, family, address, recipient, device key, room. The Kernel asks
for one more: **all rows of a room in given families**, in one read.

### 3.4 With the Kernel

`KERNEL_SEAMS.md` §5.4 has the shape: the Kernel names the keys a row can change, and the store answers "every
held row under this key". Then:

- **A room is worked out once and kept.** Rows sit in an arena that only grows and is freed with its room
  (`Held` borrows its rows and never drops one). A new row is admitted to it in 17 us at 1,000 rows and 0.36 ms
  at 16,000, where folding again takes 3.3 ms and 1.6 s (`HELD.md`).
- **An answer about a room is kept until that room gets a row.** Today any new row anywhere drops all of them.
  This needs nothing new from the Kernel. It matters because only the fold is incremental: of the 181 readings
  over a concluded set in Kernel 0.16.0, one says what it read.
- **Rooms are built at the first question**, within a budget of memory, the longest unused going first.
- **Signatures are not loaded to work something out.** They are three quarters of a statement and are read only
  to prove it or to send it.

### 3.5 With Edge

- Edge reaches Persist through one port, `StorePort` (104 functions), so the store can be changed behind it.
- The bytes to send are the bytes in the log: no encoding again.
- "Do you hold these ids", the feed after a number, and ids in order of hash (for `RANGE_FINGERPRINTS.md`) are
  each one read of the index. Edge's own list of everything held can go.

### 3.6 Erasing

After an erasure returns, the text is in no file of the store, and a power cut in the middle does not bring it
back. `bench` looks through the files for it. Overwriting says nothing about old cells of flash, so private text
stays sealed as well, and its key is overwritten too.

## 4. What would change the decision

- redb turns out not to run on a platform we ship: the index goes into SQLite behind the same eight functions,
  as the sketch already does, or into sorted files of our own.
- The Kernel's rules need a lookup that is neither by id, by name nor by key.
- A store grows to where 34 KB written for a row is too much: sorted files, one for each segment, bring that
  close to the row's own size (fjall's 9 KB shows it).

## 5. Run it

    cd design/ceg-store/bench
    cargo build --release --features lmdb,fjall
    ./bench.sh 100000 2000 sqlite-today sqlite-slim-full redb ceg+redb ceg+sqlite ceg+memory lmdb fjall
    ./powercut.sh 40 ceg+redb sqlite-slim-normal sqlite-slim-full redb

Linux only, for `/proc`, `/dev/shm` and `LD_PRELOAD`. The branch stands on 63.6.2, so `schema.py` finds 18
migrations here; the table above is from 63.8.0's 20.
