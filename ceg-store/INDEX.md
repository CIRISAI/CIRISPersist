# The index, for somebody new

One page on `src/index/` and on how the store uses it. What was run and what was not is in `PROOF.md`; this page says how it is meant.
Written 2026-12-30 on `b42591d82`.

## What it is

A cache of the log, in one file `index`, in redb (`=4.6.0`). The log has everything; the index answers questions fast: which statements
a row has, who names it, what lies under a key or in a room, who waits for it, where a fact is. It holds ids, numbers, keys and places,
**never the text of a statement**. It can be deleted at any time and is made again from the log: 13 s for 1,000,000 rows of 600 bytes, as part D measured.

**Three things the log does not have, so they go with the index:** the proofs (the host makes them again), the ids of damaged statements
that only it had seen, and the names of facts whose records are lost (carried over, see below).

| File | What is in it |
|---|---|
| `src/index/mod.rs` | the trait `Index`, `Commit`, the rules both versions follow |
| `src/index/in_redb.rs` | the tables, `open`, `look`, `reset` |
| `src/index/blocks.rs` | the layer below redb: every block of 4 KB has a sum, so redb is never given bytes that it did not write |
| `src/index/memory.rs` | a second version in memory; the tests compare the two |
| `src/store/mod.rs`, `again.rs`, `lost.rs` | when it is believed, made again, and asked for lost names |

**The file.** Two heads (at 0 and 4096), then groups of one block of sums and 1024 blocks of redb's. A sync writes the changed sums, then a head with the
next number, then syncs; so one head of a finished sync is always whole. When redb goes over to its next commit both heads get it.
When redb's file gets **shorter**, the head that says so is synced first and the file is cut after that (`bb2dac8f8`, called (e)).
Before (e) a process killed between the two could leave a sound index that an open threw away. A flush that shortens has one sync more for it.

## When an open believes it

All of these have to hold:

1. One head is whole, and its format is this program's (`FORMAT`).
2. The sum of all the sums is right. This is asked only where the volume says that it promises nothing about syncs, or in a program that ends on a panic. Elsewhere a damaged block
   is found when it is read.
3. redb opens it without wanting to repair it.
4. It was made from this log (the log's salt is in it) and under this version of the host's `Rule`.
5. Its two places fit the log: a commit ends there, the place is not in a segment that was tidied since, and not behind the log's end. If nothing sound can be read before the place it still
   fits, for damage in the log is no fault of the index (`is_place` in `src/log/chain.rs`).
6. Where syncs are not kept: the store was closed in order with it (file `closed`), the log still ends there, and the log has lost nothing.

If it is only behind, it is brought up to date from the log, and nobody is told. **`look` changes nothing in a file that is of no use**, so that the store can write down why before
it is gone.

## When it is given up, and what is said

`Opening::index_made_again` says that it was made again, `Opening::index_broke` why, if there is a reason: `Damaged`, `Full`, `Io`, `Panicked`, `Stopped`, `OtherLog`, `Older`.
A new version of the rule is no fault and gives no reason. If it breaks while the store runs it is made again up to twice; after that calls that need it give `Error::IndexBroken` until the host calls
`index_try_again`. **A write that found no room does not cost the index**: it is opened again at its last flush. A sync that found none, or a failed sync, does.

**Before it goes it is asked for the facts that it has and the log has not** (part D's (h)). Those names go into the new index, reading one says "damaged", and
`Opening::facts_named` says how many there are. **Such a name means: lost, or removed since that index was written; which of the two is not known.** A store's own index gives only lost ones. An
older index put back by hand, or one from a folder copied while the store ran, can give removed ones too. A host judges each and puts the fact again or removes it.
`facts_lost` is another thing: that there may be more, without a name.

## What to know before changing it

- **It must never go past what the log has confirmed, and never be older than its last flush.** The log drops what the index has flushed. An older state that is whole is wrong all the same.
- **redb writes no block and sets no length while it opens a file.** That is a claim about redb 4.6.0, and `index_full::a_sound_index_is_never_thrown_away` holds it. Look at it first when redb is raised.
- Nothing may panic on what is read. redb may, so its panics are caught; where a panic ends the program nothing is caught, and all sums are compared for that.
- After a change: `cargo test --test 'index_*' --test proof_copied`, then the same with `SHIFT=1` to `15`, then `python3 tests/index_breakages.py <a new folder>` (104 mistakes on purpose, all have to be found).
  A search with indexes of the same history sees little: `index_fork` and `index_older` are the ones with others.

## Behind the hash, in this order

Sizes are guesses for the build for size, none is built.

| What | Why | Size |
|---|---|---|
| A word of the last commit's contents, in the index beside its place | an index of another copy whose place fits by chance is believed (a stated limit). It has to be over the contents: an end record says nothing of them. In `Commit` beside `covers`, a second row in META, so that no index has to be made again | 300 to 700 bytes |
| or: ask the log for the index's newest statement | the smaller step: the record at its place has to have the same id. No change of format or trait. Does not see copies that differ only in erasures, facts or moves | 100 to 300 bytes |
| `Older` said of an index that was just made | made again at every open while the log ends in a tidied segment; `PROOF.md`, "Known" | not looked at by part C |
| Which losses the index knows | where syncs are not kept a loss that stays takes the index at every open | not looked at by part C |
| No sync where only the length grew | redb does it under its lock, so a read waits; our own head has the length, so it may not be needed. To be shown first with the cuts | under 100 bytes |
| The word at `Index::flush` in `src/index/mod.rs` | "also while the disk syncs" is too strong by that | none |
| Blocks kept in memory while the disk is full | a store without an index could start on a full disk; the design is in `PROOF.md`, "The index on a full disk" | 1 to 3 KB |
| A test that names the order `newest-own` before `own-first` | it holds a tidying of facts together; written down in `src/log/mod.rs`, asked for by no test by name (part B) | none |

## Where the runs of part C stood when they were stopped (2026-12-30, 15:58 UTC)

**Unfinished.** All on `b42591d82`, `--no-fail-fast`, part C's 22 test files:

- The lib: 29 passed.
- `SHIFT` 0, 1, 2 and 3: 73 passed each, none failed. `SHIFT=4` was cut off after 68 passed, none failed. **5 to 15 have not run on this source.**
- **The 104 planted mistakes have not run on it**, neither plain nor with `SHIFT=1`. They were last run whole on `75893a1dd`: 97 of 97 found, both ways. Of the seven that came
  since, five were run on `bb2dac8f8` and found; "both heads go before the one with the shorter length is safe" was seen to fail by hand; "any place in a segment fits an index" has never run.
- On sources before it, which do not count for it: `a71dab3ae` 15 of 16 shifts green, one test out of date under `SHIFT=10` and mended since; `a91914298` 0 to 14 green, 15 stopped.

To go on, in a checkout of the head: `SHIFT=<n> cargo test --no-fail-fast --test 'index_*' --test proof_copied` for 4 to 15, some seven minutes each, then
`python3 tests/index_breakages.py <a folder that does not exist>`, an hour or more, and the same with `SHIFT=1`. Alone, for tests with threads are in them.
