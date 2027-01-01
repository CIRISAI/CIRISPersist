# What an open of the store does, says and writes down

For somebody new. The words on `Opening`, on the modules `src/store/mod.rs`, `lost.rs`, `found.rs` and on `log::Settings` say each thing at length; `PROOF.md` says what is tested. This is the way through them. State: `src` of 21a25206.

## In one paragraph

The log (`log-*` statements, `own-*` the device's own facts) is the truth. The index is a cache, and it also has one thing that is nowhere else: the names of records that the log has lost. An open mends the log, reads what the index has not seen, and makes the index anew if it is of no use. Mending destroys evidence. So **an open writes down what
it found before it mends it**, and tells it at least once. It never refuses because something is damaged; it refuses where a log is lost whole (`Error::Lost`), where the disk is full in three cases, and where the folder is of a newer version.

## The order of an open (`Store::open`, `open_now`)

1. `Found::read`: what an open before found and nobody was told (`not-told`).
2. `distrust`: is there a word of a close, and is it still so? Where syncs are not kept, an index without that word is deleted unread. With the word there and any loss known the index goes too. Then the word is taken away: it counts once.
3. The index is opened. The log is opened with the places that the index covers; it says by a callback what it is about to write over, and that goes into `not-told`, `facts-lost` and `statements-lost` first.
4. `lost::news`: what the log says of itself behind the index's place, or from its beginning if the index has to be made.
5. `lost_names`: an index that is about to go is asked for all facts that the log has not. The names go into `not-told`.
6. The index follows the log, or is made again and is given those names.
7. `is_told`: `not-told` stays until the host goes on.

## The files that say something

| File | Written by, when | It says | Gone when | If it is damaged or gone |
|---|---|---|---|---|
| `confirmed` | the log, at commits without waiting, at `flush`, `note_the_end`, `close` | how far each log was confirmed; statements in the first half, facts in the second | never | that something behind may be missing: `statements-lost` for the first half, `facts-lost` for the second; it is written anew |
| `newest-log`, `newest-own` | the log, at a new segment | the number of the last segment | never | told as a `Note`; `newest-own` counts as a loss of facts; written anew |
| `own-first` | the log, when a tidying of facts gives up old segments | where the facts begin | never | told as a `Note`; written anew |
| `closed` | `close`, **only where syncs are not kept** | so far both logs went, and the index was closed with them | the next open takes it away | the index is not believed there and is made again |
| `not-told` | an open, before it mends | the damage with its neighbours, bytes cut off, why the index was of no use, names on their way, how many names were given, a checksum of the facts in the log when the old index was asked | the first safe change of the host, or an orderly close | what is behind a wrong item is left out |
| `facts-lost` | an open; a new index while the store runs | facts are lost whose keys nobody knows: a mark of 8 bytes for each loss | never: nothing takes it back yet | it is in two files: "The words are in two files each" |
| `facts-indexed` | the same | the index has names of which the log has no trace; if it goes and cannot be asked, that becomes `facts-lost` | never | the same. With both gone the names are still read as damaged; if the index goes too without being asked, nothing says so |
| `statements-lost` | an open | statements are lost whose ids the index does not have | never | the same |
| `reserve` | the log | nothing: room for an erasure on a full disk | | made again |

A file of marks that is there and empty still says "one loss". Wrong bits in it take nothing away: that it is there says it.

## What the host is told, until when, and what it can do

| `Opening` | Told | What it means | What the host can do |
|---|---|---|---|
| `damage` | from `not-told` until the host's first safe change or a close. After that only what a new open finds itself: a missing segment and a hurt last header at every open; a hole in the middle only when the index is made | where in the log something is damaged or gone | `Store::losses` names each statement and fact, when the news tells of a loss and not on a timer |
| `cut` | the same | bytes that were never confirmed | nothing: no loss |
| `index_made_again`, `index_broke` | the first at that open, the second until the first safe change | the index was made from the log; its proofs are gone | set the proofs again |
| `facts_named` | until the first safe change or a close | so many facts that only an old index knew: lost, or removed since that index was written | put each again or remove it (`change`, `remove_piece`); then its name is gone |
| `facts_lost`, `counts.facts` | at every open, for good | facts are lost and nobody knows which: "there is no such fact" is no answer | remember the number; a higher one means more was lost. Nothing takes it back |
| `statements_lost`, `counts.statements` | the same | the same of statements | ask others for them and `put` them again |
| `unrecorded` | while `facts_lost` | files of pieces that no fact names | put the piece again, or `remove_piece` |
| `aside` and a damage `BegunAnew` | at every open until `remove_aside` | a log was lost whole and begun anew | judge the files, then `Store::remove_aside`. They can hold text that no erasure reaches |
| `loose` | once | files of pieces that were not finished, now gone | nothing |
| `used_reserve` | once | the disk was full | make room; `Trouble::reserve_missing` |

A statement that reads "damaged" is taken again when it is `put` again. A damaged part of the facts is given up with `tidy_facts(true)`; its loss stays said.

The errors of an open:
- `Error::Lost { log }`: that log is lost whole. With `log::Settings::begin_lost_anew` the store goes on without it. Read there what follows: with the statements every erasure is forgotten.
- `Error::NoRoomForIndex { at_least }`: free that much and open again. Each round asks for more than there was.
- `Error::Full`: not even the reserve had room for the notes, or the last word on a fact is lost and the rest does not fit. Nothing was mended without a note.
- Any other error or a kill: open again. The evidence is in `not-told`.

## The words are in two files each

`facts-lost`, `facts-indexed` and `statements-lost` are each there twice, the second with `-2` behind its name. What is in either counts.

**What they are for.** Something is lost and told, and the index is made without it. Then that word is all there is. Without it, tried on a store of 60 statements and 60 facts, for the first, a middle and the last segment of each log:

| The first loss | The open after, with that index | If the index goes later |
|---|---|---|
| a segment is gone | `damage` still says `Segment`; `statements_lost` / `facts_lost` is **false** and 4 to 10 records read as if they had never been there. The first segment of the facts: not even `damage`, for `own-first` was moved on | said again |
| a hole, or a header that is damaged, in the middle | **nothing says anything**; behind a hole 2 or 3 records read as if they had never been there | said again |
| the header of the last segment of the statements | said again by itself; of the facts only `damage` | said again |

While the index is older than the loss nothing is wrong: it has the ids, and they read as damaged.

**How it is done** (`store/lost.rs`, `Word` and `say`):
- The first file is safe before the second is touched, so at any moment one of them is whole.
- Every open comes by `say` for each of the three. It writes again what one of the two lacks, also if nothing new is lost.
- **Room for one is enough.** The other waits for the next open, and takes nothing of what is kept for erasures.
- Where they differ the marks of both count.

`store_words` has a test for each: one file goes, or loses its end at every fifth byte; an older one comes back; the first open is killed or fails at each operation, or the power goes there; a full disk with room for one; and one file gone without a free byte.

**What stays a limit: both files of a word go at once.** Then nothing says it, as in the table.

Another place for the second word would be the index: it is made without the records, so it could say so. That is a change of the trait `Index` and of its format, anybody may delete an index at any time, and it could not say what the log had mended itself. Decided against.

**One lost end is one mark** (`lost::mark_of`). An end that is lost up into the header of its segment was marked at the place where the file ended, and again at 1,024 when an open had made the header whole, and once more for each place at which that was stopped. Behind the header everything is gone in each case, so all of them are the place 1,024 now.

## The list for behind the hash

Sizes: "measured" or not known. None of these gives a wrong value today.

| What | Why | Size |
|---|---|---|
| Where syncs are not kept, a loss that stays takes the index and all proofs at every open | the price only: 168 of 1,794 opens in the test. Needs a word in the index of which losses it knows | not known |
| An index that ends in a tidied segment is called `Older` and made again at every open | the price only (PROOF.md, "Known: an index that was just made ..") | not known |
| Why the index broke, if that shows only during the walk, into `not-told` | after a failed open some 66 of 1,100 did not say why | not known |
| A read of the index that fails once is tried again before the index is given up | one failing read costs an index | not known |
| A read that meets an erasure the index does not know (syncs not kept, the word of a close came back) | lists call such a statement "not erased" | one or two lines in `Store::voice`, and most reads would have to be asked again |
| A setting: do not believe an index on this volume | today a host does that by dropping the store and not closing it | 30 to 60 bytes, an estimate; a change of the contract |
| Making the index of 1,000,000 facts takes 370 MB, 407 MB where all were changed | a phone | not known |
| The tool reads facts out of files that were set aside | there is no door to them | the tool only |
| Tests: how often a cut falls into the middle, counted in `tests/store_common`; which things may be missing after a second loss, asked strictly | `store_two_losses` asks only that a loss is said, or named | tests only |

## Where the tests are

`store_lost`, `store_names`, `store_asked`: what is lost and its names. `store_full`: `not-told`, errors, kills, a full disk. `store_two_losses`: a second loss between two opens. `store_kept_index`: which index may be believed after an error. `store_unheld`: what no other test held. `store_breakages.py` breaks `src/store` in 108 ways and looks for a red test: `python3 tests/store_breakages.py <new folder>`,
with `SHIFT=1` for other workloads and `SLICE=1/4` for a part of the list. Some minutes each: `FULL=1 cargo test --release --test store_two_losses -- --ignored --nocapture`, and the same of `store_kept_index`.

## Where the runs were stopped (2026-12-30, 16:00 UTC)

`src` is that of 21a25206 in all of these.
- The store's plants, plain: all 108 found (107 on 1210da32, the last with its new test on 0638a165). The 13 of `proof_breakages`: found, 3 of them after the script was mended.
- **The store's plants with SHIFT=1: UNFINISHED.** 20 of 108 had run, all 20 found; 88 not run. `SHIFT=1 python3 tests/store_breakages.py <new folder>`, some 80 minutes.
- All store tests under SHIFT 0 to 12 by helper 3: 182 passed, 0 failed each, and `store_mistakes` 7 of 7 for 0 to 11. 13 to 15 had not been told to me. The four files nearest to the last mend: all sixteen.
- `the_number_of_losses_does_not_rise_by_itself` is newer than all of these: run by itself, plain, green; red with `src` of 47d0ec52.
- The whole suite of the crate on this `src`: not run by part D.
