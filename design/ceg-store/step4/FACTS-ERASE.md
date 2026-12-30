# Step 4: the facts of the part "erase"

For the three tables of tombstones, purges and takedowns, and for what is still owed to be cut. The form is that of `FACTS.md` on `ceg-store/s4-move`: its three lines for this part are worked out here.

**How to read a claim.** "Ran" means that `tests/ceg_erase_moved.rs` holds it: SQLite's own doors write the rows, each is made into facts from its columns as below, and every read of these tables is asked on both stores.
Everything without that mark was read in the code (2026-12-30). **The functions "a line of SQLite, as facts" are not in `src` yet.** The test has them in a test's form (`of_a_header`, `of_a_tombstone`, `of_a_stub`); for the
mover they belong beside `keep` in `src/store/ceg/erase.rs`, and give an error where the test panics.

## In short

- **Every column of the three tables has a place.** Nothing is left out (ran: the answers are the same).
- Two things a line does not say by itself: how many tombstones of its notice came before it (`nth`), and which header is the newest (`last`).
- One fact rests on two tables: `cut`.
- **`asked` is never written by the move.** SQLite has no record that the host asked for the end of a purge, and nobody may guess it: with it a sweep deletes.

## The facts

An id in a key is its 32 bytes, not its hex. A value is JSON, written with serde from the structs of `erase.rs`, so that its bytes are those that the doors write: **the order of the members counts**, since the mover compares values byte
by byte (ran).

| table | a row becomes | value |
|---|---|---|
| `purge_executions` | `PURGE_NOTICES`, key: `notice_id` | `PurgeExecution` with all twelve columns |
| | `PURGE_ORDER`, key: `admitted_at` in microseconds since 1970 as 8 bytes, the high one first, then `notice_id` | none |
| | `PURGE_NOTICES`, key: the word `cut`, then `notice_id`. **Only if** `finalized_at` is set, `legal_basis` is `withdrawal_descent`, and one of its tombstones has the plane `blob` | none |
| all of `purge_executions` | **one** fact `PURGE_NOTICES`, key: the word `last` | the largest `admitted_at`, as JSON. No row: no fact |
| `purge_tombstones` | `TOMBSTONES`, key: `notice_id`, then R | `Kept { nth, tombstone }` with all five columns |
| | `TOMBSTONED`, key: R, then `notice_id` | none |
| `purge_row_stubs` | `ROW_STUBS`, key: `row_id` | `Stub { notice_id, stub }` |

R is SHA-256 over the plane and `record_ref`, each behind its length in bytes as 8 bytes, the high one first (`record_of`). **`record_ref` never stands in a key:** it can be a name that somebody gave.

**`nth`:** so many rows of the same notice stand before it in the order of `rowid`. It is what tells two tombstones with one `ordinal` apart: SQLite gives them in that order (ran; the index on `notice_id, ordinal` ends in the
`rowid`). So the mover reads `purge_tombstones` by `notice_id, rowid` and counts. That is the one thing beside its columns that the function takes.

**`last` is made once, behind all headers,** and not with each line. With each line it would be written over by the next, and the comparison of a line with its facts would find a difference for every line but one. It is what keeps the next header
behind all others also when the clock went back (ran: a header after the move is the last one in the order).

## What to look at

- **`finalized_at`:** empty is "open". One that is there and does not read as a time is an error and **never "open"**: an open purge can be ended, and that deletes.
- **`executed_at` and `admitted_at`:** an error if they do not read, never the time of the move. `admitted_at` is the cursor of peers, so it moves to the microsecond as it is. The order on SQLite is that of the text and here that of the number.
  They are the same for the form that SQLite's doors write (six digits behind the point); a row in another form needs a look at whether the order stays. A time before 1970 is an error.
- **Two headers of one microsecond** come in the order of their ids on both (ran). No door makes such a pair.
- **A tombstone that came with another notice's header** is a row like any other (ran), and so is a header without tombstones, as a person's word about their own copy (ran).
- **A stub of a row that was never held** moves as it is (ran). No stub is ever deleted.
- **A stub or a header of which the row is held still** (a takedown in its window, a cut that did not go through): both go. The row is withheld on both stores.
- **A header that is damaged and that the host leaves out by name:** its key in `PURGE_ORDER` must not be written either, or the whole list for peers is an error ("a purge header that its order names is not there"). Its tombstones do move: what withholds a
  row is `TOMBSTONED`. The store is then in the state "records lost", and `purges_to_look_at` names the notice if its row is held.
- **Texts of people in values:** `notice_jcs`, `stub`, and `record_ref`. In no key.

## What no comparison by answers sees

Each fact was taken out alone and every read of the three tables was asked (ran, `each_fact_is_missed`). All were missed but two:

| fact | what goes wrong without it | what sees it |
|---|---|---|
| `last` | nothing at the move. The next header can get a place that a peer's cursor has passed, if the clock went back | the comparison line by line. Or: put a header after the move and ask for the list |
| `cut` | the host is not told that bytes of an old withdrawal lie there still. The bytes go all the same, for the sweep of withdrawals goes over every withdrawal | the comparison line by line |

So layer 1 (every fact, by key and value) has to cover both, and layer 2 cannot.

## What is owed to be cut

There is no table for it, on SQLite or here. It follows from what moves:

| owed | from what it is known after the move | who does it |
|---|---|---|
| the end of a purge that is open: a takedown with a window, a members' removal, a steward's purge | the header without `finalized_at` | **the host**, by `Engine::purge_finalize`. No sweep does, for `asked` is not there. The open ones are in `list_purge_executions_since` |
| the end of a takedown that destroys on receipt | the same | each `takedown_sweep` |
| a takedown that is held and was never carried out | its notice, a statement, without a header | `takedown_sweep` |
| the cut of what is withdrawn | the withdrawal, a statement | `withdrawal_sweep`, which goes over all of them. A host runs it at each start |
| bytes of a withdrawal whose header says "final" and that were not deleted | the same, and `cut`, so that the host is told | the same sweep, which takes `cut` away |
| a copy that waits for its person's word | the withdrawal, and no header of the basis `own_copy` | the person |

**So a host that kept a list of its own of the purges it still has to end goes on with that list.** Say it in the text for hosts: the move forgets no open purge, and it does not know which the host had asked for.

`cut` is written for each old withdrawal that fits, also where its bytes are gone: a line does not say whether they are. That is not told at the open, which looks whether bytes are held, and the first sweep takes the notes of all that it settles away.
For any other basis it is **not** written: only a withdrawal is ever "settled", so such a note would stay for good.

## Facts of this part that the move does not write

| fact | why |
|---|---|
| `asked` | see above |
| `again` (a header was made again) | a header that is damaged on the old store stops the move, or is left out by name |
| `lost` (up to where a word may be lost) | the first open writes it by itself where records were left out |
| `ROWS_DROPPING` | a note of a drop that was cut in the middle. SQLite drops in one transaction, so there is none |

## What may be left behind

| table | why |
|---|---|
| `cirisnode_scheduled_takedown_actions` | nothing in the crate reads it, and only the upgrade from before v62 names it, to empty it (`src/store/edition_upgrade.rs`). `tables.rs` has it as `Earlier`, read by nobody. That is right |

Nothing else of this part. `local_removal_acks` (a person's answer to a removal request) belongs to "keys and fold", `disclosure_seals` to "blobs", the merged receipts to "rows".

## The tests

`tests/ceg_erase_moved.rs`, with the features `sqlite ceg ceg-under-test`:

| test | what it holds |
|---|---|
| `the_moved_facts_answer_as_sqlite` | 18 reads by id, 10 by record, the list whole and page by page with each cursor: one answer on both; the next header is the last; an open purge can be closed, once |
| `the_facts_are_those_that_the_doors_write` | the new store's own doors write the same bytes for the same tombstones, `cut` and stubs, and the same header but for its place |
| `each_fact_is_missed` | what each fact is for, and the two that no read has |

**Not run:** a store of more than a few rows; a row that does not read; a file, a stop and a second run; a store of a real node.
