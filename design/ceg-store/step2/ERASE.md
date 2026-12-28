# Part "erase": dropping a row, tombstones, purge

This is the map before the code. It says what SQLite does in Persist 63.6.2, what that becomes in the new store, and
what a power cut leaves. It covers `src/store/ceg/erase.rs`.

**How to read a claim.** "Ran" means that a test in `tests/ceg_erase.rs` holds it on SQLite. Everything without that
mark was read in the code and not run, but for the times in section 2. No power cut was tried. No code of this part
exists yet.

## In short

- Of the 23 functions a counted test reaches 9. I would write **11**: the 9, `store_purge_execution` (the 9 need
  it) and `purge_tombstones_of` (every finalize calls it, but the tests of a finalize ask for SQLite by name, so
  the count does not see it).
- **Nobody calls `drop_held_row`.** Its one caller is `lapse_short_counted_rows`, and nothing in this repository calls
  that, no test either. So the note, its work at an open and its look in each put are a cost with no user. I
  propose to leave it at "not yet" (section 5).
- **The note as `ROWS.md` has it loses a fold record in one case.** If the lead wants it built, the writes of the fold
  must look at the note too (section 5).
- No function of this group removes bytes. The callers do, through the part "blobs" (section 6).
- **`Store::change` takes time with the square of the number of facts.** A purge of 10,000 records takes 0.5 s, one of
  40,000 takes 11 s, and every other write waits (section 2).

## 1. The facts

| space | key | value |
|---|---|---|
| `PURGE_NOTICES` | the notice's id, 32 bytes | the header |
| the same | `last`, 4 bytes | the newest place in the order of headers |
| `PURGE_ORDER` | that place in microseconds, 8 bytes, then the notice's id | nothing |
| `TOMBSTONES` | the notice's id, then the record | plane, the record's name, ordinal, what it was derived from, and as which one of its notice it was kept |
| `TOMBSTONED` | the record, then the notice's id | nothing |
| `ROW_STUBS` | the row's id | the stub, and the id it was written under |

- **"The record" in a key** is SHA-256 over the plane and the record's name, each with its length before it. The name of a
  trace is text that somebody else chose, and a key stays readable after a delete. So no name goes into a key.
- The order of `TOMBSTONED` gives the notices sorted, and the first of them is the least. SQLite sorts the ids as
  lowercase hex, which is the same order.
- "As which one it was kept" is needed because SQLite gives two tombstones with one ordinal in the order of arrival (ran).
- The store has no "last key of a space". So the newest place is a fact of its own, changed in the same commit.
- `PURGE_ORDER` is read only by `list_purge_executions_since`, which stays "not yet". It is written from the first day,
  since it could not be filled in later without reading every header. If the lead prefers, it can be left out.

## 2. Tombstones and headers: facts only

Each write here is **one `Store::change`**. So a power cut leaves all of it or nothing, and no open has anything to do. The
caller asks again as it does with SQLite.

| function | SQLite, in one transaction | in the store |
|---|---|---|
| `purge_put_execution` | checks the set, then the next one | the same function, `purge_put_execution_planned` |
| `store_purge_execution` | reads whether the header is held; if not, writes it with the next place; writes each tombstone that is not held | read, then one `change` |
| `put_erasure_execution` | the header if it is not held, with `finalized_at` as given; each tombstone that is not held | read, then one `change` |
| `purge_mark_finalized` | writes `finalized_at` where it is empty | read, then one `change` of the header |
| `purge_execution` | the header by its id | one `fact` |
| `purge_tombstones_of` | by notice, in order of the ordinal | the keys of `TOMBSTONES` under the notice, their values, sorted by ordinal and arrival |
| `purge_tombstoned` | the least notice of (plane, record) | the first key of `TOMBSTONED` under the record |
| `purge_tombstone_notices` | all of them, sorted | all keys of `TOMBSTONED` under the record |
| `purge_row_stub` | the stub by row id | one `fact` |

What SQLite answers there, and the new store has to give (all ran):

- A held header is never written again. `store_purge_execution` says which tombstones were new, also when one is given
  twice in a call. It ignores the caller's `admitted_at` and `finalized_at`; `put_erasure_execution` ignores the first only.
- Instants are cut to microseconds. The place in the order rises strictly. A count or an ordinal over `i64::MAX` is kept as
  `i64::MAX`.
- An id that is not 64 lowercase hex digits is not found in a read, and in a write it is an error.
- The columns refuse: a digest that is no hex, an empty claimant or basis, an origin other than `local` and `replicated`,
  an empty record. Each is an error of the kind `Backend`, and nothing of the call stays.
- `put_erasure_execution` looks at the header's columns also when the header is held. `store_purge_execution` does not.
- A tombstone may name another notice than its header, if that one is held (`put_erasure_execution` only). If it is not
  held, the call fails whole (the foreign key).

**A large purge.** One `change` holds every tombstone, since the set has to be there whole. `Log::change` compares each fact
with all that come after it, to find a key given twice (`ceg-store/src/log/mod.rs`, `change_any`). Each tombstone is two facts.
Measured with the store alone, optimised, on Linux in a temporary folder, one run each:

| tombstones | 1,000 | 5,000 | 10,000 | 20,000 | 40,000 |
|---|---|---|---|---|---|
| one `change` | 11 ms | 0.17 s | 0.47 s | 2.4 s | 11 s |

How many records a steward's purge names in real life I do not know. A set of the keys seen in place of the comparison
would take the square away. SQLite's time for the same was not measured.

**The lock.** SQLite has one writer. So a tombstone cannot be written between a byte write's look at the tombstones and
its commit, and `store_purge_execution` says that it relies on that. In the new store a `change` that depends on a read has
no such cover. **Every write of this backend that looks before it writes needs one common lock**, rows, blobs and
tombstones alike. `ROWS.md` plans one in `held.rs`. I need it to be that one lock and not one for each part.

## 3. Dropping a row: a statement and facts

All of it under that lock.

### `drop_erased_row(row, withdrawal, stub)`

SQLite, in one transaction:

1. Stops with 0 unless another row names this one as `target` and no attestation has its id.
2. Writes the stub, if a statement of the row is held and there is no stub yet.
3. Deletes the statements, the names and the fold record. Answers the number of statements.

It does not ask whether the namer is `withdrawal`. **The fold record goes also when no statement was held** (ran). An empty stub is an
error, but only if a statement is held (ran). A namer that was itself dropped counts no more (ran).

In the store:

| step | call | a cut after it leaves | mended by |
|---|---|---|---|
| 1 | reads: `under` the key "target" of the row, without what is erased and without the row itself; the attestation; the voices | nothing | |
| 2 | one `change`: the stub in, the fold record out | the row still held, with a stub, without a fold record | the same call. The row is held and the withdrawal still names it, so the sweep of withdrawals asks again |
| 3 | `erase(row)`, then the generation, once for each voice erased | the row erased, perhaps the fact of its merged receipts | that fact by the open (part "rows"). It answers nothing meanwhile |
| 4 | one `change`: the merged receipts out, only if there are any | nothing | |

- A cut inside step 3 is the store's: its open finishes the erasure or shows none of it.
- Between 2 and 3 the row reads as "held, with no reason why it waits". The callers use this function only for a small
  file whose withdrawal counts, and none of the reads on that way asks for a fold record.
- An error after the store has begun to write, a full disk among them, stops the store. Every later change is refused until
  an open, and that is the case of a cut. Only a read that fails before the writing leaves the store going. Then the state is
  the one of a cut after step 2, and the caller was told of an error.

### `purge_drop_tombstoned_row(row, plane, record, notice, stub)`

SQLite, in one transaction:

1. Stops with 0 unless a tombstone on `plane` names `record`.
2. Writes the stub, if one was given and none is there. **Also for a row that is not held** (ran).
3. Deletes the statements and names, and leaves the fold record (ran).

In the store:

| step | call | a cut after it leaves | mended by |
|---|---|---|---|
| 1 | the first key of `TOMBSTONED` under the record | nothing | |
| 2 | one `change`: the stub, if one is to be written | the row still held, with a stub | the same call. The header is marked final last, so the finalize runs again |
| 3, 4 | as in `drop_erased_row` | the same | the same |

- One caller does not come through a finalize: `execute_cut` with a row to drop (`src/ask/disclosures.rs:1330`). It
  writes its header as final, deletes the blobs, then drops the row: three transactions today. It asks only whether the row
  is held, not whether its header is there, so it does the rest whenever it is asked again. As long as the row is held, the
  sweep of withdrawals asks.
- A stub beside a held row changes no answer (`ROWS.md`, section 6). If another act drops the row later, the older stub
  stays, with the older notice's id. The stub's text is made from the row alone, and no read gives the id.

### After either

- The row put again is held again, and its stub is still there (ran).
- What stays by the store's contract: the row's names and hashed keys. What stays by today's rule: the stub, which is the row's
  payload without `body.bytes`. **So "the text is in no file" is said of the statement's bytes and of the file's bytes,
  not of what the stub keeps.** The tests search for the file's bytes and for a text in the statement that is not in the stub.
- After `purge_drop_tombstoned_row` the fold record stays, with its `detail`. That is SQLite's answer.

## 4. What stays "not yet"

| function | why |
|---|---|
| `drop_held_row` | no caller (section 5) |
| `purge_delete_tombstoned_statements` | no caller. One `erase` when somebody needs it |
| `list_purge_executions_since` | `Engine::list_purge_bundles_since` is its caller, and no test asks that. A host may. The facts for it are there |
| `purge_delete_tombstoned_trace` | a steward's purge calls it for the plane `trace`. This backend keeps no traces yet |
| `purge_delete_tombstoned_attestation`, `purge_scan_attestations`, `list_withdrawals_since` | they read attestations, and this backend writes none yet. The first has no caller |
| `purge_trace_ids_for_llm_model`, `purge_trace_ids_signed_by`, `purge_trace_row_counts`, `delete_traces_for_agent_id_hash` | they read traces |
| `drop_group_projection_row` | reached by no test |

## 5. `drop_held_row` and its note

**The call.** `fold.rs:1836`, in `lapse_short_counted_rows`. That function is public, and nothing in `src/` or `tests/` calls it.
`FSD/archive/v62_release/DELETE_LIST.md` has it on its list. I cannot see from here whether a host calls it.

**When a note can stay without a cut.** `ROWS.md` gives a full disk as the example. A full disk stops the store: only the first
write of a piece's removal is let off. So what is left is a read that fails before a step begins to write. That is
rare, but it can be.

**The hole.** The plan: a note, `erase`, then one `change` that deletes the fold record and the note; a put of a row that
has a note and is erased does that last step first. Now take a bundle that is held short of its count:

1. `drop_held_row` erases it, and the last `change` fails on such a read. The note and the old record stay.
2. The bundle is offered again and is still short. `genesis.rs:3465` writes its fold record, "held", **before** its voices.
3. Its voices are put. The put finds the note and the erased row, and deletes the fold record: the **new** one.
4. The voices are now held with no record. The code says what that means: "a stored voice whose object is not fold-held
   reads as a concluded bundle".

**The repair.** `put_fold_record` and `put_fold_reason` finish the note on their row before they write, as a put does. It is
one read of a fact more for each fold record. Then step 2 clears the old record and the note, and step 3 finds nothing.

**What I propose:** build none of it now. The function answers "not yet" and names itself if somebody calls. This page and
`ROWS.md` keep the design.

## 6. Bytes

No function of this group touches bytes. The callers in `src/ask` do, by `delete_blob` (part "blobs"):

| caller | order today | after a cut |
|---|---|---|
| a finalize (`takedown.rs`, `steward.rs`) | for each tombstone: `has_blob` and `delete_blob`, the disclosures, the row; at the end `purge_mark_finalized` | it runs again. A piece without a row is removed by the open |
| `cut_disclosures_for` | the header with its tombstones, `delete_blob` for each, then the row | the tombstones refuse the bytes from then on |
| `cut_if_withdrawn` for a small file | the disclosures, `drop_erased_row`, then a copy of the bytes under their digest | **a cut before the last step leaves that copy**: the row is gone, so the call finds nothing to do. SQLite has the same gap today, since these are three transactions |

**Can a purge be marked final while a piece is still in a file?** `delete_blob` takes the facts away and then removes the
piece. If the removal failed and the store went on, a second finalize would ask `has_blob`, hear "no", pass over the piece and mark
the purge final. But a removal that fails while it overwrites or deletes the file stops the store
(`log/pieces.rs`, `free`), so `purge_mark_finalized` is refused too, and the next open removes the piece. One way is left:
`remove_piece` answers `Invalid` while somebody is writing the same piece, and that stops nothing. **So "blobs" has to
write and remove pieces under the common lock.** Then it cannot happen in step 2. In step 3, when a receiver writes into a piece
over seconds, it can, and the question comes back.

## 7. What I need

| from | what |
|---|---|
| S | the lines in `spaces.rs` of section 1, and one for attestations (below) |
| "rows" | the key "target" of a row as a function of `rule.rs`; a function that erases a row under the lock, takes its merged receipts away, moves the generation once for each voice, also after an error, and says how many voices went |
| "blobs" | pieces written and removed under the common lock |
| "fold" | a function that gives the changes which delete a row's fold record, for my `change` |
| whoever writes attestations | the gate "no attestation has this id" looks in their space. Nothing writes one yet, so the answer is "none" |
| the lead | the decisions below |

**To decide:**

1. One lock for every write of the backend that looks before it writes.
2. `drop_held_row` stays "not yet".
3. `purge_tombstones_of` is written although the count does not name it.
4. The square in `Store::change`: is it to be taken away in the store? I cannot split the call, since the set has to be there
   whole.
5. The space for attestations gets its line now, though nobody fills it. Then the gate reads it from the first day, and
   whoever writes attestations later cannot forget the gate.

## 8. The tests

`tests/ceg_erase.rs` has six cases that take any backend. They pass on SQLite. To see that they can fail, twelve expectations
were changed one at a time, and each made the right case fail:

| changed | the case that failed |
|---|---|
| the order of two tombstones with one ordinal; the order of the notices; which tombstones were new | `headers_and_tombstones` |
| how often the generation moves; the fold record stays after a purge; a stub for a row that was never held | `a_purged_row` |
| the fold record goes though no statement was held | `an_erased_row` |
| a row id in capitals finds no tombstone | `the_two_nobody_calls` |
| whether a held header is new; that an erasure may name another notice | `a_refused_header_leaves_nothing` |
| the order of the headers; that `since` is left out of the page | `headers_in_order` |

With the code come: the first two cases on the new store; the others when the reads of "rows" are in; a search for the text through
the folder after each erasure, with the helper of part S; and for sections 2 and 3 a stop after each call of the store, then an
open, then the same call again.
