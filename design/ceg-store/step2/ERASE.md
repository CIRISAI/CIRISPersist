# Part "erase": dropping a row, tombstones, purge

This is the map. It says what SQLite does in Persist 63.6.2, what that becomes in the new store, and
what a power cut leaves. It covers `src/store/ceg/erase.rs`.

**How to read a claim.** "Ran" means that a test in `tests/ceg_erase.rs` holds it on SQLite. Everything without that
mark was read in the code and not run, but for the times in section 2 and the sizes in section 8. The functions of section 2 and
the two drops of section 3 are written and tested on the new store (section 9).

## In short

- Of the 23 functions a counted test reaches 9. I write **11**: the 9, `store_purge_execution` (the 9 need it) and
  `purge_tombstones_of` (every finalize calls it, but the tests of a finalize ask for SQLite by name, so the count does not
  see it).
- **Nobody calls `drop_held_row`.** Its one caller is `lapse_short_counted_rows`, and nothing in this repository calls
  that, no test either. It stays "not yet", and so there is no note, nothing at an open and no look in a put (section 5).
- No function of this group removes bytes. The callers do, through the part "blobs" (section 6).
- A takedown cannot meet a piece that is half written: in step 2 a receiver gathers in memory. **Step 3 brings that crossing.**
- `Store::change` takes time with the square of the number of facts (section 2). The repair is B14 in the store.

**Decided by the lead (2026-12-28):** one lock for the whole backend, the one in `held.rs`: every write that looks before it
writes takes it, and reads never take it. For bytes: the look and the commit are under it (finishing a piece, the change of its
fact, a removal), while the bytes of a piece may be written before. `drop_held_row` stays "not yet".
`purge_tombstones_of` is written. A purge stays one `change`. Attestations get a space now.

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
  since it could not be filled in later without reading every header.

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
- Instants are cut to microseconds. The place in the order goes on when the clock stands still or goes
  back; two headers less than a microsecond apart can have the same one. A count or an ordinal over `i64::MAX` is kept as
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
would take the square away: that is B14 in the store. SQLite's time for the same was not measured.

**The lock.** SQLite has one writer. So a tombstone cannot be written between a byte write's look at the tombstones and
its commit, and `store_purge_execution` says that it relies on that. In the new store a `change` that depends on a read has
no such cover. So all three writes of this section take the one lock of the backend. Without it, four equal purges at once were
seen to say more than once "I kept it" (ran).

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

- **Tried:** the folder of the store was copied after step 2 and after the end, before anybody had closed it, and each copy was opened. That
  is what a machine finds that died there. After step 2 the row is whole, its stub is there and its fold record is gone; the same call
  then erases it. The stub stays the first one, and the words are in no file. The same for `purge_drop_tombstoned_row`.
  A copy shows what was written and not what was synced. That a call of the store has synced when it returns is the store's own proof
  (`ceg-store/PROOF.md`).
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
  payload without `body.bytes` (below). **So "the text is in no file" is said of the statement's bytes and of the file's bytes,
  not of what the stub keeps.** The tests search for the file's bytes and for a text in the statement that is not in the stub.
- **What the stub keeps** (`RowStub`, `src/ask/takedown.rs:645`), written by the caller and kept here as it is:
  the id of the first voice, its signer and its `iss`; the row's type, family, `sub`, author and time; the rows it names, with
  and without their roles; and **the whole payload but `body.bytes`**. So every other member of the payload stays in plain:
  `dimension`, `cohort_scope`, all of `body` but the bytes, and any text a family writes there in clear. Private words are
  in a payload as digests only, and their bytes are cut by `delete_blob`.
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

**Decided:** none of it is built. The function answers "not yet" and names itself if somebody calls. This page and `ROWS.md`
keep the design. The space `ROWS_DROPPING` is there and unused.

**A question of "keys and fold":** can a purge reach the statement of a revocation, of which `REVOCATIONS` keeps a copy? A steward's purge
refuses it by its family: `key:revocation` is in `ACCOUNTABILITY_RECORD_PREFIXES` (`migration.rs:427`), and `steward::execute` asks that list for
each row. **`key:record` is not in the list.** So a purge that names the row of a key record is not refused there, though the head of
`steward_purge.rs` says "never a key". That is read, not tried, and it is today's Persist.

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
`remove_piece` answers `Invalid` while somebody is writing the same piece, and that stops nothing.

In step 2 nobody writes one over a time: a receiver gathers in memory and the piece is written whole at its end, under the
lock. In step 3 a writer may be at it while a takedown comes, and then this has to be looked at again.

**Can the note "this piece must go" close the gap of the withdrawn small file? No, not without a change in `src/ask`.** The
note would have to be written in `drop_erased_row`, before anybody has asked whether the piece may go. After the drop
`cut_blob_unless_kept` asks that: does another row that is kept name these bytes, are they a chunk or a manifest. With a note
written before, an open after a cut would delete bytes that another file still needs. The answers come from the Kernel, so
the store cannot give them.

What would close it is the other order in `cut_if_withdrawn` (`src/ask/blobs.rs:964`): first the copy of the bytes, then the
row. `cut_blob_unless_kept` leaves the withdrawn row itself out when it looks for who keeps the bytes, so it seems to
give the same answer before the drop. After a cut the row is still held, and the sweep asks again. That is read, not tried, and
it is step 3 or a repair of today's Persist.

## 7. When facts are lost

**This rule would stop the node, and that has to be decided again before the helper is called anywhere.** For the reads below
"none" is not the rare answer but the usual one: nearly nothing is ever tombstoned. While records are lost, an error in place of "none" means:

| what stands still | because it asks | since |
|---|---|---|
| **every row offered at the door, of whatever kind** | `purge_tombstoned` for the row's id, at the door (`src/ask/admit.rs:499`) | the first offer |
| every write of a body | the notices of its address, in the write | the first write |
| every new takedown, and the takedown sweep at the first held notice without a header | `purge_execution` (`takedown.rs:286`, `1142`) | the first notice after the loss, or one whose header was lost. Bytes that should be withheld are served meanwhile |
| the cut of a person's own withdrawn rows, where a header "keep" or "delete" is not there | `own_copy::recorded` | the first one |

**For how long: for ever, in step 2.** `STEP2.md` says that nothing clears `RECORDS_LOST` there. A record that is still there is still
found, and that is all that goes on. A device with one damaged record head in the log of facts would keep what it has and take
nothing new.

The harm is not equal in all of them. What I would propose:

- **An error** where "none" leads to a cut or to a promise that is not kept: `purge_execution` when `own_copy` asks, `purge_tombstones_of`, the gate of
  `purge_drop_tombstoned_row`, `purge_row_stub`. These are asked seldom, and only their own work waits.
- **"None", with a warning in the log,** where the error stops everything: `purge_tombstoned` and `purge_tombstone_notices`. The danger is that a
  row or a file that was taken down can come back when a peer offers it again. For a takedown the held notice is still there, and the
  sweep would write its tombstone anew, if `purge_execution` answered it "none".
- `purge_execution` cannot tell its two askers apart. So one of the two harms has to be taken, or the backend has to look at the header
  that is asked for. This is for the lead, and in the first case for the owner.

The backend gets a state "records lost": an open found damage in the log of facts that names no key. Where "none" would harm, a
read answers an error then. Part S builds the helper; **no read of this file calls it yet**. The error must not be
`Unsupported`: four callers take that for "no tombstone". `Backend` is right.

| read | what "none" would do | so |
|---|---|---|
| `purge_tombstoned`, `purge_tombstone_notices` | "not taken down": the row or the bytes are taken in and served again | error |
| the gate of `purge_drop_tombstoned_row` | answers 0, the row stays, **and the finalize goes on and closes the purge**: its text is still in a file | error |
| `purge_tombstones_of` | the finalize has nothing to do and closes the purge: rows and bytes stay | error, also if the header says more records than there are tombstones |
| `purge_execution` | two answers, below | error |
| `purge_row_stub` | the row reads as one never held, so what names it waits for ever, and `erased` in `withdrawals.rs` says "no" | error |
| `purge_mark_finalized` | "nothing to close"; no caller looks at it | none |
| the looks in `store_purge_execution` and `put_erasure_execution` | the header and the tombstones are written again, which is what one wants | none |

**`purge_execution` pulls both ways.** The sweep of takedowns asks it for each held notice, and "none" makes it execute the
notice again: that writes the lost header and tombstones anew. With an error the sweep stops and nothing is mended. But
`own_copy::recorded` asks it for a person's word "keep my copy". There "none" can lead to a cut of the person's own file, and that
cannot be taken back. So: an error. How the state "records lost" ends is then a question for whoever builds it. **Decided by the lead: an error.** That was before the table above was made.

## 8. What could be made again from the log of statements

The question: if a fact is lost, is the same knowledge in a held statement? All of this is read, not run.

| the fact | written for | made from | again? |
|---|---|---|---|
| header and tombstone | a takedown (`takedown.rs:286`) | the held notice; the clock; this device's key | **yes**, but for the instants. The sweep of takedowns does it by itself if `purge_execution` answers "none". The waiting time then begins anew |
| header and tombstone | the members' removal of a report (`moderation.rs:1478`) | the held proposal and ballots; the address of the bytes, given by the caller | **yes** while the flagged row is held, but for the instants |
| header | a steward's purge (`steward.rs:388`) | the held notice and its voices; the clock | yes, but for the instants |
| **its tombstones** | the same | the list of records, given by the caller. **The notice holds only a hash of the list** | **no.** Without them nothing of the purge is withheld or deleted here. Another node that has the list can give it |
| header, tombstones for bytes | the cut of a withdrawn row's private words (`disclosures.rs:1330`) | the held withdrawal; the digests in the withdrawn row; the sealed addresses (space `SEAL`) | **partly.** Yes while the row is held. If the row was dropped too, its digests are in its stub only |
| tombstone for the row itself | the same, where the row is dropped | the held withdrawal, which names the row | yes |
| **the word "keep" or "delete"** for one's own copy (`own_copy.rs`) | an answer of the person, or the rule at that moment with the keys this device had then | nothing held | **no.** A lost "keep" can lead to a cut of the person's own file |
| **a stub** | a row dropped whole | the row's statement, which is erased | **no.** The withdrawal or notice still names the row's id, but what a rule reads of the row is gone |
| `finalized_at` | each | the clock | no, and it costs little: the finalize runs again and finds nothing to do |
| `PURGE_ORDER`, `TOMBSTONED`, `last` | each | the headers and `TOMBSTONES` | yes, from the other facts |

**The three that are only in a fact:** a steward's list, a person's word, a stub.

**Their size.** The sizes are measured as the values are written, without what the log adds for each record and without the keys (32 to 64
bytes). The stubs were worked out for the Kernel's 442 minted statements, which are no real node's rows.

| one | bytes |
|---|---|
| tombstone | about 300 |
| header of a withdrawal, or of a person's word | about 730 |
| header of a takedown or a purge | the same, and the notice's statements in hex: about 8 KB for each voice |
| stub | middle 1.6 KB, mean 2.5 KB, one in ten over 4.8 KB. The statement itself: middle 4.1 KB |

**Their number** I cannot tell: it hangs on how many rows are withdrawn, and I have no figure of that. For 1,000,000 rows, for each 1 in
100 that is dropped whole: 10,000 stubs, about 25 MB; with a header and two or three tombstones each, about 40 MB. A person's words:
0.7 MB for each 1,000 rows that the person withdrew or was asked about. A steward's list: 3 MB for 10,000 records. **So the stubs
are nearly all of it.** The lists and the words are small enough to be kept twice.

## 9. The tests

`tests/ceg_erase.rs` has eight cases that take any backend, and `tests/ceg_erase_clock.rs` one with a clock set by hand. All pass
on SQLite. On the new store seven of the nine pass too. Five more are there for the new store alone, two of them described at the
end; the others are:

- the two drops, without what they do to a fold record;
- the words of a dropped row are in no file of the store, before and after a close and an open. The search (part S's) finds
  them before the drop, and finds the words of a row that stays;
- what was kept is there after a close and an open.

**That the cases hold SQLite's answers.** Twelve expectations were changed one at a time, and each made the right case fail: the order of
two tombstones with one ordinal, the order of the notices, which tombstones were new, how often the generation moves,
the fold record that stays after a purge, a stub for a row never held, the fold record that goes though no statement was
held, a row id in capitals, whether a held header is new, a tombstone of another notice, the order of the headers, `since` left out.

**That they find a mistake in the new code.** Twenty-five were planted one at a time, and four more with the tests at the end:

| the mistake | found by |
|---|---|
| a page begins with the last key of the one before; only the first page is read | `many_of_each` |
| tombstones not sorted | `many_of_each`, `headers_and_tombstones` |
| two with one ordinal not in order of arrival; a purge is final at once; closed a second time; numbers not cut; instants not cut; the plane not in the key | `headers_and_tombstones` |
| columns not looked at; a held header's columns not looked at; a notice that is not held; capitals; an empty record | `a_refused_header_leaves_nothing` |
| a held header written again | both of these |
| the newest place not asked for | the case with the clock |
| no lock | `one_of_four_keeps_it` |
| a namer that was dropped counts; a name in any role counts; a stub written over the first; an empty stub taken; a stub for a row not held; no gate; the generation not moved | the two drops |
| a drop that erases nothing | the two drops, and the search |

The first form of the cases missed two of them: the order of arrival, since the hashes happened to lie in it, and the newest
place. They were made stronger. The cases also found a true mistake of the first code: a purge kept the caller's `finalized_at`.

**What is copied, opened and called again** is in `a_drop_that_was_cut_is_finished_by_the_same_call`, for both drops. It was seen to fail with the
text erased before the facts are changed, with a second call that does nothing once there is a stub, and with a fold record that stays.
`the_fold_record_goes_and_an_attestation_stops_the_drop` puts both facts in below every door, since no door writes them yet. It was seen to
fail without the gate and with a record that stays.

With the fold records of "keys and fold" the cases `a_purged_row` and `an_erased_row` pass on the new store too, so all of the eight but
`the_two_nobody_calls` and `headers_in_order`, whose functions stay "not yet". Two mistakes were planted once more: a purge that takes the fold
record along, and an erasure that leaves it. Each was found by its case.
