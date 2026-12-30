# Part "erase": dropping a row, tombstones, purge

This is the map. It says what SQLite does in Persist 63.6.2, what that becomes in the new store, and
what a power cut leaves. It covers `src/store/ceg/erase.rs`.

**How to read a claim.** "Ran" means that a test in `tests/ceg_erase.rs` holds it on SQLite. Everything without that
mark was read in the code and not run, but for the times in section 2 and the sizes in section 8. The functions of section 2 and
the two drops of section 3 are written and tested on the new store (section 9).

## Where this stands (2026-12-30, 16:00 UTC)

**In `ceg-store/s2-shell`:** all of this part, at bdf180276. `ceg-store/s2-erase` has the same files at d586d0bd5 and is ahead by this section, and by nothing in the code. Beside the
11 functions below that is: the header made again and the news of it (section 8), the record that the host asked for an end (`asked`) and that its newest question counts, the note of a
withdrawal whose bytes were not deleted yet (`cut`), a purge that is final only when its bytes are gone, what a call that deletes could not read (`unread.rs`, by part S), and a damaged
statement that is written back before the door judges it (`written_back.rs`).

**The plants:** `plants_erase.py` on d586d0bd5: `117 planted, 117 found, 0 that did not fit, 0 not run`.

**The tests, run on d586d0bd5:**

| | the new store | SQLite |
|---|---|---|
| `ceg_erase`, `ceg_erase_clock` | 35, 1 | 10, 1 |
| `takedown_rooms`, `takedown_v62` | 44, 1 | 19, 1 |
| `steward_purge_v62`, `purge_key_record` | 3, 3 | 3, 3 |
| `own_copy`, `own_copy_removal` | 15, 2 | 9, 2 |
| `ceg_lost_after`, `ceg_damaged_and_deleted` | 6, 7 | none: they are for the new store |
| `--lib store::ceg::` | 144, and 8 that are ignored | not run |

**Red tests: none of this part.** Library tests outside `store::ceg::` that ask for the SQLite backend by name fail where the switch `ceg-under-test` opens the new store. That is their kind and no fault; they are
listed in `tests/take-an-address-and-fail.tsv`. **Not run on this head by this part:** the whole suite, and Postgres. The last full numbers it knows are of 35674644 (part S: SQLite 3,152 of 3,152, Postgres 412 of 412).

**Only read, not run:**
- a header that is made again on a node that was not told its own key (section 8, "Where it stays damaged");
- a lost word "delete" (section 8);
- the other order in `cut_if_withdrawn` that would close the gap of the withdrawn small file (section 6);
- which words of an earlier open a later one trusts, and what a loss between the two does. The answer: all of `asked`, `again`, `cut`, `lost`, the look for damaged headers and `ROWS_DROPPING` err to the safe side or are
  seen. "Final" in a header is trusted for good, so it must not be written too early; what is damaged and what lies in a file still hold it back now. If the store's file `facts-lost` itself is gone, nobody sees that;
- writing a statement back in `Engine::put_and_status` (a second signer's voice): the call is there, and no test of this part goes through that door.

**What is left:**
1. All plants once more on the hash that is named for the second commit on the tag.
2. For step 3: a writer that is at a piece over a time while a takedown comes (section 6), and a door for a header that is there without its tombstones ("no door does it today", section 8).
3. `Engine::own_copy_answer(Delete)` on a damaged row answers that it is answered and that nothing was cut. Seen before part S's mend (d9f478102) and not run since; the next `withdrawal_sweep` counts the row as failed.
4. The host's part: `STEP2.md`, "What a host has to do".
5. FACTS.md of step 4, if it is asked of this part.

**Work in progress:** `ceg-store/wip-erase` has two patches that are for a scratch copy and never for a commit of the code: the switches that take the damage out of each test that counts, and the trial by which the cases of
`tests/ceg_damaged_and_deleted.rs` were found.

## In short

- Of the 23 functions a counted test reaches 9. I write **11**: the 9, `store_purge_execution` (the 9 need it) and
  `purge_tombstones_of` (every finalize calls it, but the tests of a finalize ask for SQLite by name, so the count does not
  see it).
- `drop_held_row` has no caller in the crate, but a host can reach it. It is written, with a note that an open finishes (section 5).
- No function of this group removes bytes. The callers do, through the part "blobs" (section 6).
- A takedown cannot meet a piece that is half written: in step 2 a receiver gathers in memory. **Step 3 brings that crossing.**
- `Store::change` takes time with the square of the number of facts (section 2). The repair is B14 in the store.

**Decided by the lead (2026-12-28):** one lock for the whole backend, the one in `held.rs`: every write that looks before it
writes takes it, and reads never take it. For bytes: the look and the commit are under it (finishing a piece, the change of its
fact, a removal), while the bytes of a piece may be written before. `drop_held_row` stays "not yet" (changed on 2026-12-29: it is written).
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
- `PURGE_ORDER` is read only by `list_purge_executions_since`, which was written later, when the side-by-side test asked for it. It is written from the first day,
  since it could not be filled in later without reading every header.

## 2. Tombstones and headers: facts only

Each write here is **one `Store::change`**. So a power cut leaves all of it or nothing, and no open has anything to do. The
caller asks again as it does with SQLite.

| function | SQLite, in one transaction | in the store |
|---|---|---|
| `purge_put_execution` | checks the set, then the next one | the same function, `purge_put_execution_planned` |
| `store_purge_execution` | reads whether the header is held; if not, writes it with the next place; writes each tombstone that is not held | read, then one `change` |
| `put_erasure_execution` | the header if it is not held, with `finalized_at` as given; each tombstone that is not held | read, then one `change` |
| `purge_mark_finalized` | writes `finalized_at` where it is empty, once no bytes that were to go lie in a file any more; else `false`, see section 6 | read, then one `change` of the header |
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
- **A cut between step 3 and step 4 was tried** in the same way: the store's `erase` alone, a copy, an open. In the copy the merged receipt is
  still in a file. After the open its fact is gone and its bytes are in no file, and the statement put again comes without it.
- A cut inside step 3 is the store's: its open finishes the erasure or shows none of it.
- Between 2 and 3 the row reads as "held, with no reason why it waits". The callers use this function only for a small
  file whose withdrawal counts, and none of the reads on that way asks for a fold record.
- An error after the store has begun to write, a full disk among them, stops the store. Every later change is refused until
  an open, and that is the case of a cut. Only a read that fails before the writing leaves the store going. Then the state is
  the one of a cut after step 2, and the caller was told of an error.

### `purge_drop_tombstoned_row(row, plane, record, notice, stub)`

SQLite, in one transaction:

1. Stops with 0 unless a tombstone on `plane` names `record`.
2. Writes the stub, if one was given and none is there. At v63.9.0 **also for a row that is not held** (ran); step 3 mends that in SQLite
   and Postgres (3184629d), and the new store writes one only of a row that goes. For another no count of changes moves, so a kept reading that left
   the row out would not hear of the stub. No stub is ever deleted.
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
| `purge_delete_tombstoned_statements` | no caller. One `erase` when somebody needs it |
| `purge_delete_tombstoned_attestation`, `purge_scan_attestations`, `list_withdrawals_since` | they read attestations, and this backend writes none yet. The first has no caller |
| `purge_trace_ids_for_llm_model`, `purge_trace_ids_signed_by`, `purge_trace_row_counts`, `delete_traces_for_agent_id_hash` | they read traces |
| `drop_group_projection_row` | reached by no test |

## 5. `drop_held_row` and its note

**Who can call it.** One function, `lapse_short_counted_rows` (`fold.rs`), which is `pub`. Nothing in the crate calls that: its host verb,
`Engine::execute_cosign_due`, is gone, and only comments still name it. So no node takes this way by itself, and a host can. My first word, "nobody
calls it", was true of the crate and not of hosts. It was "not yet" by decision, and is written since the lead decided that what a host can
reach is written.

SQLite, in one transaction: stops with 0 unless the row's fold record gives a reason and no attestation has its id; deletes the statements, the
names and the fold record; answers the number of statements. A record without a row is deleted too (ran).

In the store, under the lock:

| step | call | a cut after it leaves | mended by |
|---|---|---|---|
| 1 | reads: the record, the attestation, the voices | nothing | |
| 2 | one `change`: the note, with the numbers of the voices that are to go | the row as it was, and the note | the open: it asks step 1 again and does the rest |
| 3 | `erase(row)`, then the generation | the row erased, its record, the note | the open: step 4 |
| 4 | one `change`: the record and the note out | nothing | |

**Why a note at all:** neither order of 3 and 4 is mended by the same call. With the record gone first a cut leaves a held row that reads as
concluded. With the text gone first the record stays for ever: the sweep passes over a row that has no time of its first voice.

**Why the numbers are in it.** A note can stay without a cut, after a read that failed before a step began to write. The process goes on, and the row can
be concluded, or come again. The first plan (`ROWS.md`, section 6) let every put and every fold record finish the note first. With the
numbers nobody has to: a voice that came later has another number. So an open drops the row only if its voices are exactly the noted ones and it
still waits. Else only the note goes. That also closes the hole that this section described before (a new record deleted for an old note).

What is left: in that rare case the old record stays "held" beside voices that came again, until a new one is written. That is on the safe side.

What a steward's purge does with the row of a key record is held by `tests/purge_key_record.rs`; both stores answer the same.

**A trace in a purge.** `purge_delete_tombstoned_trace` answers "0 and 0" on the new store, which keeps no traces. Its one caller is the finalize of a
steward's purge (`steward.rs:583`; the takedown's doors reach it through the same finalize). That passes on an error and does not look at the numbers. So
"not yet" would have stopped each purge that names a trace, with its rows still held. The purge's own answer has no word about traces, on
either store. A trace that SQLite does hold is deleted there; no such thing can be on the new store.

## 6. Bytes

No function of this group touches bytes. The callers in `src/ask` do, by `delete_blob` (part "blobs"):

| caller | order today | after a cut |
|---|---|---|
| a finalize (`takedown.rs`, `steward.rs`) | for each tombstone: `has_blob` and `delete_blob`, the disclosures, the row; at the end `purge_mark_finalized` | it runs again. A piece without a row is removed by the open |
| `cut_disclosures_for` | the header with its tombstones, `delete_blob` for each, then the row | the tombstones refuse the bytes from then on |
| `cut_if_withdrawn` for a small file | the disclosures, `drop_erased_row`, then a copy of the bytes under their digest | **a cut before the last step leaves that copy**: the row is gone, so the call finds nothing to do |

**Can a purge be marked final while a piece is still in a file? No.** `delete_blob` takes the facts away and then removes the piece. If the disk
refuses that removal, a second finalize asks `has_blob`, hears "no" and passes over the piece. So the close asks itself whether the bytes are gone
(`Waits::nothing_is_left`): it tries the removal, and while one of them lies there it answers `false`, and the purge stays open. It looks at the bytes
that the tombstones name and at every removal this store has not finished, so a removal that has nothing to do with the purge keeps it open too.

**Who asks again for a purge that stayed open:**

| the act | who |
|---|---|
| a takedown that destroys on receipt | each takedown sweep, by itself, until it is closed (`is_unfinished` in `src/ask/takedown.rs`) |
| any act whose record was made again (section 8) | each takedown sweep, until it is closed, if the note `asked` says that the host asked for its end; else the host |
| any other whose close was asked for and that stayed open, for the disk refused something: a takedown with a window, a members' removal, a steward's purge | each takedown sweep, by a note of the store (`asked` and the notice's id), until it is closed |
| one of those whose close nobody asked for yet | the host, by `Engine::purge_finalize`. The open ones have no `finalized_at` in `list_purge_executions_since` |

**A tombstone that is damaged** keeps no purge open by this look. Who carries an act out reads them all first and hears of the damage. An act that is over
is closed without them; it could never be closed else, and each asking would fail (`a_damaged_fact_is_never_none`).

**A row that is to go and is damaged.** The call says so and the act stays open (`STEP2.md`, "A deletion and a statement that cannot be read"). When a peer offers the row again its text is
written back **before the door judges it** (`written_back.rs`): a statement whose id is held is no new arrival. Before that the door refused it for the act that wants it gone, so it could never be mended
and its content lay in the file for good. The door answers as it did, and what withheld the row withholds it still. What has to hold:

- its id is held, under the same row, it was not erased, and no copy of it can be read;
- **its signature is proven on the offered bytes, with what is held now.** The id is a hash of what is signed and not of the signature, and a proof is remembered by the id. So by the id alone somebody could put a false
  signature in the place of a true one, and it would count as proven. Where the proof waits for something, nothing is written and the door judges alone;
- only what is signed is written, and the signature. Receipts that came with it are for the door to take in; those that were merged before are served with it again.

The news name it no more, also where a reader meets the damaged copy, which stays beside the whole one until the row is erased (`tests/ceg_damaged_and_deleted.rs`).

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

The backend has a state "records lost" (`src/store/ceg/lost.rs`, `STEP2.md`): the log of facts lost records and nobody knows which. **No read stops.** Each
read here whose "none" may be wrong says `absence.may_lack("<its name>")` before it answers. That counts it and signals it, and the table in `lost.rs`
says what it means. **One question is the exception:** the person's word about their own copy (section 8), since a wrong "none" there deletes for good.

| read | asked | what a wrong "none" does |
|---|---|---|
| `purge_tombstoned` | for every offered row, for its own id (`src/ask/admit.rs:499`); for private words; for a content grant | a row or bytes that were taken down come back when a peer offers them |
| `purge_tombstone_notices` | for bytes that are to be served or kept (`takedown.rs:405`) | bytes that were taken down are served |
| `purge_execution` | by the takedown sweep for each held notice; at a takedown; by `own_copy` for each withdrawal of one's own | for a takedown it is good: the sweep writes the lost header and tombstone anew. For one's own copy see section 8 |
| `purge_tombstones_of` | seldom: a finalize | the finalize finds nothing to do and closes the purge, with rows and bytes still held |
| `purge_drop_tombstoned_row`, its gate | seldom: a finalize, a cut that drops the row | it answers 0, and the finalize closes the purge with the text still in a file |
| `purge_row_stub` | seldom: for a named row that is not held | the row reads as one never held, so what names it waits for ever |

- `purge_tombstone_notices` says it also where it finds some, since each notice is looked at and one that is missing may be the one that
  still stands. `purge_tombstones_of` says it only if it has not as many as the header says.
- **It is not said** in `purge_mark_finalized` (no caller looks at its answer), nor where `store_purge_execution` and `put_erasure_execution`
  look before they write: there "none" writes the lost record anew. Nor at the gate for attestations in `drop_erased_row`: nobody writes
  one yet, and whoever does has to come back to it.
- `notices_of`, which the part "blobs" calls in its writes, does not say it. That is with "blobs".

Tested in `when_records_were_lost_none_is_counted`: before the loss no answer is counted, after it each is, and what is there is found.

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

### What a lost tombstone undoes

The owner decided that a node which lost records keeps serving and says so. So this has to be said exactly.

**What it does not undo:** erased text is in no file of this node, and no lost record brings it back.

**What it can undo: the same statement, or the same bytes, can be taken in again from a peer, and then they are served.** It hangs on what
ordered the erasure.

| ordered by | after the loss, a peer's copy | how it ends |
|---|---|---|
| **a steward's purge** | **is taken in and served as any other** | **not by itself.** The notice is held but names its records by a hash only, and no sweep has the list |
| a takedown notice | is taken in and served | the header lost too: the next `takedown_sweep` writes header and tombstones anew, so it is withheld again. It is deleted again at once if the takedown destroys on receipt; else after a new window, by a sweep if the note `asked` is still there, or when the host asks. **The header still there: nobody does it**, since a header means "done" |
| the members' removal of a report | is taken in and served | **not by itself**, no sweep has it. If the host asks for the removal again (`members_action_tombstone`), it is withheld again. With the header lost too it is also deleted again. With the header there "done" stays, and the text that came back stays in a file |
| a withdrawal | a small file and private words are refused at the door. Any other row is taken in and cut right after | the withdrawal is a statement and is still held, **but it holds only once the cut has gone through**: see "A withdrawal and the sweep" |

So the news must name the first three apart: **"erasures may not hold against a peer's copy"**.

**A withdrawal and the sweep.** A cut that did not go through is asked again by `Engine::withdrawal_sweep`. It runs when the host reports the
device's keys, which is after each start, and when the host calls it. Every read in it answers from what is left, so after a loss it goes
on. If it left something, the store's news says so (`unfinished`).

**One deletion waits: that of a person's own copy. The withholding never waits.** A deletion cannot be undone, and here it would rest on an answer that may
be wrong. An author's withdrawal spares the copy on a device of theirs, and the word "keep" is noted as a header. If that is lost and the device has
left the person's list since, a "none" would cut the person's own words. So `purge_execution` answers with an error that begins with
`WORD_MAY_BE_LOST` instead:

- **which question it is:** the id asked for is a hash of `{"own_copy": "kept" or "deleted", "target": <row>}`. For each held withdrawal the backend
  computes the two. The form is private to `src/ask/own_copy.rs`; the tests with a lost word fail if that file changes it;
- **where the lost facts have names** nothing waits. The store keeps the key and says "damaged", and a word is all in its key: the header is made again
  from it, and only when it was said is not known any more;
- **where they have none,** only for a withdrawal that was held when the store found the loss. The open that finds it notes the number of
  the newest statement and how many losses are counted (`PURGE_NOTICES`, key `lost`). A later withdrawal is cut as ever, for no word about it can be lost. When more
  is counted than the note says, more was lost since, and the next open notes it anew; until then each withdrawal waits. The note goes to the disk with the next change
  and not at the open: a node with a loss and a full disk did not start before;
- **only on a device of the row's own person.** Anywhere else there is no such word, "none" is true, and the cut goes on. The engine tells the backend the
  keys that the host reported and the node's own. The row is this device's person's if one of those keys, or a person that a held occurrence row
  names it a device of, is among the row's author, signer or subject, or a person of those. The row that added a device stays held after the one that took
  it away, so a device that has left the list counts. Before the host has told the keys each such row is taken for the device's own;
- **the answer ends it:** `Engine::own_copy_answer` notes the word again, and the sweep decides by it. `words_to_ask()` lists the rows that wait. Before the
  keys are told other persons' rows are in it too. `Engine::own_copies_waiting` cannot: it is one error as a whole while one row waits.

**From the open on nobody is given a row that waits:** the gate says No to every key (`purge_tombstone_notices` has a mark for it, which reads as a notice
that stands), `Engine::statement_for_peer` has nothing, and the door by the statement's id asks the gate. Edge at its tag v47.10.1 calls only the door by the
statement's id, at one place (read by the Edge session). After the answer "keep" the row is a kept copy as
any other and answers as on SQLite. On the device itself its person reads it as before, so that they can say whether it stays
(`a_row_that_waits_is_read_on_its_own_device`). A withdrawal withholds a row only if it is by a person the row is of: a stranger's does nothing.

**The device's own reading is told apart from the giving.** Since 63.9.0 the gate's question, whether a mark withholds the row, is also asked where the device
reads its own copy (`is_down` in `src/ask/disclosures.rs` and `chunks.rs`), and there the mark would hide a waiting row from its own person. So the engine's doors for
that reading run in a scope (`for_the_devices_own_reading`), and in it the backend leaves the mark out: `row_payload_opened`, and for a file in
chunks `file_manifest`, `file_head`, `file_chunk` and `read_file` (`file_holdings`, `file_plan` and `file_chunks` do not ask the question). Only that mark is left out: a takedown or a purge hides the row
there as ever. Every other read has the mark, also one that nobody thought of. These doors are the device's own reading:
a host that gives a row to a peer asks the gate, and the gate says no. `a_file_that_waits_is_offered_to_nobody` shows it for a file of one blob and one in chunks: the device has the bytes,
and the gate, the offer and the serving refuse the peer that was offered them before the withdrawal. 
**The wrong scope around another door for peers changes no answer**, so no test names that mistake (each tried). There a second barrier stands:

| the door | what refuses there too |
|---|---|
| `fetch_disclosures`, `may_offer_file_blob` | the withdrawal itself, which is held |
| `statement_for_peer` | `is_withheld_for_a_word`, a question of the engine that the scope does not touch |

**SQLite and Postgres:** the five doors make one allocation more, and a build with `ceg` sets a task-local that only the new store reads. No answer changes. Run
by part "shell" on 35674644: **SQLite whole, 3,152 of 3,152** (every feature that needs neither Postgres, Python nor a model, without `key_walk_needed`), and **Postgres 16,
the CI's set `test-anchor-pg`, 412 of 412**, none skipped.

**Not told apart:** a host that calls
`ask::disclosures::payload_opened` itself and not through the engine does not see the words of a waiting row, and neither does the reading of an MLS vouch
(`held_disclosures` in `src/ask/mls.rs`). **The cleaner form is for step 3**, when `src/ask` is open: the gate (`may_receive_read` in
`src/ask/audience.rs`, where it asks `withheld_row`) asks the backend a question of its own, `is_withheld_for_a_word`, and the mark in
`purge_tombstone_notices` goes.

**A node that is not told its device's keys.** Each row that was withdrawn by its author before the loss, and not cut yet, waits there until the host tells the
keys or answers for the row. Nothing of it is deleted and nothing of it is given out. What is withdrawn after the loss waits for the keys too, as on
SQLite. How long that lasts is the host's doing. CIRISServer on its branch `next/0.7.10` tells them at `src/rooms.rs:2097`, by its comment at every start, so on
such a node it is the time between the open and that call. Edge at v47.10.1 does not call `set_local_device_keys` outside its tests, and
neither do Server's `main` (0.5.255) and the Agent's `main` (all found by search, none run). A node with a host that never does stays so.

**Limits:** a host can note an answer for a row that is not withdrawn yet; if that is lost, its name is not known, and the withdrawal comes later, the copy
is cut. No host is known that does it. A waiting row that is offered again is refused as tombstoned, though it is held.

**What a host should know:** after an open that finds damage in the facts the note moves also where nothing new was lost, since on a full disk the count can miss a loss. So
some more rows wait for their person's word then. What ends it: the host tells the device's keys (`Engine::set_local_device_keys`), and rows of other persons wait no more; for those left,
which `Engine::words_to_ask()` names, the person says keep or delete, and the host passes it on (`Engine::own_copy_answer`).

**A start with a loss and a full disk** (`an_engine_starts_with_a_loss_and_a_full_disk`, the disk full from before the start on): the engine starts, reads answer, the rows
wait as they should, and `everything_lost()` and the news say that records are lost, though the note is in memory only: they do not go by the note. The first write gets
"the disk is full". From then on each write gets "the store was stopped by an earlier error", **also when there is room again, until the store is opened anew**; reads go on.
That is the store's own rule for every write that fails (`ceg-store`, `Store::is_stopped`), and not the note's.

**One thing can stay after a cut that went through:** if the record is lost that says under which row the words came (`BLOBS_RECEIVED`), the sweep
says "settled" and the words are still in a file. A tombstone withholds them. `Engine::bytes_left()` (part "blobs") names each such file by its
hash, with the notices, why it stayed and the remedy (`Engine::delete_bytes_left`). The same bytes can have come with another row too, whose record is lost as well, so that is to be judged first.

Run. In `tests/own_copy.rs`: `a_waiting_withdrawal_is_carried_out_at_the_next_start` (facts really lost; on another person's node the cut goes on);
`a_row_that_waits_for_a_word_is_given_to_nobody` (an age claim, a place, a small file; on the person's device, on another's, on a node without keys; at the
first read after the open, after a sweep, over a second start, and after both answers; on SQLite too, where nothing is lost);
`a_strangers_withdrawal_withholds_nothing_after_a_loss`; `a_word_that_cannot_be_read_still_counts`. In `tests/own_copy_removal.rs`: the lost "keep" on a device
that has left the list, its answer, and that a later withdrawal is cut, at once and over a start. And the same where
something else was lost before the word was said. In `tests/ceg_lost_after.rs`: the note, with the power gone behind each operation of the first open and its end; a second and a
third loss, each of which moves it; a loss while the store runs; a start with a full disk, of the store and of an engine.
A log of facts that was lost as a whole is told at each open until the host has judged it, and moves the note once.
`a_row_waits_already_in_the_open_that_finds_the_loss` asks through the engine's doors in the first open, with nothing of the loss on the disk yet, and after a kill at that point. Twelve mistakes were planted, and each was caught, among them: the wait without the withholding,
at the gate and at the door; every row taken for this device's, and none; every withdrawal waits; the note moved by a later open; an answer that ends
nothing; another form of the text. Seven more for the device's own reading, each caught: one of the five doors
without the scope, the scope without effect, and the mark left out for everybody.

**The stack.** In a release build both stores need the same: 95 KiB for the reads of `tests/small_stack_read.rs`, 414 KiB for the deepest test of
`ask_moderation`. In a debug build that test needs about 2 MiB on either, and the new store a little more.

**The evidence: `CegBackend::purges_to_look_at()`.** It gives a list, one entry for each purge in trouble: the notice's id, the legal basis, what is
wrong, what can be done. It reads every header, so a host asks **once at each start, and when the news say that records were lost or
damaged, or that purges were made again** (`News::purges_made_again`). The news alone are not enough for one kind: a damaged header that nothing can make again is in them only after somebody read it.

| what is wrong | whose | what can be done |
|---|---|---|
| the header says more tombstones than there are. A damaged one counts as there | a withdrawal's cut | nothing need be: the withdrawal is held |
| | a members' removal | ask for the removal again. It is withheld, but not deleted a second time |
| | a takedown, a steward's purge | **no door does it today**: both stop at the header (`src/ask/takedown.rs:286`, `src/ask/steward.rs:324`). That is step 3's |
| a held notice has no header. It may also be one that was never in force | a takedown | run `takedown_sweep`, which passes over what is not in force |
| | a steward's purge | get the list again from who ordered it. The notice's hash proves it. `list_purge_bundles_since` of another node does not give it today: on either store it stops at the signers of such a purge (run) |
| the header cannot be read | a withdrawal's cut, a person's word | nothing need be: it is made again from its key, see below |
| | a takedown, a steward's purge, a members' removal | run `takedown_sweep`: where the host had asked for the end, or the takedown destroys on receipt, it carries the act out once more. Else ask `Engine::purge_finalize`, see below |
| a purge was carried out once more, for its header could not be read | the same three | nothing need be. The rows that went are named, if a sweep did it: if the act ends later, ask a peer for them |

It cannot tell of a members' removal or a person's word whose header is lost: no held statement says that there was one.

**Can the header and its tombstones be lost apart? Yes.** One commit writes them, but a hole takes records and not commits. In a purge with 20 records and
a notice of 8 KB each of the 35 blocks of 512 bytes was zeroed in turn, and the store opened:

**What `purges_to_look_at()` shows:** with the index kept, only headers that cannot be read, since every tombstone's key is there. With the index gone,
a line for each header that lacks tombstones and for each held notice that lost its header.

| | index kept | index gone too |
|---|---|---|
| all there | 35 | 17 |
| the header is there and some tombstones are not | 0 | **16** |
| all lost | 0 | 1 |
| tombstones without their header | 0 | 1 |

So while the index is kept nothing is lost this way: each key is known, and a damaged record is there. When the index has to be made again from the
log, the worst case is the usual one, since a purge is mostly tombstones. The header says how many there were, so it is never unseen: the
store said "records lost" each time, and this read names the purge.

**Carrying out a purge twice is harmless, but for one case.** The second time does what the first did, and deletes only what came back. Three things are new: the
waiting time begins again, and until it is over the text that came back is withheld and still in a file; the instants and `finalized_at` are
new; and whether the act stands is asked again, so one that was lifted meanwhile deletes nothing.

**The case where it is not:** a takedown was carried out to its end. It lapsed, for its signer left the room. The row was offered again and taken in, as
it may be. Then a receipt by another holder of the duty arrived late, and the takedown is in force again. The row is withheld from then on, and
it stays held, for the header says "done". Without that word the next finalize deletes it. Run on SQLite in a trial that is not in the tree: the
row was held after the receipt, and gone once `finalized_at` was taken out of the header. So a lost header can end in this too, when the takedown is carried out again: because the host asks, or by a sweep where it had asked before.

**A difference to SQLite that stays, as decided for step 2:** after a takedown's record was lost, a row that came back while the takedown was not in force,
and that the takedown covers again, is deleted here **if the host had asked for the end, or asks again, or the takedown destroys on receipt**. Else it stays, withheld, as on SQLite.
If the takedown ends once more, SQLite has the row, and the new store has it, where it was deleted, when it is offered again. Where the host had asked for the end, the deletion does not wait for it a second time: whether the act is in force is not in doubt, only whether it was
carried out before. For a header that is damaged and not lost it is the same:

**The header of a takedown, a steward's purge or a members' removal that cannot be read is made again from its notice** (of a removal the report), which is held as a row. All is as it was
(`a_takedown_whose_header_is_damaged_is_carried_out_again`, `a_removal_whose_header_is_damaged_is_carried_out_again` and the steward's scene compare it), but for three things that nobody knows any more:

- **whether the purge was carried out.** It says "not finished", never "finished" on a guess. **Whether the host had asked for the end, and was let, the note `asked` says**
  (`STEP2.md`). With it `takedown_sweep` carries the act out once more, and whether the act is in force is asked again then. If it is not, nothing is deleted. Without it no sweep ends
  the purge, also where the note itself can be lost: what the act takes down stays withheld and held, and the host is told until it asks
  (`a_damaged_purge_is_ended_by_a_sweep_only_if_the_host_had_asked`). A takedown that destroys on receipt needs no asking;
- when it was carried out here: the instant is its place in the order;
- whether it came from a peer: it says so. A removal is each node's own.

The first read that meets the damage writes the header, so the gate says no as before, the door refuses the row, and the list for peers goes on. `purges_to_look_at()`
tells of it (`CarriedOutAgain`, or `OpenAgain` with the remedy `AskForItsEnd` where nobody is known to have asked), with the ids of the rows that went, if a sweep carried it out. Of a row that stays while its bytes go it names nothing; the purge's tombstones do.
Tombstones that are lost at the same time are not missed, for the count is made from those that are there; while the index is kept none is lost.

**The host hears of it although the record is whole again.** A signal comes for each when it is made again, and at each start after that (`Signal::PurgeMadeAgain`, with the notice). The news
say how many there are, how many of them are not carried out yet, how many of those wait for the host to ask (`to_ask_for`), and since when the first is. That is kept with the note, so it is there after a new start.
**What ends it,** so that neither the news nor `purges_to_look_at()` name it any more:
- the host says that it has looked (`Engine::purge_was_looked_at`, with the notice). Which rows went is forgotten then. While a sweep is still to end the purge the call does nothing and answers
  `false`. One that is `OpenAgain` can be put away at any time, for no sweep ends it: it stays open, as any purge that nobody asked for, whether its content is given is for the rule to say as before, and the host can still ask
  (`a_purge_that_is_open_again_can_be_put_away_and_stays_open`);
- the host asks for its end (`Engine::purge_finalize`) and is let, or hears that a takedown or a steward's purge is over: it has decided then. **The rows that go in that call are not named**, also where the
  purge may have been carried out before and they came back since. The purge's tombstones and the kept sets of the rows are what is left to ask.

So a removal for whose end the host had asked, and that was answered since, stays in the news until the host asks again (below).
`a_purge_made_again_is_in_the_news_until_the_host_has_looked` asks before and after the sweep, and after a new start each time.

**A header that nobody asks for.** The takedown sweep reads the headers of takedowns and stewards' purges, and none of a members' removal. So the first sweep after an open looks at those once, by
the reports that are held. A removal's header that goes bad after it, and that nobody reads, is met at the next start. **The first code did not look at all:** the removal was not carried out once
more unless somebody asked a door about it, and its content could stay in a file, withheld. `a_removal_whose_header_is_damaged_is_carried_out_again` hid that, since it asks the doors first.
`a_removal_answered_after_its_header_was_damaged_deletes_nothing_and_stays_open` asks no door before the sweep and sees it; the plant is "again: a header that nobody read is not looked for".

What the look costs, on top of the sweep (`how_long_the_first_sweep_looks`, optimised, headers of 9 KB, the middle of seven starts):

| headers | the first sweep of a start | the ones after it |
|---|---|---|
| 1,000, none of a removal | 0.65 ms | 0.4 ms |
| 10,000, none of a removal | 2.0 ms | 1.4 ms |
| 1,000 removals | 12 ms | 0.6 ms |
| 10,000 removals | 115 ms | 1.8 ms |

The index says which reports have a header. Whether a record is damaged only its bytes say, so each of these is read, once a start. No writer waits for it: the lock is taken only where one is damaged.

**Where it stays damaged.** Nothing is given away, but **the doors do not say "no": they answer with the damage**, at each read, and go on doing so:

| the case | what the gate says | what the host is told |
|---|---|---|
| the notice or the report is not held any more | the file, the words, a small file's row, the host's own reading and the same bytes offered again: each an error, "a damaged record". The bare row of a large file is given as before the damage | `purges_to_look_at()`: the notice, "header damaged", "no door today". `everything_lost()` and the news name the record |
| a node that was not told its own key | the same, **read and not run**: an `Engine` tells the store its key when it is made, so this is for who uses the backend alone | the same |

Run for a takedown whose notice is gone, with a large file and a small one: `a_damaged_header_that_cannot_be_made_again_gives_nothing_away`. A takedown that is reversed after
the damage and before the sweep deletes nothing: `a_takedown_reversed_after_its_header_was_damaged_deletes_nothing`.

**If carrying it out again fails,** the sweep does the others and answers as ever. The news name it (`takedown_sweep` unfinished, with the notice's id), nobody is
given the content meanwhile, and the next sweep does it (`a_purge_that_fails_again_is_in_the_news_and_is_done_by_the_next_sweep`). `everything_lost()` shows nothing of it by then: the
record was written anew and is whole. `purges_to_look_at()` goes on naming it.

**What ends the asking.** Each sweep asks for every purge whose end the host asked for and that is not closed, and for each takedown that destroys on receipt, with no note. It is closed, and asked for no more (it stays in the news until the host has looked, see above):
- when it is carried out;
- when its window is over and the act is read as ended: a takedown not in force any more, a steward's purge that was reversed. Nothing is deleted then.

It goes on while the act waits for something: its window, a row or a count that is not here yet. **And for one kind it goes on until the host asks again: a members' removal that was answered since** (kept,
gated, taken back). It deletes nothing and is not closed, as on SQLite, since the members can answer otherwise again. It is no failure in the news. If the host
had been let before the members answered otherwise, it stays "not finished" in `purges_to_look_at()`, costs one reading of its report at each sweep, and a sweep ends it if the members change their answer once more.
**The host's newest question counts:** if it asks again and is refused (`voided`), the store forgets that it was let. From then on no sweep ends the purge, **also not if the members remove the row once more: the host has to ask**
(`the_hosts_newest_question_for_an_end_counts`; in one write, and where the disk does not take it the call is an error and the refusal counts all the same). If the host had not been let, no sweep asks for it. In both cases to ask
ends nothing, and the host can put it away (`a_removal_answered_after_its_header_was_damaged_deletes_nothing_and_stays_open`).

**What a wrong "none" of `purge_execution` does:** for a takedown or a purge, good (it is done again). For a person's word about their own copy, harm: **a
lost "keep" would end in a cut of the person's own words, if this device's key has left the list since**. So that one waits: see above. On SQLite, which does
not know that something is missing, it is cut; a lost "delete" makes the rule ask again, and
where the key is on the list a "keep" is written in its place.

Run on both stores: the steward's purge, with and without its header (`a_purge_whose_records_are_lost_does_not_hold` in
`tests/purge_key_record.rs`), the takedown of a file, with and without (`tests/takedown_v62.rs`, step 8), the members' removal, with and without
(`tests/ask_moderation.rs`), and the lost "keep", with the key on the list and after its removal (`tests/own_copy_removal.rs`). The blocks:
`a_header_and_its_tombstones_can_be_lost_apart` in `tests/ceg_erase.rs`. That a withdrawn small file is not
kept by a node that never had a tombstone is case 24 in `tests/withdrawal_key_speaks.rs`. Read and not run: the lost "delete", and
that an act which was lifted meanwhile deletes nothing.

Four mistakes were planted in the new read, and each was caught: the count not compared, a notice with a header listed as without one, a steward's
purge sent to the sweep, a members' removal not told apart.

### Which way each read errs

`LetsThrough`: a wrong "none" lets through what the lost record forbade. `HoldsBack`: it holds back what the record allowed.

| read | errs | made again from statements | why |
|---|---|---|---|
| `purge_tombstoned` | `LetsThrough` | partly: not a steward's list | a peer's copy of a purged row is taken in |
| `purge_tombstone_notices` | `LetsThrough` | partly: not a steward's list | bytes taken down are served |
| `purge_tombstones_of` | `LetsThrough` | partly: not a steward's list | a finalize closes with text still held |
| `purge_drop_tombstoned_row` | `LetsThrough` | partly: not a steward's list | it drops nothing, and the finalize closes |
| `purge_execution` | `LetsThrough` | partly: not a person's word | a kept copy may be cut; for an act it is done again |
| `list_purge_executions_since` | `LetsThrough` | partly: as the headers | a peer is not told of a purge |
| `purge_row_stub` | `HoldsBack` | no: the row's text is erased | what names the row waits for a row that is gone |
| `removal_acks_among` | `HoldsBack` | no: a person's answer | a device that was answered for falls silent again, and the person is asked again |

**A damaged record counts as there** where its key says all: `purge_tombstoned` and `purge_tombstone_notices` read keys only, and so does the gate of
the drop. `purge_tombstones_of` needs the value, since the key holds a hash of the record and not its name: there a damaged one is an error, and
not left out of the list. Left out, the finalize would close the purge with that text still held. Its row stays withheld by the key.

**The header of a withdrawal's cut that cannot be read is made again**, as a person's word is. Its id is the hash of
`{"target": <row>, "withdraws": <withdrawal>}`, and the withdrawal is held. Without that the gate answered "damaged" to every key at each read about
the row, where SQLite says no, and there was no end to it: the cut that would have written the header anew failed on it too. What is not known
any more: when it was written, by which key, and whose withdrawal it was called. Each read of such a header looks at all held withdrawals.

A header that cannot be read is also **written anew** when the same act is noted again: at its old place in the order, and its tombstones are counted
with those that are there.

## 9. The tests

**`plants_erase.py`** plants 117 mistakes, those named below among them. 71 were run on 35674644 and each was found; the others came later. It is to be run on every commit that is named for a merge or a tag.

`tests/ceg_erase.rs` has eight cases that take any backend, and `tests/ceg_erase_clock.rs` one with a clock set by hand. All pass
on SQLite. On the new store eight of the nine pass too. Six more are there for the new store alone, three of them described at the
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
`the_one_nobody_calls`, whose functions stay "not yet" (`headers_in_order` came later, below). Two mistakes were planted once more: a purge that takes the fold
record along, and an erasure that leaves it. Each was found by its case.

The two later tests, `receipts_that_outlive_their_row_go_at_the_next_open` and `a_read_that_may_go_on_says_none`, were seen to fail with an open
that leaves such receipts, and with a read that asks under another's name.

**A fact that is damaged is never "none"** (`a_damaged_fact_is_never_none`). With one byte of its value changed, a header, a tombstone and a stub each
give the store's "damaged" to whoever reads them. That something is tombstoned stands in a key, so `purge_tombstoned` still finds it. Two
writes go on over a damaged value, on purpose:

- A drop writes the stub anew if the one that is there is damaged. Else the damage would keep the text of a withdrawn row in the store for ever.
- A header is written also if the word of the newest place (`last`) is damaged: the place is then read from `PURGE_ORDER`. Else no takedown could be
  carried out any more.
- A header that is damaged is written anew by whoever has it to write. Else the cut or the word that it notes could never be done again.

`a_cut_whose_header_cannot_be_read_comes_to_an_end` (`tests/own_copy.rs`) has a row that went whole and one whose words went. It failed on the code
before, with the error that the side-by-side test had met. Six mistakes were planted, each found: a cut is not made again, a damaged header
stops the write, it gets a second place, its tombstones are refused, those that are there count as new, the host is told of no door.

**A panic between the two calls of a drop** (`a_drop_that_panicked_is_finished_by_the_same_call`): the process goes on and no open comes. The same
call from another task finishes the drop, for both drops, and other writes go on.

Both were seen to fail: with "damaged" read as "none", with a damaged stub that stops the drop, with a damaged `last` that stops a header, and
with a second call that does nothing once there is a stub.

**`list_purge_executions_since`** was written when the side-by-side test asked for it. It walks `PURGE_ORDER` from the place that is given and
reads each header. `headers_in_order` holds SQLite's answers for both: the place is cut to microseconds, the id is compared as text also where
it is no id, and every size of a page gives the same walk over 603 headers. While records are lost it stops: a peer that was given a page
with a gap would go on behind it. Five mistakes were planted, each found.

**`drop_held_row`** has `a_held_row` and, through the one function that leads to it, `a_short_count_lapses`, both on both stores: 71 hours after its first voice a
row stays, after 73 it goes, and a row that waits for something else or for nothing stays. For the new store alone: a copy of the folder after
the note and one after the text, each opened; and two old notes that drop nothing. Five mistakes were planted, each found: no note, the numbers not
compared, the record not asked at the open, the record left by the open, the door's gate left out. `a_trace_that_is_not_held_stops_no_purge`
(`tests/purge_key_record.rs`) goes through the steward's doors on both stores, and failed with "not yet" put back.
