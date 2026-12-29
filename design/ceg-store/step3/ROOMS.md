# Step 3: rooms kept ready. What there is, what it costs, and a design

CIRISPersist#1389, step 3. Sections 1 to 3 were written before anything was built; 4.1, 4.2 and part A say what is built since. It stands on the tag **`v63.9.0`** (240124d0, Kernel 0.16.2) and on the trial
`origin/ceg-store/s2-on-639` at ae8d3d83, the same with the new store.

The measurements were made at 82beaad3, before the tag; `git diff` between the two is empty.

**READ** means from the source and not run. **MEASURED** means by `bench/step3_rooms_measure.rs` beside this page. A line that says neither is a proposal. Paths are under `src/`.

## In short

1. **A part of step 3 is in 63.9.0 already.** Who is in a room is kept, and a message does not drop it any more: 0.24 ms after a message, 1.7 ms in 63.8.0; with ten people 0.3 against 6.
2. **What still drops everything is a row of membership, a key or an owner, in any room.** Then every room is gathered anew at its next question: 2 to 14 ms for each. This is the line of the issue that is still open.
3. **The one mark of the store is still what a host waits on**, and what the receive gate, the root and the files, reports and MLS readings are kept by. Any row moves it.
4. **`room_tips_of` is slow because it runs outside a read door.** Each row is read, decoded and looked up again: 404 ms for 3,000 messages here. Over the kept rows it is 17 ms. Under 1 ms needs the answer kept.
5. **Taking in a message cannot come under 1 ms by step 3.** Of about 5.5 ms some 3.6 is finding out whose voice it is. That is #1391, which is not in 63.9.0.
6. **The design: a kept answer ends when a question it asked gets another answer, not by one count.** That is worked out in `ask` over both stores (4.1). The new store gives the list of a room's rows, so that a room is made again without a walk.
7. **The Kernel's `Held` is not in the first parts.** A message adds nothing to the rows a room's seats are read from, so `Held` would not make a message cheaper. Section 4.6 says when it would pay.

## 1. What 63.9.0 does today

All READ.

### 1.1 The store's mark

- `edition2_generation` (`federation/mod.rs`, V307) gives a random token and a count. Both change with **every** change of a held statement: a new one, receipts merged, one erased. A proof that is noted changes neither.
- `edition2_changed_since` (V308) names the rows changed since a mark. It reaches back 4,096 changes. Past that, and for a copy that went another way, it says "cannot tell".
- The new store has both in memory (`store/ceg/held.rs`). There the mark begins anew at each open.

### 1.2 What is kept, and what drops it

`rows::held` (`ask/rows.rs:1383`) runs a read door over the kept state of the store's present mark, `Kept` (`:790`). A new mark makes a new `Kept` from the last one (`advance_kept`, `:1798`).

| what is kept | budget | on a new row |
|---|---|---|
| loaded rows (`RowCache`) | 64 MiB, the longest unused first | carried on; only the changed rows go |
| heads of rows (`HeadCache`) | 16 MiB | the same |
| statements proven (`proven`) | 262,144 ids, then emptied | carried on, and written to the store (V317), so also over a restart |
| statements found unproven | the same | **forgotten**: each is asked again at the next mark |
| rows that are for everyone | the same | carried on |
| verdicts on builds an occurrence cites | none | carried on; all go with a build, a key record, an occurrence or an owner binding |
| **seat readings** (`KeptSets`, `ask/seats/kept_sets.rs`, new in 63.9.0): what a question gathered and presented; the founding row of a group id | 8,192 presented rows for each of the two | **carried on where the row can change none; all go otherwise**, see 1.3 |
| concluded sets, by a fingerprint of the presented rows (`ask/seats/kept_reading.rs`) | two halves of 100,000 ids; two halves of 2,048 answers | nothing: another set of rows has another fingerprint |
| `Scan`, a summary of every held row | none | made again for the changed rows, up to a quarter of the store; else read whole |
| `answered`: an agent's profile and keys | 4,096 | **all go** |
| `made_here`: a room concluded for MLS, quarantine markers | 4 | **all go** |
| the audience context (`ask/audience.rs:181`): the bundles that count, who is a minor, each peer's standing, each room's people | two marks | **all go** |
| the root's lineage (`ask/root.rs`, `LINEAGE_AT`) | 8 marks | **all go** (what Verify read of the same bytes is kept, 16) |
| `rooms_out`: content that is out of its room | 8 | carried on by a rule of its own (`moved_since`) |
| `lists_missing_here` (`engine/list_doors.rs`) | 1 | **all go** |

### 1.3 The rule for a seat reading

A changed row leaves all readings as they are where it is held, is of no seat family, and lies in the past of no held row of one (`may_change_every_seat`, `ask/rows.rs:428`). Then only the readings go that asked for that row by its id. **Any other
change ends every reading of every room and every person** (`KeptSets::changed`). There are 19 seat families, and key records, occurrences, owner bindings, receipts and objections are among them.

A reading notes what it read (`Reads`). One that used a selector outside the seat families is good for one mark. One that met an unproven statement, or asked whether a row was erased, is not kept.

There is a check: with `CIRIS_PERSIST_CHECK_KEPT_SETS` set, a test build makes each kept reading again and compares. **Step 3 goes on from this and does not replace it.**

### 1.4 Which answers about a room are kept

| question | today |
|---|---|
| who is in it, its keys, its heads (`concluded_room`) | the presented rows and the concluded sets are kept; the roster and the keys are read from them each time |
| who may get a row (`may_receive`) | per mark. A message anywhere makes a new context |
| a member's newest rows (`room_tips_of`) | **nothing is kept**, and it does not run under `rows::held` |
| reports and votes, one page of items, files, MLS | **19 functions read `Scan::shared`** and walk a family or more over the whole store: 8 in `moderation.rs`, 2 in `claims.rs`, 1 in `mls.rs`, 4 in `scoring.rs`, and one or two each in `reads.rs`, `route_read.rs`, `accord.rs` |

### 1.5 #1391

**Not in 63.9.0.** Each statement still has its signer's keys gathered (`gather_keys`, `ask/admit.rs:1938`, with the note "cache the directory per engine" above it), Verify's directory built from nothing and the statement read. The second proof at the
first read was gone before (the door notes what it has proven, `:934`). SQLite is still set to `synchronous = NORMAL` (`store/sqlite.rs:88`).

### 1.6 The halts, on the way of a row

63.9.0 writes down what is held of an accord's halts before it keeps a row about one, and once more after a new one (`settle_halts`, called in `judge`, `ask/admit.rs`). READ:

- **A message pays nothing for it.** `halts_it_is_about` (`federation/edition2/halt.rs:869`) looks at the family in the statement's header, and only a constitutional halt or a row of the accord's life goes on to the read. So it is in none of the figures of section 2, and step 3 need not count it there.
- A row about a halt pays for two such readings. Those rows are few. They were not measured.
- On the new store a record of the halts that cannot be read makes the door refuse the halt itself (`ON-63.9.md`, "Open"). That is for the part that owns the record; see 4.8.

### 1.7 Corrections to `KERNEL-0.16.2.md`

That page reads 63.8.0. In 63.9.0 `find_room` asks the list of a room's membership rows and no longer every roster row, and a reading of a room does not load every delegation of every room (`named_groups`). It still **looks through the ids** of three
whole families, and over the founding row through the 19 families, when it is made anew.

## 2. Measured

**The machine:** a virtual machine in a cloud with 4 processors (Xeon, 2.1 GHz) and 15 GB, Linux, a virtual disk. **The build:** `--release`, but without link-time optimisation and with 16 code units, which is not how a release is built.
**The method:** one process, one store in a new folder, one public room, messages of 100 letters that name the one before, signed beforehand and put one at a time by `put_edition2_statement`. Each figure is the median. Nothing else ran. The people and words are made in the test. How to run it is at the top of the file; it needs to be copied into `tests/`.
"The issue" is its own desktop with 63.8.0, so only the relation within one column says something.

### 2.1 The issue's two figures, in a room of 3,000

| | the issue | 63.8.0 here | 63.9.0, SQLite | 63.9.0, new store |
|---|---|---|---|---|
| one message, by one writer | 5.9 ms | 5.8 ms | 6.3 ms | 5.6 ms |
| one message, ten writers | | 5.7 ms | 5.8 ms | 6.4 ms |
| `room_tips_of`, one writer wrote all 3,000 | 129 ms | 410 ms | 403 ms | 378 ms |
| the same, asked again | 128 ms | 408 ms | 404 ms | 385 ms |
| `room_tips_of`, ten writers, 300 rows each | | 43 ms | 43 ms | 39 ms |

- **The message is the same as in the issue. `room_tips_of` is three times slower here, on both releases**, so 63.9.0 made it no worse. Why the two machines differ in one and not in the other I do not know.
- One message varies by half a millisecond from run to run. **No difference between the two stores can be read from it.** The new store syncs each message and SQLite as it is set does not.
- A room of 100 costs the same for a message (5.1 ms). So it hardly grows with the room.

### 2.2 Where the time goes

| 63.9.0, SQLite, 3,000 messages | |
|---|---|
| whose voice a statement is (`voice_reading`) | 3.6 ms |
| of it: the signer's keys gathered and the directory made, once | 1.8 ms |
| of it: the statement read once by Verify | 0.9 ms |
| one row by its id, outside a read door | 0.13 ms |
| of it: its statements from the store | 0.04 ms |
| the store's mark | 0.03 ms |
| **`room_tips_of` run under `rows::held`** | **17 ms**; the first time after a start 234 ms |

The door asks its own form of the first line (`judge`), which was not timed by itself.

### 2.3 Who is in the room

| after | 63.8.0 | 63.9.0, SQLite | 63.9.0, new store |
|---|---|---|---|
| a message there, founder alone | 1.7 ms | 0.24 ms | 0.19 ms |
| a message there, ten founders | 6.3 ms | 0.29 ms | 0.23 ms |
| nothing (asked again), ten founders | 6.2 ms | 0.08 ms | 0.06 ms |
| **another room was founded**, founder alone | not measured | **2.1 ms** | 1.5 ms |
| **another room was founded**, ten founders | | **4.5 ms** | 4.6 ms |
| **another room was founded**, forty founders | | **13.5 ms** | 14.2 ms |

In the last three lines the room was gathered anew 10 times of 10, by the counter `seat_gathers`. The other room had the same people, so here a shared key could be a reason. That a room without any of them drops it too is READ (1.3).

### 2.4 The receive gate

One row, asked for each of eight people of the room, ten writers, 3,000 messages.

| | 63.8.0 | 63.9.0, SQLite | 63.9.0, new store |
|---|---|---|---|
| a new row | 8.5 ms | 4.9 ms | 4.7 ms |
| asked again, the mark as it was | 2.9 ms | 3.0 ms | 2.8 ms |
| asked again after a message in another room | 8.1 ms | 4.8 ms | 4.8 ms |

20 audience contexts were built in 30 rounds, one for each message, though no message changed who may receive anything. This fits what Edge saw in a test with 8 receivers: 334 asks for 96 answers "go"; 134 asked a second time, 73 because the mark had moved and 61 because an
answer came back stale. **With marks as in section 4 the 73 should go, and most of the 61. That is the first thing to measure with Edge.**

### 2.5 Not measured

A private room, a room with reports, files or calls; many rooms at once; a phone; memory; several askers at the same time; a release build as shipped.

## 3. What real rooms hold

Not known, and no such number is in this page. Until the owner's counts are back, every budget below is a guess.

`examples/count_rooms.rs` counts them. It opens the store read-only and prints numbers and the names of families in the Constitution's list, and nothing else; who sits in a room it asks of a copy that it makes and deletes (`--copy-in`). `tests/count_rooms.rs` holds the numbers against a made store, and that no id, name or text is printed and the file is not written. It answers the short list (rows by family, members and keys, membership rows, writers, reports, rooms of a person) and the sizes. [COUNTING.md](COUNTING.md) is the page for the owner. The owner runs two programs: this one, and `look_before_move` of step 4, which counts tables.

## 4. The design

### 4.1 An answer keeps its questions; a change says what it answers

**Mended after the review by the part "rows"** (`step2/ROOMS_REVIEW.md` on `ceg-store/s2-rows`). The first form of this section had marks for a room, a key, its content, and a table of which row touches which. The review found six rows that the table missed. Each time the cause was the
same: the table said what a row is *about*, and a reading finds rows by other ways. So part A as built (`ask/touches.rs`) has no table of rooms. It goes the other way round:

- **While a reading is made, each question it puts to the store is noted** (`Reads`): the ids, the keys, the group ids, and so on.
- **A changed row says which of those questions it can answer** (`Change`), from its head, its payload and the names between held rows.
- **A reading ends where the two meet**, and by nothing else.

| the reading asked for | a changed row ends it that |
|---|---|
| a row by its id, held or not | is that row: new, another voice |
| the key and device rows of a key | is one, with that key as `sub`, identity or occurrence key |
| the key records that target a row | is a key record that does |
| the membership records of a group id | states it |
| the conferrals, records and objections of a group | names it in its payload under `community_id`, `family_id` or `group` |
| the rows of a family about a key; the rows of a family | is one |
| the rows of the seat law over some rows | has a seat row over it (or is one), **and** has one of the asked rows behind it, over any number of steps and by any name |
| anything else (`Signer`, `Over`, `Sub`, `Naming`, `Targeting`, a scan) | **is any row at all**: the reading is good for one state of the store, as in 63.9.0 |

**Every reading ends** where a change cannot be told of (counted by reason in `ask/counters.rs`: `seat_ends_gone`, `seat_ends_many`, `seat_ends_far`): a row that is not held any more, a signed object, more than 256 rows at once, more than 8,192 rows behind the changed ones, a store that cannot say what changed. A reading that met an unproven
statement, or asked whether a row was erased, is not kept, as before.

**What it spares** (three random worlds of 5 to 7 rooms that share people, the same questions, debug build): 63.9.0's rule gave 286, 410 and 307 readings out as they were kept, part A 620, 901 and 730. In `kept_seat_readings` another room is founded by two of three members, and no reading of the first room or
of its people is made again; before, all were.

If a change says too much, something is worked out once more. If it says too little, an answer is wrong. The table above is short and closed: it has one line for each way there is to ask, and the compiler asks for a line when a selector is added. What a changed row is about, in which room, is asked nowhere.

### 4.2 The holes, and what became of them

Each is a scene in `tests/kept_reading_scenes.rs`, compared with nothing kept after every row. RUN with part A; the plant is the line of 4.1 that was taken out to see the scene go red.

| hole | in the old table | now | the plant |
|---|---|---|---|
| 1. a removed key signs a message and is a key of the room again | a message is not `Room` | a reading with a landed removal asks by `Signer`, so it is good for one state | `Signer` and `Over` count as nothing |
| 2. a row of a second room whose founding names the first room's head | looked one step back | over any number of steps | the names between rows |
| 3. a room has two names | one mark | both texts are asked for and noted | the groups |
| 4. a row under a window row gets its author's voice, or is erased | "comes late" only | its id is noted; an erased row ends everything | the names between rows |
| 5. a stranger's key record targets a member's | moves the stranger's key only | the key records that target a row are asked for | the targets |
| 6. `may_receive` rests on tombstones, minors, the clock, cited rows | not named | part D, see 4.4 | with part D |
| 7. a key revocation names a row under `trusted_through`, and comes before or after it (rule 2 of `seats/stalled_rows.rs`) | not named | the revocation is a key row of a key that was asked for; the row it names is asked for by its id | the keys, or the ids, each together with the names between rows: two lines find each |

On hole 4: the door refuses a report in a stranger's voice (`iss_not_in_role`), so the scene has a removal that is held in its second voice first.

**The price of hole 1.** A reading with a landed removal by one key is made again after every row, as in 63.9.0. A line `Signer(key)` would end that: a row answers it when the key signed it. It needs `Over` as well, which the same reading asks. Not built; the counts of real rooms say whether there are such lists.

**The price of the last line of 4.1.** A row can have a whole talk behind it, message by message, by `prev`: a window or an objection on a report, and every row of a room after a removal that names the member's last message under `trusted_through`. The first form of part A read that step by step and gave up
after 32 reads, so a room with one such removal and a talk of 40 messages ended every reading of the node at each later row of its own, as every such row did in 63.9.0; with 20 messages it did not (found and RUN by the review). It is one question to the store now, `edition2_rows_behind`: SQLite and Postgres answer it in one query, any other store by the heads of each step.
Past 8,192 rows every reading ends still. What the query costs in a large room is not measured. The new store should answer it from its index; until then its default reads step by step.

#### What a reading uses and does not note

**On SQLite the store itself sees to it now.** All its reads go through one door (`SqliteBackend::read`), and a read that does not say what it asks marks the reading around it: good for this state only. A method says what it asks beside the read; a read of a fact beside the rows says that. So a question somebody forgets to
note costs a reading and not a wrong answer. RUN: with that door the same readings are kept as before, 578 and 304 in two random worlds, so the seat readings ask nothing unsaid there. What is kept inside one state passes on what was asked for it (`answered`), or marks the reading (`made_here`, the verdicts on builds).
Postgres has no such door, and the new store does not use its own yet (4.5); there the list below is what there is, by reading.

This is where the form can be silent, so each is named. READ in `ask/seats.rs`, `ask/seats/`, `ask/rows.rs`, `ask/voice_gate.rs`, `ask/takedown.rs` and `ask/withdrawals.rs`, for the two kinds of kept reading (what is gathered and presented for a question; the founding row of a group id).

| what | why it cannot make a kept answer stale |
|---|---|
| **the clock** | no kept reading asks it. Answers that depend on it are read from the kept rows each time |
| **a tombstone** (`withdrawals::erased`) | changes with no statement. A reading that asks for one is not kept (`unsettled`) |
| **a kept stub** (`takedown::stub_row`) | written in the transaction that drops the row, and the dropped row ends everything. SQLite and Postgres also wrote one for a row that was **not held**: no count moved, and a room that had left out a row over it was out of date, in 63.9.0 too (found and RUN by the review; no ordinary way to it is known). None of the three writes one now where nothing goes. The new store's change is 4e10680b, by "erase", who RAN `no_stub_is_kept_of_a_row_that_is_not_here` on it. It is here as a copy, 02936b44. Do not merge 4e10680b itself: step 2 holds it with its revert, and a later merge would take the change out in silence. After each merge from step 2, see that `no_stub_is_kept_of_a_row_that_is_not_held` is still in `tests/ceg_erase.rs` |
| **whether a statement is proven** (`voice_gate::is_proven`), and what that asked the store | a proof holds for good and is kept for good, by the rule of 63.4.0. A reading that met a statement not proven yet is not kept |
| **when a statement was first held** | written with the statement and never changed. After an erasure it may be another, and an erasure ends everything |
| the bytes of a row read past the noted doors (`selected_over_room`, `unpresentable_founding_of`, `half_owner_bindings`) | what a row states is in its id. Which voices are held is read only of rows whose id was asked for before |
| `named_groups`, `INSTANTS`: what a row states, kept for the process by its id | the same |
| `kept_reading`: concluded sets and answers, kept for the process | by a fingerprint of the presented rows |
| the kept heads and rows (`HeadCache`, `RowCache`) | a changed row answers from neither, and an answer from them is noted like one from the store |
| `answered`, `made_here`, the verdicts on builds | `answered` keeps what was asked with the answer; the two others mark the reading as good for one state |
| the law, the policy tables, the lists of families | constants of the build |

Beside the page there is the check of 1.3: it makes each kept reading again, in the whole test suite of the CI, and does not care why one is stale.

### 4.3 What is kept for a room

One entry for each room that was asked about, in `ask`, beside `KeptSets`:

| part | what is in it | ends by |
|---|---|---|
| seats | the presented rows (`Presented`), the concluded sets, the people and their keys, the keys it read | its notes (4.1). **Built with part A for the presented rows** |
| newest rows | for each member asked about: the content rows that no later one of theirs names | its notes, with a line more: the content of a room by an author |
| cases | the reports, ballots, takedowns and lifts, by the item they name | the same, with the content of a room |
| files; Commits and KeyPackages | row ids | the same |
| answers | question to answer | its notes |

A line more is a way to ask more: it goes into `Reads`, `Change` and the test that every answer touches its question.

**The newest rows are not dropped by a message; they are carried on:** the row is added and those it names under `prev` and `further_prev` go. This is what makes `room_tips_of` fast after a message. A withdrawal, an erasure or a row that comes late (its id is named by a held one) drops the
part, and it is read again. `room_tips_before` stays a full read.

**The budget.** One number of bytes for all rooms, 32 MiB to begin with, weighed as `estimate` weighs a row today; the room that was longest unused goes first. The kept rows are shared pointers with `RowCache`, so a row counts in one of the two. `KeptSets`' 8,192 rows go into this budget.
A room larger than a quarter of it is not kept, as today. The counts of real rooms (section 3) set the number.

**One reader makes, the others wait** for the same entry, as `Kept` does with its cell. A reading that began before a mark moved is not taken in after it, as in `KeptSets` (`floor`).

### 4.4 An answer that says how long it holds

Agreed with the Edge lead on 29 December. **Not built.**

- **Each gate gets a second form that gives `(answer, RestsOn)`**, for a yes, a wait and a refusal alike. `RestsOn` is opaque, small, `Clone + Send + Sync + 'static`; answers of one page share it. The forms of today stay.
- **`engine.catch_up().await`**: one ask of the store, once for each wake. It reads what changed and ends the values that this touches. It must be cheap where nothing changed: one read of a counter.
- **`rests.still_good()`**: not async, reads no row, waits for no writer. False after a change of this process that no `catch_up` has seen. A value does not grow old.
- **`true` is a promise**: the full question, asked now, gives the same answer. `false` says only: ask again. Where the promise cannot be shown for a gate, its values are good for one state of the store.
- A change of what the caller hands in (peer, row or stream, digest, the link facts, `bytes_held`) is a new question. The offer gate's value also rests on whether the bytes are held.
- `room_mark` is left out: Edge does not read one.

**The order:** `may_receive_blob` (asked most), `may_offer_blob`, the placement behind `may_serve_blob`, `file_holders`, `owed_files`; then `may_receive_rows`, `node_member`, the direct path. What Edge asks again are waits and refusals, not a yes.

#### What the five file gates read beside rows

READ in `ask/blobs.rs`, `ask/chunks.rs`, `ask/takedown.rs`, `ask/withdrawals.rs`, `ask/quarantine.rs`, `ask/audience.rs`. No statement changes with any of the first six, so no count moves today.

| fact | table | who asks | key |
|---|---|---|---|
| is the blob here | `federation_blobs` | offer, serve, owed | digest |
| the rows it came under | `local_blob_received` | offer, serve | digest |
| an erasure, and whether it is finished | `purge_executions`, `purge_tombstones` | all, through the takedowns | notice; digest or row |
| the kept set of a dropped row | `purge_row_stubs` | all, through the withdrawals | row |
| a hidden member's sealed copy | `disclosure_seals` | offer, serve | digest; row |
| a stream's manifests, chunks, heads and producer | `federation_stream_*`, `federation_manifest_children` | each gate of a chunked file, holders, owed | stream; digest |
| the clock | | members' reports, minors, the erasure reading of a withdrawal | an instant |

Three things read rows and note too little today, because no kept reading asks them: `made_here` and `answered` (what the first asker found is not noted for the second), and the audience context, which is one for the whole store and is good for one state.

#### How a changed fact is seen (decided by the lead)

**The promise is given only where the store can keep it by itself.** No migration of SQLite or Postgres, for both leave; and no list of doors that must remember to tell, for one forgotten is a promise broken in silence.

| | an answer that rests on rows alone | an answer that rests on a fact of the table above |
|---|---|---|
| SQLite | `still_good` may be true: rows move a count | **`still_good` is always false.** The form is there, and Edge asks again as today. A test pins it |
| Postgres | always false, see below | always false |
| the new store | may be true | may be true: the store notes each such change at its commit |

It is not the gate that decides which column holds, but what the reading asked: one that met a fact has met it, whatever gate it was. A message row can be told by rows alone; a small file's row asks for a tombstone.

**The note of the new store** (with the parts "blobs" and "rows", which both read it against `store/ceg`). Each change of a fact is made by one process under the store's lock. It adds to a list in memory, apart from the one of the statements, so that a chunk that is kept ends no reading that rests on rows. An
entry has a count, a kind and a key of 32 bytes. It means: an answer to a question about (kind, key) may be another. One entry too many costs a question more; one too few breaks the promise.

| kind | key | an entry when |
|---|---|---|
| `Blob` | digest | a blob comes or goes. A delete takes the children of a root along: one for **each** |
| `CameUnder` | digest | the record of the rows it came under is added to, or goes with the blob |
| `Erasure` | notice | an erasure is written down, or finished |
| `Tombstone` | the store's own hash of the plane and what is erased | it is written |
| `Stub` | row | it is written |
| `Seal` | the member's digest, and the address of the sealed bytes, for both are asked | a seal comes, goes, or gives way to a new one (then the old address too) |
| `Stream` | SHA-256 of the stream's id | its list, head or producer changes. **Not when a chunk comes**: the gates of a chunk read no more of the stream than this, so the answer for chunk 7 lives through chunk 8 |
| `Place` | SHA-256 of the stream's id | a chunk is put at its place. `file_holders` and `owed_files` rest on it |
| `Named` | digest | a list or a place names it. "Which streams name this digest" is asked by the digest, also of one that is not here |

- It is not on the disk: no value outlives the process. It begins anew, with a new token, at each open, **and whenever the index is made again or a damaged record is met for the first time while the store runs**: then an answer can be another though nothing was changed.
- It reaches back 65,536 entries, not 4,096: one list of some thousand chunks makes an entry for each. Past that the answer is "cannot say", once.

**Where the note is made** (from "rows", who read it in the new store; not built). Every fact goes through one function, `CegStore::change(&[Change])` in `store/ceg/noted.rs`. The kind can be told from the space that is written, so no caller has to remember to tell:

| space | entry |
|---|---|
| `BLOB` | `Blob` |
| `BLOBS_RECEIVED` | `CameUnder` |
| `PURGE_NOTICES`, but for the keys `last` and `lost` | `Erasure` |
| `TOMBSTONED` | `Tombstone`. The key there is a hash of plane and record already, so one kind is enough; the reader must make the same hash |
| `ROW_STUBS` | `Stub` |
| `SEAL`, `SEAL_AT` | `Seal` |
| `STREAM`, `STREAM_HEAD` | `Stream` |
| `DAG_OF_STREAM` | two: `Stream` from the first 32 bytes of its key, `Named` from the last 32, the digest of the list. The same file posted a second time adds a stream to a list that is here already |
| `STREAM_CHUNK` | `Place` |
| `STREAM_OF_CHUNK`, `DAG_OF_CHUNK`, `CHILD_ROOT` | `Named` |

For the spaces of blobs the key of an entry is the first 32 bytes of the key that is written. `begun` and `ended` go round `change`, `put`, `erase` and `erase_voice`. **Not round `put_piece`:** whether a blob is here is told by its `BLOB` row alone, so bytes in a file change no answer before the commit, and with it no value would hold while a chunk is written. 65,536 entries are about 3 MB.

**The list is built** by "rows": `ceg-store/s2-rows` at 2c9ae30b, `store/ceg/changed.rs`. Nobody reads it yet. RUN there: the store told which spaces the gates read (`tests/ceg_gate_facts.rs`), and all are in the table but for two that need no entry. `BLOB_GOING` is one, for `BLOB` says whether a blob is here. `VOICE_PROOF` is the other: a value that met a statement not proven yet is not kept, and a proof goes only with its statement. No scene made a gate read `SEAL` by digest, `STREAM`, `STREAM_OF_CHUNK`, `DAG_OF_CHUNK` or `CHILD_ROOT`; their lines are not shown to be needed.

Spaces that need no entry ("blobs"): `DAG_CHUNK`, for `DAG_OF_STREAM` is written in the same commit; `ROOT_CHILD`, which only a delete reads. `TOMBSTONES`, by notice, needs none either: a gate comes to a notice only from the record, and reads there the tombstone of that same record, which is written in one commit with `TOMBSTONED` (READ in `ask/takedown.rs` and `store/ceg/erase.rs`).

**After lost records the store always answers "cannot say".** Four reads look through every held list then, so no key stands for them; and the late removal of a file without its row needs no entry.

**Whether chunk n is here cannot be told by `Place` alone:** a chunk whose blob row goes, or comes back to a place that is still written down, changes only `BLOB`. `file_holders` and `owed_files` note `Blob` for each digest they have from the list, also for one that is missing. A reading that asks by place and has no digest gives a value that is false.

**The check that none is missed:** a test goes over **every** space. Each has a line above, or a reason why not. A new space fails it on the day it is made. Beside it, in a test build, the store notes each space that a gate read.

**One question searches every statement** (`first_row_stating`), so no key can stand for it. A value that asked it is good for one state of the rows. `held_blob_is_a_disclosure` reads the blob's own bytes, and `Blob` covers it.

**The moment between the change and the note.** A commit makes the change readable before the list in memory can say so. An entry made before the commit leaves the same hole for a value that is read between the two. So there are **two counters: `begun`, moved before each change, and `ended`, moved after it**, also after an error or a panic, for
the change may be there. A value can hold only if both were equal when its question was asked and `begun` has not moved up to the `catch_up` that saw it. `still_good` is true only if `begun` has not moved since the last `catch_up`. **`begun` and `ended` move too where nothing is written but every mark ends**: a damaged record met for the first time, and an index made again. It reads two numbers and waits for nobody.

The same holds for the statements on every store, today's too: the count in the database is right, but between two `catch_up`s only the process knows that something was written. SQLite has one place where every write goes through (`SqliteBackend::write`, READ), so `begun` and `ended` are moved there by **every** write, whatever it writes. None can be
forgotten, and a write that changed nothing the value rests on costs one `catch_up`, after which the value says true again.
**What a node on Postgres gets: what it has today, no less.** Every value says "ask again", `still_good` and `rows_unchanged` both, and a test pins it. For Postgres has no such place: reads and writes both take a client from the pool (`get_client`), and another process may write beside it. 

**The door in the directory trait**, with a default for every store that keeps no such log:

```rust
/// The facts changed since `since`, and the mark now. `Ok(None)`: this store cannot say.
async fn facts_changed_since(&self, since: Option<&FactMark>)
    -> Result<Option<(FactMark, Vec<(FactKind, [u8; 32])>)>, Error> { Ok(None) }
```

`Ok(None)` makes every value that rests on a fact false at once. SQLite and Postgres keep the default.

**The clock.** An answer that reads it holds from one instant to another. The reading notes each instant at which it would turn: when a statement about a minor ends, when a window closes. The value carries the nearest one before and the nearest one after the instant it was asked at, and `still_good` is false outside
the two, also when the clock was set back. A reading that asks the clock and cannot name such an instant gives a value that is false.

**The test, before the code.** On today's stores: a file gate's value is false at once and stays false; a value of a message's gate is true, stays true when a message comes to another room, and is false when the peer's key is revoked. On the new store: a file is go, a takedown is carried out here, the value is false; the same for each kind; a reader beside a writer that is held between its commit and its note. In random worlds, whenever `still_good` is true the full question gives the same answer.

#### The narrower word, for refusals and waits on SQLite

Asked by the Edge lead, granted by the lead. Of 442 asks of the receive gate for one live file, 317 were the same refusal again. So a value of an answer that is **not a go** says one thing more, under a name of its own:

- **`rows_unchanged()`: no row that this answer read has changed since, as of the last `catch_up`.** It is not `still_good` and does not say that the full question answers the same.
- For a go it is always false: ask again. So is it outside the instants of the clock that the value carries.
- **On SQLite only**, like `still_good`. What another process wrote is seen at the next `catch_up`.
- What it leaves out is the table below. If one of those is missed, a file waits longer than it must. No byte is served or kept that the gate would not let go, for a go is always asked anew.

**What each not-go answer read beside rows.** READ in the files named above and in the Kernel's `blob.rs` and `copy.rs` at 0.16.2; not run. "Rows" always means the file rows, the receipts, the room, the persons and what a row names.

| gate | answer | beside rows | who changes that | does a count of rows move? | can it become a go by that alone? |
|---|---|---|---|---|---|
| receive | `bytes_in_row`, `too_large`, `shaped_frame_limit` | the link facts | the asker: a new question | | |
| receive | `unsolicited_blob` of a chunked file | **the stream's list, head and producer** | who keeps the list or the head: Edge, or the host | **no** | **YES (A)**, and for **every** digest of the stream, not for that of the list alone |
| receive | `unsolicited_blob` of a one-blob file | nothing | | | no |
| receive | `wait_row`: a row it names is not here | nothing: an erased row counts as not here too | | | no |
| receive | `wait_row`: a withdrawal cannot be read yet, for a row behind it is not here | the erasure record or the stub of that row | a steward's purge that lists a row **this node never held**; nothing else (see below) | **no** | **YES (B)**: the withdrawal is read then, and may not count. Rare |
| receive | `wait_row`: a takedown is not finished | tombstones, whether it is finished | who finishes it | no | no: it becomes `taken_down` |
| receive | the same, and `taken_down` | whether the act still stands. A members' report is read **at the clock** | the clock; else a row | no | **YES (C)**, by the clock alone |
| receive | `withdrawn`, `sender_no_receipt` | the erasure record of a row behind a withdrawal of the file or of a receipt; the clock, against a withdrawal dated ahead | as above; the clock when it is set **back** | no | **YES (B)**, as above |
| receive | `not_audience`, `unplaced`, `no_consent` | nothing | | | no |
| offer | all of these, `no_file_row` for `unsolicited_blob` | as above | as above | as above | as above |
| offer | `bytes_not_held` | handed in by the asker | a new question | | |
| offer | wait `custody_not_for_audience` | **the rows the bytes came under**; whether they are somebody's words or a trace (seals, disclosures) | who keeps the same bytes again under another row: Edge, or the host | **no** | **YES (D)** |
| offer | wait `own_receipt_pending` | nothing: the receipt is a row | | | no |
| serve | no, or waiting | as receive and as `custody_not_for_audience`; whether the bytes are here; and **the minors on record, at the clock**: a statement that ends | as above; the clock | no | **YES: B, C, D, and (E) by the clock** |
| `file_holders` | no list yet (`NoManifest`) | as (A) | as (A) | **no** | **YES (A)** |
| `owed_files` | a list, and no refusal: it has no such value | | | | |

`tree_blob` and `lapsed` are answers of the Kernel that Persist never brings about: it hands in no such fact.

**Persist does none of this by itself.** It has no thread and no timer that writes (READ: no `spawn` and no interval outside of tests, but for blocking calls). Each of these writes happens inside a call of Edge or of the host.

**Why (B) is rare.** Of all erasures only one kind marks a row that is not held. A takedown marks the bytes and not a row. The cut of a withdrawn small file marks its row and then drops it, and a dropped row moves the count. A kept stub is written only with a drop. There remains a steward's purge: its notice lists records by id, and may
list one that never came here. It is carried out by a call of the host.

**What the asker has to do, so that nothing is missed:**

- (A) when it keeps a stream's list or head: ask again for **every** digest of that stream;
- (D) when it keeps bytes, also bytes it had already: ask again for that digest;
- (B) after a call of the host that carries out a steward's purge: ask everything again;
- (C) and (E) are the clock, and the value carries the instant.

**Tests:** for each gate, a refusal and a wait whose row changes, and `rows_unchanged()` is false then; it is false for a go; it stays true while messages come to another room; and A to E each as a scene that shows it true though the answer is another by now, so that nobody reads more into the word than it says. The plant: a question that is not noted.

**What this is on the tag:** the names and the form for every gate; `still_good` for the answers that rest on rows, on SQLite; `rows_unchanged` for each answer that is not a go, on SQLite. Postgres: ask again, as today. No migration. The note of the new store is built after the first commit there on the tag, by "blobs" and "rows", not before.

### 4.5 What the store must offer

| needed | the new store | SQLite |
|---|---|---|
| which rows changed since a mark | has it: `edition2_changed_since` | has it |
| a mark that moves for each room | **not needed in the store**: worked out from the line above and the heads of the changed rows, so it is the same over both stores | the same |
| the rows of a room in given families | not there: the key (room, family), below. `Store::room(room, families)` is there and **empty**: Persist's rule gives `room: None` (`store/ceg/rule.rs:129`) | only the membership rows (V318) |
| a member's content in one room | not there: `in_family` by author gives every room. **One key more: (room, author)**, for content families | not there |
| the feed in order of arrival | has it: `Store::feed` | `edition2_statements_since` |

- **The new store has to note what it is asked, as SQLite does.** Every read goes through two doors, `CegBackend::store` and `CegBackend::statements` (`store/ceg/mod.rs`, READ). They mark the reading as good for one state unless the method says what it asks. **Until that is built, a question somebody forgets to note is not caught on this store, and no kept reading is promised there.** It comes after part D, once the new store is on the tag. `a_read_that_nobody_describes_is_noted_as_such` fails there (RUN by "erase"), and is right to.
- **Two keys give the rows of a room: (room, family) and (room, author)**, and not `Reading.room` (proposed by "rows", decided by the lead). Two reasons: **a row can state two rooms** (hole 3), and `Reading.room` holds one; and it holds **two bytes of the family**, where two families can meet. `REVISION` goes up and the index is made again from the log.
- The room is read by `group_id32`, as `room_tips` reads it, from the row's own bytes. A room text it cannot read gets no key; `room_tips` counts no such row today either (READ). Ids are enough for the readings here. A row is filed by its family; whether it is content of the room by its leaf is asked of the row.
- **The order:** the notes at the two doors, `writes()`, the note of changed facts, then the keys, **together with part C, their only reader**, and not before it.
- Rows that are about a room and say another place are not under its key. They come by the names over the room's rows, as today.
- **A room has two names**: the `group` of its founding row and the digest of that row. The rule sees one row and cannot join them, so whoever asks for a room asks for both.
- The trait gets `edition2_rows_of_room(room, families)`. Its default works by the selectors of today, so SQLite gives the same rows and only the time differs.

### 4.6 The Kernel's `Held`: later, if at all

The issue wants the rows in an arena beside `Held`. I propose to build that only if a measurement asks for it:

- **A message is not in the set.** The seats of a room are read from its seat rows. A message does not touch them (2.3).
- What is dear today is a room made anew though nothing about it changed. Marks end that without `Held`.
- **`Held` borrows its rows** (`Held<'a, R, S>`, `admit(&'a R)`, the Kernel's `held.rs`). To keep it beside the rows it borrows from needs either unsafe code, which Persist forbids (`#![deny(unsafe_code)]`), or a thread for each room that owns both. The Kernel's `HELD.md` planned a form that takes
  a shared pointer. If we want `Held`, that is an issue for the Kernel first.
- Persist concludes a room in seven steps, and the later ones read what the earlier found about keys. A new key can change what an old row concludes, so one `Held` for a room does not carry over a new key by itself. READ, and not thought through to the end.

**When it would pay:** a room whose own membership changes often and is large. The counts say whether there is one, and the 14 ms for forty people is the figure to beat. **This departs from the issue's words, so it is the lead's to decide.**

### 4.7 The issue's figures

| the issue asks | what gives it |
|---|---|
| a message under 1 ms plus the sync | **#1391 and not step 3.** A signer's proven keys kept by the notes of 4.1 fit, so it is part I |
| `room_tips_of` under 1 ms | parts A and C, for a room that was asked about before. The first question after a start reads the member's rows once (234 ms here for 3,000 by one member; the key (room, author) spares the other rooms, not this) |
| an answer dropped only by its own room | parts A and B |

**At once, without any of this:** `room_tips` under `rows::held` takes 404 ms to 17 (MEASURED). It is one line in `ask/party.rs`, it only reads, and it could go into the release after 63.9.0.

### 4.8 When records were lost

The owner's rule: a node keeps serving and says so loudly; no silent answer.

| what is lost | what then |
|---|---|
| the index of the new store | made again from the log, the room lists with it. The marks begin anew at each open, so nothing kept can be older than the store |
| a statement of a room is damaged | the store counts it as missing and says so (`store_news`). **It is met at a read, and no mark moves then.** So where a read for a room meets one, the entry is marked: it is not kept, its answer names the row as lacking where the reading waits on it, and `store_news` names the room. What was kept from before the damage stays until its mark moves: it is the better answer |
| a statement is damaged that no row names | the reading cannot see that it lacks something. The store knows the damaged id and, if its index was kept, its room. So the room entry asks the store "is anything of this room damaged?" and says so with the answer. **By room alone is not enough** (hole 1): the damaged row can be a message in another room, by a key that was removed. So it also asks "is anything by this key damaged?" for the removed keys it read. **New, and the new store has to offer both.** After an index made again nobody knows the room; then it is said for the whole store |
| this device's facts (first held, a tombstone, a disclosure) | not kept in a room's entry as if they were rows. An answer that rests on one is good for one mark, as today (`unsettled`) |
| the record of the halts (`HALTS`) | no room rests on it, and nothing of step 3 keeps an answer from it. A mark `Root` that moved is not enough to say "no halt": who asks for the halt goes to the record itself, and hears an error, as now |
| the room of a leaf vouch | read from the disclosure while it is held. If that is gone the vouch belongs to no room here, and the MLS answer says that vouches could not be read |
| the entry itself (memory, a restart) | read again |

**Nothing step 3 keeps is written to the disk.** That is what makes this table short, and I would keep it so.

### 4.9 Found by other parts, and beside the rooms

**An eviction cut in two.** *For a host:* after a cut of the power a cached file list can be gone at the next open though it was just fetched; it is asked for as missing and fetched again. Why: `evict` (`ask/tree_cache.rs:198`) has the node sign that it does not hold the bytes ("none") and deletes them after. A cut between leaves bytes that the node says it does not hold, until the next eviction that comes to them (the part "keys and fold" ran it, `CUTS.md`; here READ).
**I would keep the order.** The other way round, a cut leaves a node that says it holds what it has lost, and peers count on that copy. What is missing is the end of the work: at an open, and before an eviction, look for bytes of the cache for which this node's own newest report is "none", and delete them if nothing
else needs them. That is part J, built for the open. A put that was cut before its receipt looks the same from outside, so its bytes go too: they are a cache's, and are fetched again. It touches no kept answer about a room.

## 5. The parts

Each has a test and a mistake to be planted. A and E can begin at once and side by side; C and I need A's function; B needs A; D needs B; F needs E and B; G and H come last. J stands alone.

| part | what | files | the test | the mistake that is planted |
|---|---|---|---|---|
| **A** (built, for review) | the notes, `Change`, and the seat readings ended by them (4.1) | new `ask/touches.rs`; `ask/rows.rs`, `ask/seats/kept_sets.rs`, `ask/seats.rs` | `tests/kept_readings_random.rs`: every room asked after every row, each kept reading made again and compared; and for each world **every held row that answers a question touches a reading that asked it**. Three readers beside a writer. The scenes of 4.2, a long talk behind a removal, a stub of a row not held. `kept_seat_readings`: no gather when another room is founded | each line of 4.1 taken out in turn, and "every row ends everything" against the count of gathers |
| **B** | one budget over all rooms | `ask/seats/kept_sets.rs` | with G. What B had beside it is in A | with G |
| **C** | the newest rows of a member, carried on | `ask/party.rs`, `ask/seats/room_content.rs` | after each random row the kept list is the same as a full read: branches, two devices, a withdrawal, an erasure, a late row. Under 1 ms at 3,000 | `further_prev` is not taken away; an erasure does not drop it |
| **D** | the answer that says how long it holds (4.4). On the tag: the form, and the promise for answers that rest on rows. On the new store: the log of facts, by "rows" and "blobs" | `ask/touches.rs`, `ask/blobs.rs`, `ask/chunks.rs`, `ask/audience.rs`, `engine`; `store/ceg` | a takedown carried out after the value was given; each fact of 4.4; random worlds: where `still_good` is true the full question answers the same. Then Edge's test with 8 receivers and its file test | each fact left out in turn; a peer's revoked key does not end its values |
| **E** | the room in the rule, the key (room, author), `edition2_rows_of_room` with its default | `store/ceg/rule.rs`, `rows.rs`, the trait | both stores side by side over random admissions, and after the index was deleted; no two families of one number | the rule reads `family_id` before `community_id`; the reader trusts the family's number |
| **F** | reports, pages, files and MLS off the whole scan | `ask/moderation.rs`, `claims.rs`, `mls.rs` | each answer as before over the existing tests, and the counters `scans_built` and `scans_advanced` stay still | a ballot that states no room of its own is left out |
| **G** | the budget | with B | rooms past the budget: memory stays under it, the answers are the same, the last used stay | a room's keys are not weighed |
| **H** | loss | `store/ceg`, B and D | a statement of a kept room is damaged below the doors: the answer says so, also when no row names it; a node goes on serving | the read of a damaged statement counts as "not held" and nothing is said |
| **I** | #1391: a signer's proven keys kept by their notes | `ask/admit.rs` | the count of signature checks for a second message of a known signer is at most one; a revocation, a rotation, an agent's further key and a new Verify are each read at once | a revocation does not end the kept keys |
| **J** (built) | an eviction that was cut is finished at the next open (4.9) | `ask/tree_cache.rs` (`finish_cut`), `ask/blobs.rs`, `engine` | `tests/tree_cache_evict.rs`: the "none" is held and the bytes too; after an open the bytes are gone, and a blob whose "here" is in force stays, and so do bytes that a file row needs | the look at the node's own "here" left out; the question to the other rows left out |

**A decides whether the rest is right.** It is reviewed by somebody who did not write it.

**The gate for step 3:** 2.1, 2.3 and 2.4 again on the same machine, Edge's numbers (2.4), and the check of 1.3 on in the whole test suite once.

## 6. Decided by the lead

1. `Held`: later.
2. `room_tips` under `rows::held`: yes, as a commit of its own.
3. Part I belongs here, as a branch of its own after A. The second half of #1391 (`synchronous`) does not.
4. SQLite gets the default of `edition2_rows_of_room` only.
5. Part J keeps the order.
6. Whether a row that names a row of a room is of that room is asked of the Constitution (CIRISConstitution#333). Until then: of the room it states and of the room of the row it names.
7. Part D: the promise only where the store can keep it by itself; no migration in 63.x (4.4).

## 7. Not looked at

Postgres; the traces; what Server asks for each room; how the seven steps would sit on `Held`; whether two processes over one SQLite file need more than the store's change log for the marks.
