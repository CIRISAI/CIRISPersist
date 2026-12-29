# Step 3: rooms kept ready. What there is, what it costs, and a design

CIRISPersist#1389, step 3. Before anything is built. It stands on the tag **`v63.9.0`** (240124d0, Kernel 0.16.2) and on the trial
`origin/ceg-store/s2-on-639` at ae8d3d83, the same with the new store.

The measurements were made at 82beaad3, before the tag; `git diff` between the two is empty.

**READ** means from the source and not run. **MEASURED** means by `bench/step3_rooms_measure.rs` beside this page. A line that says neither is a proposal. Paths are under `src/`.

## In short

1. **A part of step 3 is in 63.9.0 already.** Who is in a room is kept, and a message does not drop it any more: 0.24 ms after a message, 1.7 ms in 63.8.0; with ten people 0.3 against 6.
2. **What still drops everything is a row of membership, a key or an owner, in any room.** Then every room is gathered anew at its next question: 2 to 14 ms for each. This is the line of the issue that is still open.
3. **The one mark of the store is still what a host waits on**, and what the receive gate, the root and the files, reports and MLS readings are kept by. Any row moves it.
4. **`room_tips_of` is slow because it runs outside a read door.** Each row is read, decoded and looked up again: 404 ms for 3,000 messages here. Over the kept rows it is 17 ms. Under 1 ms needs the answer kept.
5. **Taking in a message cannot come under 1 ms by step 3.** Of about 5.5 ms some 3.6 is finding out whose voice it is. That is #1391, which is not in 63.9.0.
6. **The design: drop by what a row touches, not by one count.** The marks can be worked out in `ask` over both stores. The new store gives the list of a room's rows, so that a room is made again without a walk.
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

Not known, and no such number is in this page. The list of counts goes to the owner by the lead. Until it is back, every budget below is a guess.

## 4. The design

### 4.1 A row touches things; an answer rests on things

In place of one count for the store there are marks:

| mark | moves when |
|---|---|
| `Room(group id)` | a seat row about this room changed |
| `Content(group id)` | a row of this room's content, or a report, vote or file in it, changed |
| `Key(identity)` | a row about this key changed: its records, revocations, occurrences, owner bindings, a list it is on |
| `Row(id)` | this row came, went, or got another voice |
| `Root` | a bundle, a trust row, a halt or a row of the accord's life changed |
| `All` | it cannot be told what changed |

`touches(row)` is **one function in `ask`**, over the row's head and payload. A kept answer has the marks it rests on, noted while it is read, as `Reads` does today. **It is dropped when one of them moves, and by nothing else.** The function decides nothing about who may do what; it
says where to look again. If it names too much, something is worked out once more. If it names too little, an answer is wrong. So **what is not understood is `All`**, and part A is tested against a full reading.

### 4.2 What "that room" means

| the row | touches |
|---|---|
| states `community_id`, `family_id`, `group`, `community` (epoch grant) or `room` (a room key's record) | that room |
| **names a row of a room** and does not say this room itself | **the room of the row it names too.** A withdrawal, an objection, a window row. (`KERNEL-0.16.2.md`, 4.5) |
| so names rows of **two rooms** | both |
| a window row or an objection over a change of somebody's list | the keys of the row it names |
| a key record, revocation, occurrence, owner binding | `Key` of each identity it is about, is signed by or states. A room ends where its reading **read** that key; it notes them. Nothing else is needed for "a person": their keys are in the reading |
| **comes late**, and held rows already name it | what it touches, **and what each seat row over it touches**. Else a row that has just been joined to its room is not noticed. 63.9.0 ends everything here |
| a message | `Content` of its room, and `Row`. **Not `Room`** |
| a report, a ballot on one, a takedown | `Content`; a takedown is a seat family, so `Room` too |
| a halt, a bundle, a row of the accord | `Root`. No room ends for a halt. A reading that asked the root notes `Root`: an infrastructure community, a recovery |
| was erased | what was noted for it while it was held; if nothing was, `All` |
| receipts merged | `Row` |
| more than 4,096 changes since, or another copy of the store | `All` |

What a row touches **by the rows it names** cannot be read from its own bytes, and it is not written down: it follows from held rows, so it is worked out when it is needed and noted in memory. There is then no fact that can be lost.

**What time changes** is in no mark. An answer that reads the clock is kept with the instant up to which it holds, or not at all. As today, one that met an unproven statement or left out a row for its gaps is not kept.

### 4.3 What is kept for a room

One entry for each room that was asked about, in `ask`, beside `KeptSets`:

| part | what is in it | rests on |
|---|---|---|
| seats | the presented rows (`Presented`), the concluded sets, the people and their keys, the keys it read | `Room`, its `Key`s, `Row` of what it lacks |
| newest rows | for each member asked about: the content rows that no later one of theirs names | `Content`, and the member's `Key`s |
| cases | the reports, ballots, takedowns and lifts, by the item they name | `Content`, `Room` |
| files; Commits and KeyPackages | row ids | `Content`; `Room` |
| answers | question to answer | what it noted |

**The newest rows are not dropped by a message; they are carried on:** the row is added and those it names under `prev` and `further_prev` go. This is what makes `room_tips_of` fast after a message. A withdrawal, an erasure or a row that comes late (its id is named by a held one) drops the
part, and it is read again. `room_tips_before` stays a full read.

**The budget.** One number of bytes for all rooms, 32 MiB to begin with, weighed as `estimate` weighs a row today; the room that was longest unused goes first. The kept rows are shared pointers with `RowCache`, so a row counts in one of the two. `KeptSets`' 8,192 rows go into this budget.
A room larger than a quarter of it is not kept, as today. The counts of real rooms (section 3) set the number.

**One reader makes, the others wait** for the same entry, as `Kept` does with its cell. A reading that began before a mark moved is not taken in after it, as in `KeptSets` (`floor`).

### 4.4 A mark for hosts

- `Engine::room_mark(room)`: an opaque value that changes when an answer about the room can have changed. `None`: this node cannot tell, ask again.
- **An answer of the gate carries what it rests on.** `may_receive` gives with its answer a small value, and `still_good(value)` says without reading a row whether it holds. Edge keeps the answer with it, and asks again only where it does not hold.
- The audience context falls into three: what the bundles say (`Root`), a peer's standing (its `Key`s), a room's people (`Room` and `Key`s). Each lives by its own mark.

`edition2_generation` stays as it is, for whoever needs it. Names and form are to be agreed with the Edge session.

### 4.5 What the store must offer

| needed | the new store | SQLite |
|---|---|---|
| which rows changed since a mark | has it: `edition2_changed_since` | has it |
| a mark that moves for each room | **not needed in the store**: worked out from the line above and the heads of the changed rows, so it is the same over both stores | the same |
| the rows of a room in given families | `Store::room(room, families)` is there and **empty**: Persist's rule gives `room: None` (`store/ceg/rule.rs:129`) | only the membership rows (V318) |
| a member's content in one room | not there: `in_family` by author gives every room. **One key more: (room, author)**, for content families | not there |
| the feed in order of arrival | has it: `Store::feed` | `edition2_statements_since` |

- The rule fills the room from the row's own bytes: `community_id`, else `family_id`, else `group`, `community`, `room`. One room for a statement is enough, since a row states one. `REVISION` goes up and the index is made again from the log.
- Rows that are about a room and say another place are not under its key. They come by the names over the room's rows, as today.
- The trait gets `edition2_rows_of_room(room, families)`. Its default works by the selectors of today, so SQLite gives the same rows and only the time differs.
- The family's number is two bytes of a hash. Two families can meet, so the reader looks at the family of what it gets, and a test holds that no two registered ones meet (ROWS.md, section 3).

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
| a message under 1 ms plus the sync | **#1391 and not step 3.** A signer's proven keys kept by `Key` marks fit the same function, so it is part I |
| `room_tips_of` under 1 ms | parts A and C, for a room that was asked about before. The first question after a start reads the member's rows once (234 ms here for 3,000 by one member; the key (room, author) spares the other rooms, not this) |
| an answer dropped only by its own room | parts A and B |

**At once, without any of this:** `room_tips` under `rows::held` takes 404 ms to 17 (MEASURED). It is one line in `ask/party.rs`, it only reads, and it could go into the release after 63.9.0.

### 4.8 When records were lost

The owner's rule: a node keeps serving and says so loudly; no silent answer.

| what is lost | what then |
|---|---|
| the index of the new store | made again from the log, the room lists with it. The marks begin anew at each open, so nothing kept can be older than the store |
| a statement of a room is damaged | the store counts it as missing and says so (`store_news`). **It is met at a read, and no mark moves then.** So where a read for a room meets one, the entry is marked: it is not kept, its answer names the row as lacking where the reading waits on it, and `store_news` names the room. What was kept from before the damage stays until its mark moves: it is the better answer |
| a statement is damaged that no row names | the reading cannot see that it lacks something. The store knows the damaged id and, if its index was kept, its room. So the room entry asks the store "is anything of this room damaged?" and says so with the answer. **New, and the new store has to offer it.** After an index made again nobody knows the room; then it is said for the whole store |
| this device's facts (first held, a tombstone, a disclosure) | not kept in a room's entry as if they were rows. An answer that rests on one is good for one mark, as today (`unsettled`) |
| the record of the halts (`HALTS`) | no room rests on it, and nothing of step 3 keeps an answer from it. A mark `Root` that moved is not enough to say "no halt": who asks for the halt goes to the record itself, and hears an error, as now |
| the room of a leaf vouch | read from the disclosure while it is held. If that is gone the vouch belongs to no room here, and the MLS answer says that vouches could not be read |
| the entry itself (memory, a restart) | read again |

**Nothing step 3 keeps is written to the disk.** That is what makes this table short, and I would keep it so.

### 4.9 Found by other parts, and beside the rooms

**An eviction cut in two.** `evict` (`ask/tree_cache.rs:198`) has the node sign that it does not hold the bytes ("none") and deletes them after. A cut between leaves bytes that the node says it does not hold, until the next eviction that comes to them (the part "keys and fold" ran it, `CUTS.md`; here READ).
**I would keep the order.** The other way round, a cut leaves a node that says it holds what it has lost, and peers count on that copy. What is missing is the end of the work: at an open, and before an eviction, look for bytes of the cache for which this node's own newest report is "none", and delete them if nothing
else needs them. That is part J. It touches no kept answer about a room.

## 5. The parts

Each has a test and a mistake to be planted. A and E can begin at once and side by side; C and I need A's function; B needs A; D needs B; F needs E and B; G and H come last. J stands alone.

| part | what | files | the test | the mistake that is planted |
|---|---|---|---|---|
| **A** | `touches(row)`, the marks, and the noting of what a reading rests on, with keys and rooms in place of "any seat family" | new `ask/marks.rs`; `Reads` in `ask/rows.rs` | random worlds: several rooms with shared people, keys that end, windows, late rows, erasures. After each row every kept reading whose marks did not move is made again and must be the same. The check of 1.3 does it | (1) a window row does not touch the keys of the row it names; (2) a late row does not touch what the rows over it touch; (3) a withdrawal at `self` touches only its own place |
| **B** | seat readings live by marks; one budget | `ask/seats/kept_sets.rs` | `seat_gathers` stays 0 for a room when another, without a shared key, is founded, gets a member, loses one (today 10 of 10); and moves when one of its people loses a key | an occurrence's revocation touches only its signer |
| **C** | the newest rows of a member, carried on | `ask/party.rs`, `ask/seats/room_content.rs` | after each random row the kept list is the same as a full read: branches, two devices, a withdrawal, an erasure, a late row. Under 1 ms at 3,000 | `further_prev` is not taken away; an erasure does not drop it |
| **D** | the audience context in three, `room_mark`, `still_good` | `ask/audience.rs`, `engine` | messages elsewhere build no new context (today 20 in 30 rounds). For every row and peer the kept answer is that of a fresh context. Then Edge's test with 8 receivers | a peer's revoked key does not move its standing |
| **E** | the room in the rule, the key (room, author), `edition2_rows_of_room` with its default | `store/ceg/rule.rs`, `rows.rs`, the trait | both stores side by side over random admissions, and after the index was deleted; no two families of one number | the rule reads `family_id` before `community_id`; the reader trusts the family's number |
| **F** | reports, pages, files and MLS off the whole scan | `ask/moderation.rs`, `claims.rs`, `mls.rs` | each answer as before over the existing tests, and the counters `scans_built` and `scans_advanced` stay still | a ballot that states no room of its own is left out |
| **G** | the budget | with B | rooms past the budget: memory stays under it, the answers are the same, the last used stay | a room's keys are not weighed |
| **H** | loss | `store/ceg`, B and D | a statement of a kept room is damaged below the doors: the answer says so, also when no row names it; a node goes on serving | the read of a damaged statement counts as "not held" and nothing is said |
| **I** | #1391: a signer's proven keys kept by `Key` marks | `ask/admit.rs` | the count of signature checks for a second message of a known signer is at most one; a revocation, a rotation, an agent's further key and a new Verify are each read at once | the key's mark does not move with its revocation |
| **J** | an eviction that was cut is finished (4.9) | `ask/tree_cache.rs`, `engine` | the power goes after the "none" and before the delete: after the next open the bytes are gone, and bytes that another kept row names are not | the look at the open leaves out the question whether another row needs the bytes |

**A decides whether the rest is right.** It should be reviewed by somebody who did not write it, and its random worlds should first be run against 63.9.0's own rule, which must pass.

**The gate for step 3:** 2.1, 2.3 and 2.4 again on the same machine, Edge's numbers (2.4), and the check of 1.3 on in the whole test suite once.

## 6. To be decided by the lead

1. `Held` later or now (4.6).
2. Whether `room_tips` under `rows::held` goes into the release after 63.9.0 (4.7).
3. Whether part I belongs here or stays with #1391.
4. Whether SQLite gets the room lists too, or only the default.

## 7. Not looked at

Postgres; the traces; what Server asks for each room; how the seven steps would sit on `Held`; whether two processes over one SQLite file need more than the store's change log for the marks.
