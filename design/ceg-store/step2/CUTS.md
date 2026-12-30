# A power cut under the backend

The tests are `src/store/ceg/cuts.rs` (the harness) and `cuts/sequences.rs` (the sequences). They run in the crate's own tests only. Whole doors are in `tests/`, below. What this
page says was run, unless it says "read".

## In short

- 19 sequences, 98 calls of the backend, 2,074 operations on files. After each operation 8 disks: 16,744 disks opened and compared.
- While a store was opened the power went again: 115,486 times. An open that was cut and made again gives the same store.
- 1,955 calls that were cut were made again, and each came to the state it has without a cut.
- **No call that had returned was lost, and no state was found that nothing mends.** One state was found that the map did not name (below).
- 36 mistakes were planted. 35 are caught, and one cannot be seen here (below).
- The time: 80 seconds in all, with four threads and an unoptimised build.

## How it goes

1. The backend is opened on the simulated disk of the store (`ceg_store::sim`), which writes down each operation. The calls are made one after the
   other, once.
2. Behind each operation the disks are made that a cut there can leave: one with nothing that was not synced, one with all of it, and six
   with a mix, also of torn writes.
3. On each a backend is opened, and **all that it holds** is compared: each fact with its value, each statement with its bytes as they are
   served and its place, each piece with its bytes, and the public reads of the group.
4. A call that had returned has to be there. The one that was under way did not happen, or it happened whole. A third state is an error, unless
   the sequence names it. A state that is named has to be met in the run too.
5. If the call did not happen whole, the same call is made again, the store is closed and opened, and it has to be as after the call without a cut.
   The times may differ, for it is made later.
6. For one of the 8 disks the opening itself is cut, behind each of its operations.

A text that has to go is searched in every file: right after the call, before any read and any open, and on each disk where the call has happened.

**The model comes from a run of the same code.** So a write that is left out would be left out of the model too. For this each call of several
writes says by itself what must be there after it and what must not (`leaves`, `takes`, `gone`). That these answers are SQLite's is
the matter of the other tests, not of this one.

**Three kinds of disk.** The tests take one where a delete is safe, as on Linux. By hand the first 17 were run on two others too, 15,016 disks on each, and
nothing was found: `CIRIS_CUTS_DISK=back`, where a deleted file may be back after the cut, and `by-file`, where a name is safe when its file was synced, as the
store takes Windows to be.

## The sequences

| sequence | calls | operations | disks | cut again while opened | made again |
|---|---|---|---|---|---|
| a genesis that drops voices | 2 | 90 | 728 | 5,163 | 120 |
| a blob is written and deleted | 6 | 171 | 1,376 | 9,036 | 329 |
| a file in chunks | 5 | 152 | 1,224 | 8,113 | 420 |
| a purged row is dropped | 6 | 102 | 824 | 5,665 | 38 |
| a root goes with its children | 5 | 180 | 1,448 | 10,685 | 325 |
| a row that waits is dropped | 6 | 103 | 832 | 5,808 | 28 |
| an agent's graph | 7 | 102 | 824 | 5,561 | 46 |
| an agent's notes | 9 | 106 | 856 | 5,647 | 51 |
| bytes that a takedown names | 3 | 114 | 920 | 6,349 | 126 |
| an old note drops no row | 5 | 86 | 696 | 5,011 | 39 |
| a withdrawn row is dropped | 7 | 101 | 816 | 5,646 | 73 |
| fold records | 4 | 88 | 712 | 5,004 | 31 |
| keys and revocations | 2 | 83 | 672 | 4,847 | 26 |
| peers | 6 | 103 | 832 | 5,543 | 41 |
| routes | 6 | 107 | 864 | 5,705 | 38 |
| the device's own keys | 2 | 78 | 632 | 4,657 | 26 |
| the halt and its latch | 5 | 90 | 728 | 5,055 | 37 |
| statements and receipts | 4 | 85 | 688 | 4,957 | 19 |
| what is sealed, and the cache | 8 | 133 | 1,072 | 7,034 | 142 |

These calls make more than one write under the lock. The list was made by reading, and checked against a run of the whole suite (`WATCHED.md`, part "rows"), which had one more: the second line.

| what | its writes | what a cut leaves |
|---|---|---|
| `put_edition2_genesis` | each voice that goes, the put, the merged receipts | see below |
| `put_edition2_statement`, behind a drop that stopped after its erasure in the same process | the old receipts out, the put | a power cut meets it only behind a panic, for an open takes such receipts away. The part "rows" tests it with panics (`another_write_meets_a_drop_that_was_cut`) |
| `drop_erased_row`, `purge_drop_tombstoned_row` | the stub and the fold record, the erasure, the receipts | the stub beside a row that is held; the same call ends it (ERASE.md, section 3). The receipts go at the open |
| `drop_held_row` | the note, the erasure, the fold record and the note out | the open does the rest (ERASE.md, section 5): before or after, and nothing between |
| `store_planned_blob`, `store_planned_dag`, `store_planned_chunk_batch` | each piece, the facts | before: the open removes the pieces |
| `delete_blob`, `tree_cache_delete_blob`, `discard_trace_blob` | the facts, each piece | after: the open removes the pieces |
| the open itself | noted pieces, their notes, loose pieces, left receipts | the next open does the rest |

All others that are cut here make one `change`: before or after, and nothing between.

## What was found

**A genesis write can be there without the receipts it brought.** `ROWS.md`, section 6, says that there is no gap between a put and the fact of merged
receipts, since a merge is one `change` and no put. That is true of one statement. A genesis write takes many: if one of them is new
and another is held and comes with a new receipt, there is a put and then a `change`. A cut between them leaves the new ones without the receipt.

- The same offer again brings the receipt. The held statement then stands behind the new ones in the feed, and not before them.
- **Can a peer miss it, because its place is later? No** (run). Behind every cut of every sequence two readers of the feed are played, one who had read all
  before the cut call and one who read between the cut and the same call again. Both go on from where they were, and in the end each has every
  statement with the bytes the feed has. The reason: a place is always later than all given before, and an open begins behind the last of them. With a merge that
  keeps the old place the test fails, in both sequences that merge.
- **Does the order say anything else?** (Read.) Six places in `src/ask` page through the feed: `held_for_identity`, `node_routes_changed_since`,
  `location_proofs_since`, the rows of a scan, an agent's records, and what is served. Each takes the order as "what I have not seen", and none as who came first. When a
  statement was first held is another read, and a merge does not change it.
- **What if the offer never comes again?** Then this device holds the statement without that receipt, as if the peer had not sent it. Nothing finds
  that by itself: no open and no sweep, for there is nothing to see that is not whole. It costs what the receipt would have been good for. Read:
  nothing in this crate looks into a held receipt. The comments name `admission_unit_receipt`, for rows of the family `admission:unit`, and there is no such
  function any more. The functions that could judge one (`read_receipt`, `receipt_rule`) are public and called by nobody here. A host may call them.
- And a door can bring it only for a voice of a bundle: `put_genesis_bundle` leaves out every row that is held (`admit_named`).
- So the state is met by the next offer, and harmless without one. The map (`ROWS.md`, section 6) should say it in its words: "a genesis write is one put
  and then, only if a held voice comes with a new receipt, one `change`". SQLite has one transaction for both.

The harness itself had a fault that a planted mistake showed: it read before it searched the files, and `has_blob` ends a delete that was cut. So
a delete that left its bytes was not seen. It searches first now.

## The planted mistakes

Each alone, in a copy. "Third" is a third state. **Planted once by hand, on the sources of 474dd19f or a commit shortly before it, and not run again**, but for "a halt cleared and set": that one is
in `plants_keys.py` and runs on every commit that is named.

| the mistake | found |
|---|---|
| the disk syncs nothing | the store does not open |
| `drop_erased_row`: the erasure first; no stub; no erasure | third; the stub is missing; the text is in a file |
| `purge_drop_tombstoned_row`: the same three | the same |
| a tombstone and its other direction in two changes | third |
| a blob: the facts before the piece | a read says that its bytes are gone |
| a delete: the piece before the facts | the same |
| a delete that leaves the piece | the text is in a file |
| a delete: the rooms in a change of their own | third |
| **a delete that writes no note** | **not found, see below** |
| the open leaves pieces that have a note; the open leaves loose ones | third |
| an erasure that leaves the receipts; an open that leaves them | the text is in a file; third |
| new statements put one by one; receipts never written; a genesis that puts before it drops | third; an open says something else; third |
| a peer and the last number; a route and the last number; a prune one by one | third |
| keys and revocations one by one; a fold record deleted and written; a halt cleared and set | third |
| an agent's key and its note; a node's edges and the node; a grant and its seal, each in two | third |
| `drop_held_row`: no note; the fold record first; the last step left out; an open that does not look at notes; one that takes the note away first | third; the last but one when the opening is cut too |
| an open that drops a row for an old note: the numbers of its voices, or that it waits, not looked at | the row is gone |

**A delete without its note** leaves a piece without a row. The open removes such a piece anyhow, note or not. The note counts where facts were
lost, for then loose pieces are kept, and in a process that goes on after a panic. The part "blobs" tests both (`blobs/tests.rs`).

## Whole doors of the engine, and its start

A door of `Engine` makes several calls of the backend, and each is a commit of its own, on SQLite as here. `tests/ceg_door_cuts.rs`, `ceg_more_cuts.rs` and
`ceg_agent_cuts.rs` run 24 doors on the simulated disk, with a real start of the engine, and cut behind every operation: 3,360 disks. The states between
"before" and "after" are **found by the run** and not written down beforehand: 55. For each of them the engine is started again; and on the same state, each by
itself, the door is asked again, and what else a host does. A state counts as ended if everything that is held is then as after the door without a cut. What is
made anew, as another signature, is compared by number only.

**The engine's own start** is one write, the genesis that is built in: no cut leaves a half (462 disks). A start on a cut store then imports it.

| door | writes | states between | ended by a start | by the door again | only by something else | for good |
|---|---|---|---|---|---|---|
| a file's bytes | 2 | 1 |  | 1 |  |  |
| the file is withdrawn | 3 | 2 | 2 | 2 |  |  |
| a file's manifest | 2 | 1 |  | 1 |  |  |
| its chunks | 3 | 2 |  | 2 |  |  |
| the chunked file is withdrawn | 6 | 5 | 5 | 5 |  |  |
| a bundle short of its count | 2 | 1 |  | 1 |  |  |
| the bundle is made whole | 2 | 1 |  | 1 |  |  |
| a key's record arrives | 2 | 1 |  | 1 |  |  |
| the key's end arrives | 2 | 1 |  | 1 |  |  |
| a node registers its key | 2 | 1 |  | 1 |  |  |
| a node's content keys | 2 | 1 |  | 1 |  |  |
| a takedown | 3 | 2 |  |  | 2 |  |
| a takedown by the sweep | 3 | 2 |  |  | 2 |  |
| one's own row is withdrawn | 2 | 1 | 1 | 1 |  |  |
| one's own copy is deleted | 3 | 2 | 2 | 2 |  |  |
| a row with words arrives | 3 | 2 |  | 2 |  |  |
| it is withdrawn | 3 | 2 | 2 | 2 |  |  |
| the withdrawal is there first | 2 | 1 | 1 | 1 |  |  |
| a halt | 3 | 2 |  | 2 |  |  |
| a steward's purge | 1 | 0 |  |  |  |  |
| a steward's purge is closed | 3 | 2 |  | 2 |  |  |
| a trace | 3 | 2 |  |  |  | 2 |
| a node is put | 7 | 6 |  | 3 | 2 | 1 |
| a node is forgotten | 13 | 14 |  | 3 | 9 | 2 |

"A start" is with the call that a host makes then, `set_local_device_keys`, which runs the sweep of withdrawals. "Something else": `purge_finalize` for a takedown;
for an agent a sync, and for a node that is forgotten the sweep and a sync (`AGENT.md`, section 6, says the same).

### The floors

Each test that counts cuts fails when too few were made.

- Whole doors: behind every write that leaves something to see, and before the first, the store has to come to rest: all disks behind one
  operation show the same state, another than before. The number of the states would be the wrong floor: a file that is withdrawn while it comes is
  written and taken away again by the same door, so one state comes twice.
- This floor was made to fail: with one operation in seven cut, 21 of the 29 tests of three files failed.
- The sequences, the open that finds the loss and the disk error that passes at any moment have floors of their own.
- A cut that takes nothing away tests nothing, so the disks that lack something that had been written are counted too, by comparing the files.
  Before that, two numbers counted only how often a loop ran: the cuts of an opening in the sequences, and the cuts in the open that finds the loss.
- **Each of these tests was run with its damage taken out**, one kind at a time (`damage_off.py`): no cut, every disk whole, no cut of the opening, no wrong bit, no
  error of the disk, no lost facts, no file removed or torn, no old copy, no full disk, no failed sync. Each fails without its own damage. The one exception writes
  nothing by design ("a read makes no content key"), so there is nothing to cut in it.
- One test was empty: the disk's error for the records of what was judged was met by nobody, for the door that it used reads no such record. It uses
  both doors now. By the accord's door the error is met: the halt is taken in and stands, and the same halt once more is refused with that error.
- "The first start" printed what it found and asserted nothing. It asserts now, and found no fault: 2 states, and every cut start ends whole.

### What stays half done for good

**1. A node's own key: mended.** `register_self_federation_key` puts the key's record, then the read model. After a cut between them the door found the record held,
answered "registered" and wrote nothing, and `lookup_public_key` did not know the node's own key from then on. SQLite did the same (run, with a trigger). Now the door
looks the key up where it finds the record held, and writes the read model if it is not there. A host calls the door at each start, so the next start ends it.
The change is in `src/engine.rs` and counts for every store; `tests/own_key_cut.rs` and the door's cut here are its proof, and both showed the fault without it. Postgres takes the same path; it was not run there.

**2. A trace's bytes.** The batch door stores the bytes, puts the statement, then notes under which row the bytes came. After a cut before the note the same
batch finds the bytes held, so it takes them for somebody else's and notes nothing. `own_content` says that "nothing but words is anybody's
content without a record": so nobody is served the bytes for this row, and **a withdrawal of the trace leaves them** (the second half is read, not run).
**SQLite does the same today** (run, `tests/ceg_traces.rs`).

**3. A takedown on a basis that asks for removal at once.** A cut after the tombstone leaves the bytes held and withheld, and the purge open. The same call again and the sweep both
find the notice carried out and do nothing more. `purge_finalize` ends it. Nothing in this crate calls that, and I found no list of the open purges for a host.
By reading SQLite does the same.

**4. Small leavings of an agent**: the key of a version that never came, and one more version that says "forgotten". They take nothing away.

None of these is new with this store, and 2 and 3 were not changed: the answers are SQLite's. For the owner: 3 can be mended in the door (finish an open purge of such a basis when asked
again), 2 by the note before the statement or by a note where the row's own bytes are found.

### The second write of a peer's record

A key's record or its end that comes from a peer is ended by the same offer again, and by nothing else. A peer whose feed has passed it does not offer it
again by itself. Until then `lookup_public_key` or `revocations_for_subject` lacks it. The comment at the door says that no gate of this edition reads these.

### Thirteen more doors, each also on a store that lost records

`tests/ceg_last_cuts.rs`. Each door is cut on a store where all is well, and on one that **lost facts of its own** (the file `facts-lost` is there), which goes on serving
since the owner's decision. 1,908 disks, 44 states between. **The two stores come to the same ends.** They differ in one thing: a piece whose facts were not written yet is taken away
by the open of the first and kept by the second, on purpose, and the door asked again uses it.

| door | writes | states between | ended by the door again | for good |
|---|---|---|---|---|
| a device is added, and gets the key of a note | 3 | 2 | 1 | 1 |
| sealed words come from a peer | 4 | 3, and 4 with records lost | all | |
| a contact answers a dial | 3 | 2 | 2 | |
| the contact's owner | 4 | 3 | 3 | |
| a removal request is answered | 1 | 0 | | |
| the same, with a grant that was held back | 2 | 1 | | 1, see 6 |
| a login: an app and an agent | 4 | 3 | | 3, see 7 |
| a canonical seat is added | 1 | 0 | | |
| a file list is kept | 4 | 3, and 4 with records lost | all | |
| a file list is taken from the cache | 3 | 2 | 1 | 1, see 8 |
| the same with records lost | 3 | 2 | 1 | 1, see 8. Up to the mend of "blobs" (a019ba25) nothing went here: the list waited for its own row |
| a device's own content keys | 2 | 1 | 1 | |
| the members remove a reported row | 1 | 0 | | |
| that removal is closed | 2 | 1 | 1 | |

No engine door calls the members' removal; a host calls `members_action_tombstone`, and then `purge_finalize`. The canonical seat is `add_canonical` with the real genesis on a node that has it.
`withdraw_canonical_role` and `supersede_canonical` need a later bundle that the holders sign, so no test can make one; they write the same one statement (read).

**What stays half done for good**, going on with the numbers above:

**5. The signed row of a grant.** When a device is added, this node wraps the key of each sealed note for it, a fact, and then signs a row `key_grant:content:v1` and puts it. After a cut between
the two the wrap is there, so neither the door again nor `regrant_content` signs the row. **The device gets the note from this node all the same** (run, for each state). What is missing
is the row by which other nodes would hear of the grant. The comment at `emit_content_grants` says "the grants stay written; a re-run emits them"; the re-run does not.

**6. Grants that were held back.** A device that was asked to leave signs nothing by itself until its person answers. What it holds back is in the memory of the process. **Any start
before the answer loses it**, a cut or not, and the row is never signed. Else as 5.

**7. A login is stated anew each time**, so what a cut left half stays beside it: one voice without the other. The login asked again binds both, from every state (run).

**8. A line in the list of the file cache** whose bytes are gone. Nobody counts it while they are not there (read), and the same list kept again writes over it.

All four are in code that every store shares (`src/ask`, `src/engine.rs`). **5 and 6 were run on SQLite** (`tests/grant_row_cut.rs`): for 5 a trigger lets the write of the row fail; for 6 the first
process is another one, and there is no cut. In both the wrap is there, and the row is missing after the next start, the answer and `regrant_content`. Without the cut, and in one process, the
same tests find the row. 7 and 8 are read there. Nothing was changed. Two comments in the source say that the host's sweep at its start brings the row back
(`emit_content_grants`, and `pending` in `silence_doors.rs`). It does not. By reading a third way ends the same: a family whose roster head cannot be told at that moment.

**A proposal for 5 and 6, not built, for the owner:**

1. *What starts it*: `regrant_content` and `regrant_content_to`, after their walk; so the host's sweep at its start, and the end of a device's silence (`acknowledge_removal_request`).
2. *What it reads*: the wraps this node wrote from a key it holds itself. The store marks them already (`grant_row` is `walk`; one that came by a row has the row's id, one that was opened here `opened`).
3. For each it asks whether a row of a grant is held that names the same bytes, the same recipient and the same wrap (`concluding_row_of` asks that today). If one is there, nothing is done.
4. *What it signs*: the row that the door would have signed, from the wrap that lies there. It makes no new wrap and no new key, and signs by the same function, `emit_content_grants`.
5. *Why it signs nothing it should not*: the recipient has to be one **now**. It takes only wraps whose recipient the walk just read as live in the cohort of the row,
6. so a device that was removed since, or a member who left, gets no row, though its wrap still lies there. A device that came back is left out, as the walk leaves it out, until its person confirms it.
7. A row that was withdrawn or purged since gets none: the walk passes over it before it looks at a wrap.
8. While the device is silent it signs nothing: `emit_content_grants` asks that itself. What is held back then need not be remembered at all.
9. Asked twice it signs once, for the row is held after the first time. A cut in it leaves what the next run finds.
10. *What it costs*: a read of the recipient's grants for each wrap, at each start. An old store may sign many rows at its first run, true ones that are late; a bound for each run would spread them.

### The functions with writes of their own, and the sweeps

In the same file, on both stores again: 6,036 disks, 74 states between. A sweep is asked on a store that holds the withdrawal, or the device on the list, and where nothing that follows has been done.

| door | writes | states between | ended by the door again | for good |
|---|---|---|---|---|
| `begin_blob` and its receiver: a whole file | 2 | 1, and 2 with records lost | all | |
| the same: a chunk that the file has at two places | 2 | 1, and 2 with records lost | all | |
| `put_disclosures`: a room's words | 2 | 1, and 2 with records lost | all | |
| the same: a person's own words, sealed | 4 | 3, and 4 with records lost | | all, see 9 |
| `submit_owner_binding`: the owner's voice, then the node's | 2 | 1 | 1 | |
| `cut_withdrawn_file_blob` | 1 | 0 | | |
| `cut_withdrawn_file_chunks` | 4 | 3 | not by itself, see below | |
| `withdrawal_sweep`: a file, a file in chunks, words | 9 | 8 | not by itself, see below | |
| `set_local_device_keys` on the same | 9 | 8 | 8 | |
| `regrant_content`, `regrant_content_to`, `rekey_self_occurrence_add`: two notes | 4 | 3 | | 3 each, as 5 |

**`begin_blob` comes to the same ends on SQLite** (`tests/halves_on_sqlite.rs`, run, with a trigger). A whole file whose bytes are kept and not the note under which row they came: a start changes nothing; asked again the
door says "here" at the beginning, and notes it. A chunk kept at its first place and not at the second: asked again the door takes the bytes once more, and then has it at both. The part "erase" also cut
these on SQLite; its result is not in a file that I found, so I ran them myself.

**Something happens between `begin_blob` and `finish`**, and the power goes (asked for by the part "erase"; on the new store, and the first two on SQLite in `tests/halves_on_sqlite.rs` with the same ends):

| meanwhile | what a cut leaves | ended by |
|---|---|---|
| the takedown of the bytes is carried out | no bytes, from any state. The purge may be left open, as in 3 | closing it |
| the row of a whole file is withdrawn | **the bytes can be there**: `finish` stores them, notes their row, and then sees the withdrawal and deletes them (5 writes, 4 states between) | the start of the host, the bytes sent again |
| the row of a file in chunks is withdrawn | no bytes of the chunk that came | the same |
| a second receiver brought the same chunk, which is at two places | one copy, and a place that is not filled yet | the bytes sent again; then both places have it |

Whoever sends the bytes once more is refused from every state in which the takedown is carried out or the withdrawal is held. Bytes that such a cut leaves of a withdrawn file lie there until the host says its keys: no peer is
given them (`may_serve` says no), and `file_bytes` gives them to the node itself (run). After the last chunk nothing more is written, so there is no half between "all are here" and what follows.

**After a start a node does not know which keys are its device's until its host says so**, and until then a withdrawal waits: `withdrawal_sweep` and `cut_withdrawn_file_chunks` cut nothing and say so. The host
says its keys at each start, and that runs the sweep. So a cut in these two is ended by the start of the host, from every state: no bytes are left (run).

**9. Sealed words whose key was never kept.** A person's own words are sealed under a key that is drawn, then stored, and the key is written down last. After a cut before that nobody can open what lies there. Asked again
the door draws a new key and stores the words again, and they are read (run, from every state). The first ones stay. **A withdrawal of the row leaves them too** (run on SQLite, where all of this is the
same). What stays is sealed and its key is nowhere, so it tells nobody anything; it takes room for good. For the owner: the seal before the bytes, or in one write with them.

Planted once by hand (for c55b9e81), not run again, each caught: words that are sealed again get no seal; the note of a row is made only by who puts the bytes; the first delete after a start does nothing; the first wrap after a start is not written.

### The open that finds the loss

A bit is wrong in the log of the device's own facts, and the index is gone. 27 places for the bit; at 4 of them a key is lost, at the others the key can still be read, or the damage is at the
end and is cut off. That open is cut behind each of its operations, 16,272 disks. **No cut makes the store say later that nothing is lost, and it serves the same as without
a cut.** With both content keys lost a device makes a new pair, and a cut makes no second.

Planted here once by hand (for 96392089), not run again, each caught: the loss written down after the index is made again; never written down; the new content key not found again; a tombstone in a change of its own behind its header, with a
door that stops at the header.

### Doors that were not cut

By the compiler's list of calls **80 functions of `Engine` reach more than one writing function**. The list says too much: most reads are in it because they can reach the door of statements by
some way. The cases above are 24, 13 and 12, but these are cases and not functions: several ask the same function. **34 of the 80 functions were cut**, start included. The other 46, sorted by reading:

| | the functions | what a cut can leave |
|---|---|---|
| the start by another name (5) | `with_hardware_signer`, `with_hardware_signer_hybrid`, `with_signer_arcs`, `with_signer_on_host`, `with_signer_test_genesis` | as `with_signer`, which was cut |
| one statement through the door that was cut (10) | `apply_replicated_statement`, `.._at_feed`, `.._from`, `submit_voice`, `voice_held_row`, `accept_root`, `state_capacity_score`, `state_community_founding`, `sign_manifest_receipt`, `owner_agent_record_withdraw` | as `put_edition2_statement`. Those that sign by themselves sign anew when they are asked again, but `sign_manifest_receipt` looks first |
| a door like one that was cut (7) | `put_build_manifest_bytes` (a file list), `receive_and_persist_with`, `withdraw_canonical_role`, `supersede_canonical`, `agent_graph_put_edge`, `agent_record_put`, `agent_record_forget` | the same writes in the same order |
| reads (24) | the next table | |

**The reads that write.** Each way from the read to the write was followed in the source. Six of them were cut (below). All of them also note proofs of voices, which can be lost.

| the read | what it writes on the way |
|---|---|
| the 12 `mls_..` reads, `row_payload_opened`, `disclosures_wanted_since` | the content key, if there is none yet; under which row old bytes came, if nobody noted it (`own_content`) |
| `agent_record_read`, `owner_agent_record_read`, `owner_agent_records` | the content key and the key pair, if there are none yet; the key of a record that it opened, for the next time |
| `fetch_disclosures`, `statement_for_peer`, `statement_for_peer_by_statement` | as the first line; a grant whose row came before its seal, and the mark on an old one; **and all that follows an admission, for statements that waited in memory for a proof**: words and files stored or cut, grants signed |
| **`accord_history`** | **the halt's latch: it puts a held halt in force** that the latch lacks, and the halt's time counts from this read |
| `may_sign_by_itself`, `own_copies_waiting`, `removal_asked_of` | nothing. The compiler's list has them for an argument that these calls do not give |

### The reads that write, cut

`tests/ceg_read_cuts.rs`.

- **`accord_history`** (`tests/halt_history.rs`, run on SQLite and on the new store, by the part "rows" too). It is the first question about the accord after a start:

  **Since 63.9.0** the door that keeps a halt writes it down too, and so does each start, which puts its bundle. So in the lines below it is the start that does it, and the read finds it done.

  | what is lost | the node | the time |
  |---|---|---|
  | nothing | halted | runs on |
  | the latch, or the latch and the record that the halt was judged; the signer has a seat in the bundle in force | **halted again by this read**, also after a start | begins anew at the read |
  | the halt is held and was never judged | the same | the same |
  | the latch alone; the signer has no seat any more | the same, by the record | the same |
  | the latch and the record; the signer has no seat | **goes on**, also after a start. The halt is listed as not in force. No door brings it back since 63.9.0; before, `halt::put_invocation` with the older bundle's roster did | |
  | the latch, and the statement is damaged | **goes on**, also after a start. The halt is not listed. On SQLite, if the statement has lost its form and not only its signature, the whole history is an error | |

  **The host is told on the new store**: `News::halts_in_force_anew` has the halt's row, the accord, whether this node had judged the halt before, and since when its time counts; `Signal::HaltInForceAnew` goes
  out with it. It is told of a halt that was held at the open and that the latch had no record of, once, by the open in which it happened. A halt that comes in is no such news. In the last two lines
  nothing is put in force; there `halts_not_applied` names the halt, or `damaged_statements` names the statement and says that it stopped a halt.

  Cut behind each operation there is one write, whole or not there, and the read asked again says "in force" from every state.
- **`fetch_disclosures`, `statement_for_peer`, `statement_for_peer_by_statement`**: hidden words that came before the record which proves who wrote them wait in memory. Where the proof has come and nobody looked again,
  the read stores the words and notes their row, two writes. **After any start they are forgotten**, before the proof comes or after it, cut or not: the read says then that there are no words. For a row of a room there are two ways back: the row comes again, or the host asks `disclosures_wanted_since`, which lists the row, and fetches the words from a peer that has them (`fetch_disclosures` there, `put_disclosures` here). Nothing in this crate calls that by itself. **A private row is not in that list**, so only the row coming again brings its words. If no other node has the words yet, they are gone. Run on SQLite and on the
  new store (`tests/words_that_wait.rs`). From the state between the
  two writes the words are given, and the note is made when the row comes again. For a private row these reads do not look at what waits (run: nothing is written).
- **`row_payload_opened` and `mls_commit_head` on a node that lost its content key**: they write nothing and say `ContentKeyMissing`; the news has the key in `keys_missing`. (Until the owner's decision of 2026-12-29 the first
  look at old words made a new key.) Where a device never had a key, the first need makes one, in one write; a cut leaves none, and nothing was sealed under the one that was drawn.

**Who asks for the words again** (told by the Edge lead, read at its `store-doors` and at v47.10.1; not read by me). Edge's late reader (`src/mesh/late_reader.rs:383` and `:429`) asks `disclosures_wanted_since` when the store changes, when a peer is admitted, on
a new session and every 60 seconds, and fetches by itself: first the whole row, then the words alone. So a row of a room has its words again within about a minute, while some peer has them. Nothing asks for a private row.

**A proposal for private rows, for the owner, not built** (it is in `src/ask`). `wanted` in `src/ask/disclosures.rs`, which `disclosures_wanted_since` asks for each row, leaves out every row whose scope is `self` or `family` before it looks whether words are missing. It is on
purpose: the function's own comment names it as a condition, for such words never leave a node in the open, only sealed, for a device that holds a grant. What the source does not say is who then asks for those that a node lacks; that looks like an omission. It would take: (1) in
`wanted`, for such a row, look whether the digest has a seal here (`disclosure_seal_of`) and the sealed bytes are held, and list the row if not, under the same conditions as today (no tombstone, no withdrawal that cuts, the Kernel places the row for this key);
(2) the asking side has to take the answer `Fetched::Sealed` to `put_sealed_disclosures`, for the whole row that a peer sends again comes bare at these scopes. The doors for (2) are there and were cut (`sealed_words_come_from_a_peer`); whether Edge's late reader does it
is to be asked. (3) A device that no peer has granted the words stays in the list; the late reader's growing pauses bear that. Nothing would be served that is not served today: who may have the words is decided by the side that gives them. How a private row can lose waiting words at all: `statement_for_peer` sends such a row without its words, always, so
over a peer's feed there is nothing that waits; it is so only where a host puts the row with its words itself. **The wider question is the same one**: the other devices of a person get the row bare, and the words only if somebody asks `fetch_disclosures` for that row, and
this list never says to.

**Who tells a node its device's keys** (counted by search by the part "step 5a", told by the lead; not run). CIRISServer on its branch `next/0.7.10` calls `set_local_device_keys` in `src/rooms.rs:2097`, by its comment at every start. Server `main` (0.5.255) and the Agent's `main` call it
nowhere, and Edge only in tests. So on a node of that Server an author's own withdrawal is carried out after each start; a node that is never told its keys is the state of a host that does not do this, and of the time before the call.

### The host's two doors for a lost key

`the_host_decides_about_a_lost_key` in `tests/ceg_read_cuts.rs`, with only the master lost and with the pair lost too.

- `bring_back_content_master`: one write, whole or not there. Asked again it says that the old key counts, and the old words are read.
- `make_new_content_keys`: one write with both keys, whole or not there, and the next start says it. (It was two until ce9293e8. A cut between them shut the old key out, and a start could say that nothing was missing.)
- `bring_back_content_master` behind ordered keys: the ordered one counts, and what the old one wrapped is wrapped anew, 512 keys in a write (`old_keys_are_wrapped_anew`: 601 keys, 7,278 disks). A cut leaves some, and the same call again does the rest,
  from every state. **Nothing says that some are left**: the news says at the start that the old key is there, and words whose key is not wrapped yet are an error. A host that sees `old_is_there` has to call `wrap_anew_from_old_masters`,
  which does no harm.

### The other fifteen

- `agent_record_read`, on a store that lost the key of the record: one write, the key kept for the next time, whole or not there; the record is read from every state (`a_record_is_read_for_the_first_time` in `tests/ceg_agent_cuts.rs`).
- `owner_agent_record_read` and `owner_agent_records` on a device of the owner's: **they wrote nothing here**, for the key comes with the row that grants it. By reading they keep a key only where that row's own slot is missing.
- 11 of the `mls_..` reads and `disclosures_wanted_since` were **not cut one by one**. Their writes are in one function, `disclosure_bytes`, which `row_payload_opened` and `mls_commit_head` ran: the content key where there never was one, and the note under which row old
  bytes came. Each is one write that the next read makes again (read). The note was not brought about in a cut: it needs bytes of a version before 63.5.0, or a row that states somebody else's digest.

So 9 of the 21 reads that write were cut, and with the 34 doors 43 of the 80 functions. The other 12 share the writes of one that was cut.

### What step 3 should look at

- **`evict` in `src/ask/tree_cache.rs` signs the node's "none" before it deletes the bytes.** A cut between leaves bytes of which the node says that it does not hold them, until the next eviction (`the_cache_of_file_lists`, run on the new store; the order is the same for
  SQLite, read).
- The signed row of a grant (5, 6), sealed bytes whose key was never kept (9), and the takedown that nobody closes (3).

## Not tested here

- The other functions of the 80: the tables above. Of the reads that write, 12, which share the writes of one that was cut.
- A panic or an error in a running process. That is the part "rows"'s test.
- A full disk, a failed sync or a flipped bit under the backend. The store has tests for these, the backend has none with this harness.
- `stamp_at_rest_grant`, `drop_edge`, the hints for a dial, `note_voice_proofs`: each makes one write (read). Proofs may be lost.
- A real machine that loses its power.
