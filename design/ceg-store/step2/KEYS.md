# Part "keys and fold": what this device worked out about keys and rows

## Where this stands (2026-12-30)

**Built**, all on `ceg-store/s2-keys` and in `ceg-store/s2-shell`: the eight functions of sections 1 to 4; the reached functions of "rest" (5b to 5d); the record of the
halts, kept twice, with its answer to damage and to an error of the disk; the start of a node whose root is lost; the cut tests of the backend and of whole doors (`CUTS.md`).

**Tested, on which commit:**

| what | commit | result |
|---|---|---|
| the full suite, new store | 35674644d (candidate, on 63.9.0) | 3,144 run, 3,118 passed, 26 failed: the 26 known names |
| the full suite, SQLite | 35674644d | 2,856 of 2,856 |
| `plants_keys.py` | 35674644d | 52 of 52 found |
| the tests of this part alone (cuts, halts, keys, lost start) | b9587230b | 96 of 96 |
| the same with their damage taken out (`damage_off.py`) | the tests as they are in b9587230b, before the commit | each fails without its own damage; a test that writes nothing by design has none, and `a_latch_of_an_earlier_release_has_no_new_halts` was not tried |

The full suite and the planted mistakes were **not** run on b9587230b or later. `plants_shared.py` (10 mistakes) was not run on any commit that is named here. Two of its ten were
seen to be found in a copy with an arm for the tests that was not pushed; the other eight were never run. `damage_off.py` is put together from the changes that were run; as one file it was only seen to
apply.

**Only read, not run:** what is marked "read" on this page, above all "The halt and the revocations, exactly", and that `written` in the halts' record stays newer when the clock goes back.

**Never run by this part:** Postgres, a real power cut. `key_walk_needed` was run once, long before the candidate.

**Left:**

1. `plants_keys.py` and `plants_shared.py` on the second commit, when it has a name.
2. Step 4: a function beside the encoder in `halt_record.rs`, from a line of `accord_active_halt` to its two facts. The same bytes at every run; `written` is `set_at` in
   microseconds, 0 if it does not parse; the texts go over as they are. Tests: the three forms of the latch, no latch, an empty halt id with a latch. Two mistakes to plant: only one
   copy written; the line with the empty id left out. It waits for `FACTS.md`.
3. The owner's word: when both copies of the halts' record are damaged, a halt stands until the host ends it. It is built so. The other answer is one line (`in_place_of_a_damaged_one`), and four tests turn with it.
4. Also with the owner, and nothing is built for it: a held halt whose record is lost without a trace, and a door that applies a held halt again.

This is the map. The code of the eight functions is written after it. It says what SQLite answers in Persist 63.6.2 and how the new store can give the
same. It covers the files `src/store/ceg/keys.rs` and `src/store/ceg/fold.rs`, and the reached
functions of `rest.rs` (section 5b; no function of `audit.rs` is reached) (`ceg-store/PLAN.md`, step 2).

**How to read a claim.** "Read" means read in the code and not run. "Ran" means shown on SQLite by the probe
`tests/ceg_keys.rs`. "Counted" means noted on the mirror (section 6). A claim without a mark is read. Paths without
a folder are in `src/federation/edition2/`.

## In short

- 8 of the 142 functions are reached. They need **three spaces** of facts, no key in the rule, and no new door of the store.
- Each function is **one** `change` or only reads. None of them writes a statement.
- `list_settled_edition2_roster_proposals` always answers "none": nothing in Persist writes such a receipt any more.
- **The key read model must not be worked out again at an open.** That would give answers SQLite does not give (section 3).
- **A lost fold record is dangerous, not only a gap.** A short genesis bundle without its record reads as concluded
  (section 4). This needs a decision.
- `put_fold_record` has to take the lock of `held.rs`, because of `drop_held_row`.

## 1. The eight functions

| function | SQLite reads | SQLite writes, in one transaction | in the store |
|---|---|---|---|
| `put_fold_record` | `ceg_fold_state` | the row's `ceg_fold_reads` deleted and written anew; its `ceg_fold_state` | `fact`, then one `change` with one fact |
| `fold_held` | `ceg_fold_state` | | one `fact` |
| `fold_state` | `ceg_fold_state` | | one `fact` |
| `fold_held_page` | `ceg_fold_state` | | `facts` from `after` on, and the `fact` of each |
| `list_settled_edition2_roster_proposals` | `ceg_roster_proposals` | | nothing: the empty list (section 5) |
| `upsert_edition2_key_projection` | `federation_keys`, `federation_revocations` | all keys and revocations of the call, or none | the `fact`s it asks about, then one `change` with those that are new or differ |
| `lookup_public_key` | `federation_keys` | | one `fact` |
| `revocations_for_subject` | `federation_revocations` | | `facts` under the subject, and the `fact` of each |

No statement is read or written by any of them. The callers read the statements, through the part "rows".

### The spaces

| space | key | value |
|---|---|---|
| `FOLD` | the row's id, 32 bytes | family, tier, replicated, plane, slot, what was read, and, if held: reason, detail, since when |
| `KEYS` | SHA-256 of the key's id | what `federation_keys` has of an edition-2 key and the answer needs |
| `REVOCATIONS` | the digest of the revoked key (32 bytes), then SHA-256 of the revocation's id. And a second fact under the hash of the id alone, with that digest as its value | what `federation_revocations` has, and its place among those of this subject |

- A key holds only hashes. The detail of a hold and the reason of a revocation are text, so they are in the value.
- `FOLD` is in order of the row's id by itself. That is the order `fold_held_page` needs.
- What the last evaluation read is kept in the value. Only `fold_dependents` reads it, which nothing reaches. But it
  cannot be made again later.
- SQLite also gives each key and each revocation a place in an order of serving (`admitted_at`, `mutated_at`): the
  clock, and always later than all before it. **Decided: it is kept**, since the clock time cannot be made again. None of the
  functions that are written reads it. The last place given is a fact of its own in each of the two spaces, under a key of one zero byte,
  and changes in the same commit. Who walks over one of these spaces has to pass over that key.

## 2. What each read answers

**`fold_held`, `fold_state`.** `None` for a row without a record. `fold_held` is also `None` for a concluded one.

**`put_fold_record`** (all ran):

- The same reason again keeps `since_us` and takes the new detail.
- Another reason, or a hold after a conclusion, begins with the present time.
- A conclusion takes reason, detail and time away. The record stays, and `fold_state` gives it.

The doc of the trait says that the record of a concluded row is deleted. It is not, and `put_invocation` depends on
that ("has this door judged the row before", `halt.rs:574`).

**`fold_held_page`** (all ran): the held rows by row id, ascending. `after` is left out and need not be there.
Concluded rows are left out and do not count towards the limit. A limit of 0 gives nothing. At most 1,000 come at once.
The store walks over the concluded rows too. They are few: since v62 only genesis bundles and the accord's
invocations and lifecycle rows get a record (read, and counted).

**`upsert_edition2_key_projection`**:

| case | SQLite's answer | |
|---|---|---|
| the same key with the same content | nothing is written | the answer is the same: ran. That nothing is written: read |
| the same key with other content | replaced | ran |
| the signer of a key's record is not held | `edition-2 projection: FOREIGN KEY constraint failed`, and nothing of the call is kept | ran |
| that signer comes later in the same call | taken | ran |
| the signer of a revocation is not held | `edition-2 revocation projection: FOREIGN KEY constraint failed`, nothing is kept | ran |
| the revoked key is not held | taken | ran |
| a revocation with an id that is held | ignored, whatever it says, also where its signer is not held | ran |
| the subject's digest is not 64 lowercase hex digits | `... CHECK constraint failed ...` | ran |
| the content hash is no hex | `original_content_hash hex: ...` | ran |
| the key is held by an earlier form | `Conflict` | read. The new store never has such a key |

I give the same errors, with the same words for the two about a missing signer. For the `CHECK` I give the words
up to "failed"; SQLite adds its own text of the rule.

The envelope and the signature of a key are not kept, and the answer has the short envelope with the record's row id
(ran). For a revocation both are kept (ran).

**`lookup_public_key`**: a record without evidence gives `None`, not a `null` (ran).

**`revocations_for_subject`** (ran): the latest effect first. Of those with the same instant, the one that was
written first comes first. So the value has a place, counted for each subject.

**What looks odd, and what I give:**

1. An instant after the year 9999 is written with a `+` and cannot be read again. SQLite then answers **the time of the
   read** (ran), and sorts such a revocation last (ran). I give the same: I keep the same text and compare the text.
2. SQLite ignores a second revocation with a held id also when it names another subject (ran). So does the new store: a second
   fact, under the hash of the id alone, says to which subject the id belongs. Today no door can make that case.

## 3. The key read model: which kind of fact, and why no open does it again

It is worked out from held statements, so it is written **after** them. `put_statement` (`ingest.rs:1093`) does it for
each `key:record` and `key:revocation` that is kept, by `project_key_revocations`.

The rule says: write "worked out up to number N" beside it, and let an open do the rest from `feed(N)`.
**Decided: not here. This is an exception to the plan's rule** for facts that can be worked out. Three reasons:

1. **It would change answers.** `put_edition2_genesis` keeps key records and does not project them. Only a record that
   comes through the statement door is projected. `tests/list_canonical_servers.rs` puts a seat's record through the
   door again for that reason. The feed does not say by which door a statement came, so an open would project them all.
2. **SQLite has the same gap.** The statement and the projection are two transactions there too. After a cut between
   them the statement is held and the key is not in the table, in both backends.
3. The work is above the backend: it reads statements, asks the Kernel for a key's ends, and is `async`. An open of
   the backend would have to call up into Persist.

What mends the gap, in both backends: the next kept row of that key, or the same record put again. The door answers
"kept" for a held statement too, and then projects (`src/ask/admit.rs:907`).

**What the gap costs until then:** `lookup_public_key` does not know the key. In `src/ask` one place asks it: a tree
head with a witness whose key is missing is refused (`src/ask/chunks.rs:816`). `revocations_for` gives an empty list. No
gate of edition 2 reads either (`projection.rs`, head).

| the cut falls | what is there | what mends it |
|---|---|---|
| before the statement is safe | nothing | the sender offers it again |
| after the statement, before the key's `change` | the statement, no key | as above |
| after the key, before the revocations' `change` (a second call) | the key without the new revocation | as above |
| inside a `change` | all of it or nothing | the store |

## 4. The fold record: which kind of fact

It cannot be worked out from statements by the backend: it says by which door a row came and since when it is held.
Where it is written is decided by the callers, and the backend cannot change it. Each call is one `change`.

| caller | its order | after a cut between the two | what mends it |
|---|---|---|---|
| a genesis bundle that is short (`genesis.rs:3465`) | the record, then the voices | a record without voices. `fold_held_page` lists it, as in SQLite | the bundle offered again |
| a bundle that is complete now (`genesis.rs:3498`) | the voices, then the conclusion | a complete bundle that still counts as short | the bundle offered again |
| an invocation (`halt.rs:575`, `652`) | the statement, then the record | "never judged" | since the tag nothing has to: the halt stands by itself |
| a lifecycle row (`halt.rs:1428` to `1470`) | the statement, then the record | no conclusion | the row offered again |

SQLite has two transactions at each of these places, so the gaps are not new.

**What is new: the record can be lost while the voices stay.** SQLite has one file and one order. The new store has two
logs. `held_voices` (`genesis.rs:1367`) takes a bundle **without** a record as concluded, and a first bundle that is
concluded is rooted by its own id. The code says that a bundle that never concluded must not be. So the absence of this fact
says "trusted". It can go missing in these ways (read in `ceg-store/src/log/walk.rs`, not run):

| how | what the store says |
|---|---|
| the value is damaged, the head is sound | `Error::Damaged` at the read. Good: the reading of the genesis fails |
| the head of the record is damaged, and the index is made again | the open lists the damage, without a key. The read says "there is none" |
| a segment of facts is gone, and the index is made again | the same |
| a volume that does not keep syncs: the last facts are lost and the voices are not | nothing. Nobody can see it |

**Decided, wider than this part:** the backend gets a state "records lost", which part S builds. An open that
hears of a loss in the facts' log that names no key writes one lasting fact and is in that state. Then a read that finds no
fact, where absence is dangerous, answers with an error that names the loss. A damaged value whose key is known stays "damaged" for that key
alone. Each read below asks `absence.is_sure("<its name>")`. Whether it stops or goes on is one table in one file of part S, and no choice
of this code. Until the owner answers, every read stops.

| read | asks when | how often it is asked | what `Stop` costs | what `GoOn` risks |
|---|---|---|---|---|
| `fold_held` | nothing was found | 57,824 times in 236 tests, by far the most | nearly everything: the genesis in force cannot be read, for most bundles have no record | a short genesis bundle counts as concluded, and a first one is rooted by its own id |
| `fold_state` | nothing was found | 42 times in 1 test | no invocation of the accord is taken in, no conclusion of a lifecycle row is read | on the tag: a halt whose signer has no seat any more, and that the latch does not have, is not applied; and so for a lifecycle row under an older bundle |
| `fold_held_page` | always | 23 times in 4 tests | the list of held rows, and what waits for a voice, cannot be shown | a held row is missing and the list looks whole |
| `lookup_public_key` | nothing was found | 111 times in 37 tests | a key record of a new key cannot be projected if it was issued by another, and a tree head with an unknown witness gives an error in place of a refusal | little: a missing key refuses, and its record offered again brings it back |
| `revocations_for_subject` | always | 4 times in 1 test | nobody can ask whether a key is revoked | a revoked key looks as if it were not |
| `get_active_halt` | nothing was found | reached by 1 test | the state of the accord cannot be read, unless it is halted | a halted node goes on as if there were no halt |
| `get_halt_latch` | nothing was found | not counted | no row of the accord is taken in, and nobody can ask for a halt | every held halt is applied anew: one that lapsed stands again, and a fuse begins anew. It errs towards the halt |
| `removal_acks_among` | one of them was not found | reached by 4 tests | the device stays silent, with an error | the device stays silent though its person has answered. The person can answer again |

**A fact that is damaged is never read as "none".** With the index kept, a hole in the facts' log is told only by `Error::Damaged`, key by
key, and the state "records lost" is not entered. Each read of this part hands that on as an error. A write that replaces the fact mends it,
and `fold::before` says for each write what it then does not know and why that is safe. But two facts are not mended by the door
that would write them, because it reads them first (read, not run): a damaged **latch** stops every row of its accord, and a damaged **fold record** of a
genesis bundle stops the reading of the genesis. That refuses where it cannot know, and it lasts until a repair.

**A panic in the middle leaves nothing half done.** Each write of this part is one `change`, so there is no second step for the next writer to
finish.

What writes does not ask: a fold record, a key, a halt and an answer can be written in that state. That is how the knowledge comes back,
one fact at a time.

**The fourth has no cure.** A real node's store is opened synced. On a volume that does not keep syncs the loss cannot be seen, and
`ceg::memory:` is for tests.

**The lock.** `drop_held_row` asks the record and then erases, in one SQLite transaction. So `put_fold_record` must not
write between the two, or a row that was just concluded is erased. It also reads the old record for `since_us`. So it takes the
lock of `held.rs` around both. `drop_held_row` itself stays "not yet" (decided),
so nobody erases on the word of this record today. The key projection looks and then writes too, and takes the same lock.

**Speed.** `fold_held` is by far the most asked function here: 57,824 calls in 236 tests (counted). The answer is nearly always
`None`, and that is one look into the index and no read of the log.

## 5. Roster proposals

Only `list_settled_edition2_roster_proposals` is reached. It answered with an empty list each time (31 calls in 23 tests, counted).

It cannot answer otherwise today. A receipt is written by `note_edition2_roster_proposal`, which nobody calls, and by
`store_edition2_occurrence`, which only `put_identity_occurrence_edition2` calls, which nobody calls. On the new store both writers say "not yet". A
genesis has a list for them that is always empty (`ROWS.md`, section 6).

**Decided: it answers the empty list and reads nothing.** A read of a space that nobody can write could not be
tested. Who writes one of the two writers writes this read with it. **For step 4:** a store from before v62 can
have such receipts, and `current_roster_heads` (`occurrence.rs:1113`) reads them. So the mover must either carry them,
and this read is then written with it, or say that it does not.

## 5b. The group "rest"

Six functions were reached on 63.6.2, and `get_halt_latch` came with the tag v63.8.0. No statement is read or written by any of them.

| function | SQLite | the new store |
|---|---|---|
| `set_active_halt` | one line for each accord. The same halt again keeps `set_at` and takes the new latch, also none. A latch that is no JSON is refused (all ran) | two facts in `HALTS` with the same value, keys SHA-256 of the accord's id, and the same with a 2 behind it. The look and the write under the lock |
| `get_active_halt` | the line | the newer copy that can be read. None can: a halt with a fixed name ("The record of the halts") |
| `get_halt_latch` | the latch of the line, also where no halt stands (ran) | the same. None can be read: none, and it is counted |
| `clear_active_halt` | deletes the line only if it is of that halt (ran) | the same, under the lock |
| `removal_ack_put` | one line for each request. The first answer stays (ran for the new store; for SQLite only that a second answer changes no list) | a fact in `REMOVAL_ACKS`, key the request's row id, value the time |
| `removal_acks_among` | those of the list that have a line (ran) | the facts |
| `list_attestations` | a page of `federation_attestations`. Limits below 1 and above 10,000 are refused (ran) | **the empty page.** Nobody writes an attestation: each function that would is "not yet". The limits are refused with the same words |

- **Kind of fact:** a halt and an answer cannot be worked out from statements. Each is one `change`. The callers decide when
  they are written.
- **On 63.6.2 a cut could lose a halt for good. On v63.8.0 it cannot** (both ran on SQLite, `tests/halt_cut.rs`). The door writes the
  statement, the fold record "judged" and then the latch. After a cut before the latch 63.6.2 said "no halt", also when the same
  invocation was offered again. The tag's `read_latch` applies every held halt that the latch has no record of, at each read. So a
  halt stands as soon as its statement is held. A node on 63.6.2 has the fault until it is upgraded.
- **Since the tag** the line of an accord stays when no halt stands, with an empty halt id: `get_active_halt` gives nothing for it, and
  `get_halt_latch` gives its latch (ran on both).
- SQLite counts a read of attestations in its statistics of reads. The empty page counts nothing.
- `list_attestations`: for step 4 the mover has to write this read, if it carries attestations over.

## 5c. Who announced itself, and where a key can be reached

The lead asked for these although no test that takes an address reaches them: the engine's own sweep prunes both. All of it ran on both stores
(`tests/ceg_peers.rs`), but for the lines marked "read". Each is this device's own note. No statement says it, and each write is one `change`.

| function | the answer |
|---|---|
| `record_announced_peer` | a new peer, or one more count and the new time for one that is noted, also an earlier time. What an announcement does not carry stays. Another public key under the same id is a `Conflict` and changes nothing |
| `list_announced_peers` | those whose key is not held. The last one seen first; of those with one time, the one that was noted first |
| `put_transport_destination` | one route for a key and a kind. A higher epoch takes the place, or the same epoch and a later assertion. Any other changes nothing. An agent's key is refused, by shared code |
| the three `list_..._unfolded` | the routes that are not retired, by key and kind |
| `remove_transport_destination` | the route, if it still leads there |
| `prune_announced_peers_not_seen_since` | those last seen strictly before the time, the oldest first, at most so many |
| `prune_transport_destinations_not_seen_since` | the same, but never one that was not seen, nor one that is retired |
| the three for signed routes | putting is "unsupported", as in SQLite. The lists are empty |

- **Spaces:** `PEERS`, key SHA-256 of the key's id; `ROUTES`, key SHA-256 of the key's id and of the kind. The names and addresses are in the values.
- **For step 4:** an older SQLite store can have signed routes. They are served, never pruned, and refuse what is not signed. This backend has no place
  for them yet. The mover has to say what becomes of them.
- **A damaged note** is an error where it is read, and also where it would be replaced: the old public key and the old epoch keep others out. So a
  damaged one stays until a repair, and that peer's announcements fail meanwhile. A prune passes it over with a warning and goes on.
- **After a loss of facts** no read here asks whether "none" is sure. Without a note the first key that announces itself is believed, and an older route can come back.
  That is so after a prune too.
- A listing reads every note, as SQLite walks its table for most of them. Measured once, 5,000 routes,
  an unoptimised build, in memory: 62 ms, and 11 ms on SQLite (`how_long_a_listing_takes`).

## 5d. Traces and the audit: tables that step 5 takes out

**Decided by the lead:** this backend keeps neither trace rows (`trace_events`, `trace_llm_calls`) nor the audit's entries. They are rows of the
lens's and the audit's tables and no statements. What the rows are for is the owner's question; the lead has put it to them.

**A trace itself is a statement of the CEG with its bytes, and those are kept.** Which doors take one, and what became of it (ran on both stores,
`tests/ceg_traces.rs`):

| door | SQLite | the new store |
|---|---|---|
| `Engine::receive_and_persist`, a batch from outside | the statement, the bytes, the rows | the statement and the bytes. "Taken", with 0 rows inserted. The sender hears no error, also when it sends the batch again |
| `Engine::keep_trace_local`, this node's own trace, which has no statement | the rows | refused before anything is done: "this store keeps no traces" |

- **A host can ask:** `Engine::keeps_tables()` says whether a store keeps trace rows and an audit. "No" for both here. On SQLite and Postgres "yes", for the audit
  where the feature `cirisaudit` is built in.
- The docs of `receive_and_persist` name CIRISLensCore and Edge as callers. I did not look into either.
- The first form of this gave an error at the insert. Then the batch door kept the statement and the bytes and told the sender that it had
  failed. The test for the sender fails on that form.

| function | the answer |
|---|---|
| `insert_trace_events_batch`, `insert_trace_llm_calls_batch` | nothing inserted, and no error |
| `delete_traces_older_than` | 0 |
| `record_entry` | an error, "this store keeps no audit" |
| `archive_audit_range` | what SQLite says of a range without entries: nothing archived. A range that ends before it begins is refused |
| `lookup_audit_archive` | none |

**Who calls `record_entry` in a normal run: nobody in Persist** (read). Only tests call it, and the Python surface. `src/federation/mod.rs` only says in
a comment that the host should. `Engine::audit_service` hands the service to the host, so a host may.

## 6. What was counted

On the mirror, with the features `sqlite test-anchor ceg ceg-under-test`: the tests of `asks.tsv` that ask for a
function of `fold`, or for more than one of `keys`. 275 tests ran, and
257 passed. The 18 that failed are all on the list of those that fail on the mirror for reasons of their own (`STEP2.md`,
"The count").

| function | calls | tests | what came |
|---|---|---|---|
| `fold_held` | 57,824 | 236 | held 403 times, else `None` |
| `upsert_edition2_key_projection` | 4,077 | 125 | always one key; 341 times one revocation with it, else none. No error |
| `lookup_public_key` | 111 | 37 | a key 94 times |
| `put_fold_record` | 48 | 18 | 38 for genesis bundles (30 held, 8 concluded), 8 for lifecycle rows, 2 for halts |
| `fold_state` | 42 | 1 | a record 32 times |
| `list_settled_edition2_roster_proposals` | 31 | 23 | always empty |
| `fold_held_page` | 23 | 4 | at most one row |
| `revocations_for_subject` | 4 | 1 | **always empty** |

- So no test that takes an address sees a revocation come back. `tests/ask_scoring.rs` does, but it is built only with Postgres.
  Until then the probe is the only check of that answer.
- A call with a revocation always carries the key a second time, unchanged (`projection.rs`, `project_key_revocations`), and an
  offer of a held record projects again. So I compare before I write, as SQLite does. Without that each would cost a sync. I did not
  count how many of the 4,077 calls changed something.

## 7. What I need from others

| from | what | state |
|---|---|---|
| part S | three spaces: `FOLD`, `KEYS`, `REVOCATIONS` | there: 26, 27, 28 |
| part S | four spaces: `HALTS`, `REMOVAL_ACKS`, `PEERS`, `ROUTES` | 35, 36, 48, 49, told |
| part S | the helper for "records lost" | there: `CegBackend::absence`. The table of `Stop` and `GoOn` is to come |
| part "rows" | the lock of `held.rs` | there: `CegBackend::statements`, then `lock()` |
| part "rows" | a key in the rule | none needed |
| part "erase" | `drop_erased_row` deletes the fact `FOLD`/row id in its `change`; it does. `purge_drop_tombstoned_row` does not, as SQLite does not. None of the three touches `KEYS` or `REVOCATIONS` | told |

**One thing about erasing.** The value in `REVOCATIONS` has the whole statement of the revocation in it, as the column in
SQLite has. If such a statement were dropped, SQLite would keep that copy, and so would I. Persist's rule is that a
purge never reaches a key (`src/federation/steward_purge.rs`, head, "Reach"). I did not find the place in
`src/ask/steward.rs` that checks it for a single row, and I did not try it. The part "erase" should look.

## 8. Decided by the lead (2026-12-28)

1. No "worked out up to N" for the key read model (section 3).
2. The state "records lost" (section 4).
3. The empty list for roster proposals (section 5).
4. The place in the order of serving is kept (section 1).

## 9. Could a lost fact be made again?

The lead's question, for a repair after step 2. All of this is read, and nothing was tried. "Made again" means: from the held statements
with Persist's rule. The rows about the accord are read on the tag v63.8.0, the others on 63.6.2. No function does it today for a fold record; for the keys the door's own function does.

| fact | made from | can be made again | what is lost |
|---|---|---|---|
| fold record of a **genesis bundle** (`genesis.rs:1589`) | the held voices of the bundle, the bundles before it, the rows it names, and this node's anchor, which is its setting and no statement | **partly.** The verdict "short" or "valid" can be asked again with the same anchor. Tier, door, plane and slot are the same for every bundle | since when it is held. Also that it **was** concluded once: "a count once met is final", and I cannot say that the same question always gives the same answer later |
| ... of a **halt that was judged** (`halt.rs:652`) | that this door has judged the row | **no**, but since the tag little hangs on it: the latch itself says which halts there were | that a halt was valid when it came. It is asked only for a halt that the latch does not have and whose signer has no seat any more (`halt.rs:912`) |
| the **latch** in `HALTS` | the held halts, and this device's own count of the time | **partly.** `read_latch` applies every held halt again | how much of each fuse has run, and which halts have lapsed. A lapsed halt stands again, until its fuse has run once more |
| ... of an **invocation held as a replay** (`halt.rs:688`) | all held invocations of the accord | **yes.** `replay_fold` runs over all of them at each arrival | since when |
| ... of a **lifecycle row that is short** | its held voices and the roster | **yes** | since when |
| ... of a **lifecycle row that counted** (`halt.rs:1460`) | its voices and the bundle it names | **mostly.** Under the bundle in force it is verified again each time | under a later bundle: that it counted before (`halt.rs:962`) |
| a **key** in `KEYS` | the held `key:record` rows of the key | **yes**, by `project_recorded_key` | the places in the order of serving, and through which door the record came: a key that came in a bundle only has no fact today and would get one |
| a **revocation** in `REVOCATIONS` | the key's lane and the Kernel's `key_ends` | **partly.** The Kernel is asked about today's rows. SQLite never takes a revocation away again, so one that was honoured once and is not now would be missing | the places, the order among those with one instant, and which voice and receipts its copy of the statement had |

**A second copy is worth most for the latch, which has one now, and for the fold records.** The latch counts time, which nothing else knows. A lost one errs
towards the halt; a lost fold record of a short bundle errs towards "trusted". Both are few and small: 48 fold records were written in
275 tests, and there is one latch for each accord. For the keys and revocations a repair is enough.

## 10. Tests

`tests/ceg_keys.rs` asks SQLite and the new store the same questions with the same expected answers: everything above that is marked
"ran". `tests/halt_cut.rs` has a halt that is held and judged and has no latch, on both. Beside it, for the new store alone:

- the same answers after a close and an open, and a tie that goes on behind the older ones;
- what is there already is not written again (the files of the facts' log stay the same);
- each place in the order of serving is later than all before it, also when the clock goes back (with `ceg-under-test`);
- a fact with a damaged value is said to be damaged by each of the five reads, and the next write mends it.

**20 breaks of the code, each caught.** Without a break the same copy passes.

| break | caught by |
|---|---|
| `since_us` renewed for the same reason | the answers |
| a concluded row in a page; `after` kept in; a page longer than its limit | the answers |
| a fold record, or a key, written again though nothing changed | "not written again" |
| a damaged fact read as none; a write that stops at one | "damaged" |
| a key's signer, or a revocation's, not asked for; a signer that comes later in the call refused | the answers |
| a held revocation replaced; revocations not given; those of the next subject given too | the answers |
| ties without their place; not sorted | the answers |
| an unreadable instant as 1970; an uppercase digest taken; `null` as evidence | the answers |
| the keys of a refused call kept | the answers |

The second round, 20 more, each caught: each of the seven reads without its question about lost records; the places in the order of
serving by the clock alone, never remembered, or in place of the first one; a held id taken under another subject, from the store and within one
call, and its second fact not written; for the halt the time not kept, kept for another halt, another halt cleared, a latch that is no
JSON; the limit of the page; an answer to a removal request written over, or not given.

The third round, 10 more, each caught: an empty halt id taken as a halt; its latch not given; and each of the eight reads without its question
about lost records. One test asks each of the eight where it has to stop, and where it goes on and is counted.

The fourth round, 3 more, each caught: a damaged fold record, a damaged halt and a damaged answer to a removal request, each read as none.

The fifth round, for sections 5c and 5d, 18 more, each caught: ties the other way round, or without a number that goes on; a prune at the time itself,
without its limit, or the newest first; a retired route pruned, or listed; another public key taken; what was known of a peer blanked; a peer
whose key is held listed; a route replaced by the time alone, or by the same assertion; one forgotten that leads elsewhere; routes not
in order; a damaged note replaced (two), or stopping a prune; trace rows taken without a word.

The sixth round, 5 more, each caught: the two prunes in the tests of `src/retention/mod.rs` (the newest first; a route that was only asserted); an error at the
insert of trace rows, which is the first form; this node's own trace taken without a word; and "yes" to the host that asks for trace rows.

**Not tested:** the lock, for its other side, `drop_held_row`, is not written; a power cut on this backend;
a real loss, which part S tests. `key_walk_needed` passes on the new store as it is written (16 minutes).
On SQLite itself nothing was broken: its version of the questions was only seen to
pass.

## 11. After lost records a node keeps serving: the kinds of this part

The owner decided on 2026-12-29 that a node goes on and says so loudly. For each read of this part: which way a wrong "none" errs, and whether the kind can be
made again from the statements that are held (section 9 has the detail; "read" but where it says "run").

| read | a wrong "none" | why | made again |
|---|---|---|---|
| `lookup_public_key` | holds back | a key that is not known opens nothing | **yes**, from the key's `key:record` rows by `project_recorded_key` |
| `revocations_for_subject` | **lets through**, a host only | a revoked key looks as if it were not. No door of Persist asks this (below) | **partly**: what the Kernel honours today. One that was honoured once and is not now stays lost |
| `fold_held`, `fold_held_page`: a bundle short of its count | lets through, and little | its voices are read as a concluded bundle's. **Run: it is still not in force**, for the count is asked again of the voices. `STEP2.md` said that a first one is rooted by its own id; that was read, and is wrong for a short one | **partly**: short or not can be asked again; since when, and that it was concluded once, not |
| ... a row of the accord's lifecycle that is short | **lets through** | a lift that is short reads as concluded | **yes**, from its voices and the roster |
| ... an invocation held as a replay | **lets through** | the replay reads as a new one | **yes**, by `replay_fold` |
| `fold_state`: a halt that was judged; a lifecycle row that counted | **lets through** | the halt is judged anew. If its signer has no seat any more and the latch does not have it, it does not halt. A confirmation over a bundle that was replaced does not count | **no** |
| `get_active_halt` | **lets through**, a host only | it says that there is no halt. `halt_in_force`, which the doors ask, errs towards the halt (below) | **partly**: the held halts are applied again, by the latch's own reading |
| `get_halt_latch` | **lets through** | see "The record of the halts" | **partly** |
| `removal_acks_among` | holds back | the device stays silent; the person can answer again | **no** |
| peers and routes (they do not ask) | a hint | they are announced again | **no** |

### The record of the halts

**The rule: a halt has to arrive.** Damage to what this device wrote down of an accord's halts must never make it refuse one. On 63.9.0 every door that keeps a row about a
halt, or a bundle, reads this record first, so an error there would keep nothing. (Run on 63.9.0 with the error passed on: the halt is not held.)

What the record has beside the statements, and what follows if it is taken for "nothing written down" (read in 63.9.0, but for the lines marked "run"):

| in the record | without it |
|---|---|
| how much of a fuse has run | it runs anew. A halt that had lapsed stands once more. Towards the halt |
| how long the fuse was when the halt latched | the fuse of the bundle in force counts. If that is shorter, the halt can end **sooner** |
| that the halt latched | it latches anew only if its signer has a seat today, or if a fold record says that it was judged. Else it is **not in force** (run) |
| a halt whose statement is damaged | **not in force** (run) |
| a confirmation that counted | made again from its voices or its fold record. If neither can be, the halt **ends** with its fuse |
| a resumption that counted | the same. If it cannot be, a halt that was lifted stands again. Towards the halt |
| the name of a halt of the earlier form | **not in force**: the name is all there is |

So "none" is the wrong answer to damage. What is done, all in `src/store/ceg/halt_record.rs`, and tested in `tests/ceg_halt_arrives.rs`:

1. **The record is kept twice**, in one commit. One copy that can be read is enough: nothing is lost, the news counts the damaged one (`damaged`, kind `HALTS`), and the next write mends
   it. Both are read at each question, and the one written last answers.
2. **Neither can be read: a halt stands for the record.** `get_active_halt` answers one with the name `the-record-of-this-accords-halts-was-damaged` (`UNREADABLE_HALTS`), which is the id of no
   row, so `halt_in_force` has a halt without a row and without an end. The write path goes on: what comes in is kept and latches, and the record is written anew with that name in it. The one
   function `in_place_of_a_damaged_one` decides this.
3. **Only the host ends it**: `clear_active_halt(accord, UNREADABLE_HALTS)`. What was written down since stays. A lift ends the halt that it names, and not this one.
   Before the host does it, it should look at `halts_not_applied` and `damaged_statements`: a halt of which only the record told is named there, if its statement is held.
4. **The news**: `News::halt_records_damaged` has the accord, the name, what was in the record that no statement says, when it was met, and whether the record is written anew;
   `Signal::HaltRecordDamaged` goes with it. In every open, until the host ends it.
5. **An error of the disk may pass, so it writes nothing down.** If the disk gives an error for the copies, and not a wrong text, a halt stands under the same name for that one question. It is counted,
   and told once for each accord (`News::halt_records_not_read`, `Signal::HaltRecordNotRead`). A halt that comes in meanwhile is kept, and is applied at the first question behind the error. The door's own
   write of the record does nothing then, and says so to nobody: with an error there 63.9.0 would refuse the halt. A host that sets or ends a halt itself gets the error. `checkpoint_fuse` answers that a halt
   stands, counts nothing and writes nothing. When the error has passed, the halts are as they were, with their time. If the latch was asked for during the error and is written after it, the write is refused, for it would lack what is in the record.
   **An error that was there at the open, and still is when somebody asks, counts as damage that stays** (2). So a start that asks for the halts itself, while the error lasts, writes the name down.
   **For a host:** if you start a node on a disk that cannot be read, you may find it halted when the disk can be read again. Then `halt_records_damaged` names the accord, and you end the halt by its name (3).
   **A held halt whose signer has no seat any more, when its record goes.** On 63.9.0 no door brings such a halt back (run there by the part "on 63.9"). Here, if both copies are *damaged*, the fixed name stands in its place (run,
   `a_halt_that_only_the_record_told_of`). If both are *lost without a trace*, no name stands: the halt is not in force, and only `halts_not_applied` names it, if its statement is held.
6. **A fold record of a row of the accord's families** (the invocations and the lifecycle) that is damaged answers "none", counted by the name of its read. An error for one of them stopped
   every later halt of the accord. For every other family it is an error, as before.

**A latch of a release before 63.9.0**, as a store has it that is moved here from SQLite, is written anew at the first question. Its halts go on from their time, and the news does not call them new (run with both of its
forms, `a_latch_of_an_earlier_release_has_no_new_halts`).

The price: a node whose accord once had a halt, also one that ended long ago, stops when both copies are damaged, until its host says otherwise. A node that never held one has no record.

**The limits.** If the error passes in the middle of a door's work, behind its question for the latch, all halts stay with their time, but **their order can change**: another one is named first then. Whoever lifts or clears that one finds the node still halted by the others (run). (Run on 63.9.0 with an
error that passes behind each number of reads up to 30, while two tasks ask and a halt comes: 60 rounds, no halt lost, no time lost, no name written down. 63.9.0 reads the record again before it writes and takes over what is
there; 63.8.0 did not.) The copies lie side by side in one commit, so one bad sector can take both; then point 2 counts. To keep them apart, two commits do not help: the second lies right behind the first.
It would take 4 KB or more of filling between them at each write, and there is a write every ten seconds while a fuse runs. Two commits would also bring a second sync for each, and a cut between
them would leave two versions. So it is one commit. And a record that is gone without a trace cannot say that it was there: the answer is "none", counted where the store knows that it lost facts.

**Every record damaged, one at a time, and then a halt comes** by either door, on a node with halts, a confirmation, a short lift, a later bundle and content keys; the same in a store
that knows it lost facts (run, on 63.8.0 and on 63.9.0): the halt is kept, stands and is written down each time. Before this change three of the first four tries failed on 63.8.0. A halt's way reads three
kinds of records (watched on 63.9.0): `HALTS`, `FOLD`, and `PURGE_NOTICES` where facts were lost. Damaged *statements* were not tried there: without a readable bundle there is no holder.

**Eight mistakes were planted on 63.9.0, each caught:** the error passed on; "none" for a damaged record; one copy written; the host not told; what was written since thrown away with the name; any name
ends it; the fold record's error passed on; the older copy answers. **Six more on 63.8.0, for the disk's errors, each caught:** an error writes the name down; one that is there at the open is not taken for damage; the door's write gives the error; the name is
written over a record that can be read again; a latch that was made without the record is written; the host is not told.

### The halt and the revocations, exactly (for the owner)

These two let through, and so they were called the worst. Looked at closely, **the decisions of a node do not hang on them alone**, for the statements are
asked beside them. All of this is read, but for the one line marked "run".

**A halt.** What the device keeps beside the statements is the latch: which halts it had, how much of each fuse has run, and which one stands.

- *Made again by itself, at the next question:* every halt whose statement is held and whose signer is a holder today. `halt_in_force`, which the doors
  ask, puts every held halt into the latch that the latch does not have. (Run: without a latch a held halt stands, `tests/halt_cut.rs`.) The confirmations and
  resumptions that are held are applied with it. So such a loss errs **towards the halt**: a halt that had lapsed stands again, with its whole fuse.
- *Not made again:* a halt whose signer is no holder any more, if the record that it was judged is lost too; a halt of the earlier form, which was never a statement;
  and the time that had run.
- *Who is let through:* a host that asks the store itself, `get_active_halt`, and not `halt_in_force`. It hears "none" until a halt is taken in again.
- *What an agent has to do:* ask `halt_in_force` and compare it with what it knows of the accord. If a halt stands that had lapsed, its holders can end it with a
  counted resumption. If one is missing, a peer or a holder offers its statement again, and the door latches it. For one of the earlier form only the owner's memory helps.

**A revocation.** What the device keeps is a read model, a copy made from the statements.

- *Made again:* every revocation that the Kernel honours today, from the key's own `key:record` and `key:revocation` rows. The door does it (`project_key_revocations`) each time
  a row of that key is kept. Nothing does it by itself at an open.
- *Not made again:* a revocation that was honoured once and is not now, and which voice and receipts the copy had.
- *Who is let through:* a host that asks `revocations_for` or `revocations_for_subject`. No door of Persist does. They ask `key_revoked_at`, which reads the held
  statements, and those are not lost.
- *What an agent has to do:* for each key that it holds dear, have its rows offered again, or have the host ask `key_revoked_at`. One call that does it for all keys
  could be written; there is none.

**So the one harm left for good** is a halt that only this device's own record still knew, and it is rare. The harm for the time being is a host that asks the store and
not the reading. The mend for both kinds is one pass after the open, over the accord and over the keys that have a revocation held.

### The start of a node and its genesis

The start asks `import_baked_genesis` whether to put the genesis that is built in. It reads the held voices of bundles, and those are **statements**. Run, in
`tests/ceg_lost_start.rs`:

| what was lost | what the start does |
|---|---|
| any facts | it finds the genesis in the statements: "already held". No second one |
| the hold of a bundle short of its count | the bundle roots nothing; the start puts the one that is built in, as it would with the hold |
| **the voices of another root's genesis, damaged** | **it finds none and puts the one that is built in.** When a peer brings the right one again both are in force. (Read: of two families `store_root_family` takes the one that is built in) |

So the danger is not in the lost facts, and the state "records lost" does not tell of it: **damage in the statements** does it. A store of SQLite with a damaged page
gives an error there. This store passes a damaged statement over as missing.

**The rule**, decided by the lead on 2026-12-29 and built (`Engine::import_baked_genesis_at_boot`, on this backend only, before the question is asked). Only where
statements are damaged, or the whole log of them was lost, and no bundle in force can be read. The built-in genesis is put only if

- every damaged voice that the index still names is of that very bundle, and there is one. That mends it; or
- a live acceptance (`trust:accepts`) that names it is held, signed by this node or its owner.

Else **nothing is put**. The node opens without a root and goes on, and the host is told: the first thing in `Engine::store_news()`, `opened_without_root`, with the damaged
bundles by their ids and whether there is damage without a name, and an error in the log. A node without a root trusts nobody by one; a node with a wrong root trusts the
wrong people. **How an owner gives the node its root again:** the host calls `Engine::put_genesis_bundle` with the bundle's statements, or a peer of the same root offers
them; `genesis::import_baked_genesis` puts the built-in one, if that is the right one.

The store only says what it knows (`CegBackend::unreadable_bundles`); the engine decides.

Tested with real starts: another root, damaged, twice in a row, and then offered again, alone in force; the built-in one, damaged, with its name in the index; without
the index, with an acceptance and without; another root that can be read, with damage beside it. Seven mistakes were planted, each caught by these tests: no rule; any name will do; no acceptance looked for; any acceptance
will do; damage without a name not counted; the host not told; a genesis that can be read not looked at.

**It holds at every start until a root is in force, and nothing else ends it.** The store alone cannot say it for so long: damage without a name is known only to the open that reads that part of the log, and a
lost log only while files of it are set aside (`News::logs_lost`), or for one open if they were gone. So the start that finds the node without its root writes that down, in `DEVICE` under `root lost`: since when,
the ids of the damaged bundles, and the two other signs. A later start adds what it finds. The first start with a root in force takes it away. That the host had the files of the lost log removed ends nothing.
A look that fails puts nothing on that start and tells the host, and is not written down, for an error of the disk may pass.

A lost log takes the acceptances with it, so after one nothing is put on any node, also not on one of the built-in root, until its host puts the root or a peer brings it.

`with_signer_pre_genesis` puts nothing, as before, and tells of a lost root like the others, also of the built-in one.

Tested with real starts (`tests/ceg_lost_start.rs`): the whole log lost, its files gone or unreadable, on a node of another root and on one of the built-in root, four starts, the files removed in between, then the root
put by the host and two starts more; damage without a name at a second start; the other constructor on a new store and on damaged ones. Seven more mistakes were planted, each caught: a lost log does not count;
nothing is written down; what is written down is not read; a root in force does not take it away; the other constructor does not look; a look that failed is written down (caught by a test that was added for it); the built-in one is put after a lost log.

**Two of these mistakes passed every test on 5d414dcca**, when all were run again from the file: "anybody's acceptance counts" and "an acceptance of any root counts". The code was right. The tests had a node with its own acceptance of the
built-in root and nodes with none at all; no node held a stranger's, and none had accepted another root. `whose_acceptance_counts_and_of_which_root` has both, with real starts, and finds both (590527a7a).

**What is left:**

1. *The note is a fact, and can be lost.* The rule does not hang on it any more: the start looks through the whole log (`Store::losses`), and finds damage without a name and that statements were lost, also what an
   earlier open found. (Run with the note taken away, after damage without a name and after a lost log.) Only "since when" goes with the note. This look is made only on a start without a root in force: **a start with a root in force does not pay for it**; it reads
   all of the log. Measured, optimised, statements of 3,767 bytes, the files in memory: 0.24 s with 100,000 and 2.2 to 2.6 s with 1,000,000, which is nearly all of such a start. The first start behind
   the million took 15.9 s; I do not know how much of that was the files coming from the disk. A damaged statement whose family the index still knows is no sign, for it was no bundle.
2. *A genesis that is the very last commit*, with the index gone too: damage in it looks like a write that a power cut stopped, and is cut off without a word. Any node that ran
   has something behind its genesis.
   **It is a limit of the store and stays one.** What it means hangs on the host: does it put its own bundle at every start, as it calls
   `register_self_federation_key`, or once? I cannot see a host's code from here. By the lists of v62 in `FSD/archive/v62_release/HOST_SURFACE_KEPT.md`, Edge calls the door
   when a peer hands it a bundle, and the Server did not call it. **So once, as far as can be read.** Then this limit means that the built-in root can be in force where the host believes its own
   is. A host with a root of its own should look at `genesis_in_force` at each start.

**How a store comes to have another root only** (read). `Engine::with_signer` and its like put the built-in genesis at the first start of a store, before a host can put another. So another root alone
comes from `with_signer_pre_genesis`, which never puts one, or from a build that has another one built in. The danger is at a later start by one of the first kind. A start by
`with_signer_pre_genesis` puts nothing, whatever was lost.

**The planted mistakes, to run again:** `design/ceg-store/step2/plants_keys.py FEATURES`, for the record of the halts, the start and the keys. The other mistakes named on this page were planted once by hand (for commits from 79e87748 on), and not run again.
