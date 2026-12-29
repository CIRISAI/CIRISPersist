# Review of `step3/ROOMS.md`, sections 4.1 and 4.2 (part "rows", #1389)

Read: `ed877dd32`. Code read and run: tag `v63.9.0`, SQLite. RUN means a scene in `ROOMS_REVIEW_scenes.rs.txt`
shows it. To run it, put it under `tests/` at the tag and build with `--features "sqlite test-anchor"`.
READ means only read in the code. In every scene the reading that 63.9.0 kept is the same as one made anew.
So 63.9.0 is right in these scenes, and the holes are in the new table only.

The idea holds: marks worked out in `ask`, `All` for what is not understood, nothing on the disk.
The table does not hold yet. Six holes, run or read as each one says, change an answer or what it waits on. Five smaller ones follow.

## A. Holes

**1. A message can change who is in a room's keys.** RUN, `life_sign`. The table says: a message is not `Room`.
- Rows: member A has a second device D. D asks for the removal of A's first key, waits a day and lands it.
  A's first key is off the list, so the room's keys for A are D's alone.
- Then A's first key signs an ordinary chat message in the room. The removal is undone, and that key is a key of the room again.
- A message by B, put before it, changes nothing.
- Why: `seats/life_signs.rs` reads every row the removed key signed, of any family and in any room.
  63.9.0 is safe because the selector `Signer` makes the reading good for one state only (`wide`).
- I planted the table's rule in 63.9.0 (`Signer` and `Over` no longer `wide`). The scene went red: a stale answer.
- Mend: one mark more, `Signed(key)`, moved by **every** row that key signed. Only a reading with a landed removal
  by one key notes it. If `Key(signer)` moved instead, each message would end every room of its author.

**2. A row of another room changes this room's reading.** RUN, `two_rooms`. The table looks at the rows a row names, one step, and only where it does not say its room itself.
- Rows: room 2 is founded by A, a member of room 1, and its founding cites the head of room 1 (`refs.also.cites`).
- Then a removal in room 2 that states room 2 and names only the head of room 2: room 1's set has a row more.
- Then a duty seat in room 2 by A that names a row not held: **room 1 answers `Waiting`** on that row.
- Why: `selected_over_room` takes every seat row that has the founding row anywhere in its past, whatever room it states.
- Mend: a seat row touches the room it states **and** each room whose founding row is in its past, over any number of steps.
  Then "another room" and "names a row" are one rule. What a walk of the past costs for each seat row is to be measured.
- 63.9.0's `selected_over_room` takes such a row too; the scene `two_rooms` shows the answer.

**3. A room has two names.** RUN, `other_name`. `Room(group id)` takes one.
- `concluded_room` answers for the id in the founding row's `group` and for the digest of the founding row. The texts are different.
- Rows: a duty seat whose `community_id` is the digest form, with no head, and a row it cites is not held. The room asked by its group id then answers `Waiting`.
- By the table that row moves `Room(digest)`, and the entry rests on `Room(group id)`.
- Mend: one mark for both names. A founding row touches both. An entry made before its founding row came must rest on the name it was asked by.
- For 4.5: the rule of the new store sees one row's bytes and cannot join the two names. So `edition2_rows_of_room` must ask for both.
  A row can also state two of `community_id`, `family_id` and `group`, and `named_groups` reads all three. One room for a statement is then not enough, or the door must refuse two different ones.

**4. A row under a seat row that was here already.** READ here. The line for late rows says "comes late" only.
- **Corrected.** I had said that the scene `under_a_seat_row` runs this for a further voice. It does not. The door refused the report in a stranger's voice
  (the scene prints `false` there), so the set grew because the report came late, and that is in the table. The step 3 session found this.
  It ran the case with a removal held in its second voice first, and says that this shows it. I have not run that one.
- The case: a row is held in another key's voice alone, and a seat row names it or it is one. Then the voice of its author comes. Its id was held, so it did not come late.
  By the table it moves `Content` and `Row` at most, and the seats rest on neither (4.3: "`Row` of what it lacks").
- The same for an erased message or report that a window row or a takedown names: the set then has the kept stub, or waits.
- Mend: the line is for every change of a row, not only its coming: new, another voice, gone. And the seats rest on `Row`
  of every row in them that is of no seat family, held or not, as `Reads.ids` has it now.

**5. A key record that names another key's record.** RUN for the set, `targets_a_record`; no answer about a member changed in my scene. READ: `LaneRun::look`.
- Rows: a stranger's `key:record` with `refs.target` = the record of member B. It is about the stranger and signed by the stranger.
  It joins B's key lane, and the room's set and fingerprint change. The table moves `Key(stranger)` alone.
- Mend: a key row also touches the keys of each row it names. In the same way, a withdrawal or an answer over an answer
  must go on through rows of the families window, objection and receipt until it comes to a row of another kind.

**6. `may_receive` rests on more than three things.** READ. This matters for `still_good(value)` in 4.4, which leaves the process. Beside `Root`, a peer's `Key`s and `Room`:
- the persons in a minor band (`minors_on_record`: the family `age_self_declared`, and the clock, for `expires_at`);
- a takedown's tombstone on a small file's digest (`withheld_row`): a fact, no statement changes with it;
- the row itself, and the rows it cites: `is_another_owners_row` loads the record that an agent's key grant cites;
- for a custody receipt, the file row it follows, found by `file_rows_naming`: the file may come later.
- Case: a file is served, `still_good` is given out, and the takedown is carried out here. Nothing of `Room`, `Key` or `Root` need move after the tombstone, and Edge goes on serving.
- Mend: the answer carries `Row` of each row it read and a mark `Facts` that tombstones and stubs move. Where the clock was read, it holds up to an instant.

## B. Smaller

7. **`Row(id)` is for every row, and for a signed object too.** The table names it for a message and for receipts only. A reading that waits on a bundle's id has `Row` of it, and the bundle's line says `Root`. READ.
8. **"In which rooms is this person" has no mark.** `rooms_of` looks for membership rows and founding rows that name the person. A new room moves `Room(new)`, which no kept answer can have noted. If that answer is ever kept, a roster or membership row must touch `Key` of each person it states. READ.
9. **Stubs are written beside the rows.** `present_dropped_rows` reads a stub and notes nothing. An erasure has to move its marks after the stub is there, or in one step with it. The same `Facts` mark serves. READ.
10. **Families the table does not name** (consent, configuration, custody receipts, age, trust, agent records) are `All` by the rule. That is right and dear: one configuration row ends every room. So the list of families that touch only `Row` and `Signed` must be written out and each one shown to be so. A family missing from the list stays `All`.
11. **A cited resignation, a removal or a membership row states `group`** and touches `Room`. It is also about a person. If their standing is kept by `Key`, both lines apply. The table should say that its lines add up. READ.

## C. The new store in a lost state (4.8)

- A damaged statement reads as not held until it is put again. No mark moves when the damage is found. When it is mended the generation does move. So 4.8 is right there.
- **"Is anything of this room damaged?" is not enough.** Hole 1 again: the message that undid the removal may be in another room, or in none. If it is damaged, no row names it and nothing is lacking, and the key goes off the list silently. So the question must also go by signer: "is anything by this key damaged?" My list `damaged_statements()` can carry the signer and the room where the index was kept. Where it was made again, it is said for the whole store.
- After an open, "erased, and nothing was noted" need not be `All` in the new store: its index keeps the names, the family and the keys of an erased row. Whether there is a door to read them is my part E's to answer.
- `edition2_changed_since` begins anew at each open. The marks do too, so nothing kept is older than the store.
- The generation moves after the commit. A reader can hold rows newer than its mark, never older. With the `floor` of `KeptSets` that is safe.

## D. For part A's test

- Compare after **every** row, for every room and person of the world, kept against made anew. Compare the set and the waits, not only the roster: holes 2 to 5 show there first.
- The random worlds need: a removal by one key that has landed, and rows of any family by that key after it; two rooms with a member in common, the second citing the first; rows under the digest name; rows over a row not held; a row whose further voice comes before its author's; an erasure under a seat row with and without a stub; a key record that names another's.
- Each line of the table gets a planted mistake: the line taken out must turn the test red.

## E. Part A as built (`080ec76a`)

The table is gone: a reading notes the questions it asks, a change says which it can answer. SQLite, debug build. The code run is in `ROOMS_REVIEW_part_a.rs.txt`.

**It holds. One line of the page is wrong, and two things are dearer or narrower than the page says.**

1. **"A kept stub is written in the transaction that drops the row" is not always so.** RUN, `a_stub_alone`. `purge_drop_tombstoned_row` writes the stub for a row that is not held too. Then nothing is deleted, no count moves, and a kept reading that left out a row over it is out of date.
   - 63.9.0 gives the same stale answer, so part A did not bring it.
   - READ: I found no ordinary way to it. `kept_set` makes a stub only of a held row, so the row would have to go between the two calls without a stub. My scene calls the store directly.
   - Mend: `present_dropped_rows` notes `unsettled` where it looks for a stub and finds none. That costs keeping for each reading that lacks a row. Or the store writes no stub where it deletes nothing. The new store does as SQLite does, so both would change together.
2. **One removal that names a long talk ends the gain for that room, for good.** RUN, `a_long_talk`. A counted removal names the member's newest message under `trusted_through`, and each message names the one before.
   - With 40 messages in one line behind the tip, a later duty seat of that room made the reading of a person **elsewhere** anew. With 20 it did not, nor with 40 where the removal named no tip. The bound met is the 32 reads of the store.
   - Every later row of that room stands on the removal, so each one meets the bound. The page names a window or an objection on a report; a removal is more common and lasts.
   - Mend: the question to the store that the page names already. Until then a count of how often `change_of` gives `None`, by reason, would show it on a real node.
3. **Readers beside a writer: no fault found.** RUN, `readers_beside_a_writer`: 7 worlds, one writer and three readers, 761 rows, compared 88 times. With the check in `Shelf::put` taken out, the first world went red.
4. **Random worlds:** 15 new ones (200 to 214) pass. Their erasures never leave a stub (`None` in `World::erase`). Some should.

**Looked at and found right (READ):** `behind` and `OverIn` walk the same names, in both forms of the SQL. `Past` gives the ids of rows not held, so a late row meets them. The proofs asked under `unnoted` can only go from no to yes, and a no is not kept. `withdrawal_may_count` and `past_not_held` go through noted readings alone. What a nested reading asked is added to the outer one also where it ends in an error. A signed object has no head, so it ends everything.

**For the new store, mended:** `over` went on through a damaged row by the index, and `names` stopped at one, since its bytes cannot be read. So the two ways of
`over_in` could differ behind a damaged row, and `behind` could miss what `OverIn` found. Now every way stops there (`ROWS.md`, "What is over a row, where one between is damaged").
