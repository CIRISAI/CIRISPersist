# Two stores side by side

The test is `tests/beside.rs`; its first comment says what each part does. This file says how to run it, what
is compared, what is not, and what the planted differences showed.

## Where this stands (30 December 2026)

**The run that decides has not been made.** 1,000,000 steps count only on step 2's second commit, on the test as it then
stands. Everything below was a look: it says that the test works and what it found, not that the store has passed.

**What is compared.** Random worlds in SQLite and in the store for the CEG alone (`ceg://`), step by step and read by read: `TABLE.md`
has the functions, the steps and the counts. 150 of the 186 functions that the new store answers are called in the worlds; the other 36
stand there by name with their reason. Beside the worlds:

| file | what |
|---|---|
| `tests/beside_open_close.rs` | made scenes: a takedown lifted while its close is open, a purge whose end nobody asked for, the newest question for an end, and a statement that cannot be read behind each of these doors: the end of a takedown, its carrying out (the notice, a row of the file), the sweep of a withdrawal |
| `tests/beside_traces.rs` | three agents' traces, 20,100 of them, one agent erased: the same bodies go, the others stay |
| `NOT-YET.md` | functions that stay in step 5's list and that the new store does not answer; read by a script, not judged |

**What is not compared:** "What the test does not reach" below, the 36 of `TABLE.md`, and side by side with a statement that cannot be read:
the erasure of traces, the lapse of short counted rows, a steward's purge.

**How to run it.** On four cores, with a warm build folder of about 6 GB (`target`). `BESIDE_B='ceg://{}/store'` and the features
`sqlite,test-anchor,cirisgraph,ceg` in each; `beside_traces` needs `scrub` too, or it is built empty.

| what | command | time |
|---|---|---|
| short tests | `cargo test --test beside` | minutes |
| made scenes | `cargo test --test beside_open_close` (ten seconds), `--test beside_traces -- --ignored` | 15 minutes the second |
| the long run | `the_long_run` (below) | about 50 steps a second: near 6 hours for 1,000,000 |
| all other worlds of one shift | `shifts.sh 8 8` | 70 minutes without the hunt for planted differences |
| the full disk | `the_disk_is_full_for_a_while`, as root | 2 to 5 minutes |
| a loss | `BESIDE_LOSE=... no_answer_is_wrong_in_silence_after_a_loss` | 5 to 20 minutes |

**What was run, as a look.** "Old store" is `ceg-store/s2-shell` as it was; "mended" is the same with step 1's 75893a1dd.

| run | on | result |
|---|---|---|
| 121 worlds, 126,921 steps, 5,784,398 reads of each side | old store | no difference |
| the 17 kinds of an agent's steps, each left out on one side | old store | each found |
| traces; made scenes | old store; the made scenes on 34d8f2205's text | green |
| loss: `all`, `index`, `heads` | old store, SHIFT 8 and 9 | green |
| full disk | mended | SHIFT 0, 1, 3 to 8, 10, 11 green, 9 green when run again (0, 1, 3, 4 and 8 with a slightly older test) |

**Red, each with its kind.**

| run | kind |
|---|---|
| full disk on the old store: "stopped by an earlier error" | THE STORE; known, mended in step 1, not in this branch |
| full disk, SHIFT 2 | a floor (9 starts on a full disk of 10); the floor is 8 now; not run again |
| full disk, SHIFT 12 (seed 14400009, step 329), 13 (15600009, step 329), 14 (16800008, step 329) | RED until run again. Read as the test's model, with a change for it in 0bfe9a83b; the run that would show it was cut off |
| full disk, SHIFT 15 (seed 18000008, step 329) | RED, a difference that is not sorted. Run on the test before 0bfe9a83b |
| `a_store_that_begins_anew_at_an_open_is_allowed`, seed 9, "never met": in the whole suite of `s2-shell` at bdf180276 | RED there, green alone on 34d8f2205. Not looked into. It looks like a scene that did not come about; it has to be mended so that it always does, not by leaving the seed out |
| loss `headers:dmca512`, SHIFT 8 | the test's model (a header made again has the instant of its place); all its worlds are green on 34d8f2205 |
| loss `headers:*` on a small number of worlds | a precondition: too few worlds had such a header; mended in 0bfe9a83b |

**The shifts.** Nothing counts yet: the shifts that count start on the second commit. Then: loss `all`, `index` and `heads` under
all sixteen, the five kinds of headers and the seals under four each, the full disk and the agents under all sixteen.

**Cut off on 30 December, 16:08 UTC**, when all work was to stop. Nothing runs any more.

- The five kinds of headers under SHIFT 8 on 34d8f2205: `dmca512` is done and green; `ncmec_csam` was cut off in the middle;
  `community_standards`, `steward_purge` and `withdrawal_descent` did not begin.
- The full disk on this branch with step 1's b42591d82: SHIFT 12 was cut off in the middle; 13 to 15 and 0 to 2 did not begin.
- The scenes of a damaged statement in the traces, the lapse and a steward's purge: commit b277deed5, which does not build and was taken out
  again. They print and assert nothing. What an earlier state of them showed, a look and no check: in the erasure of traces both stores
  refuse and keep the body of the damaged one; a steward's purge is carried out by neither store, and its end by neither while the ruling
  is damaged. The lapse examined no row, so nothing is known of it side by side.

**Still owed, in this order**

1. The full disk: SHIFT 15 by itself first, sorted before anything else; then 12 to 14, and 2.
2. `a_store_that_begins_anew_at_an_open_is_allowed`: the scene mended, then all short tests under SHIFT 0 to 15.
3. The kinds of headers that were cut off; the agents' run with nothing left out (`BESIDE_NO_DAMAGE=1`): it has to fail. Not tried.
4. A damaged statement, side by side: traces, the lapse, the steward's purge.
5. The made worlds of a loss once more: their worlds have changed since most of them ran. A members' removal whose header is spoilt
   has no made world.
6. On step 2's second commit: the kept cases and every planted difference, the full disk, the loss worlds, the shifts, and then the
   million, seeds from 1,001, both stores on a disk; `TABLE.md` and `floors.txt` anew from it.
7. When #1407 is in `main`: the reads that go with it leave this test (`blob_associations`, `community_dek_retain_past_epochs`,
   `dag_chunks_of_manifest`, the three unfolded lists of routes, `remove_transport_destination`); layer 1 of the move compares them.

## Run it

```
# short: one world, a few planted differences, the kept cases
cargo test --features sqlite,test-anchor --test beside

# the full run, 1,000,000 steps. Optimised, or it takes about three times as long.
CARGO_PROFILE_DEV_OPT_LEVEL=2 CARGO_PROFILE_DEV_DEBUG=0 cargo test --features sqlite,test-anchor \
  --test beside the_long_run -- --ignored --nocapture

# another store: its address, and nothing else
BESIDE_B='ceg://{}/store' ...
```

| variable | what it says | unless said |
|---|---|---|
| `BESIDE_A`, `BESIDE_B` | the two addresses; `{}` is a new folder for each store. If just one is in memory, the accord's steps are left out: a halt's fuse counts from the start of a process, and a store in memory cannot be killed | `sqlite:///{}/a.db`, `sqlite:///{}/store.db` |
| `BESIDE_SEED`, `BESIDE_STEPS` | the world, and how long it is | 1, 600 (the long run 1,000,000) |
| `SHIFT` | moves every seed to another world of the same kind; the sound code has to pass under 0 to 15 | 0 |
| `BESIDE_WORLD`, `BESIDE_JOBS` | long run: steps of a world, worlds at a time | 1,000, half the cores |
| `BESIDE_LONG` | long run: one world in a hundred is so many times as long | 7 |
| `BESIDE_KEEP` | long run: a file that keeps the counts of each world that ended; a run started again with it goes on after them. It refuses a file of another program or of other settings | nothing kept |
| `BESIDE_TELL` | print counts and times by read, by step and by the door's answer; `steps`: each step's answers too | |
| `BESIDE_LEAVE_OUT` | what a store cannot do yet (below) | nothing |
| `BESIDE_PLANT` | a planted difference around side B, by name | none |
| `BESIDE_ONLY` | `every_planted_difference_is_found`: only names with one of these words | all |
| `BESIDE_CASE` | the file `a_case` runs | |
| `BESIDE_OUT`, `BESIDE_SHORTEN_SECS` | where a found case is written, how long to shorten it | the temporary folder, 300 |
| `BESIDE_AGENT` | long run: steps of the world of an agent beside one world in twelve | 100 |
| `BESIDE_FLOORS_OUT` | long run: write `floors.txt` anew from this run's counts, and assert none | |
| `BESIDE_ALL_EVERY` | read everything after so many steps, and at the end | 2,500 |
| `BESIDE_KILLS` | one more kill at once after so many steps; the run counts after how many a proof was missing | none |
| `BESIDE_POOL` | keep Persist's thread pool instead of its single-thread profile | |

## What a run does

One seed makes a world: people, devices, nodes, rooms, messages with blind words, small files, edits,
withdrawals, grants, duties, consents, takedowns, purges, rotations, refusals. A room can have two heads. A
private room has keys of its own as members. A room has key grants by epoch and MLS rows (key packages,
Commits, Welcomes), whose secrets are random bytes.

Files over 16 KiB keep their bytes apart: one blob, or chunks with a manifest and a signed head. The bytes come
whole or in steps, some with a fault (a wrong byte, too long, too short, a wrong length or address), some
are given up. They come again after a withdrawal, a takedown or a purge that names them. Nodes and people
sign receipts of custody. In one world of 16 the clock stands most of the time.

Six worlds in ten have more of one thing than the others (`world::Lean`): builds and file trees, the accord, key grants and MLS,
the agent's graph, files, or the node's small records (how to dial a node, symbols of a record). In one world of four this
device holds a key of a person's device, so that what the person withdraws stays here.

In every second world the test's genesis stands. There two holders let a pipeline attest; it states builds and
file trees, whose manifests come through the engine's doors, and the cache of trees is made smaller. Holders invoke
the accord (a drill, a notice, a halt), confirm a halt and end it. One statement in ten is kept
back, so a row that names it comes first. A step is given to both stores at the same instant, through one of four doors:
`ask::admit::admit`, `ingest::put_statement`, `Engine::apply_replicated_statement` (a peer's), `Engine::put_edition2_statement`. The steps about bytes go
through the engine's doors (`put_file_bytes`, `put_file_manifest`, `put_file_chunk`, `begin_blob`, and the two cuts). Now and then a store is
closed and opened, or its process is killed and the store opened by a new one (a store in memory stays, and
gets a new engine).

After each step the test compares the step's own answer, then about 25 reads: those the step can have
changed, five more of the store and, every second step, one reading above it. At a world's end it reads
everything about everything (of the costliest, one in four). With that a run makes about 42 reads a step
of each side.

A `mark` step keeps the generation and the place in the feed. Its answer is the whole feed since the last
mark.

**What a run counts of its answers.** With `BESIDE_TELL` a run prints for each read how often BOTH sides gave each kind of answer,
and for the reads that say whether somebody may have or do something (`reads::GATES`) how often both said yes, no, wait or gave an
error. A gate whose yes never came is named as not compared.

Members vouch for the leaves they have in a room's MLS group (`mls:leaf_vouch`), for a term that is short now and then, and take
vouches back. A Commit names those ends, or passes them over. No tree is made: the reader of an MLS group states its trees in one
of four ways (`secrets::trees_of`), the keys the room is wrapped for, no key, the keys of all who ever vouched, or of those whose
vouch has not ended. The answers are counted for each way, and by whether a vouch of the room has ended.

### Steps that erase

A world is made without knowing what a store answered, so its plan has cuts of bytes that never came and ends of
takedowns that never counted. Before such a step both stores are asked what there is (and those answers are
compared). Where there is nothing to erase, the step is mostly left out, or something else that waits is erased in
its place (`idle.rs`). The run prints for each kind how often it did something; it has to be a third.

### The worlds of an agent

An agent's records are sealed under keys drawn by chance, so two stores never hold the same row of them and one
list of statements cannot be given to both. In `agents.rs` each side has the whole scene: two places of an
agent and a device of its owner, each with a store of that side, on a disk. Both sides get the same steps through the
engine's doors: nodes, edges, records, forgetting, syncs, what crosses, a store closed and opened, the owner who binds
the agent, ends that, adds and ends its second key, reads its records and takes one away, and another owner.
Compared is what each door answers, but for the ids of rows; of those how many there are. These steps are counted
by themselves, and are not among the steps a run was asked for. `every_step_of_an_agent_that_one_side_leaves_out_is_found`
leaves out one kind of step on side B at a time: each of the 17 was found within 6 worlds of 150 steps.

### Floors

A run of 100,000 steps or more asserts for each kind of step, each read, each yes and no of a gate, and each answer of an
agent's step that it came often enough: `floors.txt`, a third of what one counted run had. What comes too seldom for a
floor has a 0 there. A kind of step or a read without a line fails the run: it wants a floor.

## What is not compared as it stands, and what is allowed

The lead of the work decided these. Every run prints each by name with how often it was met.

Not compared as values, by right (`reads::HIDDEN`):

1. `Generation::token`. Compared instead, within one open: whether it moved since the last ask (so tokens
   move together, at every step) and since a mark, and by how much `seq` moved. Checked on each side alone:
   the same when asked twice, and no token for two states. A test of its own, `a_token_never_comes_twice`,
   asks two stores of one process.
2. The address of a sealed envelope (the words of a `self` or `family` row are sealed under a random key), in
   `PurgeTombstone::record_ref` and so in `PurgeExecution::selection_digest`. Compared instead: the rows the
   envelope is of, and that the digest is the one its tombstones give.
3. When a blob was first held: SQLite asks the system's clock, the new store the host's. Compared: whether there
   is such a time.
4. The order of a graph node's edges of one instant: SQLite leaves it open. Compared: the edges, and the order of the
   instants.
5. The order of the nodes that were shut out at one instant (`blackhole_list`): the same. Persist's trait says "deterministically", SQLite and
   Postgres say `ORDER BY added_at` and no more, and the new store sorts by the time and then the hash. Compared: the rules and the
   order of the instants. Decided by the lead.

Allowed, and counted (`rules::compare`): after an open the new store cannot say what changed before it, where
SQLite gives the rows. The other way round is a failure, and so is "cannot say" within one open where the
other side gives rows. How far back a store says what changed is a test of its own
(`the_list_of_changes_reaches_as_far`): SQLite reaches 4,095 changes back.

Allowed, and counted (`rules::Places`): SQLite gives a place in the feed a second time when the newest
statement was dropped and the clock is not ahead of it; the new store does not. The pattern is stated narrowly,
with a test, and a case is kept (`cases/place_given_twice_after_a_drop.json`). All later places are shifted by
it, so **the world ends there**, and the long run makes other worlds until its steps are done.

Always a failure, also when both sides say it: a function that answers `ceg: not yet: <name>` (the name is
printed), a token that came twice, a side whose process ended.

**The clock of the upkeep.** SQLite's upkeep deletes the lines of keys that ended 180 days ago by the system's clock, the new store's by
the host's. On a node they are one clock. Here SQLite's own statement runs once more at the world's time (`small.rs`), so the rule is
compared and the clock is not.

## What a store cannot do yet

`BESIDE_LEAVE_OUT` takes names with commas between them. Both sides get the same steps and reads, a name that
does not exist is an error, and every run prints what was left out and how often.

- `read:<name>`: a read, by its name in `reads::NAMES`;
- `step:<kind>`: `genesis`, `Mark`, `Reopen`, `Kill`, `WithdrawalSweep` (then the engine is not told its device
  keys either, for that runs the sweep), `Takedown`, `TakedownSweep`, `Finalize`, `Purge`,
  `KeepBytes`, `Manifest`, `Chunk`, `Receive`, `Cut`;
- `door:Ask`, `door:Put`, `door:Engine`: its statements go through the first door that is left;
- `what:<words>`: every statement with these words in its description.

## What the test does not reach

- Streams that are written live; the content master; blobs kept elsewhere. Traces are in `tests/beside_traces.rs` alone.
- An agent's records row by row: they are sealed under random keys, so two stores have different rows from there on (see "The
  worlds of an agent"). The graph is compared where the device is no agent, and only in a build with the feature `cirisgraph`.
- MLS messages: no tree is read. The test says of every Commit that it gives the group the keys the room is
  wrapped for now.
- `fold_held_page` was empty in every run on SQLite, so the read `held_rows` compared two empty lists.
- A power cut. A kill of the process leaves what the system has already taken.
- The engine's own doors hold their backend themselves, so a planted difference does not touch them.

A kill comes three times of four when the store was left alone for longer than two seconds, and once at once. The new store keeps a
proof it has just made in memory until its next write or for two quiet seconds. So after a kill at once a proof can be missing
(`rules::PROOF_WAITED`). It is allowed and counted only for `load_row`, `person_directory` and `room`, only after such a kill, and
only where side A has a proof that side B has not. The world ends there.

## After a loss of facts

`no_answer_is_wrong_in_silence_after_a_loss` (feature `ceg`, ignored) is a group of worlds of its own. At a world's end
side B is killed, some bytes in the middle of its facts are spoilt, its index is gone, and it is opened again. SQLite
loses nothing. Then every read is asked once, and once more after a withdrawal sweep. An answer that is not SQLite's must
have been told: the answer names the loss or the damage itself, or the store's news (`Engine::store_news`) counted it at
that moment under the store's own function, with the way it errs; for a reading above the store, under some function that it
asked. News of another function, or news from before, are not enough: then the test fails. (A damaged record is told once, by the name of its
kind, when it is first met; the reads for which that is enough are listed, each looked at: `TOLD_ONCE`.) It prints how each unequal answer
was told, by read. `BESIDE_WORLDS` worlds (4) of `BESIDE_WORLD` steps (400). With `BESIDE_LOSE=index` only
the index goes, which is a cache, and no fact is spoilt. With `BESIDE_LOSE=heads` the signed heads of withdrawn files are
spoilt, so that bytes wait which SQLite deletes.

**A row that waits.** After a loss a person's word to keep an own copy may be gone, so the cut of a withdrawn row waits
(`Engine::words_to_ask`). Every key asks for each such row, at the gate and at `statement_for_peer`, before side B is told
its device's keys and after it: nobody may be given one. Then the person says "keep" or "delete" on both sides
(`own_copy_answer`), and all reads of those rows are the same, or say themselves that a record of the row is damaged. The test prints how many rows waited, for a 0 means nothing
without that. In one world of four the device holds a key of a person's device; only there a row waits after the keys are told.

It also asks the gate (`may_receive`) for every key about every row that a held withdrawal names, before side B's first
sweep and after it. Nothing may be given away that SQLite refused before the kill. What SQLite itself gave until its sweep
ran is counted apart. The plant `gate-by-tombstones` proves the check, and `untold:<read>` the
one for answers that are wrong in silence.
The words of withdrawn rows may be given to nobody. The control beside that: rows nobody withdrew, whose words SQLite gives. After one more sweep it prints what is still unequal.

**Bytes that SQLite deleted and side B still has** must be offered to nobody, at any gate for bytes. The control beside that: how
often the same gates say yes for bytes both sides hold. One case is told apart and counted (`another_file`): a file with the same
piece stands, and SQLite refuses for the bytes alone. Not proven: that the standing file's own audience is the right one. The gate
decides that by the rows, the same on both sides.
`read_file` can give such a standing file whole on side B where SQLite gives none, for its last piece waits on side B. It is
counted as `PieceWaits`: only `read_file`, only where side B alone gives the file, only where a piece of it is in `bytes_left()`.

**A difference that stays**, decided by the lead (`taken_down_again` in `loss.rs`): side B has lost the record that a takedown was
carried out, the takedown ended, the row was taken in again, and the takedown came into force again. Then side B carries it out a
second time and the row goes; SQLite keeps the row, withheld. Nobody is given it on either side. It is counted as
`TakenDownAgain`. An answer that is SQLite's without such a row (a list, or one that names it) is counted as `WithoutThatRow`.
Side B carries it out at a takedown sweep, so two of them run at the end: one at once, one 60 days later, when the windows are over.

## A full disk

`the_disk_is_full_for_a_while` (it needs the right to mount): one world of each kind, `BESIDE_WORLDS=10`. Each side's folder is a
small disk of its own. In the middle of the world both are full for 30 steps (`BESIDE_FULL`). SQLite's log file is emptied first, or
SQLite would go on for a while in it. The reads of each step, and at the end every read, are compared while it is full. Then both
sides are killed and started on the full disk, and every read is compared again. Then come the steps of the stretch that erase
something. In half of the worlds both are killed once more, and start when there is room.

What a side refused it is given again when there is room, in the order and at the time of the world; the rest of the world has to be
equal. Side B must not refuse for want of room then. It prints how often both sides took a step, only one, or neither, and by name each
read that a side could not answer for want of room. SQLite has such reads: reading a blob writes down when it was read.
Once a side alone has done something, reads are counted as "not compared" until both have done all.
Counted by name and allowed only while the disk is full: SQLite's gate for bytes says "not held", for it cannot look.
A refused step has to leave the generation and the list of what changed as they were.
What a withdrawal still owes is carried out at a start: the new store did that on the full disk, and SQLite had no room for it.

With SQLite on both sides the worlds are equal: that proves the way the test does it, and nothing about the new store.

## The planted differences

Each sits in a wrapper around side B (`planted.rs`), which hands on every function of the trait that SQLite
has. With nothing planted the wrapper makes no difference. Worlds of 1,000 steps from seed 4; optimised build.
The last column is the same difference in about one answer of sixteen.

| planted | found after (steps) | by | one answer in 16: found after |
|---|---|---|---|
| `drop:edition2_statements_about` | 1 | about | 15 |
| `drop:edition2_rows_authored_in_family` | 1 | authored_in_family | 3 |
| `drop:edition2_rows_of_key` | 1 | of_key | 3 |
| `drop:edition2_rows_open_of_key` | 1 | open_of_key | 3 |
| `drop:edition2_rows_addressed_to` | 159 | addressed_to | 651 |
| `drop:edition2_rows_of_family` | 1 | family | 13 |
| `drop:edition2_subs_of_family` | 5 | subs_of_family | 64 |
| `drop:edition2_rows_at_address` | 19 | at_address | 557 |
| `drop:edition2_rows_where` | 1 | where_sub | 3 |
| `drop:edition2_voices` | 1 | voices | 18 |
| `drop:edition2_first_held_each` | 1 | first_held_each | 13 |
| `drop:edition2_rows_naming` | 7 | naming | 12 |
| `drop:edition2_objects` | 1 | objects | (one list in a world) |
| `drop:edition2_statements_since` | 9 | the step's own answer | 95 |
| `drop:edition2_statement_ids_since` | 12 | statement_ids_since | 17 |
| `drop:purge_tombstones_of` | 16 | purge_executions_since | 89 |
| `drop:list_purge_executions_since` | 16 | purge_executions_since | 66 |
| `drop:edition2_statement` | 1 | statement | 26 |
| `drop:edition2_first_held_us` | 1 | first_held | 28 |
| `drop:purge_tombstoned` | 10 | tombstoned | 1,000 |
| `drop:purge_execution` | 138 | purge_execution | 186 |
| `drop:purge_row_stub` | 10 | row_stub | 65 |
| `drop:lookup_public_key` | 49 | public_key | 643 |
| `drop:edition2_row_heads` | 1 | heads | 10 |
| `drop:edition2_changed_since` | 10 | changed_since | 50 |
| `swap:edition2_statements_about` | 12 | about | 15 |
| `swap:edition2_rows_authored_in_family` | 12 | authored_in_family | 13 |
| `swap:edition2_rows_of_key` | 7 | of_key | 7 |
| `swap:edition2_rows_open_of_key` | 7 | open_of_key | 7 |
| `swap:edition2_rows_addressed_to` | 162 | addressed_to | 651 |
| `swap:edition2_rows_of_family` | 1 | family | 13 |
| `swap:edition2_subs_of_family` | 5 | subs_of_family | 204 |
| `swap:edition2_rows_at_address` | 314 | at_address | 5,922 |
| `swap:edition2_rows_where` | 5 | where_signer | 7 |
| `swap:edition2_voices` | 39 | voices | 276 |
| `swap:edition2_first_held_each` | 39 | first_held_each | 157 |
| `swap:edition2_rows_naming` | 12 | naming | 13 |
| `swap:edition2_objects` | 1 | objects | (one list in a world) |
| `swap:edition2_statements_since` | 9 | the step's own answer | 95 |
| `swap:edition2_statement_ids_since` | 12 | statement_ids_since | 17 |
| `swap:purge_tombstones_of` | 138 | purge_execution | 28,390 |
| `swap:list_purge_executions_since` | 66 | purge_executions_since | 66 |
| `late:edition2_rows_of_key` | 3 | of_key | 7 |
| `late:edition2_rows_open_of_key` | 19 | open_of_key | 41 |
| `late:edition2_subs_of_family` | 12 | subs_of_family | 468 |
| `late:edition2_statements_since` | 12 | statements_since | 95 |
| `late:edition2_statement_ids_since` | 13 | statement_ids_since | 17 |
| `late:edition2_rows_addressed_to` | 165 | addressed_to | 1,902 |
| `lose-voice` | 39 | generation | 161 |
| `leave-in-family` | 10 | family | 89 |
| `leave-by-sub` | 10 | where_sub | 89 |
| `still-generation` | 1 | generation | 7 |
| `lose-receipts` | 97 | generation | 1,985 |
| `still-token` (over one change alone) | 12 | generation | 341 (at a later change) |
| `old-token` (one state gets a token of four moves before) | 12 | generation | 341 (at a later change) |

The two last ones were run after the others, when the rule for the generation was made stricter.

For bytes, key grants and MLS (these reads do not pass the wrapper). `lose:<step>`: the store loses the bytes a
step has just kept. `answer:<read>`: the read answers something else where it said anything; this proves only
that the run makes the read, and that it then has something to say.

| planted | found after (steps) | by | one in 16: found after |
|---|---|---|---|
| `lose:Chunk` | 363 | blob_provenance | 1,614 |
| `lose:KeepBytes` | 531 | blob_provenance | 1,031 |
| `lose:Manifest` | 172 | blob_provenance | 321 |
| `lose:Receive` | 72 | blob_provenance | 3,695 |
| `answer:blob` | 157 | blob | 230 |
| `answer:blob_associations` | 157 | blob_associations | not run |
| `answer:blob_first_seen` | 157 | blob_first_seen | not run |
| `answer:blob_head` | 157 | blob_head | 316 |
| `answer:blob_is_a_disclosure` | 1,000 | blob_is_a_disclosure | not run |
| `answer:blob_len` | 342 | blob_len | 2,421 |
| `answer:blob_provenance` | 157 | blob_provenance | not run |
| `answer:blob_range` | 219 | blob_range | 671 |
| `answer:blob_received_under` | 157 | blob_received_under | not run |
| `answer:chunk_positions` | 603 | chunk_positions | not run |
| `answer:dag_chunks` | 316 | dag_chunks | not run |
| `answer:file_blobs_of` | 316 | file_blobs_of | not run |
| `answer:file_bytes` | 169 | file_bytes | not run |
| `answer:file_chunk` | 634 | file_chunk | not run |
| `answer:file_chunks` | 457 | file_chunks | not run |
| `answer:file_head` | 709 | file_head | not run |
| `answer:file_holders` | 33 | file_holders | not run |
| `answer:file_holdings` | 106 | file_holdings | not run |
| `answer:file_manifest` | 316 | file_manifest | not run |
| `answer:file_plan` | 316 | file_plan | not run |
| `answer:file_received_by` | 35 | file_received_by | not run |
| `answer:file_rows_of_stream` | 136 | file_rows_of_stream | not run |
| `answer:grant_reading` | 24 | grant_reading | not run |
| `answer:grantable` | 39 | grantable | not run |
| `answer:grants_to` | 194 | grants_to | not run |
| `answer:has_blob` | 36 | has_blob | 313 |
| `answer:may_offer_blob` | 132 | may_offer_blob | not run |
| `answer:may_offer_file_blob` | 196 | may_offer_file_blob | not run |
| `answer:may_receive_blob` | 90 | may_receive_blob | not run |
| `answer:may_receive_file_blob` | 146 | may_receive_file_blob | not run |
| `answer:may_serve` | 52 | may_serve | not run |
| `answer:mint_is_open` | 34 | mint_is_open | not run |
| `answer:mls_branch_standing` | 1,000 | mls_branch_standing | not run |
| `answer:mls_commit_head` | 740 | mls_commit_head | not run |
| `answer:mls_package_servable` | 36 | mls_package_servable | not run |
| `answer:mls_package_spent_by` | 603 | mls_package_spent_by | not run |
| `answer:mls_signer_voice` | 232 | mls_signer_voice | not run |
| `answer:mls_welcome_starts` | 4,584 | mls_welcome_starts | not run |
| `answer:owed_files` | 100 | owed_files | not run |
| `answer:read_file` | 638 | read_file | not run |
| `answer:seal_recipients` | 177 | seal_recipients | not run |
| `answer:seals` | 155 | seals | not run |
| `answer:stored_range` | 645 | stored_range | not run |
| `answer:stream_chunks` | 32 | stream_chunks | not run |
| `answer:stream_head` | 316 | stream_head | not run |
| `lose:BuildBytes` (side B: the new store) | 124 | blob_provenance | not run |
| `lose:TreeBytes` (side B: the new store) | 52 | blob_provenance | not run |
| `answer:mls_welcome_counts` (side B: the new store) | 2,121 | mls_welcome_counts | not run |
| `answer:halt_in_force` (side B: the new store) | 314 | halt_in_force | not run |
| `answer:halt_latch` (side B: the new store) | 314 | halt_latch | not run |
| `answer:accord_history` (side B: the new store) | 113 | accord_history | not run |
| `answer:build_standing` (side B: the new store) | 124 | build_standing | not run |
| `answer:builds_of` (side B: the new store) | 124 | builds_of | not run |
| `answer:tree_standing` (side B: the new store) | 52 | tree_standing | not run |
| `answer:trees_of` (side B: the new store) | 196 | trees_of | not run |
| `answer:tree_cache_bytes` (side B: the new store) | 52 | tree_cache_bytes | not run |
| `answer:graph_node` (side B: the new store) | 143 | graph_node | not run |
| `answer:graph_edges` (side B: the new store) | 724 | graph_edges | not run |

`begins-anew` is no fault: it makes side B do after an open what the new store does by right, and
`a_store_that_begins_anew_at_an_open_is_allowed` asks that the test takes it and counts it.
