# Step 2: the statement layer on the store

What the shell (part S) made, what it counted, and what it found. The plan is `ceg-store/PLAN.md`, "Step 2".
Each statement here says whether it was tested or only read.

## Where step 2 stands (2027-01-01)

**Read this first.** It is a snapshot of one day; the parts below are kept up to date with the code.

**The head** is the last commit of `ceg-store/s2-on-6310`: the work of all parts (`ceg-store/s2-shell`), step 1 as its pull request has it (#1422, `cdb03a8c0`; the hash is `b42591d82`), and `main`
with 63.11.0 in it. The first commit of step 2 that was named is `35674644`, the second `30ca76e7b`. **The third is `3c30d50a5`**, with the code of 63.11.0 (its `src` is that of the release). Of "What is checked before a commit is named" all was run on it but Clippy without the feature `ceg`, which is in the CI of the pull request.

**In one sentence:** the whole suite passes on the new store. 26 tests are left out there, each marked where it stands: most ask for SQLite itself, or for the tables of traces that go with it.

### What is tested, and by which count

All of it on `3c30d50a5`, on 1 January, 49 jobs, none red:

| what | result |
|---|---|
| **the whole suite on the new store, as the CI's row `ceg` runs it** | 3,617 of 3,617 |
| random worlds given to SQLite and to the new store, ten runs: 1,091 worlds of some 960 steps each, and the reads compared after each step | 1,047,878 steps, 46.1 million reads of each side, no difference. 353 kinds of steps and answers are counted, and each came up as often as it has to |
| the tests of the new store, all random seeds moved, `SHIFT` 0 to 15 | 393 of 393, sixteen times |
| planted mistakes: of the shell 107, shared 10, of the agent 145, blobs 52, keys 54, rows 126, erase 116, damage 17 | 627 of 627 found |
| the 26 marked tests alone, each of which has to fail; and `shell.py check`, 345 functions | each fails; none missing |
| the store as a host builds it, with `beside` against SQLite | 24 of 24 |
| Clippy with `-D warnings`, as the CI's row has it and as a host builds it | silent |

**What 63.11.0 brought to the new store.** Each write of an accord's latch now records the rows that it counts first. Two of the new store's tests were red with it, and both had a point. Where the disk gave an error for
such a record the latch was not written either, though the halt stood: an error of the record holds nothing up now (`halt.rs`, so on every store). And the new store told its host of each halt put in force anew that it had been judged here before, since the
record had been written just then.

Before that, on `7e77c4179` the same night, three of the ten runs beside SQLite were red: one kind of step had not come up often enough in them. That step is drawn more often now. There was no
wrong answer. The suites of SQLite and of Postgres run in the CI of the pull request.

### The 26 tests that are left out on the new store, on purpose

Each is marked where it stands, with its reason: `#[cfg_attr(feature = "ceg-under-test", ignore = "…")]`. So a run on the new store is green as a whole, and a mark that is not needed any more
shows: run the marked ones alone, and `count.py check` says which of them passes.

- **Twelve use tables of traces that step 5 takes out:** `archive_audit_range_preserves_chain_sqlite`, `archive_audit_range_rejects_multi_tenant_sqlite`,
  `backfill_moves_admission_but_not_the_producer_timestamp_606`, `delete_traces_older_than_caps_rows_sqlite`, and the eight cases of `tests/ask_people_count.rs` that count the persons behind traces.
- **Eleven ask for SQLite itself** (its file, its plans, its upgrade, its lock): `storage_summary_counts_a_foreign_table_with_no_instant_1156_sqlite`,
  `storage_summary_names_every_table_with_real_bytes_767`, `i1954b_the_engine_open_deletes_an_edition_one_store`,
  `i1817_the_engine_open_honours_single_process_end_to_end`, `a_full_older_store_opens_in_pieces_and_after_a_kill`, `v310_applies_over_held_slots_sqlite`,
  `the_owner_read_uses_the_author_index_on_sqlite`, `the_page_read_uses_both_key_indexes_on_sqlite`, `the_page_read_is_an_index_search_on_sqlite`,
  `rows_held_before_the_columns_are_read_at_the_open`, `a_chunks_gate_writes_nothing_sqlite` (the new store has its own beside it).
- **Two ask for a function that no door reaches** and that answers "not yet": `get_attestation`, `key_edition` (`tests/ceg_doors_2.rs`).
- **One compares the new store with SQLite** and needs the build without the switch: `beside::a_store_that_begins_anew_at_an_open_is_allowed`.

### Tests that were red under another seed, each with its kind

| test | `SHIFT` | kind | state |
|---|---|---|---|
| `ceg_hurt_again` | 2 | **the store** (step 1): the file `statements-lost` itself was taken away, and nothing tells of the loss any more | a stated limit; the first mend behind step 1's hash. The test counts these scenes apart, and only where it took that file away itself |
| `blobs::a_damaged_fact_is_never_none` | 11 | setup: a log was put back without its small notes | mended |
| `rest::doors::the_same_answers_as_sqlite` | 13, 14 | floor: too few steps for every kind to come up | mended, with more steps; no floor went down |
| `ceg_agent_cuts::a_record_is_read_for_the_first_time` | 3 | precondition | mended |
| `ceg_last_cuts::the_open_that_finds_the_loss` | 1 | the test's model: an open that was cut counts the same loss once more | mended |
| the same comparison in `blobs` and `agent_records`, two tests of threads | several | floor or setup | mended |

One more, under its own seed, on `bdf180276`: `beside::a_store_that_begins_anew_at_an_open_is_allowed`, "seed 9: never met": a precondition of its scene. It is green since.

After these mends all 16 seeds were run again, on `30ca76e7b` and on `3c30d50a5`: green.

### Known limits

- **With the file `statements-lost` gone nothing waits any more, and `statements_lost` is false.** This is so once the index was made without the lost
  statements. A segment that is missing is still named in the news' `damage_at_open`. A hole, or a damaged header in the middle, is said by nothing, and two or
  three statements behind it read as if they had never been there. The same holds for `facts-lost` and this device's own facts. **A delete that waits for a loss goes on after
  that.** It is step 1's to mend (`ceg-store/OPEN.md`, "The first mend behind the hash"). A host that was told once must not rely on the word being there
  for ever: it notes for itself what it was told.
- **Sealed words whose SEAL is lost:** a takedown or a withdrawal does not find the sealed copy. It stays in its file, nothing waits for it, and
  `Engine` names no bytes; only `News` counts `disclosure_seal_of`. There is no test of it. A mend is possible: `BLOBS_RECEIVED` still says with which row
  the copy came (`step2/BLOBS.md`, 4a and 9).
- **A store that has stopped for writes** (`stopped_for_writes`) stays so until the host starts it anew. The shell does not open it again.
- STREAM_COUNT lost: the count begins at 0, so one key can hold more chunks than its cap. Nothing names it.
- A power cut was tried on simulated disks only. Nothing was built for macOS, Windows, a phone or `wasm32`.

### What is only read, not tested

"Two kinds of thing in one transaction", "What is not a function of the statement's bytes", the table "Which words are trusted later" below, and what a kill
leaves between two closures of one call where no test of cuts reaches it.

### The branches of the parts

| branch | is all of it in `s2-shell`? |
|---|---|
| `s2-doors`, `s2-beside` | yes, merged |
| `s2-on-639`, `s2-agent`, `s2-keys` | yes, as single commits |
| `s2-blobs` | yes, by its content |
| `s2-erase` | yes, taken as one change of its files, up to `bf5481923`; this branch has later mends on top |
| `s2-rows` | **not all.** Not in: `src/store/ceg/changed.rs` with its lines in `noted.rs`, `lost.rs`, `for_tests.rs`, `watched.rs` and `mod.rs`, and `tests/ceg_gate_facts.rs`: they are for step 3. Not in either: `step2/ROOMS_REVIEW*`, a review and its scenes |

**Never merge `s2-rows`, `s2-blobs` or `s2-erase` whole**: their history holds commits that this branch must not have. Take single commits or files.

### Still to do, in this order

For the second commit:

1. Done on `ceg-store/s2-on-6310` (31 December): step 1's `b42591d82` is in, and the five tests that asked for less than it gives, or for something else, ask for what it does now: the store
   goes on after a full disk by itself (three tests), an open on a full disk takes away the bytes that have to go, no erasure is refused for want of room. One limit is new and pinned as KNOWN
   (`a_node_starts_though_a_whole_log_is_lost`): a host that judges the loss of a log and writes nothing is told of it once more; the mend is step 1's `later/judged-is-heard.patch`.
   `no_loss_is_unseen` misses no loss on a full disk (`a_loss_on_a_full_disk_holds_a_delete_back`, 200 sizes of free room). **It did miss one that came while the node runs**: the index
   broke, was made again, and the id of a damaged statement went with it; the news said so, and a delete went on until the next start. Mended, with `a_loss_that_comes_while_the_node_runs_holds_a_delete_back`.
2. Done on `30ca76e7b` and on `3c30d50a5`: everything in "What is checked before a commit is named", on one commit, with `SHIFT` 0 to 15 and all planted mistakes again.
3. The run of an agent beside SQLite without its damage; a store that stopped and is opened anew as a case of its own (`tests/beside`).
4. Done: the new store keeps no count of uses, so `chunk_manifest` and `holds_blob` are plain reads.

For the third:

1. Open the log anew in place after an error that is not a full disk, some 150 to 250 lines; try the index again after a pause.
2. Done with the merge of 63.10.0 (`step2/ON-63.9.md`): the functions that #1407 took out. The numbers 51 (`SCOPE_BLOB`) and 53 (`KEEP_EPOCHS`) are never used again, nor 55 (`LEFT_AT_MOVE`).
3. The mend of `statements-lost`, with step 1.
4. Sealed words whose SEAL is lost: first the test (the seal lost, then a takedown and a withdrawal: `bytes_left()` lists the copy), then the mend.
5. For step 3: a tombstone for a withdrawal's bytes together with its header; "it is there and cannot be read" as an answer of its own in
   `src/ask`, 15 to 20 places, which is the owner's to decide.

### How to run it

4 cores and 15 GB of memory. Two large builds at once run out of memory. Each worktree has a build folder of its own: 33 GB for the whole suite with
several sets of features, 12 GB for the tests of the new store.

```
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4
F="host host-abi test-anchor sqlite classify scrub secrets encrypted-kv cirisgraph cirisaudit telemetry cirisincident cirislens_tasks cirislens_thoughts cirislens_correlations cirislens_tickets cirislens_deferral_reports cirislens_maintenance_locks cirislens_creation_ceremonies cirislens_wa_cert cirislens_service_token_revocation cirislens_legacy_migration"
# the whole suite on the new store: 5 to 9 min to build, 17 to 21 min to run
cargo nextest run --lib --bins --tests --no-fail-fast --features "$(python3 scripts/ci_feature_matrix.py set ceg)"
# the marked ones alone: each has to fail, or its mark can go
cargo nextest run --lib --tests --no-fail-fast --run-ignored ignored-only --features "$(python3 scripts/ci_feature_matrix.py set ceg)" > marked.log 2>&1
python3 design/ceg-store/step2/count.py check marked.log
# the same on SQLite: leave out `ceg ceg-under-test`. 12 min
# all random seeds moved: 8 to 10 min for each
python3 design/ceg-store/step2/shifts.py "$F ceg ceg-under-test" 0 15
SHIFT=2 cargo nextest run --features "$F ceg ceg-under-test" --test ceg_hurt_again
# planted mistakes: some 20 min each. The last line counts, and an error is returned if one was not found
python3 design/ceg-store/step2/plants.py
python3 design/ceg-store/step2/shell.py check               # every trait's function has its version
```

A script of plants changes the source while it runs. Nothing else may use that worktree, and nothing of it is committed before the script has ended.

## The frame

- `src/store/ceg/` has `CegBackend`, which holds a `ceg_store::Store`. It has a version of every trait that
  `SqliteBackend` has a version of: 31 traits, 477 functions.
- `traits.rs` has each trait's block once. A script makes it, and nobody changes it by hand. Each function hands
  over to a function of the same name in the file of its group. **A part changes the file of its group only.**
- A function that is not written calls `not_yet("<its name>")`. It answers the error `ceg: not yet: <its name>`
  and adds a line to the file that `CIRIS_CEG_NOT_YET` names.
- A function that is written asks the store through one helper, `self.store("<its name>", move |store| ...)`.
  The helper runs the work as SQLite runs its own (`host::rt::dispatch_blocking`). In the work `?` takes an error of
  the store and an error of the function's own type.
- `settings.rs` has 15 functions that are written: what a host sets and a backend keeps in memory (its own key, its
  gate, its caps). Most of them can give no error, so they cannot say "not yet".
- `spaces.rs` has the spaces of this device's facts. A part that needs one asks the owner for a line.
- Two services of SQLite (`MaintenanceService`, `AuditService`) have a type of their own there, made from the
  connection. Here `CegBackend` has them itself.

### The addresses

- `ceg://<folder>` opens a store there. What a call has confirmed is safe against a power cut.
- `ceg::memory:` opens a store that leaves nothing behind. It is in a folder of its own among the system's temporary
  files. Nothing is synced (`Durability::BestEffort`), and the folder is removed when the last holder goes. A process
  that is killed leaves it. The crate's own files in memory (`ceg_store::sim`) were not taken. They are a disk for
  the power-cut tests and record what is done to it. They would also make a second type of the store, and with it a
  second type of everything here.

### The files

`files.rs` wraps the system's files, to leave out the syncs of a store in memory. It passes `names` on, so the store can list
the folder and tell of files that no record names.

### The features

- `ceg` is off by default. It implies `sqlite`, because the doors that all backends share are compiled only with a
  database feature (`any(postgres, sqlite)`, on hundreds of lines). That goes when SQLite goes, in step 5.
- `ceg` with `pyo3`, `pyo3-sqlite` or `_pyffi` is refused by a `compile_error!`. Tested.
- `ceg-under-test` makes an SQLite address open the new store. `sqlite::memory:` gives `ceg::memory:`, and
  `sqlite://<path>` gives `ceg://<path>.ceg`. It says so once in a process, on the error output.
- `ceg-store` has a `[workspace]` of its own and the main crate has none. Both build as they are, and nothing was
  needed for that. But the `[profile]` of `ceg-store` does not count when the main crate builds it. So two of its
  settings are repeated in the main `Cargo.toml`: without them redb reads its whole file at each open.
- Two crates are new in `Cargo.lock`: `ceg-store` (AGPL-3.0-or-later) and `redb` 4.6.0 (MIT or Apache-2.0).
  `crc32fast` and `fs4` were there. `deny.toml` allows these licences. This was read; `cargo deny` was not run.
- What is built without `ceg` did not change: `cargo tree` gives the same crates and features before and after for
  `sqlite`, `sqlite,host`, `sqlite,host-abi` (the node build) and `pyo3`. `cargo check --features sqlite` passes
  before and after.

**The CI** (since 31 December; `scripts/ci_feature_matrix.py` derives each set from `Cargo.toml`, and its `check` fails if one of these goes):

- A row of its own, `ceg`: the whole suite with every feature but Python's and with `ceg-under-test`, so an SQLite address opens the new store. Postgres is compiled in for the files that
  need both, and its halves are left out by name. The gauntlet runs there too.
- A second step on that row, `ceg-shipped`: the store as a host builds it, without that switch, with `ceg_shell`, `ceg_traces` and `beside`. **`beside` compares the new store with
  SQLite only there.** With the switch its first side is the new store as well.
- Clippy's total pass is two, `set all` and `set ceg`, for `ceg` is never built with the Python surface. A third looks at `ceg-shipped` with the library and all tests: a test there can use
  what only the switch has, and four places did.
- **Not yet:** the tests of the crate `ceg-store`, which has a workspace of its own. They come with its own pull request.

## What was tested, and what was only read

- Tested: one statement goes in through an `Engine` on `ceg::memory:` and comes back byte for byte; it is there after a
  close and an open on `ceg://<folder>`; a second open of the same folder is refused; a function that is not written
  says so by its name; so do the doors for Edge (`tests/ceg_shell.rs`).
- `tests/piece_doors.rs` passes on SQLite in a build that has `ceg`.
- These tests were seen to fail. With one bit of the kept bytes changed, both statement tests fail. With `ceg://` opening
  a store in memory, only the one with the close and the open fails.
- `shell.py check` was given a copy with one function more in SQLite's version. It named it, and `write` added its stub.
- Tested by the mirror (below): the blocks, the arms, the addresses and the switch, for all that the tests reach.
- Clippy passes with warnings as errors, on the library, on `ceg_shell` and on `piece_doors`, with `ceg,ceg-under-test,cirisaudit`.
- Only read: the lists "What is not a function of the statement's bytes", "What the store's API lacks" and "Two kinds of
  thing in one transaction". No power cut was tried on this backend. Nothing was built for macOS, Windows, a phone or
  `wasm32`; for `wasm32` only the list of crates was compared.

## What a reading asks is noted

Persist keeps the readings of rooms and persons, and gives one out until a change touches what it had asked (`src/ask/touches.rs`, `src/ask/seats/kept_sets.rs`; on `main` since 63.10.0). So a store that has a
generation has to note each question for the reading around it. SQLite does that at its one door for reads. The new store does it at its own, `CegBackend::store` and `statements`, by the name of the function
(`src/store/ceg/asks.rs`):

- what nobody describes makes the reading good for this state of the store alone;
- 23 functions read a fact beside the rows, and a reading that asked for one is not kept;
- 11 say themselves which row, key or family they ask for;
- 7 are nothing that a reading rests on.

The tables are SQLite's. One test reads SQLite's source and compares; one makes each call on both stores and compares what was noted. **A new function in one of SQLite's tables turns the first red.**
Postgres has no generation, so nothing is kept over it.

## The one lock of the backend

There is **one** writer's lock, `held::Statements::lock` in `held.rs`, and so there is no order to keep. SQLite has one
writer too.

- **Every write that looks before it writes takes it**, before it looks, and holds it until its last step has returned: a
  put of statements, a fold record, a tombstone, a blob. In step 2 the bytes of a blob are written under it too. (Edge's
  receivers gather in memory until `finish`. Writing the bytes outside the lock is step 3.)
- **A read never takes it, but for three**, all of the part "blobs": `has_blob`, where a blob has no row and a
  takedown names it or a delete of it was cut (then it removes the file and says no); `stream_chunks`, at every
  call; and a read of bytes whose piece is gone, which looks once more. So code that holds the lock must not call them. `blobs::is_held` takes no lock.
- While it is held: never take it again (that waits for ever), never wait for a signer or the network, never keep it over an
  `.await`. The words at `lock` say the same with an example.
- **Never take it in the rule** (`rule.rs`): the store asks the rule while it holds its own log, also in `check`.
- Never give `put_piece` a reader that waits for something else. Do not call `tidy`, `check` or `flush` while it is held.
- **A panic while it is held does not close it.** The next writer finds the work half done in a running process, where no
  open mends it. So the same call made again has to finish each sequence of several calls. Each part tests its own with a
  panic planted between two calls.
- An unfinished `PieceWriter` makes nobody wait, but `begin_piece`, `put_piece` and `remove_piece` of the same hash give
  `Error::Invalid` at once. That is no fault of the store.

So a put can wait while a blob of up to 1 MiB is written and synced. That is accepted for step 2. **Measured** once on 2026-12-28 with a
debug build in a cloud machine, 200 small writes each time (`how_long_a_small_write_waits_for_blobs`, to be run by hand):

| others write blobs of 1 MiB without a pause | a small write takes, in the middle | 95 of 100 | at most |
|---|---|---|---|
| nobody | 0.8 ms | 1.1 ms | 2.7 ms |
| one | 1.5 ms | 5.6 ms | 9.2 ms |
| four | 19.1 ms | 26.7 ms | 75.1 ms |

How fast a sync is on that machine's disk was not looked at. On a phone it is slower, and the wait with it.

## After a disk error a node goes on, and says loudly what it lost

**The owner's word (2026-12-29):** "Can you keep serving but note the issue loudly? (...) A disk error should not take down the whole system, the
agent is meant to be able to judge the evidence and severity but the store needs to expose the data to make that happen." Before it every
read stopped in the state "records lost", and a node did not open in it. The rule is in `ceg-store/PLAN.md`.

In SQLite one file holds everything. Here the statements can stay while this device's own facts are lost, and then "there is none" can be
wrong: a row without a fold record counts as concluded, a blob without a tombstone as not taken down.

**The risk, said once:** while a node serves in this state, a lost record that forbade something forbids it no longer, and the node cannot know
which. So the news names that direction apart from the others.

- **When.** `Opening::facts_lost` of the store, and nothing else: a segment of facts that is gone or lost its end while no index names its
  keys, a record whose key cannot be read, the facts begun anew. It is for good: the store writes it into a file of its own (`facts-lost`),
  and how the state ends is not designed.
- **What it cannot tell of:** the last commits of the last segment of facts, if they are damaged and the index has not seen them. **That can be the whole
  log:** damage from near the beginning into the last commit, with the index gone, is cut off as "never confirmed", and the store says that all is
  well (run: 3,952 bytes of facts, both keys among them). Then this node takes itself for one that never had a content master and makes one
  unasked. The mending is the store's, and it is asked for.
- **No read and no write stops.** Whoever looked for a fact and found none says `absence.may_lack("<read>")` **before it answers**, and for every
  answer where a list could lack something. That counts the answer under its own name, with the time of the first, and puts the signal
  into the host's queue. A part adds its line to `READS` in `lost.rs`. A test (`the_table_has_every_read_that_may_lack`) compares the lines
  with the calls in the sources. The count rises in the store's own read. So it does not matter if a caller turns the answer, or an error, into
  something else.
- **`Error::Damaged` from `fact()` is never read as "there is none".** The key is known, so this is not that state. A read of the key says
  "damaged". **For a list the direction decides:** where a missing entry would let something through (the versions of an agent's record: the
  damaged one may be the forgetting), the list of that key says "damaged"; a list to show, a hint, and a list where a missing entry only holds
  back serve the rest. Where the key alone carries the meaning (a tombstone, a hold) a damaged record counts as there. All damaged ones are
  counted by their kind in one place (`noted.rs`), whoever meets them. With the index kept, a hole in the log of facts may be told in no
  other way than by these errors, one for each key. The one exception is merged receipts, below.
- An open removes no piece that has no note while facts are lost (`absence.sure()`).

**The table is `READS` in `src/store/ceg/lost.rs`**, and only there: each read that may say a wrong "none", which way that errs (it lets
through, it holds back, it is a hint), whether held statements make the record again, what it means, and what mends it. A host gets the
same table with the counts in `News::answers`. Each function that looks, does not write and says nothing is in the other list there,
`SAYS_NOTHING`, by its reason. A new one that is in neither fails a test (`no_read_is_forgotten`). 22 reads of the part "blobs" are listed as not
sorted yet.

**One thing waits: a deletion for good that rests on an answer which may be wrong** (the lead's rule of 2026-12-29, the owner may overrule it).
Everything else goes on. Whoever is about to delete says `absence.may_delete("<read>")?`: where facts were lost that is an error that says so,
a signal (`DeletionWaits`), and a line in `News::waiting`. Two places do:

- `purge_execution`, for one question only: did the person say "keep" about their own copy (ERASE.md)?
- `delete_blob`, for a chunk that a held manifest lists while nothing says of which stream that manifest is (BLOBS.md).

Read in the callers and **not built**: `blob_received_under` and `disclosure_seal_rows_at` before bytes go. A damaged statement leads to the same deletions without any lost fact: `edition2_voices` gives nothing for its row.

**A deletion and a statement that cannot be read.** To a reader a damaged statement counts as missing, and the others are read. For a delete that is the wrong way round. Run,
before it was mended: a takedown was lifted, the ruling that lifted it was damaged, and `Engine::purge_finalize` deleted the content for good, for no row said otherwise; a
steward's purge did the same; and a purge became "final" although a row that was to go could not be read and its bytes lay there.
So a call that deletes notes each damaged statement it met (`unread.rs`), and `src/ask` is not changed:

- **The end of a purge** (`purge_finalize`, `takedown_tombstone`, `takedown_sweep`): what was met while the act was judged holds the first delete back, and what was met while it
  was carried out keeps it open. The answer is the one for a row that is not presentable yet (`takedown_content_unbound`, `retryable`), with the rows' ids under `damaged`. No record of the
  asking is written. A damaged ruling on another act holds nothing back, for the index still knows its target. Once a peer has offered the row again, all goes on.
- **The cut of what is withdrawn**, when the withdrawal arrives and in the sweep: the key that signed it may have been evicted, and the eviction, or the assent to it, is what is damaged.
  Each delete of the cut waits then, and the next sweep asks again. Held back by a damaged row of the seat law (`ask::seats::is_seat_family`), by one that names the withdrawal or its
  target, and by one of which nobody knows what it was about. Not by a damaged withdrawal of something else, or one would stop every cut.
- **`withdrawal_sweep`** counts each such row under `failed`, and `News::unfinished` names the first.
- **A row that waits for more voices** does not lapse while one of its voices is damaged: whether it is short nobody knows.
- **`delete_traces_for_agent_id_hash`** erases all it can read and then answers with an error (`ERASED_BUT_FOR_DAMAGED`) that says how many rows were damaged and names one. The body of a
  damaged trace stays until the row is offered again and the host asks once more.
- The rule keeps readings in memory, also "there is no such row". So where an act is judged for a delete the damaged rows known by then are told to it as changed, and it reads them again.

What waits is in `News::waiting`.

**After the index was made again** a damaged statement is in no list, so no call meets it, and nobody knows what it was about (`family: None` in `Engine::damaged_statements`). Of others not even the
id is left (`News::statements_lost`). Then **no purge ends and no withdrawal cuts here until the host has said that it has seen this**: `Engine::lost_statements_were_looked_at`, with the number of the losses and the ids of
the damaged ones. The word holds over a new start, and for these alone: what is lost later waits anew.
That stops every cut on such a node, and one call lets them go on: a cut cannot be taken back, and a wait can.

**A host has to do this:** where `purge_finalize` answers `takedown_content_unbound` with rows under `damaged`, or a sweep counts `failed`, get these rows from a peer and offer them. Where nobody has them any more,
look at the news and at `Engine::damaged_statements`, and say that it was seen.

**The two keys a device makes for itself: nothing is made in the place of one that is missing until the host decides** (`own_keys.rs`). They are
the content master, which seals private words and files here, and the pair that others wrap content keys for. The owner's word (2026-12-29):
"it should be an app decision. Perhaps the key needs to be inserted?"

- **Missing** is: its record is there and cannot be read, also when it is read a second time; or none is found and facts were lost; or, for the pair,
  the master in use does not open it. A device that never had one, on a store that lost nothing, makes it at the first need, as today. On a store that
  lost facts such a device cannot know that it never had one, and asks too.
- **What needs the key gives an error of its own**, `BlobError::ContentKeyMissing` (`KVError::ContentKeyMissing` at `open_mls_state`). Everything else goes
  on. **What a host can rely on:** the names of these two kinds; what they carry, a `KeyMissing` with `what` (`the content master` or `the content KEM
  identity`) and `how` (`HowMissing::NotFound`, `CannotBeRead { file, at }`, `UnderAnotherMaster`); and the two doors below. After new keys,
  `open_mls_state` gives `KVError::ContentMasterMadeAnew { made, remedy, source }` for a file of the old master that is not back. The words of the texts are
  not a contract. A private note that is put meanwhile is kept as a row without its words (BLOBS.md, section 4b).
- **The host hears of it first:** `Signal::KeyMissing`, right behind `AtOpen` or when it is met, and `News::keys_missing`.
- **What there is to judge by:** `Engine::evidence_of_missing_keys()` says how many facts can be read, which others cannot and whether they lie in the
  same file, and whether records were lost besides. A checksum finds damage and not who did it; but one damaged record among whole ones is
  not what a disk does by chance. `places` has the kind of the damage and its direct neighbours where this open's walk met it; with an index that was
  kept an open does not read that part of the log, and then it is empty. When the record was last read whole nobody keeps.
- **`Engine::bring_back_content_master(row)`**: the host puts the old one back from a copy. It is refused if it is not this store's, as far as the pair
  shows it. Then all is as before. **To be able to do it the host has to keep the master's row from before:** `key_kind`, the key in base64, and
  the descriptor (`ContentMasterRow`). In Rust it reads it through `Engine::backend()` with `BlobStorage::load_or_init_content_master_row`; no door is
  made for it, and Python has none. The pair needs no copy of its own as long as its record is there, for it is sealed under the master.
- **`Engine::make_new_content_keys()`**: the host orders new ones for those that are missing. One write with both records, so a cut leaves both or none. Then `Signal::NewKey` and `News::new_keys`, at every later
  open too. What was sealed before stays shut until the old master is back; the rooms' kept state too; and the host signs a new `identity:occurrence` row with the new public
  halves (`Engine::local_identity_aggregate`), since peers wrap for the old pair until then.
- **Nothing is written over.** An ordered key lies behind the old place: at the number of the newest statement when it was made, then the time. The last
  one is in use. Lost facts do not take that number back, and a clock that is set back does not either. (A plain 1, 2, 3 would not do: after a second
  loss nobody sees that there was a 1.) Known gap: two losses, no statement taken between them, the clock set back, and the older key restored.
- **The old master comes back after new keys were ordered.** The new one still counts. The content keys that the old one wrapped are wrapped anew under
  the new one (`wrap_anew_from_old_masters`), so the old words open again and no reader has to know of two masters. Cost: every wrapped key is
  read once, and one of the old master's is written once; 512 at a time under the lock. A cut leaves some of them for the next call, and every open says how many are left: `News::unfinished`, by the
  name of the door that ends it. An open counts them by reading every wrapped key, until a call came to its end and noted it.
- **An old record that reads whole again beside a new one** (the fault was not the disk's) is said by `NewKey::old_is_there` at every open, and
  `Engine::wrap_anew_from_old_masters()` does the same for it.
- **What does not come back with it:** what peers wrapped for the old pair and send now (the readers take one pair, in `src/ask`).
- **The graph and the agent's records are found by names with the master in them.** So when a master is ordered or put back, each gets its name under that one,
  before the master is kept, and a cut is mended by the next call of either door (AGENT.md, section 15). What an agent forgot is not known by its name until the
  row that says so opens again: it is counted as an answer of `agent_record_versions`, and `agent_graph_sync(true)` mends it.
- **The hardware's master:** its record says only that it is the hardware's, and the same key is derived again. Where the pair opens under it the record is
  written anew and told as mended; nobody has to decide that, for no key changes. No seed is made for it. Run with a stand-in for the hardware's
  key, not with hardware. Where the pair is missing too, nothing proves that it is the same key, and the host is asked.
- **What the second read covers:** a fault on the way from the system to this program. Not one in the system's own copy of the page in memory, for the second
  read can come from the same copy, and not one of the disk.

**The kept state of rooms (`Engine::open_mls_state`) is not in this store.** It is a SQLite file of its own at a path the host names, and only
its key comes from the content master. So nothing this store loses reads there as "this node is not in the group". While the master is missing its open
says so; under a new master it gives `KVError::ContentMasterMadeAnew`, with what the open itself said as its source. No byte of the file changes, and
with the old master back it opens, also beside a new one: each file stays under the master it was made with (`tests/ceg_lost_keys.rs`). Not run: a hardware master, and a damaged file of rooms: damage there is SQLite's to
tell, and this store's news says nothing of it.

**A node starts also where a whole log is lost** (`begin_lost_anew` is on). The store sets the files of that log aside in its folder and begins it anew.
`Signal::LogLost` and `News::logs_lost` say which log, which files, and what it means: with the statements every erasure is forgotten, so an erased
statement that comes in again is taken as new; and the files set aside may hold text that no erasure reaches. Every open tells of the loss
until the host calls `Engine::remove_files_set_aside(log)`, which says that it is judged and removes the files; also where no file of the log was left
(`a_node_starts_though_a_whole_log_is_lost` in `tests/ceg_shell.rs`).

**The index breaks while the node runs** (`News::index`, `Signal::IndexBroke`): the store makes it again from the log, and other calls wait meanwhile, some 13 seconds
with 1,000,000 rows (part D's number). If that fails twice, whatever needs the index is an error, "the index is broken", and never "not there"; the rest
goes on, and `Engine::index_try_again()` is the remedy when there is room again. If ids of damaged statements went with the index, no delete goes on until the host has seen that number of losses. If names of lost facts went with the index, `records_lost` turns true while the
node runs; an answer of a call that was under way at that moment is not counted. Read, not run here: the store has the tests.

Nobody makes again yet what could be made again. For who writes a test: `for_tests::say_facts_were_lost(folder)` puts a closed store into
the state and loses nothing, `for_tests::lose_fact(folder, key)` loses a fact, `for_tests().may_have_lacked("<read>")` is the count.

## What a host is told

**What a host does at its start:** take `Engine::store_signals()`, then read `Engine::store_news()` once, and again at each signal. Both give `None`
for SQLite and Postgres.

**The signals** are a queue (`tokio`'s unbounded channel). The store only puts small messages into it, so no code of the host runs in the store,
and a host that is slow or gone holds nothing up. Whoever takes a receiver late finds every message since the open in it. There are few:

| message | when |
|---|---|
| `LogLost { log }` | a whole log was lost and is begun anew |
| `Unfinished { work }` | a work over the whole store did not come to its end; the news says how much is left |
| `StoppedForWrites` | the store takes no writes any more until the node is started anew; reads go on |
| `IndexBroke` | the index broke while the node ran |
| `AtOpen { records_lost }` | this open found damage, or facts are lost, now or since an earlier open |
| `OpenedWithoutRoot` | the engine's start put no genesis, for statements are damaged or their log was lost. At every start, until a root is in force |
| `DeletionWaits { read }` | a deletion for good was held up, the first that rests on this read |
| `KeyMissing { what }` | the content master or the pair is missing, and what needs it waits for the host |
| `NewKey { what }` | the host ordered a new key for a missing one, now or before this open |
| `Mended { what }` | the store mended something by itself. Today only `the index`, when an open made it again |
| `Answered { read, errs }` | before the first answer of a direction that may be wrong |
| `Damaged { kind }` | the first damaged record of a kind is met |

Each message is sent once in an open, so a queue that nobody reads holds one for each kind of fact and a few more
(`a_queue_that_nobody_reads_stays_short`). The channel is the lead's decision; the Edge session has nothing between a host and this door.

**The news** (`News` in `mod.rs`) is the evidence, as data:

| what | about it |
|---|---|
| `records_lost`, `records_lost_since` | the state, and when the store first wrote it down (the time of its file, which a copy may change) |
| `statements_lost` | signed statements were lost, and nobody can name them. It stays, like `records_lost` |
| `losses` | how many losses without a name the store has counted, of records and of statements. More than seen before: something more was lost since |
| `logs_lost` | the logs that were lost whole, with the files that are set aside |
| `stopped_for_writes` | an error of the disk left the store not knowing what the disk holds: since when, and what it said. Also in `Engine::everything_lost()` |
| `index`, `index_broken_since`, `index_broke_at_open` | what the index met while the node ran; since when it is broken or being made; and why this open made it again |
| `opened_without_root` | the node may have had another root than the built-in one, and its genesis cannot be read or was in a lost log; since when (KEYS.md, section 11). It is written down, so it is said at every start until one finds a root in force |
| `keys_missing` | which key, and how: not found, there and not readable (with file and place), or under another master |
| `new_keys` | the keys the host ordered for missing ones; see above |
| `answers` | every line of the table above, with what mends it, the count and the time of the first |
| `damage_at_open` | the store's own word for the kind of damage, file, place, length, the statement or the fact if a head still says which, and what stands sound next to it as far as the open read. An open tells only of the part it reads; when the index is made again it reads all |
| `damaged` | the damaged records met since the open, by kind and with their keys, and what mends them. A damaged statement counts as missing until a peer offers it again |
| `unfinished` | works over the whole store that did not go through the last time they ran, with how many things they could not do and the first error: `withdrawal_sweep`, `takedown_sweep` (a notice that fails stops no other; which it is stands there, and why is in the log), `drop_held_row, at the open`. In the state "records lost" their reads go on and are counted like all others |
| `halts_in_force_anew` | the held halts that a question put in force again after their record was lost, and since when their time counts (KEYS.md) |
| `waiting` | the deletions that were held up, by the read they rest on |
| `mended` | what the store mended by itself since the open |
| `served_without_merged_receipts` | **the one exception from "damaged is never none"**: the statement is whole and signed, so it is served with the receipts it came with, at its first place (or, if the damage is met while the store is open, at the place the merge gave it, until the next open. ROWS.md, section 13). An error for its key would fail every page of the feed for ever |
| `bytes_without_record` | files of bytes that nothing names, with hash and length; `None` if it cannot be found out. None unless facts were lost. The backend removes none and takes none back in |

**`Engine::everything_lost()`** is for whoever has to judge, once the news tells of damage. The news has what the open read and what was met since; this
looks at the whole log and the whole index and has every damaged statement and record by name, also those that nobody has met, and says
whether more is lost that has no name. A lost record often has one now: the log knows how far it was confirmed, so it cuts nothing off that it had
confirmed, and the index names what is damaged there. It takes about 0.6 s with 1,000,000 statements, and changes wait meanwhile.

**Beside the news:** `Engine::purges_to_look_at()` lists the purges whose header does not fit their tombstones, or that have none, with what can be
done. `Engine::words_to_ask()` lists the withdrawn rows that wait for the person's word, and `Engine::bytes_left()` the bytes that were to go
and are still in a file, with why; `Engine::delete_bytes_left(hash)` is the word that they may go (BLOBS.md). The three lists read much, and are asked only when records were lost.

Not in it yet: the sound records beside a loss and their times, and the kinds that an older index still names there. The store does not tell them.

**A folder of a newer Persist** (`Error::Newer`) is refused at the open with the words "This folder was written by a newer
Persist. Nothing in it is damaged, and nothing was changed". Tested in `tests/ceg_shell.rs`.

**`tests/kept_memory.rs`** counts what an admitted row leaves in Rust's memory. The index of this store keeps up to 8 MB of
its pages there; SQLite keeps its pages in C, where the test does not look. So on SQLite the test says less than its name, and
on this backend it would count the pages. It opens the store with no cache (`CIRIS_CEG_INDEX_CACHE`, read only with
`ceg-under-test`) and so watches what Persist itself keeps, as on SQLite.

## What a row does whose statement is damaged

**It counts as missing for every reader, and the reader is not told.** The news names the statement once somebody has met it, and `damaged_statements()` says its row, its family and what it stopped. This is what the code does today (by part "rows"; read,
where nothing else is said):

- **Quarantine.** The marker does not count, and what it withholds is served.
- **A person's own word that they are a minor.** The person does not count as one, and may be announced.
- **Seats, membership, delegation, ownership.** Who may do or see what is decided without that row. A removal that is damaged removes nobody, and an admission that is damaged admits nobody.
- **Occurrences and their revocations, keys and their revocations.** A device or a key whose revocation is damaged is in use again; one whose record is damaged is not known.
- **Grants.** One that is damaged grants nothing, and one whose end is damaged goes on.
- **Removal requests, objections, windows, ballots.** The request, the word or the vote is not counted.
- **Files owed, builds, scoring, the accord's history.** The row is not shown.

**What the index still knows of such a row** (run: a marker with two people, a target and an answer). As long as the index is the one from before the damage: its family, its `sub`, its author, its signer, its target, and every row it names in any role. Not
the role of a name that is no target, not its state, its dates or anything else of its text. So "there is a mark of this family on this, and it cannot be read" can be said. **A reader learns it today only by putting two answers side by side**: these name the row,

| about | the read |
|---|---|
| a person: quarantine, a minor, membership, delegation, ownership | `edition2_rows_of_family`, with `edition2_rows_where` by `Sub`; for the author `edition2_rows_authored_in_family` |
| a device or a key | `edition2_rows_where` by `OccurrenceKey`, or by `Signer` for who signed |
| a room | `edition2_rows_where` by `RoomRoster`, for its membership records |
| a row: a takedown, an objection to a target | `edition2_rows_naming` with `target`; any other role `edition2_rows_where` by `Naming`, which does not say the role |

and `edition2_voices` gives nothing for it. `Over`, `OverIn`, `edition2_row_heads`, `edition2_statements_about` and `edition2_rows_naming` with another role leave it out: they read the text. No call says "unreadable" for it but `damaged_statements()`, which has the
row, its family, and whether it acts on another, and not on which.

**An index that is made again takes no whole row's standing away** (run): a takedown whose ruling had reversed it is void at its end as before, also when all kept proofs were lost with it and each statement was proven anew.

**After the index was made again nothing of this is known.** Only the ids of the statement and of its row are left, `damaged_statements()` says no family, and no list has the row.

## No tidying yet

**No code of a node calls `tidy_facts` or another tidying of the store**, and none does today: only a test in `footprint.rs` does. The
rule stands until the exact form of a tidying is in the store and the state "records lost" can be ended. A tidying of
damaged facts with leave can make a store say "facts are lost" though every key is there. `Damaged` from a tidying means: stop
and tell an operator. Nothing goes on "with leave" by itself.

**So a node on the new store gives no space back after erasures.** The bytes are zeroed and the files do not shrink. Who tidies,
and when, is not designed. It belongs to step 4's small disk at the latest.

## The script

`design/ceg-store/step2/shell.py` makes the frame from the text of SQLite's versions.

| command | what it does |
|---|---|
| `shell.py check` | names the functions that are new or written twice. Exit 1 if there are any |
| `shell.py write` | writes `traits.rs` anew, and adds a "not yet" to its group's file for each function that is missing. It never changes a function that is there |
| `shell.py engine` | in `src/engine.rs` and `src/engine/`: a third arm after each SQLite arm that has none |
| `shell.py list` | trait, function, group |
| `shell.py mirror COPY` | in another copy of the repository: every function notes its call and hands over to an SQLite backend |

**To move step 2 onto `v63.8.0`:** take the new tag, put the new files and the lines below on it, and run `check`,
`write`, `engine` and `cargo fmt`. A name the script does not know stops it, and it says which.

## Touched lines

Every line changed in a file that existed. Outside the tests in the last two rows lines were only added.

| file | lines | what and why |
|---|---|---|
| `Cargo.toml` | 24 | the features `ceg` and `ceg-under-test`; the dependency on `ceg-store`; two `[profile.dev.package]` entries, because the ones in `ceg-store` do not count here |
| `Cargo.lock` | 19 | `ceg-store` and `redb` |
| `src/lib.rs` | 6 | the `compile_error!` for `ceg` with Python |
| `src/store/mod.rs` | 3 | `pub mod ceg` |
| `src/engine.rs` | 366 | the third entry of `BackendDispatch`, `AuditDispatch` and `EngineMaintenance`; 94 arms, each beside its SQLite arm and made by `shell.py engine`; 4 lines in `set_backend_node_key_id`, which asks for each backend by name; the addresses and the switch in `build_backend` |
| `src/engine/*_doors.rs`, eight files | 39 | an arm in each of the seven `on_backend!`, and two in `claim_doors.rs` |
| `src/federation/mls_state_root_invariants.rs` | 6 | three arms. This is a test module of the library: without them no test of the library builds with `ceg` and `encrypted-kv` |
| `tests/withdrawal_key_speaks.rs`, `tests/withdrawal_waits_for.rs` | 4 | an arm in each |
| `tests/custody_receipts.rs`, `tests/ask_people_count.rs`, `tests/trace_run_kind.rs`, `tests/chunked_files.rs` | 27 | ten arms. These files are built only with Postgres, so they are in no run here; that they compile with `ceg` was checked once |
| `src/retention/mod.rs`, its tests | 39 | an arm, and two tests take any backend |
| `tests/`: `ask_moderation`, `content_grant_unprojected`, `directory_reader_node`, `erasure_room_key`, `erasure_stalled`, `grant_sealer`, `grant_standing`, `late_list`, `late_proof`, `own_copy`, `produce_drafts`, `steward_purge_v62` | 187 | the arms of kind (ii) below |
| `tests/`: `takedown_v62`, `erasure_floor_v62`, `erasure_second_device`, `common/erase_scene`, `piece_doors` | 253 | one search through the files for all of them (`common/on_disk.rs`), which goes into folders; `piece_doors` counts what the store holds and not SQL's tables |

One arm does not do what the SQLite arm does: `forget_addresses` in `tests/chunked_files.rs` sets the address of every
held statement to `NULL` with SQL. On this backend it fails with `ceg: this test reaches into SQLite: ...`. The new store
keeps no address beside a statement, so what that test wants (a row held before a migration) cannot be here.

`resolve_minter_sentinels_at_boot` got no arm. It mends rows that SQLite's migration V145 left, and this store never
has any, so `minter_sentinel_resolved()` answers true.

## What is not a function of the statement's bytes

Read, and in part tested: `ask::rows::decode_statement` makes an `AdmittedRow` from the bytes alone, and
`tests/ceg_shell.rs` uses it.

**In `AdmittedRow`:** every member comes from the bytes but `role`. No backend stores `role`, so nothing of an
`AdmittedRow` has to be kept beside the statement.

**What SQLite keeps beside a statement, and what the bytes cannot give back:**

| what | where in SQLite | in the new store |
|---|---|---|
| when this device first held the statement, in **microseconds** | `ceg_statements.first_held_us` | `Put::first_held`, which is the caller's number. The written function gives microseconds |
| its place in the order of admission, in microseconds, always rising | `admitted_us` | the store's number gives the order. But the cursor of `edition2_statements_since` is the pair (time, statement id), and Edge holds such cursors. And the place **moves** when receipts are merged, while a number never does |
| receipts of a later copy | merged into `bytes` | a fact beside the statement. See below |
| the generation: a random token and a count, new at every insert, update **and delete** | `ceg_generation`, `ceg_changes`, by triggers | in memory, by the backend. See below |
| that a statement's proof was checked, and under which rules | `local_voice_proofs` (rules as text) | `set_proof` (rules as a number). It is a cache there and here |
| that a blob was received under a row | `local_blob_received` | a fact |
| that a trust edge's root was carried | `local_root_edges_carried` | a fact |

**In the other planned values:**

| value | what is this device's own |
|---|---|
| `FoldRecord` | all of it but `family`: the tier and the door it first arrived by, its plane and slot, why it is held, what the evaluation read, since when |
| `KeyProjection`, `RevocationProjection` | nothing in the value. They are worked out from held records. The place in the serve order of the keys' table is given at the write |
| `GenesisWrite` | nothing. Its lists for the keys' projection and the occurrences are never filled today (`plan_keys` fills nothing since v62) |
| `PlannedOccurrence` | the place in the serve order, the history of the pair, the roster receipt (`landed`) |
| `PlannedBlob`, `PlannedDag`, `PlannedSeal` | scope, tier, author, room and epoch as the caller gave them, the pin and the counters of reads |
| `PlannedLocalAttestation` | all of it. It is a row of this device and not a statement |
| `PlannedTraceErasure`, purge executions, tombstones | all of it |

**Bytes are not always kept as they came.** `receipts::held_bytes` takes away the presented disclosures and what is no
receipt before a statement is kept. The ids are the same before and after. So "byte for byte" is true of a statement
without those two, which are most.

## What the store's API lacked for this layer

Found while reading, and answered by the lead and the store's parts. The state is that of `ceg-store/step1` at 7a7c0c1d.

1. **The bytes of a held statement can change, and `put` never writes a held one again.** SQLite merges the receipts of a
   later copy into the held bytes (`merge_receipts_sqlite`) and moves the statement to the end of the order. *Answer:* the
   receipts and the new place are one fact, with the statement's id as its key. Each read that gives bytes puts them in.
2. **Nothing in the store is the generation.** `feed` cannot say "changed since": an erased row keeps its number, so an
   erasure is not in what comes after a number. SQLite's generation changes at an erasure. *Answer:* the backend keeps it in
   memory: a new random token and a count at each change of a held statement and at nothing else, and the last 4,096
   changed rows. It begins anew at each open, and says "cannot say" to an older one. The token has to be new at **each**
   move, since the caches in `src/ask` find what they keep by the token alone.
3. **One voice could not be erased.** `put_edition2_genesis` drops single voices of a bundle by their statement ids
   (`drop_object_sqlite`). *Answer:* `erase_voice` is being built. The index has it; the log and the store's door follow.
4. **`put` did not say what was new.** *Answer:* it does now (`Kept`), and the function written here uses it.
5. A drop in SQLite leaves nothing of the row. In the store an erased row keeps its number, its names and its keys. So
   each read of this layer has to leave out what is erased. The index's newer reads do that already or say which.

## Two kinds of thing in one transaction

By reading each function of SQLite that opens a write transaction. "Statement" is the first log, "fact" the second,
"bytes" a piece. The store's `put`, `erase`, `change` and the pieces are commits of their own, and stay so.

**A statement and facts:**

| function | what is written together |
|---|---|
| `put_edition2_genesis` | rows and bundle voices, and voices dropped. There are lists for the keys' projection and the occurrences, but nothing fills them today. All or nothing, and a test injects a fault before the commit |
| `drop_erased_row` | the row erased; its stub (what is kept of it); its fold record deleted |
| `drop_held_row` | the row erased; its fold record deleted |
| `purge_drop_tombstoned_row` | the row erased; its stub; its entry in the room's content |
| `purge_delete_tombstoned_statements` | the row erased, only while a tombstone names it: a fact read in the commit |

What is safe for each of these after a power cut is in `ROWS.md`, section 6 (the part "rows").

**Bytes and facts:**

| function | what is written together |
|---|---|
| `store_planned_blob` | the bytes; the room they belong to; the epoch they are sealed under. The tombstones are read in the commit |
| `store_planned_dag`, `store_planned_dag_over_held` | the bytes of each chunk and of the manifest; the links between them. The tombstones are read in the commit |
| `store_planned_seal`, `seal_stream` | the manifest's bytes; the chunks' links; the epoch |
| `store_planned_chunk_batch` | the bytes of a chunk; its place in the stream; the count for its epoch; the epoch |
| `delete_blob`, `delete_blob_unless_claimed`, `discard_trace_blob`, `tree_cache_delete_blob` | bytes deleted; the epoch and the rooms deleted; the children no other root has |
| `abandon_stream_floor`, `evict_selected_room_epochs` (`stream_dek_evict_room_chunks` asks it) | bytes deleted; the stream's chunks, counts and keys |
| `has_blob`, `get_blob`, `get_blob_range` | a read of bytes and its counter |

**Bytes and a statement:** `discard_trace_blob` deletes bytes only while no held statement states their address. The
look and the delete are one transaction, so a statement that is admitted meanwhile keeps its body. Nothing in the
store ties a piece to a statement in that way. `delete_blob_unless_claimed` does the same with a custody receipt,
which SQLite looks for among the attestations.

### Which order is safe for bytes

All of this is read, not run. The lead has made it the rule for the part "blobs".

**One rule covers every row of the two tables:** a blob is held if the **fact** of its row is there (its kind, size, scope,
tier, author; what is in `federation_blobs` beside the bytes), and never because the piece is there.

- **A write:** the pieces first, then **one** `change` with the blob's row and every other fact.
- **A delete:** **one** `change` that takes the facts away **and writes the note "this piece must go"** (`BLOB_GOING`). Then
  the piece, then the note. A delete removes the piece also when the fact is missing.
- **An open** always removes the pieces that have a note. A piece with neither a row nor a note it removes only if the
  store has lost no facts ("Records lost" above).

The note and the last two points came from the part "blobs" and are decided by the lead. My first version said that an open
removes every piece without a row. That deletes good bytes: if the log of facts is damaged or lost, every piece looks loose.

After a cut in a write a piece without a row is left. Nobody is served it, because each read asks for the row first. A write
that is tried again finds the piece (`put_piece` answers "held already") and writes the facts. The other order would leave
a row without its piece, which says "held" and serves nothing.

The rule needs the one lock of the backend around "look at the facts, then change them". SQLite's write transaction does
that today.

| function | the order | after a cut | what an open has to finish |
|---|---|---|---|
| `store_planned_blob` | piece, then one `change`: row, room, epoch | the same call does the rest | the piece without a row, if nobody calls again |
| `store_planned_dag` | every chunk's piece and the manifest's, then one `change`: all rows and links | the same | the same, for each piece |
| `store_planned_dag_over_held` | the manifest's piece, then one `change`: its row and the links. The chunks are looked at under the lock | the same | the manifest's piece |
| `store_planned_seal`, `seal_stream` | the root's piece and the children's, then one `change`: rows, children, epoch, links, "sealed" on each chunk of the stream | the same call seals again. It may say `EpochMoved` or `StreamMoved` then, which is an answer of today | the pieces |
| `store_planned_chunk_batch` | the pieces of all items, then one `change` for those that passed: rows, places, count, epoch, the stream's row | the same call does the rest. An item that is refused leaves its piece, which the call removes | the pieces of a call that was cut |
| `delete_blob`, `delete_blob_unless_claimed`, `discard_trace_blob`, `tree_cache_delete_blob` | one `change`: the row, the rooms, the epoch, and the rows of children that no other root has. Then the pieces | the blob is not held any more, but its text is still in a file. **The caller was not told that it is gone.** Called again, SQLite's answer would be "was not held" | **the pieces. For an erasure this is not tidying but the promise itself** |
| `abandon_stream_floor` | one `change`: "abandoned", the places, the counts, and for each sealed chunk its row, grants and epoch. Then the pieces | called again it answers "already", with an empty list of what was evicted. That can happen in SQLite too, if the cut comes after its commit | the pieces |
| `evict_selected_room_epochs` | one `change`: the rows of the chunks, "evicted" on the keys. Then the pieces | the next pass does not select these epochs again | the pieces |
| `discard_trace_blob` (bytes and a statement) | the look for a statement and the `change` under the one lock | as for `delete_blob` | the piece |
| `has_blob`, `get_blob`, `get_blob_range` | no bytes are written | a counter can be lost, and nothing else | nothing |

**What I cannot tell from reading:**

- Whether the counter of reads has to outlive a restart. As a fact it costs a sync for each read. **Decided by the lead:** it
  is kept in memory and written with the next change of that blob's fact, at a close, and now and then. Within one open it
  gives SQLite's numbers. The part "blobs" first finds everyone who reads it; if one decides an eviction or a limit by an
  exact count, it goes back to the lead.
- How long the walk at an open takes for a store with many files. It reads names only, but it is in the time of an open.
- Whether anything asks for a blob's bytes in the moment between the `change` and the removal of the piece. By this rule it
  is told "not held", which is the answer it gets a moment later.

**Several facts** in one transaction are many. `Store::change` does them in one commit, so they are no question.

## The count

### Where the backend stands

On the tag `v63.8.0`, all features but those that need Postgres, Python or a model, without `key_walk_needed`:

| commit | tests that take an address | pass on the backend as it is |
|---|---|---|
| 0139b029 | 1,087 | 952 |
| de4102fd | 1,088 | 1,008 |
| c8902fea | 1,090 | 1,026 |
| 76eb4fbb | 1,095 | **1,069** |
| 214dde61 | 1,095 | 1,069, the same |
| 9298c066 | 1,100 | **1,074** |
| a3d9e7b1 | 1,112 | **1,086** |
| 1dc11798 | 1,126 | **1,100** |
| e02aff66 | 1,169 | **1,143**; two more ran out of time under a second load, and pass alone |
| 2a638b15 | 1,176 | **1,150** |
| 39b1f7e7, the first on v63.9.0 | 1,244 | **1,214**; three tests of 63.8.0's rule for a second row of the same file and one of a waiting row failed too, and are mended since |
| **35674644, the first commit on the tag** | 1,251, `key_walk_needed` among them for the first time | **1,225** |

**Plain SQLite, without `ceg`, at the same 214dde61 (the code of e34a822c): 3,016 of 3,016 tests pass.** So what the parts changed in
`src/engine.rs`, `src/retention` and the tests does no harm to the build of today.

On the base before the tag the new backend had 18, 73 and 894 of about 960.

At each of them since 76eb4fbb every test that takes no address passes, and **no test stops at a missing function**. The 26 that did not pass then:

| why | tests |
|---|---|
| SQLite itself, kind (i) below | 10: those of the table there, now in `src/store/edition_upgrade_invariants.rs`, `sqlite_conn_model.rs`, `sqlite_upgrade_invariants.rs`, `src/retention` 2, `grant_row_upgrade`, `scan_columns_backfill`, `occurrence_plan`, `person_reads`, `relay_candidates` |
| they open a bare SQLite backend beside the engine | 2: `bootstrap_hints_follow_acceptance`, `directory_reader_node` |
| they are in `src/ask` and asked the engine for its SQLite store by name. **They have their arm since `dfefeefe7`**: the two files are tests, in them the store is now the one that the engine has, and no line of a rule moved | 10: `content_grants_invariants` 6, `disclosures_invariants` 4 |
| **tables that step 5 takes out**: traces and the audit, which this backend does not keep | 4 in `src/retention`: `archive_audit_range_preserves_chain`, `archive_audit_range_rejects_multi_tenant`, `backfill_moves_admission_but_not_the_producer_timestamp_606`, `delete_traces_older_than_caps_rows` |

**Who writes what is left**, of the functions that a door reaches (group c, `step2/NOT-YET-DOORS.md`). Part S keeps this table; a part
that is free asks for its next lines.

| functions | who | state |
|---|---|---|
| dial hints 4 | agent | written |
| `store_space` | blobs | written |
| `fold_slot_held`, `fold_slot_rows`, `put_scope_blob`, `get_scope_blob` | blobs | written |
| on the way of `receive_and_persist` 1: `list_identity_occurrences_by_occurrence_key` | agent | written |
| on the way of `receive_and_persist` 8: `resolve_identity_for_occurrence`, `admission_community_key_ids`, `admission_family_key_ids`, `lookup_community`, `lookup_family`, `list_identity_occurrences_for`, `list_signed_identity_occurrences_for`, `list_identity_occurrence_revocations_for` | nobody | **a way by the code that an error of today's Persist shuts**: they are behind `admission::owner_of`, which is an error on every backend (ROOM-TRACES.md) |
| `drop_held_row`, `purge_delete_tombstoned_trace` | erase | written |
| `storage_summary` | blobs | written |
| `accord_skips`, `note_accord_skip`, `clear_accord_skip` | rows | after its threads test |
| `record_hard_case`, `list_hard_case_events`, `community_dek_set_retain_past_epochs`, `community_dek_retain_past_epochs` | agent | written |
| `execute_attestation_query`, `list_canonical_withdrawals` | agent | written: always "none", as on SQLite |
| `get_attestation`, `list_attestations_referencing`, `key_edition` | nobody | not reached through `Engine` when sent through on SQLite |
| `blackhole_` 5 | agent | written |
| trace reads 4, detection events 3, aggregation tiers 3, fountain content 5, storage budgets 3 | part S | **refused by name**, see below |

**Before anybody writes one of these, something is sent through its door on SQLite, and it is written only if that reaches it.** The part "agent"
did the sending for twelve of them (`step2/DOORS-2.md`, `tests/ceg_doors_2.rs`).

**What this store does not keep, it refuses by name** (`not_kept` in `mod.rs`): "this store keeps no fountain content: such rows are not
statements of the CEG". `Engine::keeps_tables()` says it beforehand, and no such call is noted in `CIRIS_CEG_NOT_YET`. The rule for which answer:

- **What writes or reads such rows is an error.** "None" would be true, but a caller takes it for "looked, and there is none": a scoring
  (`src/ask/scoring.rs`) would count no people for an agent whose traces it was sent, and a publisher would think that its content has faded.
- **"0 deleted" is an answer too**, and says "all is cleared". So `delete_traces_older_than` is an error: a host that frees its disk by age asks it until
  fewer than a batch are gone. So are `archive_audit_range` and `lookup_audit_archive`; until the second commit on v63.9.0 they gave an empty archive.
- **Who says something else has a reason, by name, in `src/store/ceg/not_kept.rs`.** A test finds each function of the backend that answers without
  asking the store, and is red if it neither refuses nor is in that table. Among them: the parts of an erasure answer 0
  (`delete_traces_for_agent_id_hash`, `purge_delete_tombstoned_trace`), for it must not end for want of rows, and so does what removes fountain content,
  which nobody can write.

**The tables that step 5 takes out.** This backend keeps neither trace rows (`trace_events`, `trace_llm_calls`) nor the audit's
entries. A trace that comes in a batch is a statement: the statement and its bytes are kept, and the answer is "taken", with 0 rows
inserted. **On this store such a trace has no row, and nothing removes it by age.** `ask::scoring::trace_holding` counts the statements,
`ask::blobs` looks whether one names some bytes, `present` reads its owner. `Engine::delete_traces_for_agent_id_hash` takes the bytes of all traces of an agent
away; the signed statement stays, on SQLite too. `ask::scoring::people_count`
asks for the trace rows first, and is an error here. `storage_summary()` gives the real length of all files of the store and 0 rows for each table.
This node's own trace, `keep_trace_local`, has no statement and is refused by name before anything is done.
`record_entry` is an error, "this store keeps no audit". A host can ask with `Engine::keeps_tables()` (KEYS.md, section 5d).

**What a test does not reach a host can.** Edge's own suite on 4ff2008d met `put_dial_hints`, which no test here had asked for. So
the functions that are left are sorted by who can reach them, in `step2/NOT-YET-DOORS.md` (`callers.py`, from the compiler's
own list of calls): (a) nothing calls it, (b) no door reaches it, (c) a `pub` function of `Engine`, `ask`, `present` or `edition2` does.

That does not say that the backend is done. 298 of the 483 functions still answer "not yet", by name in `step2/NOT-YET.md`
(`shell.py not-yet`); no test that takes an address reaches them. Edge's own suite may.

`count.py now NOTES LOG` makes the number and the list of missing functions. The sorting is by the error each test gives.
The rest of this chapter is how the list of functions was found, before a part was written. The mirror it speaks of was
last built at 0139b029; since then the backend itself says more than the mirror did, and it is not kept up.

### Passes, and does not show what its name says

In one process two engines on one folder have one open store (`shared.rs`). Another process is refused. So these tests pass and show
less here than on SQLite:

| tests | the name says | what runs here |
|---|---|---|
| `tests/agent_records.rs`: `on_one_database::two_agents_on_one_sqlite_file` (does not pass yet) | two processes on one database, which the tag promises (`src/engine/agent_doors.rs`, "TWO PROCESSES ON ONE DATABASE") | one process, one open store. **Two processes on one store are refused.** The lead takes this to the owner |
| `tests/founding_record_voices.rs`: 3 `..a_store_opened_again` | a store is read whole when it is opened again | the first engine is still there, so nothing is opened and nothing comes from the files |
| `tests/owner_two_first_records.rs`: 9 `first_..`, `second_..`, at the stage "reopened" | the same | the same. The test itself says that it is no cold read, on SQLite either |
| `tests/silence.rs`: `the_answer_survives_a_restart` | an answer outlives a restart | the other person's engine has the store open all the while |

**Each of these 13 could mean what it says**, tried in a throwaway copy where no store is shared, so that an open is refused while
another engine has the folder: all 13 passed. `founding_record_voices` drops `w.store` before the second open; `owner_two_first_records`
drops `store` and `nb.engine`; `silence` puts the other person on a store of its own. The tests are not changed; that is for step 3.

The other tests of the 25 that need the shared store put two nodes or persons on one store to save a second one, and mean no more
than that: `tree_cache_evict` 5, `build_blob_flow` 1, `first_key_served` 3, `erasure_floor_v62`, `erasure_keeps_unpresentable`,
`silence` 1. That a store is there after a close and an open is shown by `tests/ceg_shell.rs` and the parts' own tests.

### Known differences

| what | SQLite | here |
|---|---|---|
| `blob_first_seen_ms` | the system's clock | the host's clock |
| a damaged statement | the read of the list or of the whole store is refused | it is missing until a peer offers it again, and the others are read; a call that deletes says so or holds the delete back, as there (`tests/silence.rs`, `tests/scan_index_review.rs`) |
| a second process on one store | allowed | refused |
| the end of a purge that a loss of power cut in the middle | the host has to ask `Engine::purge_finalize` again | the next takedown sweep ends it, for the store has the record that the host had asked and was let; it is judged anew (`the_members_remove_a_reported_row`, `a_stewards_purge`) |
| the end of a purge for which the disk refused a delete | the host asks again | the same: the next sweep |
| a takedown is lifted after the disk refused one of its deletes | that delete is rolled back, so what it named is there again; what went before it is gone | what the store wrote down as gone stays gone, also where its bytes could not be removed; the rest is there again. For a file the name goes first (`src/ask` cuts a row's words, then its bytes, each in a write of its own, on both stores), so it has its bytes and not its name. The row is in `Engine::disclosures_wanted_since`, as after every lift of a takedown that was carried out, on both; the statement with its name, put again, makes all as before (`a_name_that_went_before_a_lift_is_wanted_and_can_be_given_again`; the scene is `a_takedown_is_lifted_while_its_close_is_open` in `tests/beside_open_close.rs`) |

### How the list was found

**The shell alone could not give the list.** Every test that takes an address asks for `edition2_generation` first, so
on the empty shell each one stops there. The first run said that one function stops 902 tests, and nothing about what
comes after it. So the script can also make a **mirror**: a throwaway copy of the repository where every function notes
its call and hands it over to an SQLite backend. There a test goes its whole way, and all it reaches is noted.

The mirror also tests the frame: the blocks, the arms, the addresses and the switch. Of 961 tests that take an address
892 pass through it. The other 69 fail for reasons that are in the tests, below. No other test fails.

Measured on 2026-12-28 on Linux, 4 cores, at commit 75e438d and this branch. The features were all those that need neither
Postgres nor Python (`scrub-ner` left out too, since it loads a model from the network). `key_walk_needed` was not in
these runs, because its one test takes about 20 minutes. It passes on SQLite, and its functions are not in the count.

| tests that | |
|---|---|
| take an address | 961 |
| take an address and pass on the mirror | 892 |
| take an address and fail on the mirror | 69 |
| take an address and pass on the backend as it is | 18 |
| take an address and were not run on the backend as it is | 0 |
| take no address | 1866 |
| take no address and fail on the mirror | 0 |
| pass on SQLite and were not run on the mirror | 0 |
| do not pass on SQLite here | 0 |

- The 69 that fail on the mirror: all but one ask the engine for its SQLite backend by name (`sqlite_backend()`, or an entry of
  the list), and get none. They are sorted below.
- The last one is `i1858`: `open_encrypted_kv` refuses the engine's own database file. On this backend it refuses
  nothing. The same rule for a folder would be "no file inside the store's folder". Nobody has written that yet.
- The tests of `tests/piece_doors.rs`, the doors for Edge, came with a later merge. They were run by themselves on SQLite,
  on the mirror and on the backend as it is, and are in the tables. 18 of the 20 fail on the mirror: they count rows in
  SQLite's own tables, to see that nothing is left. On this backend that question needs an answer of its own.

### The tests that reach into SQLite, in three kinds

The sorting is by reading. There are **80** such tests, and not only the 69 that fail on the mirror. **11 more pass
there because the mirror still has an SQLite file**: they open that file themselves. On the real backend there is none, so
they will fail. So of the 961 tests that take an address **881 can pass on the new store as they are written.**

| kind | tests |
|---|---|
| (i) it tests SQLite itself, and has no meaning on the new store | 10 |
| (ii) it tests what Persist does, and asks for the SQLite backend by habit | 37 |
| (iii) it needs a twin written for the new store | 33 |

**(i) SQLite itself**

| test | what it tests |
|---|---|
| `src`: `store::edition_upgrade_invariants::sqlite::i1954b_the_engine_open_deletes_an_edition_one_store` | the open deletes an SQLite store of edition 1 |
| `src`: `store::sqlite_conn_model::host_profile_tests::i1817_the_engine_open_honours_single_process_end_to_end` | readers, locking mode, WAL, mmap |
| `src`: `store::sqlite_upgrade_invariants::a_full_older_store_opens_in_pieces_and_after_a_kill` | migrations in pieces |
| `src`: `retention::tests::storage_summary_counts_a_foreign_table_with_no_instant_1156_sqlite` | tables of the database |
| `src`: `retention::tests::storage_summary_names_every_table_with_real_bytes_767` | tables of the database, `dbstat` |
| `tests/grant_row_upgrade.rs`: `v310_applies_over_held_slots_sqlite` | migration V310 |
| `tests/scan_columns_backfill.rs`: `rows_held_before_the_columns_are_read_at_the_open` | the columns of migration V309, filled at an open |
| `tests/occurrence_plan.rs`: `the_owner_read_uses_the_author_index_on_sqlite` | which SQL index a query uses |
| `tests/person_reads.rs`: `the_page_read_uses_both_key_indexes_on_sqlite` | which SQL index a query uses |
| `tests/relay_candidates.rs`: `the_page_read_is_an_index_search_on_sqlite` | which SQL index a query uses |

**(ii) By habit.** Each calls a function of a trait, or one that takes any backend, and got the backend by the name
`sqlite_backend()`. **27 of the 37 have their arm now.** They pass on SQLite and on the mirror, and on the backend as it is
they fail with the name of the function that is missing. **The other 10 wait for step 3**: they are in `src/ask`
(`content_grants_invariants.rs`, `disclosures_invariants.rs`), and that folder is left alone until then, also its tests,
because 63.9.0 changes it at the same time. So **908 of the 961 can pass on the new store now**: the 881 and these 27.

| where | tests |
|---|---|
| `tests/takedown_v62.rs` | 1: `takedown_on_sqlite`. Its search for erased text goes into the store's folder now |
| `tests/ask_moderation.rs` | 2: `sqlite_a_removed_report_cuts_the_small_file_it_names`, `sqlite_an_undefended_report_writes_the_tombstone` |
| `tests/content_grant_unprojected.rs` | 1: `an_unprojected_content_grant_is_counted_once` |
| `tests/directory_reader_node.rs` | 1: `sqlite_engine_reads_a_node_key_over_several_bundles` |
| `tests/erasure_room_key.rs` | 2: `a_missing_row_about_the_voice_holds_the_delete::sqlite`, `a_voice_that_left_deletes_nothing::sqlite` |
| `tests/erasure_stalled.rs` | 4: `a_notice_by_a_key_with_no_standing_deletes_nothing_on_sqlite`, `a_second_devices_notice_is_the_holders_on_sqlite`, `a_stalled_row_about_the_signers_key_holds_the_delete_on_sqlite`, `a_stalled_row_about_the_voice_of_the_signers_room_key_refuses_the_delete_on_sqlite` |
| `tests/grant_sealer.rs` | 4: `a_slots_provenance::sqlite`, `content_at_self_by_a_stranger::sqlite`, `content_in_a_family::sqlite`, `content_owner_is_the_blobs_writer::sqlite` |
| `tests/grant_standing.rs` | 1: `sqlite_a_later_bundle_that_drops_the_grants_signers` |
| `tests/late_list.rs` | 1: `a_late_list_row_lets_held_rows_conclude` |
| `tests/late_proof.rs` | 1: `a_grant_projects_when_the_record_lands::sqlite` |
| `src: ask::content_grants_invariants` | 6: `cascade_sqlite_a_device_whose_add_completes_later_reads_what_was_shared_first`, `cascade_sqlite_a_family_note_reaches_a_newly_seated_member`, `cascade_sqlite_a_removal_that_never_took_effect_makes_no_key_returned`, `cascade_sqlite_a_returned_device_is_not_given_earlier_content_by_itself`, `cascade_sqlite_a_row_with_text_and_note_carries_both_disclosures`, `cascade_sqlite_a_self_note_reaches_the_second_device` |
| `src: ask::disclosures_invariants` | 4: `i2610_sqlite_a_chat_messages_words_are_minted_blind_and_travel_to_members`, `i2610_sqlite_a_self_rows_disclosure_is_sealed_at_rest`, `i2610_sqlite_a_withdrawal_drops_what_its_familys_descent_names`, `sqlite_the_withdrawal_sweep_cuts_a_held_withdrawal` |
| `src: engine::tree_cache_listing_tests` | 1: `a_blob_kept_again_stays_listed_sqlite` |
| `src: retention::tests` | 2: `archive_audit_range_rejects_multi_tenant_sqlite`, `backfill_moves_admission_but_not_the_producer_timestamp_606` |
| `tests/own_copy.rs` | 1: `the_rule_is_safe_on_sqlite` |
| `tests/produce_drafts.rs` | 2: `a_files_bytes_follow_its_row_and_a_withdrawal_cuts_them`, `parked_file_bytes_are_kept_when_their_row_lands` |
| `tests/steward_purge_v62.rs` | 3: `steward_purge_counted_on_sqlite`, `steward_purge_unreadable_reversal_on_sqlite`, `steward_purge_waits_on_sqlite` |

**(iii) A twin**

| test | why |
|---|---|
| `src`: `federation::mls_state_root_invariants::i1858::i1858_encrypted_kv_is_its_own_file_with_the_callers_root_sqlite` | the engine's own database file is refused as a key store. The twin: no file inside the store's folder |
| `src`: `federation::mls_state_root_invariants::i187_sqlite_a_v49_store_under_a_software_row_opens_as_legacy_hardware` | writes the row of the content master with SQL |
| `src`: `federation::mls_state_root_invariants::i187_sqlite_hardware_row_without_a_seed_refuses` | the same |
| `src`: `federation::mls_state_root_invariants::i187_sqlite_no_row_initialises_it_and_reports_its_kind` | reads that row with SQL, since the trait makes one when it is asked |
| `src`: `federation::mls_state_root_invariants::i187_sqlite_software_row_opens_as_software` | writes the row with SQL |
| `src`: `retention::tests::archive_audit_range_preserves_chain_sqlite` | reads the audit log with SQL |
| `src`: `retention::tests::delete_traces_older_than_caps_rows_sqlite` | writes 20 traces with SQL |
| `src`: `retention::tests::observation_prunes_are_bounded_and_age_ordered_767` | writes peers with SQL |
| `src`: `retention::tests::transport_prune_spares_assertions_and_takes_stale_observations_776` | writes destinations with SQL |
| `tests/erasure_floor_v62.rs`: `a_withdrawal_leaves_nothing_of_the_withdrawn_on_disk` | asks whether the WAL still has to be cut. Its search through the files goes into folders, so that half can stay. Written |
| `tests/root_edge_gate.rs`: `sqlite_an_edge_off_the_anchors_line_concludes_nothing_unless_carried` | runs a migration's `INSERT` for edges held before it |
| `tests/scan_advance.rs`: `an_advanced_scan_is_the_whole_read` | deletes a row with SQL |
| `tests/scan_index_review.rs`: `the_reviewed_reads` | writes a cycle of names, deletes a row and damages one, with SQL |
| `tests/silence.rs`: `a_damaged_row_does_not_keep_a_healthy_device_silent` | damages a held statement with SQL |
| `tests/first_start_cost.rs`: `proofs_run_again_once_after_the_rules_moved` | writes other rules beside the kept proofs with SQL |
| `tests/piece_doors.rs`: 18 of its 20 tests | they count the rows in five tables of SQLite, to see that nothing is left. Their search through the files goes into the folder of the store and finds a text that is there, so that half can stay |

What the twins need below every door is in `src/store/ceg/for_tests.rs` (`backend.for_tests()`): put, read and delete a fact,
erase a row, put a loose piece, damage a held statement, count what the store holds.

### How far a count by tests goes

- **396 of the 477 functions are reached by no test that takes an address.** No such test can say whether they are
  right. Edge's suite (`StorePort`) may reach more; run with `CIRIS_CEG_NOT_YET` set, it says which.
- What SQLite's version of a function calls inside itself is not noted. I read the bodies of those that are reached. They
  add three functions: `purge_put_execution` needs `store_purge_execution`, `load_or_init_content_master` needs
  `load_or_init_content_master_row`, and `manifest_blob` needs `get_blob`.
- A test counts as "has all it reaches" if each function it called in the mirror is in the groups named. That is worked
  out, not run.

### The groups

| group | functions in it | reached | tests that reach it |
|---|---|---|---|
| rows | 30 | 28 | 959 |
| keys | 111 | 3 | 755 |
| fold | 31 | 5 | 248 |
| erase | 23 | 9 | 798 |
| sealed | 67 | 8 | 737 |
| blobs | 62 | 22 | 150 |
| rest | 128 | 6 | 6 |
| audit | 7 | 0 | 0 |

| when these groups are written | tests that have all they reach |
|---|---|
| none | 1 |
| rows | 47 |
| rows + keys | 47 |
| rows + keys + fold | 143 |
| rows + keys + fold + erase | 204 |
| rows + keys + fold + erase + sealed | 767 |
| rows + keys + fold + erase + sealed + blobs | 886 |
| rows + keys + fold + erase + sealed + blobs + rest | 892 |
| rows + keys + fold + erase + sealed + blobs + rest + audit | 892 |

| when all groups are written but this one | tests that have all they reach |
|---|---|
| rows | 1 |
| keys | 188 |
| fold | 667 |
| erase | 145 |
| sealed | 206 |
| blobs | 773 |
| rest | 886 |
| audit | 892 |

### How many functions a test asks for

| groups a test asks | tests | functions a test asks: least, middle, most |
|---|---|---|
| 0 | 2 | 0, 0, 0 |
| 1 | 50 | 2, 3, 4 |
| 2 | 108 | 5, 10, 16 |
| 3 | 51 | 6, 13, 22 |
| 4 | 546 | 15, 18, 24 |
| 5 | 174 | 16, 24, 39 |
| 6 | 30 | 21, 27, 37 |

Most tests ask for functions of three to five groups at once. **Only `rows` has tests that pass by that group alone (47).** For each test the
number of functions of each group is in `design/ceg-store/step2/tests/asks.tsv`.

### In which order

The order that lets the most tests through soonest. The first 23 functions are worth more than all the others together.

| written next | functions so far | tests that have all they reach |
|---|---|---|
| `edition2_changed_since`, `edition2_first_held_each`, `edition2_generation`, `edition2_objects`, `edition2_row_heads`, `edition2_rows_authored_in_family`, `edition2_rows_naming`, `edition2_rows_of_family`, `edition2_rows_where`, `edition2_statement`, `edition2_statements_about`, `edition2_voices`, `list_disclosure_seals`, `note_voice_proofs`, `purge_row_stub`, `purge_tombstone_notices`, `purge_tombstoned`, `put_edition2_statement`, `upsert_edition2_key_projection`, `voice_proofs` | 20 | 455 |
| `edition2_statements_since`, `fold_held`, `put_edition2_genesis` | 23 | 636 |
| `lookup_public_key` | 24 | 658 |
| `put_fold_record` | 25 | 673 |
| `list_settled_edition2_roster_proposals` | 26 | 687 |
| `root_edges_carried` | 27 | 701 |
| `edition2_rows_at_address` | 28 | 714 |
| `edition2_subs_of_family` | 29 | 721 |
| `purge_execution` | 30 | 728 |
| `disclosure_seal_of`, `edition2_rows_addressed_to`, `edition2_rows_of_key`, `edition2_rows_open_of_key`, `get_at_rest_grant`, `get_blob`, `load_or_init_content_master`, `note_blob_received`, `put_disclosure_seal`, `store_planned_blob` | 40 | 792 |
| `has_blob` | 41 | 807 |
| `blob_received_under`, `dag_streams_naming` | 43 | 823 |
| `tree_cache_note` | 44 | 829 |
| `delete_blob`, `edition2_first_held_us`, `put_erasure_execution` | 47 | 841 |
| `purge_put_execution` | 48 | 845 |
| `put_edition2_object` | 49 | 849 |
| `fold_held_page` | 50 | 852 |
| `blob_head`, `dag_manifests_of_chunk`, `drop_erased_row`, `stream_positions_of_chunk`, `tree_cache_touch` | 55 | 866 |
| `disclosure_seal_rows_at`, `get_at_rest_grant_row`, `replace_at_rest_grant` | 58 | 872 |
| `edition2_statement_ids_since` | 59 | 874 |
| `removal_ack_put`, `removal_acks_among` | 61 | 878 |
| `tree_cache_delete_blob`, `tree_cache_entries`, `tree_cache_forget` | 64 | 884 |
| `list_attestations` | 65 | 885 |
| `manifest_blob` | 66 | 886 |
| `purge_drop_tombstoned_row` | 67 | 887 |
| `revocations_for_subject` | 68 | 888 |
| `latest_stream_sth`, `store_planned_chunk_batch`, `store_planned_dag`, `store_stream_sth`, `stream_chunk_at`, `stream_manifests` | 74 | 890 |
| `dag_chunks_of_manifest`, `stream_chunks` | 76 | 891 |
| `clear_active_halt`, `fold_state`, `get_active_halt`, `set_active_halt` | 80 | 892 |

### Each function that is reached

| function | group | trait | reached by | first for |
|---|---|---|---|---|
| `edition2_generation` | rows | FederationDirectory | 959 | 959 |
| `edition2_objects` | rows | FederationDirectory | 959 |  |
| `edition2_voices` | rows | FederationDirectory | 912 |  |
| `voice_proofs` | rows | FederationDirectory | 873 |  |
| `edition2_statements_about` | rows | FederationDirectory | 853 |  |
| `edition2_rows_where` | rows | FederationDirectory | 842 |  |
| `put_edition2_statement` | rows | FederationDirectory | 842 |  |
| `edition2_first_held_each` | rows | FederationDirectory | 841 |  |
| `edition2_rows_naming` | rows | FederationDirectory | 832 |  |
| `edition2_row_heads` | rows | FederationDirectory | 811 |  |
| `edition2_changed_since` | rows | FederationDirectory | 793 |  |
| `note_voice_proofs` | rows | FederationDirectory | 782 |  |
| `purge_tombstone_notices` | erase | FederationDirectory | 779 |  |
| `purge_tombstoned` | erase | FederationDirectory | 777 |  |
| `upsert_edition2_key_projection` | keys | FederationDirectory | 754 |  |
| `list_disclosure_seals` | sealed | FederationDirectory | 737 |  |
| `edition2_rows_of_family` | rows | FederationDirectory | 499 |  |
| `purge_row_stub` | erase | FederationDirectory | 322 |  |
| `edition2_statement` | rows | FederationDirectory | 272 |  |
| `fold_held` | fold | FederationDirectory | 241 |  |
| `put_edition2_genesis` | rows | FederationDirectory | 239 |  |
| `edition2_rows_authored_in_family` | rows | FederationDirectory | 218 |  |
| `note_blob_received` | rows | FederationDirectory | 136 |  |
| `store_planned_blob` | blobs | BlobWriteStore | 136 |  |
| `edition2_statements_since` | rows | FederationDirectory | 132 |  |
| `get_blob` | blobs | BlobStorage | 102 |  |
| `has_blob` | blobs | BlobStorage | 99 |  |
| `disclosure_seal_of` | sealed | FederationDirectory | 75 |  |
| `edition2_rows_at_address` | rows | FederationDirectory | 67 |  |
| `put_disclosure_seal` | sealed | FederationDirectory | 58 |  |
| `purge_execution` | erase | FederationDirectory | 47 |  |
| `load_or_init_content_master` | sealed | BlobStorage | 45 |  |
| `get_at_rest_grant` | sealed | BlobStorage | 44 |  |
| `blob_received_under` | rows | FederationDirectory | 39 |  |
| `lookup_public_key` | keys | FederationDirectory | 37 |  |
| `delete_blob` | blobs | BlobStorage | 26 |  |
| `put_erasure_execution` | erase | FederationDirectory | 24 |  |
| `list_settled_edition2_roster_proposals` | fold | FederationDirectory | 23 |  |
| `blob_head` | blobs | BlobStorage | 21 |  |
| `dag_streams_naming` | blobs | FederationDirectory | 20 |  |
| `edition2_rows_addressed_to` | rows | FederationDirectory | 19 |  |
| `edition2_rows_open_of_key` | rows | FederationDirectory | 19 |  |
| `root_edges_carried` | rows | FederationDirectory | 19 |  |
| `put_fold_record` | fold | FederationDirectory | 18 |  |
| `latest_stream_sth` | blobs | BlobStorage | 17 |  |
| `store_planned_dag` | blobs | BlobWriteStore | 17 |  |
| `store_stream_sth` | blobs | BlobFloorStore | 17 |  |
| `stream_manifests` | blobs | BlobFloorStore | 17 |  |
| `dag_manifests_of_chunk` | blobs | FederationDirectory | 16 |  |
| `purge_put_execution` | erase | FederationDirectory | 16 |  |
| `stream_positions_of_chunk` | blobs | BlobStorage | 16 |  |
| `edition2_first_held_us` | rows | FederationDirectory | 14 |  |
| `edition2_rows_of_key` | rows | FederationDirectory | 13 |  |
| `disclosure_seal_rows_at` | sealed | FederationDirectory | 11 |  |
| `store_planned_chunk_batch` | blobs | BlobFloorStore | 11 |  |
| `tree_cache_note` | blobs | TreeCacheStore | 11 |  |
| `tree_cache_touch` | blobs | TreeCacheStore | 10 |  |
| `drop_erased_row` | erase | FederationDirectory | 8 |  |
| `stream_chunk_at` | blobs | BlobStorage | 8 |  |
| `edition2_subs_of_family` | rows | FederationDirectory | 7 |  |
| `get_at_rest_grant_row` | sealed | BlobStorage | 6 |  |
| `replace_at_rest_grant` | sealed | BlobStorage | 6 |  |
| `tree_cache_entries` | blobs | TreeCacheStore | 6 |  |
| `fold_held_page` | fold | FederationDirectory | 4 |  |
| `put_edition2_object` | rows | FederationDirectory | 4 |  |
| `removal_acks_among` | rest | RemovalAckStore | 4 |  |
| `tree_cache_delete_blob` | blobs | TreeCacheStore | 4 |  |
| `tree_cache_forget` | blobs | TreeCacheStore | 4 |  |
| `dag_chunks_of_manifest` | blobs | BlobStorage | 3 |  |
| `edition2_statement_ids_since` | rows | FederationDirectory | 3 |  |
| `removal_ack_put` | rest | RemovalAckStore | 3 |  |
| `stream_chunks` | blobs | BlobStorage | 3 |  |
| `clear_active_halt` | rest | FederationDirectory | 1 |  |
| `fold_state` | fold | FederationDirectory | 1 |  |
| `get_active_halt` | rest | FederationDirectory | 1 |  |
| `list_attestations` | rest | ReadEngine | 1 |  |
| `manifest_blob` | blobs | ManifestBlobs | 1 |  |
| `purge_drop_tombstoned_row` | erase | FederationDirectory | 1 |  |
| `purge_mark_finalized` | erase | FederationDirectory | 1 |  |
| `revocations_for_subject` | keys | FederationDirectory | 1 |  |
| `set_active_halt` | rest | FederationDirectory | 1 |  |

## The proposal for the parts

The groups in the files already follow the count. Against the plan, `keys` lost what is sealed to a file of its own,
`sealed.rs`, and got the key projection from `fold`. The reason: the projection writes what `lookup_public_key` and
`revocations_for_subject` read. The seals of private words went to `sealed.rs` too, since a seal is written together
with a grant.

| part | files | functions reached | functions in all | why together |
|---|---|---|---|---|
| 1. rows | `rows.rs`, `rule.rs` | 28 | 30 | nothing passes without it. It has the generation, which the store cannot give yet |
| 2. what is worked out | `keys.rs`, `fold.rs` | 8 | 142 | key projection and fold records: facts only, and few of them are reached |
| 3. erasing | `erase.rs` | 8 | 23 | the look through the files after each. It waits for the lead's answer on "two kinds in one transaction" |
| 4. bytes and what seals them | `blobs.rs`, `sealed.rs` | 30 | 129 | `sealed` is needed early: `list_disclosure_seals` alone stands before most tests |
| 5. the rest | `rest.rs`, `audit.rs` | 6 | 138 | six small functions. Part 2 or 3 can take them |

So **four parts are enough for every test that takes an address**, and part 1 should come first by some hours: until
`edition2_generation` and the reads are in, no other part sees a test of its own pass. Until then a
part whose functions keep and read only what is their own can run its tests on a mirror where its group stays as it is
(`shell.py mirror COPY sealed`). That does not work for `erase` and for whatever reads statements.

The functions that nothing reaches should stay "not yet" until a caller shows itself. The error names the function, so
a caller cannot miss it. Many of them are among the 177 that step 5 takes out.

## The rule for a part, to hand over word for word

1. Your files are the ones of your group in `src/store/ceg/` (table above) and new files beside them. You may read all else.
2. Never touch `src/ask`, `src/ffi`, `ceg-store/`, `scripts/`, `.github/` or `src/store/ceg/traits.rs`. A test file is not
   yours to change either. If you need something from the store, write to the lead which call you want and why. The
   store's sessions build it.
3. Replace the body `not_yet("...")` and leave the name and the arguments as they are. Reach the store only by
   `self.store("<name>", move |store| ...)`. When no `not_yet` is left in the file, take its first `allow` line away.
4. Give SQLite's answer, also where it looks wrong, and write the case down. No rule about who may do what goes in here.
5. Facts that are worked out from statements are written after them, all others before. The first line of a read is that
   what is erased is left out. `backend.for_tests()` goes past the backend: what you keep in memory is not told of it.
6. You need a space for a new kind of fact: ask the shell (session_01RmimP6jeuBFiQU32mE2FxR) for a line in `spaces.rs`,
   with its name and one sentence. You need a statement found by one key more: ask the part "rows"
   (session_01RmimP3PsvJsU5xrPyiptaP) for it in `rule.rs`. Say in your next report what you asked. The lead is asked only
   if the owner says no, or if two parts want the same thing differently.
7. Build with `CARGO_PROFILE_DEV_DEBUG=0` and one `target/`. While you write: `cargo check --features "sqlite ceg"`.
8. Your tests: `CIRIS_CEG_NOT_YET=/tmp/notes cargo nextest run --no-fail-fast --features "sqlite test-anchor ceg
   ceg-under-test" --test <file> ...`. In `step2/tests/asks.tsv` you find the tests that ask for functions of your group.
9. In the notes each line is: function, process, test, thread, program. `@address` is no function: a store was opened. So
   `grep -v '^@' /tmp/notes | cut -f1 | sort | uniq -c | sort -rn` says what still stands in the way, and whose it is.
   To search a store's files for a text a test uses `tests/common/on_disk.rs` (`found_on_disk(folder, &marks)`).
10. Before you report: `shell.py check` says "0 new, 0 twice"; clippy with `-D warnings`; the whole suite once with
    `-E 'not binary(key_walk_needed)'`, and no fewer tests pass than before. Break your code once for each test you add.

## One merge that is a squash

The part "blobs" at bce0a2c7 (the slot of a blob, the symbols that a host seals) came in as one commit and not as a merge: sentences
of `BLOBS.md` were taken out before it, on the lead's word.

## A store that is left alone notes how far it goes

What a call has confirmed is safe without it. But the store's own word of how far its logs go is up to 32 commits behind, and it has no clock. So the
backend calls `Store::note_the_end` when nothing was written for 2 seconds (`QUIET` in `quiet.rs`); at an orderly stop it flushes, which does that too. The
first write after a rest starts a thread, which ends with the note, so a node at rest has none. While a node writes without a pause none comes from here. If
it fails, `News::unfinished` says so until one goes through.

**What one costs:** two syncs, and 96 bytes where one of the two logs was written to, by `how_much_the_note_writes` (`blobs/tests.rs`, by hand): the same
after a burst of 1, 5, 30 or 60 statements, with 100 held and with 17,000 (an index of 17 MB). 0.3 to 1.3 ms on this cloud machine, whose syncs are fast;
not measured on a phone. Before the store had this call it was a flush of the index too: 73 KB for one statement with 100 held, 781 KB for 60 with
17,000 held.

Not on a store that leaves nothing behind, nor on the simulated disk of the power-cut tests, whose operations are counted.

**What can wait is written then too** (`later.rs`). Some changes of facts may be lost in a crash, for they can be made again, and are not worth a
sync: `store.later(..)`. They wait in memory and go with the next change of facts, whoever makes it, in the same commit; or before this note, or at
the end; or by themselves when 4,096 wait. **That last one is the only case in which a read waits for a sync**: the one that proves the 4,096th statement since the
last change of facts writes them all, in 4 commits. No read of the store sees them meanwhile: ask `store.waiting(space)` first and the store after it. For one key the
last word counts. The first who use it are the proofs of statements: a proof kept in the index alone was made again with another outcome when only the index was
lost.

## When the index is made again because the rule reads otherwise

**The index is made again when the rule reads otherwise, and not with every release of CIRISVerify** (part "rows"; more in `step2/ROWS.md`, sections 19 to 22). Guards 1 and
2 (a hash of what the rule reads from 138,865 statements; a hash of the source it uses of CIRISVerify) are the nets for a change of the rule. The look at an
open is the third and catches what the first two cannot know of, a store written by another build. The check that counts: CIRISVerify's own decoder was put
back by hand to that of 26.1.0, and both hashes turned red. The look at an open is small (about 5 ms, 10 to 25 where
the files are not in memory) and misses much. Beside the work each build looks once at every statement of the log. If one is missing the host is told, and answers may lack
rows until it opens the store again; that open makes the index again. The pass counts what it cannot decide, a statement further than 20,000 down a list: none of 17,000,
978,086 of 1,000,000 in a store that is one single chat, and with 333 chats of 3,000 nearly all too, but these under the list of their family alone: each is there under its room and its other
keys. `News::index_look` says how far the pass is and how many were undecided, by kind of key. So it is no strong net for a large store. Not written yet: a note "this node has had a root"; without it an
engine that has none in force reads the whole store at its start (1.5 to 1.9 s with 1,000,000 statements). It costs once for each build 2.4 s with 17,000 statements, 206 s and 20 GB of reads with
1,000,000 in one chat, and 686 s and 43 GB in 333 chats; from a cold disk some 12 GB of it come (`step2/ROWS.md`, section 22). With many chats 23 of 173,891 writes beside it waited longer than 50 ms, 7 of them longer than 100 ms, each
of those 7 for a sync. Guard 2 asks `cargo metadata` where CIRISVerify's source is and fails where there is none, so a run that takes built tests
to another machine without it is red with the feature `ceg`.

## The upkeep that a host's clock asks for

`EngineMaintenance::Ceg(..).maintain()` gives the room of erased statements and of replaced facts back to the disk (`upkeep.rs`). **Nothing else does.** A
host that matches on `EngineMaintenance` needs an arm for `Ceg` once it switches the feature on.

- **When:** where a quarter or more is dead, as SQLite's `maintain` does; of the facts at least 4 MB too, one segment, for each step writes needed facts again.
- **Bound:** a call looks at 4 segments of statements (64 MB each) and the next goes on behind them; where nothing was erased since the last round it looks
  at none. 1,000,000 statements of 3 KB are some 50 segments: 13 calls, three and a quarter hours at one each 15 minutes. Changes take turns with it: one look or one step
  is the longest that a change waits, and then it is let in.
- **How long a put waits**, measured with 1,000,000 rows of 3 KB and 100,000 facts of 200 bytes, one of three rows erased in the first 200,000, one put each
  millisecond (`upkeep.rs`, `how_long_a_put_waits` and `.._on_sqlite`, by hand; release build, virtual disk of a cloud machine, files in the system's memory, one run):

  | beside | took | longest wait of a put |
  |---|---|---|
  | nothing | | 0.23 s (the next longest 0.05 s) |
  | the first `maintain()`, with tidying of facts | 2.5 s | **0.29 s** |
  | the second and third, statements alone | 1.4 s, 0.6 s | 0.12 s, 0.08 s |
  | reading one segment of statements (`usage`) | 0.06 s | 0.06 s |
  | reading all facts (`usage_facts`) | 0.08 s | 0.07 s; it grows with the facts |
  | one step of tidying facts (`tidy_facts`) | 0.27 s | 0.26 s: all of the step |
  | SQLite's `maintain()` with its VACUUM, as many rows, one of three deleted | 30.2 s | **30.2 s: all of it** |

  Not measured: how long a read waits, files that have to come from the disk first, a phone.
- **The last segment of statements is never tidied.** So a store with less than 64 MB of statements does not get smaller, whatever is erased, and up to one segment
  of dead room can stay for good. Up to a quarter of each other segment can stay too.
- **A full disk is no error:** `skipped_reason` is SQLite's `free_space_low`, with the bytes needed and free. **Damage** stops the tidying of its segment only;
  `News::unfinished` and `Signal::Unfinished` name it.
- **Expired rows:** a key that ended 180 days ago goes from the read model, as on SQLite, and its signed record stays. Telemetry, incidents and the
  secrets' access log are not kept here, and are not in the report.
- `vacuum_substrate()` does the same for all segments at once. `prune_audit_chain` and the retention policies are "not yet": nothing in this crate calls them; the 0.7.11 candidate of the Server does not either (the lead's look).
- **Seen:** 2,000 rows of 1 KB with 1,500 erased and 300 facts replaced ten times, with small segments: 4.18 MB before and 1.93 MB after, in 4 calls. Power cuts in a
  tidying are step 1's proofs (`store_cuts::a_power_cut_loses_nothing`, with both kinds of tidying, and `proof_beside::a_cut_in_an_erasure_beside_a_tidying`), and are not
  written again here.

## What a read writes, and what it does when the disk takes none

**A read does not fail because what it notes cannot be written** (`disk_takes_none`: the disk is full, or failed, or the store has stopped for
it). All reads of `src/store/ceg` were looked through (read, by every place that writes); these write besides their answer:

| read | what it writes | on a full disk |
|---|---|---|
| `tree_cache_touch`, before `file_bytes` | when a list in the cache was used last | the time stays as it was, and the bytes are given |
| `has_blob` | bytes that a takedown names and that have no row are taken away | "no", for there is no such blob. The bytes go with the next upkeep, or at the next open; `News::unfinished` tells of them until then |
| `purge_execution`, of a damaged header | the header made again from its notice, and a note of it | the header is given and not kept: the next who asks tries again |
| `purges_to_carry_out_again` | the same, for members' removals | the list is given, and the next call looks for the headers again |
| `load_or_init_content_master_row`, where the record of the hardware's key is lost | the record | the key is given; it is still in the news as missing |
| `note_voice_proofs` | proofs that were made by a read | they wait in memory. `src/ask` goes on whatever this says |
| `load_or_init_content_master_row`, `load_or_init_content_kem_identity`, the first time on a device | the new key | **an error, and it stays one**: a key that is not kept would be lost with all that is sealed under it. Nothing was sealed yet |

**Two questions about bytes, and who asks which.** `has_blob` asks whether bytes are held and can be given: "no" also while bytes that were
to go still lie in a file. `Waits::nothing_is_left` asks whether they are gone. **The close of a purge asks the second** (`purge_mark_finalized`),
whoever calls it, for "final" says that the bytes are gone. While one lies there the purge stays open and the answer is `false`, no error;
the upkeep or the next open takes the bytes.

**A purge is final when its bytes are gone, and a sweep ends only a purge whose end the host asked for and was let.** `Engine::purge_finalize` is the asking. `src/ask`
judges it, and before anything is deleted the store writes a record beside the header (`asked` and the notice's id): the first read of the tombstones of that notice in that call
is the word that it was let. A refusal writes none. If the disk does not take the record, the call is an error and nothing is deleted. The record stays as long as the
header, or until the host asks again and hears `voided` ("not settled" and "waiting" change nothing): **its newest question counts**, so after that no sweep ends the purge, also not if the members remove the row once more, and the host has to ask
(`the_hosts_newest_question_for_an_end_counts`). `purges_to_carry_out_again` gives the purges that have it and are not final, and `Engine::takedown_sweep` asks `ask::takedown::finalize` for each again, which judges
anew: a notice that was lifted in between is void. The store writes "final" for none by itself. SQLite's sweep ends no purge either whose end nobody asked for, but for a
takedown that destroys on receipt, which each sweep carries out until it is final, on both.

**A purge whose header was damaged** is made again from its notice as "not final". With the record it is carried out once more. **Without it no sweep ends it, also
where records of this device were lost and nobody can know whether the host had asked**: to wait is not for ever, and to delete is. What it takes down is withheld all the
while. It is in `News::purges_made_again` (`to_ask_for`) and in `Engine::purges_to_look_at` (`OpenAgain`, `AskForItsEnd`) until the host asks and is let, or says that it has looked
(`Engine::purge_was_looked_at`); it stays open then, and whether its content is given is for the rule to say, as before.

**What a host has to do:** ask `Engine::purge_finalize` for each purge after its window until the header has a `finalized_at`; that a call returned without an error does not say
that the purge is final. `News::unfinished` tells of bytes that lie there still. It tries the removal itself first, so where the disk takes it the purge closes at once.
It looks at the bytes that the purge names, and at every removal that this store has not finished, for a steward's purge names rows and not their bytes.
Where a withdrawal wants the same bytes and the disk refuses that delete, the withdrawal has its own note, and its sweep takes the bytes; the purge is not begun by it. The host
may hold an end back for a reason that nobody reads here yet (a legal hold, #1081).
Where the answer is `voided`, the act is over or answered since, and no sweep ends the purge any more. Call `Engine::purge_was_looked_at`, so that the news stop telling of a purge that waits for the host. If the act comes into
force again, ask again.

All 24 calls of `has_blob` in the crate (read, 2026-12-29, without tests) ask the first, and none has a way to ask the second:

| asks in order to | calls | where |
|---|---|---|
| keep bytes that come, or say that they are here | 9 | `disclosures::keep_set` 2, `chunks::put_manifest`, `chunks::put_chunk`, `content_grants::keep_sealed` 2, `blobs::keep`, `trace_blob_floor`, `engine/piece_doors` |
| tell what is here | 9 | `chunks::holdings`, `chunks::owed_files`, `blobs::has`, `blobs::manifest_blob_rows` 2, `blobs::own_manifest_here`, `blobs::manifest_blob_not_held`, `engine/own_copy_doors`, and `takedown::finalize` for whom bytes were kept |
| delete them | 6 | `disclosures::cut_words`, `chunks::cut_stream` 2, `blobs::cut_blob_unless_kept`, `blobs::drop_trace_bodies_of`, `steward::finalize_settled` |

Those that delete pass over bytes of which it says "no". Such bytes are an unfinished removal, which the store finishes by itself. 

**A withdrawal's header says "final" before its bytes are gone; from that instant they are given to nobody, as long as the withdrawal can be read, and the sweep of
withdrawals takes them.** Where the withdrawal itself is damaged that does not hold: see "Known" below. `execute_cut`
(`src/ask/disclosures.rs`) writes the header with `put_erasure_execution` and then deletes with `cut_words`, one `delete_blob` for each address: two transactions and
more on SQLite too (read). With the header, in the same change, the new store notes that bytes are to go after it (`cut` and the notice's id).
A node that ended between the two finds the note at its next open and `News::unfinished` tells of it. `Engine::withdrawal_sweep` deletes the bytes, and takes away the note of each withdrawal
that it settled, if the note was there when it began; a note whose withdrawal cannot be read, waits or fails stays and is told. Nothing but a withdrawal writes such a note
today (read): `execute_cut` also takes a notice as its act, and nobody in the crate calls it so; a takedown cuts words without a header of their own. **Known:** a
file's bytes are served again while three things hold together: the withdrawal's own statement is damaged, in the time between its header and the delete, and no peer
that has it has mended it yet. Only the file's words have a tombstone, and nothing says any more that it was withdrawn; `Engine::damaged_statements` names the withdrawal. Step 3
closes it in `src/ask`: the bytes get their tombstone with the header. Where the sweep could not note that a withdrawal is carried out, the news say so
(`noting that withdrawals are carried out`), and the next sweep, which settles it again, does it. **The
upkeep does not take these bytes**, for whether another row keeps the same ones is judged in `src/ask`, and the header names all addresses, also those that stay. A
delete that the disk refused is another matter: there it was judged, so the upkeep takes the rest.

**SQLite differs, and neither is at fault:** there a full disk makes `has_blob` itself fail, for it notes when a
blob was read, and the close of a purge fails with it.

`stream_chunks`, and a read of bytes whose piece is gone, take the lock of the writers and write nothing. Left as they are, by the lead:
`halt_in_force` and `accord_history`, which write the halt's record first, on SQLite too.

## When the runtime ends under a write

**A write is whole inside one piece of blocking work**: its look, its commits, their syncs and its notes in memory are one closure of `CegBackend::statements` or `store`. A
closure that waits for a thread when the runtime is dropped is run to its end before the drop returns (tokio 1, seen); one that is asked for after that never begins, and
the caller panics with "blocking task cancelled by runtime shutdown". So nothing is half, and the lock of the store is free when the drop has returned and nobody else
has the backend (`tests/ceg_erase.rs`, `a_runtime_that_ends_leaves_no_write_half`). No write and its sync, or its note, are in two closures. Five calls make **several whole
writes in several closures**. What a kill between two of them leaves, and who ends it (read, but for what the tests of cuts of these calls show):

- `make_new_content_keys`: the names of the graph and the agent's records can be half made, and no key is replaced; a read by such a name is an error and no "none", the news
  say so, and the host's order given again, or the old key brought back, ends it.
- `bring_back_content_master`: the key is back, and some of what it wrapped is not wrapped anew; the next open tells of it, and `Engine::wrap_anew_from_old_masters` ends it.
- `wrap_anew_from_old_masters`: some wrapped keys are done and some not, and each opens under one of the two keys that are kept; the next call goes on.
- `purges_to_carry_out_again`: some damaged headers are made again and some not; the next takedown sweep looks at all of them once after each open.
- `maintain`: some segments are tidied and some not, or bytes that were to go lie there; both are in the store's own notes, and the next call goes on.

What waits for the next change of facts (`later.rs`) is
written when the store is let go.

## Which tests that count were run without their damage

A test that says "so many times something was lost, and each time it was told" holds nothing if its floor is reached with no damage at all. So for each, the damage
was taken out and the test was seen to fail at its floor. Before a floor is set or lowered this is measured under all sixteen `SHIFT`; where the
count is reached without the damage the scene becomes richer and the floor goes up.

- **The shell's:** 18 tests that rest on a full disk, a refused removal, a function that fails or a sync that fails: yes, all. `a_refused_change_moves_nothing` and
  `ceg_hurt_again`: yes, at the floor. `one_of_four_keeps_it`: 26 to 60 of 60 over 16 seeds, none without the meeting, and the floor is above 10.
  **Not tried:** `a_runtime_that_ends_leaves_no_write_half`, the test that damage stops one segment, the one of a folder with one note left.
- **The agent's, the blobs':** yes, all.
- **"erase":** yes; five were blind and are mended.
- **Keys and fold:** 35 door tests, yes, after a correction.
- **"rows":** yes, but **not tried:** `it_ends_when_the_store_is_closed`, `the_rule_reads_as_it_did`, `ceg_rows_genesis`.
- **"beside":** each counting test has a floor (the long run's are in `tests/beside/floors.txt`). Yes for the worlds of loss (facts, index, heads, seals, the headers
  of a steward's purge and of a withdrawal), the full disk, a planted difference, a store begun anew, a run that did little. **Not tried:** `every_planted_difference`,
  three kinds of takedown among the worlds of loss, the agents' run.

## Which words are trusted later

The store and this layer write words down and rest on them afterwards. What happens if such a word is lost (read, but where a test is named):

| word | if it is lost |
|---|---|
| "losses seen" | it waits again: the safe way |
| `statements-lost`, `facts-lost` | nothing tells and nothing waits: **the wrong way**, and step 1's to mend (`tests/ceg_hurt_again.rs`, `SHIFT=2`) |
| "root lost" | the start puts the built-in genesis; told as `unreadable_bundles` |
| "names under way" | told by `records_lost` only |
| STREAM_COUNT | it counts from 0, and more chunks than the cap can lie under one key; nobody names it |
| "a blob is held", and its file is gone | `has_blob` says yes and the read is an error |
| what is read off keys and revocations | it stands on what is there: safe |
| "this statement is proven" | bound to the statement's id, and **the id does not cover the signature**; so a statement that is written back has its signature proven again |
| the last numbers of peers, routes and purges | only ties are decided otherwise |
| "final" in a header | the one of "erase"'s words that is not to be trusted alone |
| `asked`, `again`, `cut`, `lost`, "looked", `ROWS_DROPPING` (`erase.rs`, `look.rs`) | they err to the safe side, or the loss is seen by other means |

## What is checked before a commit is named

- The whole suite in a build folder that nothing else uses, with nothing else building or running beside it. Two worktrees with one folder replace each
  other's test programs without a word, and a second load makes slow tests run out of time. Both happened.
- None fails, and each of the marked ones does (`count.py check`).
- Clippy with `-D warnings` on the library and all tests in three sets: with `ceg ceg-under-test`, with `ceg`, without.
- All tests built with a set that has Postgres (`postgres scrub sqlite test-anchor encrypted-kv secrets ceg ceg-under-test`). It was left out until 84ee84bf,
  and a test file did not build there. Nothing is run with Postgres, for lack of a server.
- `shell.py check`, and the lists made again.
- **All planted mistakes again, on the commit that is named.** That one was seen to fail once says nothing of later code: a plant of the log's own tests is
  not found any more since the log writes more words. The shell's are in `step2/plants.py`, with one build for all, some 20 minutes. Each part
  runs its own on that commit, each script in a build folder of its own that it removes, and the report names each that is not found. A plant whose place has moved counts as not run.

## The commands

Before a commit is named, clippy with `-D warnings` runs over the library and all tests in three sets of features: with `ceg
ceg-under-test`, with `ceg` alone, and without `ceg`. The middle one found tests that did not build, on 2026-12-28.

```
# the backend as it is, with the notes
CIRIS_CEG_NOT_YET=/tmp/notes cargo nextest run --no-fail-fast --status-level all \
    --features "sqlite test-anchor ceg ceg-under-test" --lib --test <file> ...
# the mirror
git worktree add /tmp/mirror HEAD && python3 design/ceg-store/step2/shell.py mirror /tmp/mirror
# the tables
python3 design/ceg-store/step2/count.py NOTES SQLITE_LOG MIRROR_LOG SHELL_LOG [--tests DIR]
```

The names of the tests of each kind are in `design/ceg-store/step2/tests/`.

**Time and disk**, 4 cores, one target folder:

| | build from nothing | `target/` | run |
|---|---|---|---|
| `sqlite test-anchor`, the repository's settings | 9 min 14 s | 40 GB | 26 min. `key_walk_needed` takes 20 of them, the last 15 alone |
| the same with `ceg ceg-under-test`, `CARGO_PROFILE_DEV_DEBUG=0` | 8 min 52 s | 20 GB | 75 s, since most tests stop at once |
| all features without Postgres and Python, `CARGO_PROFILE_DEV_DEBUG=0` | 7 min 17 s, with the dependencies built | 20 GB | 14 min 50 s without `key_walk_needed` |
| the same with `ceg ceg-under-test`, after the merges, every test file | 5 min 18 s, with the dependencies built | 22 GB | 77 s: 1,890 passed, 943 failed, which are the 961 that take an address less the 18 |

`CARGO_PROFILE_DEV_DEBUG=0` halves the disk and costs the line numbers in a backtrace. A part needs it, or two feature
sets do not fit.
