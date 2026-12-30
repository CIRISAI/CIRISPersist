# Step 4: moving a store over

The design, with the lead's decisions of 2026-12-29 in it (section 8). It moves the SQLite store of Persist 63.9.0 into the CEG store.

**How to read a claim.** "Ran" means that a script or test in `measure/` showed it. "Read" means read in the code and not run. A claim without a
mark is read. Line numbers are of 6e032ead (`ceg-store/s2-on-639`, on `v63.9.0-kernel16` at 82beaad3). The store crate is that of `ceg-store/step1`
at 03ab3d0d. `v63.9.0` is 240124d0. Its tree is that of 82beaad3, and `measure/tables.py` ran against the tag's migrations: 152 tables, every one in the list.

## Where step 4 stands (2026-12-30)

**The move is built for statements only. No real node can be moved with it:** a store with a row in any of the 39 tables of facts is refused by name (`Stop::NotBuilt`), and so is one with a row in the 2 that need a space of their own first (`Stop::WithoutPlace`). All work is on `ceg-store/s4-move`; nothing is anywhere else.

**Built** (sections 8a and 8b):

| part | where |
|---|---|
| the look that writes nothing | `src/store/moving/look.rs`, `tables.rs`; `examples/look_before_move.rs` |
| the move of statements: the copy, going on, the comparison line by line, the mark, the emptying, a rehearsal, going on without damaged rows by name | `src/store/moving/over.rs`, `old.rs`; `src/store/ceg/copy.rs`. Doors: `move_store`, `move_store_async`, `before_it_is_used` |
| the form in which the parts give their facts, with a test of its own; nothing uses it yet | `src/store/moving/facts.rs` |
| the wipe of a copy | `ceg-store/src/files/mover.rs`, feature `mover`. **It is in step 1** since 804b58d3 |
| what was left out, told at each open | the space `LEFT_AT_MOVE` (55), `News::left_at_move`, `Signal::LeftAtMove`, in `src/store/ceg/` |

**Not built:** the facts (these 41 tables, [FACTS.md](FACTS.md), not handed out yet; the part "erase" has worked out its three and tested them in a test of its own, 805c3ff7 on `ceg-store/s2-erase`), the pieces of blobs, layer 2 (the part "beside", `src/store/moving/answers.rs`), layer 3, the small file that keeps a move from being tried again after a difference.

**Tested, and by which count.** The head on this day has no whole run of its own. Its source of Persist's part is that of 84f6e728; only `ceg-store/`, texts, and `src/store/moving/facts.rs`, which nothing uses yet, came after.

| what | on which commit | count |
|---|---|---|
| Persist's whole suite, `sqlite test-anchor host ceg`, without `key_walk_needed` | 84f6e728 | 2,805 of 2,805 |
| the same with `ceg-under-test` (the new store) | 84f6e728 | 2,891 of 2,917. 24 are the known ones by name; one is `own_copy::a_row_that_waits_is_read_on_its_own_device`, announced by "on 63.9"; one went over 360 s and passes alone in 28 s (`store::ceg::blobs::tests::the_same_answers_as_sqlite`) |
| in these: `tests/move_over.rs`, `tests/move_look.rs` | 84f6e728 | 15 and 9, all pass |
| mistakes planted in the move, `measure/plants_of_the_move.py` | 84f6e728 | 47 of 47 seen |
| mistakes planted in the wipe, `measure/plants_of_the_wipe.py` | d76a0419 | 23 of 23 seen; `ceg-store/tests/mover.rs` 11 pass |
| the crate's whole suite with and without the mover | 192bfcef | 503 and 492 pass, 1 fails in each: a test with a time limit, with both suites running at once. Alone it passes 6 of 6. The lead's own run of the same files: 504 pass, none fails |
| power cuts under the files of both stores, `measure/power_cuts.sh` | 7b4910a7 | 2,186 of 8,747 operations of a move, all 466 of a rehearsal. On 84f6e728 again as a part of the planted mistakes, with every 20th of a move |
| the phone's shape, `measure/phone.sh` | fe7582cb | 17,000 and 100,000 statements, at most 59 MB of memory |
| clippy, library and the two test files, two sets of features | 84f6e728 | clean |

**Only read, or not tried:** see section 9. The most important: no phone, no Windows, no Mac for Persist's part, no store of a real node, and nothing about facts and pieces was run.

**The issue's boxes for step 4:**

| box | state |
|---|---|
| one way, going on where it was stopped, at any point | **in part.** Shown for statements: a kill at every step, 40 kills from outside, the power cuts above. Open for facts and pieces |
| every answer compared before the old file goes; until then nothing is deleted | **in part.** Nothing is deleted before the mark: shown. Compared is each line of the statements, both ways (layer 1). Asking every read of both stores (layers 2 and 3) is not built |
| a phone's shape: 17,000 rows, no folder for temporary files, a read-only root | **in part.** Shown on Linux with a volume in memory, for statements. No real phone |
| 100,000 rows | **in part.** Shown in the same way, for statements |
| a disk with too little room, which must leave the old store working | **in part.** Shown on the simulated disk, for statements: too little at the start, and full at nine points |
| what was erased stays erased | **in part.** Shown: no text of a statement is left in the old file, beside it, or in a wiped copy, and a statement that is not in the old store is not in the new one. **Open: the tombstones and purges are facts and are not moved yet**, so nothing would hold off a peer's copy of an erased row. The tests for each kind of erasure are not written |

No box is met as a whole.

**What it stands on:** step 1 at 84743ea8, step 2 on 63.9.0 at 6a0833f8 (`ceg-store/s2-on-639`), `v63.9.0`.

**To be done again on the new heads** (step 1's candidate is b42591d8; step 2's second commit comes after it). Not begun:

1. Merge both. Places where it met before: `lost.rs`, `mod.rs` and `spaces.rs` in `src/store/ceg` (the signal, the field of the news, space 55), `build_backend` in `src/engine.rs`, `OpenStore::on` (first `copy::refuse_a_copy`, then `copy::at_open` before all others).
2. Look whether `ceg_store::store::Opening` has a new kind of loss. `Copy::on` has to ask for each when it goes on with a copy; the last one, `statements_lost`, was found by reading only.
3. `ceg-store/tests/mover.rs`: its test `no_file_of_a_store_is_forgotten` says whether the store makes a file that the wipe does not know.
4. Both scripts of planted mistakes, both whole suites, clippy, `power_cuts.sh` and `phone.sh`, all on the one commit that is named for the merge.
5. The times of the four tests that `the_same_answers_as_sqlite` became, alone and beside others (the lead asked for them).
6. After CIRISPersist#1407: "beside" takes the reads that are gone out of its list (section 3).

**Open questions:** one process for each store (the owner's); what the Server's `config set` does with a store that is held (CIRISServer#1163); a home with an agent uses nearly all of the 46 tables that stay, so it does not move before those have another home (section 1, (e)).

## In short

- **The host runs the move at its start, before it opens an engine.** While it runs nobody else can use either store. So no row and no erasure can come in between.
- **The old store is the one in use until one row is written into it, the mark.** That commit is the moment of the change. An older Persist
  refuses a file with the mark (ran on 63.9.0). Before the mark the move writes nothing into the old file, but for the migrations that every start runs.
- **The new folder is only a copy until then.** Whoever opens the old store again wipes the copy first. So no text that is erased meanwhile stays in it.
- **All is compared before the mark**: each line of each moved table, and every read of the store for every argument there is. A difference stops
  the move, and the old store stays in use.
- **After the mark the old file is emptied before a node serves.** Otherwise an erasure in the new store would leave the text in the old file.
  So there is no way back after the mark. A rehearsal does all but the mark.
- **The host says which of the agent's, the lens's and the audit's tables it still uses through this engine.** One that it uses stops the move. What is in the others stays in the old file.
- Moving and comparing the statements took 14 s for 17,000 rows and 90 s for 100,000 on one cloud machine (ran). A phone was not measured. That was the first trial; the times of the built move are in section 8b.

## 1. What is moved

The migrations V300 to V320 make **152 tables** (ran, `measure/tables.py`). The runner adds `refinery_schema_history`. Every table is in exactly one list:

| list | tables | what the move does |
|---|---|---|
| (a) the log | 1 | each statement, in order of arrival |
| (b) this device's facts and bytes | 39 | each line becomes a fact, a piece, or a proof |
| (c) needed, and without a place in the new store | 2 | needs a space first. Until then a row there stops the move |
| (d) made again | 6 | not moved. What they answer is compared |
| (e) left open by the issue | 46 | stay in the old file |
| (f) nobody writes them in 63.9.0 | 58 | 7 are still read: a row there stops the move. The 51 others change no answer: deleted or kept by the host's word where they can hold text, else told |

**The rule: no row without an answer.** The move counts the rows of all 152 tables first. A table that it does not know stops it too.

### (a) Statements: `ceg_statements`

- **The bytes** go as the table has them. Each is decoded, and its statement id and row id must be those of the line. They are nearly always the bytes as they came: receipts of a later copy are merged into them
  (`src/federation/edition2/store.rs:299`), and presented disclosures were taken off before (`receipts::held_bytes`).
- **The order is that of `first_held_us`**, then of the id. The feed of the new store finds a cursor by halving and needs times that rise with the numbers
  (`src/store/ceg/rows.rs:865`). They do rise: a new statement gets the clock, or one more than the largest place held (`next_admitted_us`, `store.rs:52`).
  The move checks that they do.
- **The place in the feed is `admitted_us`.** It differs from `first_held_us` only where receipts were merged. There the fact `RECEIPTS` gets that place and the receipts
  (`src/store/ceg/held.rs:577`). So **cursors that Edge or an agent holds stay good**. Ran: with one statement in 100 merged and one in 200 deleted, the whole feed is
  the same on both stores, cursors included.
- The ids are read first, without the bytes. A sort of the texts would need a temporary file.

### (b) Facts and bytes

| SQLite's tables | the spaces of `src/store/ceg/spaces.rs` |
|---|---|
| `federation_blobs` | `BLOB`. Bytes kept inline become a piece, and SHA-256 of them must be the key. `access_count` and `last_accessed_at` are left out: nobody reads them (`BLOBS.md`, section 2) |
| `federation_blob_associations`, `federation_community_blob_epoch` | `BLOB_ROOM`, `BLOB_EPOCH` |
| `federation_dag_chunks`, `federation_manifest_children` | `DAG_CHUNK`, `DAG_OF_CHUNK`, `DAG_OF_STREAM`; `ROOT_CHILD`, `CHILD_ROOT` |
| `federation_streams`, `_stream_chunks`, `_stream_epoch_counts`, `_stream_sth` | `STREAM`, `STREAM_CHUNK`, `STREAM_OF_CHUNK`, `STREAM_COUNT`, `STREAM_HEAD` |
| `federation_blob_key_grants`, `disclosure_seals` | `BLOB_GRANT`; `SEAL`, `SEAL_AT` |
| `federation_content_master`, `federation_content_kem_identity` | `CONTENT_MASTER`, `CONTENT_KEM`, both under the first key (one zero byte) |
| `file_tree_cache`, `federation_scope_blobs`, `local_blob_received` | `TREE_CACHE`, `SCOPE_BLOB`, `BLOBS_RECEIVED` |
| `ceg_fold_state` with `ceg_fold_reads` | `FOLD` |
| `federation_keys` of edition 2, `federation_revocations` | `KEYS`, `REVOCATIONS`, with their places in the order of serving |
| `accord_active_halt`, `local_removal_acks`, `local_root_edges_carried` | `HALTS` (also a latch without a halt), `REMOVAL_ACKS`, `ROOT_EDGES` |
| `announced_peers`, `transport_destinations`, `ceg_dial_hints`, `blackhole_rules` | `PEERS`, `ROUTES`, `DIAL_HINTS`, `BLACKHOLE` |
| `federation_community_dek_epoch` | `KEEP_EPOCHS`: the number of epochs to keep |
| `purge_executions`, `purge_tombstones`, `purge_row_stubs` | `PURGE_NOTICES`, `PURGE_ORDER`, `TOMBSTONES`, `TOMBSTONED`, `ROW_STUBS` |
| `federation_attestations` | `ATTESTATIONS`: hard cases only |
| `local_agent_records`, `_record_views`, `_record_origins`, `_record_feed` | the seven `AGENT_` spaces |
| `cirisgraph_nodes`, `cirisgraph_edges` | `GRAPH_NODES`, `GRAPH_EDGES`, `GRAPH_EDGES_AT`. Their keys are made with the content master, so that is read first |
| `local_voice_proofs` | the index's proofs. A cache: without it each voice is proven once more |

- **The content master is copied as its row is, and never made.** The owner's rule: the store makes no replacement key by itself. If there is none and something is sealed under it, the move says so and
  goes on: it is so in the old store too. The room state (`Engine::open_mls_state`) is a file of its own. It is not touched, and opens because the master is the same.
- **The keys the host told are in no store** (`set_local_device_keys`, `src/engine/own_copy_doors.rs:114`): the host tells them at each start. The same is true of the node's own key, the gate and the caps (`src/store/ceg/settings.rs`).
- **Rows of a moved table that have no place** stop the move like list (f): a key of an earlier edition, an attestation that is no hard case, a signed route
  (`KEYS.md`, section 5c), an epoch above 0 in `federation_community_dek_epoch`.

### (c) Needed and without a place

| table | why |
|---|---|
| `ceg_accord_rescan` | `note_accord_skip` is on the way of the door for replicated statements (`src/store/sqlite.rs:3328`). A lost note means that a row of the accord that was passed over is not fetched again |
| `ceg_roster_proposals` | nobody writes it today, but `current_roster_heads` reads it (`src/federation/edition2/occurrence.rs:1118`), and an earlier release may have written it |

### (d) Made again

`ceg_row_names` and `ceg_room_rows` (the rule reads them from the statements), `ceg_generation` and `ceg_changes` (in memory; every reader takes "cannot say"),
`attestation_subjects` and `hard_case_events` (from the hard cases).

### (e) Left open: they stay in the old file

**A home that runs an agent uses nearly all of these groups, today and after the two pull requests that are open.** So by the rule below such a home does not move until these tables have another home. That is a fact for the order of step 4 and step 5; nothing here is built around it.

- [CIRISAgent#1513](https://github.com/CIRISAI/CIRISAgent/pull/1513) with [CIRISServer#1148](https://github.com/CIRISAI/CIRISServer/pull/1148) makes identity, consent, settings and memory signed records. Measurements, audit, summaries, adapters and models stay in the agent's own tables, in each place.
- What a host calls was read by step 5a in the Server (`next/0.7.10`, 1c4d8b28) and the Agent (`main`, f8699a22), by names of doors. Who writes a table was read here with `measure/writers.py`, by names of functions. Nothing was run, and "none found" is weaker than "called".

| | groups |
|---|---|
| **called by a host** | traces and the lens (Server and Agent), audit, secrets, tickets, certificates, token revocations, telemetry, and of the agent's work: tasks, thoughts, correlations, deferrals, incidents, creation ceremonies |
| **written inside a called door** | `merkle_leaves` and `merkle_sth_log` by `audit_record_entry`; `cirislens_secrets_access_log` by the doors of the secrets; the row counts of `trace_events_factor_rollup_1h` by the doors of the traces |
| **no caller found, but Python has a door** | `accord_public_keys` (`register_public_key`); `content_symbols`, to delete only (`evict_fountain_content_hard_delete`) |
| **no caller found, only a trait of Rust writes it** | `cirislens_maintenance_locks` (`try_acquire_lock`), `retention_policies` (`set_retention`), `storage_budget_installed` (`put_installed_storage_budget`), the fountain content (`put_fountain_content`, `put_aggregated_tier`), `cirislens_audit_archives` (`archive_audit_range`), `cirislens_derived_calibration_bundles` (`put_calibration_bundle`), `edge_detection_events` (`put_edge_detection_event`). The Server is written in Rust and can call these: to be looked for there by these names |
| **no writer found in this crate at all** | the four `cirislens_ledger_`; `cirislens_key_escrows`, `cirislens_pseudonyms`; of the agent's work `_scheduled_tasks`, `_feedback_mappings`, `_continuity_awareness`, `_identity_sequences`, `_occurrence_registry` |

- **Traces and the lens, 8:** `trace_events`, `trace_llm_calls`, `trace_thought_signatures`, the two `trace_events_factor_rollup_`, `cirislens_derived_calibration_bundles`, `cirislens_derived_detection_events`, `edge_detection_events`.
- **The audit, 4:** `cirislens_audit_log`, `cirislens_audit_archives`, `merkle_leaves`, `merkle_sth_log`.
- **Secrets, 6:** the four `cirislens_secrets_`, `cirislens_key_escrows`, `cirislens_pseudonyms`.
- **Tickets, certificates, token revocations, 3:** `cirislens_tickets`, `cirislens_wa_cert`, `cirislens_revoked_service_tokens`.
- **The agent's work, 12:** `cirislens_tasks`, `_thoughts`, `_service_correlations`, `_scheduled_tasks`, `_deferral_reports`, `_feedback_mappings`, `_incident_records`, `_creation_ceremonies`, `_continuity_awareness`, `_identity_sequences`, `_occurrence_registry`, `_maintenance_locks`.
- **Ledgers, 4:** the four `cirislens_ledger_`.
- **Telemetry, 2:** `cirisgraph_consolidation_locks`, `cirisgraph_telemetry_metrics`.
- **Others, 7:** `content_manifest`, `content_symbols`, `content_aggregation` (fountain content), `storage_budget_installed`, `accord_public_keys`, `retention_policies`, `store_edition_deletions`.

**The host says which groups it still uses through this engine** (`Uses`, and the groups in `src/store/moving/tables.rs`; they are finer than the lines above).

| the host says of a group | what the move does |
|---|---|
| "I use it" | no move: "waits for: <group>". Nothing is written. So the engine never needs two files; it has one backend (`src/engine.rs:10340`), and the new one refuses these tables by name |
| "I do not use it any more: delete" | its rows go when the old file is emptied, written over like the moved tables |
| "I do not use it any more: keep" | its rows stay in the old file, and **the host answers for erasing in them**. The answer of every call names the tables and the counts, until the file is gone |
| nothing, or both, and there are rows | no move: the host has to say. **There is no default** |

`trace_events_factor_rollup_meta` has one row in every new store (ran) and `store_edition_deletions` one on a node that came from before v62. Neither stops a move.

**What is kept is out of the reach of every later erasure.** On SQLite a steward's purge that names a trace deletes its rows. The new store keeps none and answers 0, and nobody looks into the old file any more. So telling is not enough, and the host has to choose.
It can say "delete" later, too: the next call then takes the rows out.

### (f) Nobody writes them

58 tables, what is left of the earlier forms. `measure/tables.py --earlier` prints each with who reads it, whether a row can hold somebody's text, and its columns.

- **7 are still read, so a row there stops the move.** `tables.py --earlier` has the door of each: `canonical_role_withdrawal`, `federation_community_dek`, `federation_community_dek_member_grants`, `federation_identity_occurrences`, `federation_stream_deks`, `federation_cosign_aliases`, `federation_role_withdrawals`.
- **5 are read only behind `admission::owner_of`**, which is an error on every backend: `federation_communities`, `federation_community_membership_widenings`, `federation_families`, `federation_family_membership_widenings`, `federation_identity_occurrence_revocations`. Their rows change no answer and stop nothing. **Whoever mends that door has to look at this again.**
- **46 are read by nobody in this crate.** Their rows, and those of the 5, change no answer. Where such a table can hold text the host has to say "delete" or "keep" for all of them together, as for a group. A row in one that can hold no text is told and stays.
- **13 of the 58 can hold a statement or evidence, 7 more can hold words** (a name, a note, a reason).

How it was found: each table's name behind `INSERT`, `UPDATE`, `DELETE` and `SELECT` in `src`, and the callers as `step2/NOT-YET-DOORS.md` has them from the compiler. Two limits: a host can call the store's traits itself, which no search here sees; and SQL that puts a table's name together
is not found by its name. One such place is known: the two ledgers, `cirisnode_credits_ledger` and `cirisnode_expertise_ledger` (`src/store/sqlite.rs:16942`), are a projection of attestations of the earlier form, which nobody writes.

## 2. The order

The host calls one door, `store::moving::over::move_store`, at each start and before it opens an engine. It answers which store to open. After the move the call is one short look.
The new folder is always `<old file>.ceg`, so that whoever opens the old file finds a copy beside it.

**A rehearsal** is the same call with "do not mark": steps 0 to 6, then the copy is wiped. The answer says what a real move would have done: the counts, what would stop it, the room, the times, and each difference as a hash and a length. A node can be tried with it without risk.

| step | what | written to |
|---|---|---|
| 0 | look which store is in use (below). If the new one: go to step 8 | nothing |
| 1 | open the old file with 63.9.0's own code, which brings it to V320, and close it | the old file, as every start does |
| 2 | take the old file for this process alone (`locking_mode = EXCLUSIVE`, then a write transaction that writes nothing), and keep it to the end | nothing |
| 3 | count all 152 tables, check the old file, measure the room (section 5). Any "no" ends here | nothing |
| 4 | make the new folder and take its lock; the file `copy` in it, before anything else: "a copy, not in use" | the new folder |
| 5 | the content master; statements in batches of 256; pieces, each batch with its facts; the other facts by 1,000 | the new folder |
| 6 | close the new store and open it again; compare (section 3) | nothing |
| 7 | **the mark** in the old file: one commit with `synchronous = FULL`, then a checkpoint. **This is the moment of the change** | the old file |
| 8 | the note "in use" into the new store, then the file `copy` goes | the new folder |
| 9 | empty the old file (section 4) | the old file |
| 10 | a line 9001 behind the mark: "emptied" | the old file |

**Why "a copy" is a file and not a record of the store.** A copy that was wiped in part, or is damaged, does not open as a store any more, and has to say all the same what it is. The wipe takes this file last. After the change the note "in use" counts for more than the file, since a deleted file can be back after a power cut.
A folder without the file and with something in it is a store of its own: the move never wipes it.

**The mark** is a line in `refinery_schema_history` with a version that no release has, for example 9000, `moved_to_the_ceg_store`. 63.9.0 stops at it: "migration V9000__moved_to_the_ceg_store is missing from the filesystem", and its tables are as before (ran; the rule is `plan`, `src/store/migration_runner.rs:273`).
So no earlier Persist takes the emptied file for a new node and makes itself a new content key. It has to be in the old file and not in the new store: were the new store the one to say it, an older release started after the change would go on with the old file, and there would be two truths.

**Which store is in use:**

| the mark in the old file | the note in the new store | in use |
|---|---|---|
| no | none, or "a copy" | the old one |
| yes | "a copy" | the new one. The next call writes "in use" and goes on |
| yes, or the old file is gone | "in use" | the new one |
| yes | none, or no folder | **neither. An error that says so.** The old one is not opened and no new move begins: it may be empty |
| no | "in use" | the same error: somebody put an old file back |

**The number 9000.** SQLite's migrations end with step 5, and since V300 there were 21 of them, one for each number. None can come near 9000 before.

**The release after step 5 has no SQLite** and cannot read the mark. What it does with each line:

| it is given | it finds | it |
|---|---|---|
| the new folder | the note "in use" | opens it. The old file is no matter to it |
| the new folder | the note "a copy" | refuses: "this store was not moved to its end. Start the last release that moves (<its name>) once". The mark may be there or not; it cannot know |
| an SQLite address | a file, and no folder beside it or a folder "a copy" | refuses with the same words. It begins no new store |
| an SQLite address | a file, and the folder with "in use" | refuses, and names the folder to open |

**Postgres:** this moves an SQLite store only. An agent on Postgres goes to SQLite first (#1390).

The backend's own open refuses a folder with the note "a copy", so a host that opens the new address too early gets an error and not half a store.

**The settings of the copy** are its own: `flush_every` 4, which is 1,024 rows, and 8 MB of cache. `flush_every` counts puts and not rows, so its default would leave up to 16,128 rows for an open after a kill (part C). The node opens the store with its own settings.

**Going on after a stop.** How far the copy is stands in the copy itself, and no counter can disagree with it: a statement is there if its id is held with the same first-held time, a piece if it is held, a fact if its value is the same. The next call walks the old store in the same order and writes what is missing. Statements
that are there must be a beginning of the list. If not, or if the copy has anything that the old store has not, the copy is wiped and the move begins anew.

| stopped | the next start finds | and does |
|---|---|---|
| in steps 1 to 3 | the old store, perhaps an empty folder | begins |
| in 4 to 6: a kill, a power cut | the old store untouched, a part of a copy that the store's own open has mended | goes on |
| a full disk in 4 to 6 | the call itself wipes and removes the copy, so its room is free again, and says how much was missing | the old store is used. The next start measures again |
| in 7 | the mark is there or not: one commit of SQLite | goes on from 6 or from 8 |
| in 8 to 10 | the mark | goes on; the emptying does what is left. The call that met the error says that the new store is in use and that it has to be called again |

**A second start** while the first runs does not get the old file and answers "in use by another process". It changes nothing. So it is with any other process that has the old file open (ran, for the lock).
**Such a process exists today:** the Server's commands `config set` and `config get` open an engine on the home's store and do not ask whether a node runs ([CIRISServer#1163](https://github.com/CIRISAI/CIRISServer/issues/1163)). What it wrote between the look and the hold is seen, for the move looks and counts again once it holds the file. While the move holds the file the command waits up to 30 seconds (`busy_timeout`) and is then refused (read in `src/store/sqlite.rs`; ran with SQLite's own lock, not with that command), and after the mark a program of 63.9.0 is refused by the version. The old file's lock is the one that counts, since the new folder must not be made before the room is
measured. While the move holds the file, others can neither write nor read it (ran). They wait up to the 30 s of their `busy_timeout` and get an error. **No erasure is confirmed that the move does not see.**

**If the host cannot wait** it stops the call between two batches and opens the old store. That open wipes the copy first, and the next move begins anew. This is dear, and it is right: with the old store in use an erasure
is confirmed there, and the copy would still have the text. A later form could copy beside a serving node. Then every erasure has to reach the copy before it is confirmed. I would not build that unless a phone's times ask for it.

## 3. How every answer is compared

In three layers, all on the new store after a close and an open, and all before the mark.

**Layer 1: line by line, both ways, all rows.** For each table of (a) and (b) every line of the old is looked for in the new, with all its columns, and bytes as bytes. Then the other way: each space, the statements and the pieces are counted, and
**anything that the old store does not have is a difference**. This finds what was lost and what came in too much. It uses the encoders of the backend, so it cannot find a mistake in one of them.

**Everything is moved, also a fact that no function reads any more** (decided by the lead): what is left behind is gone for good with the old file, and a later release may read it again. What nothing can read is compared by this layer alone.
[CIRISPersist#1407](https://github.com/CIRISAI/CIRISPersist/pull/1407) takes reads out of the store's traits that layer 2 was to ask (looked up by name at 61d3b543, nothing run):

| facts | table | the reads that go |
|---|---|---|
| `BLOB_ROOM` | `federation_blob_associations` | `blob_associations`; no `SELECT` is left on the table |
| `KEEP_EPOCHS` | `federation_community_dek_epoch` | `community_dek_retain_past_epochs` |
| `DAG_CHUNK`, with `DAG_OF_CHUNK` and `DAG_OF_STREAM` | `federation_dag_chunks` | `dag_chunks_of_manifest` |
| `ROUTES` | `transport_destinations` | the three lists: `list_all_transport_destinations_unfolded`, `list_transport_destinations_for_unfolded`, `list_transport_destinations_by_destination_unfolded` |

`STREAM_COUNT` (`federation_stream_epoch_counts`) had no read before. Such a list is out of date soon, so **the test of this layer goes over every space**: one fact taken out of the copy, and one fact with one byte changed, and the move has to stop at each (FACTS.md, the tests, no. 6).

**Layer 2: every read of the store, for every argument there is.** The reads go through the two backends as Persist asks them, so this finds a wrong encoding. The start is the list of `tests/beside`, which has 132 reads. Those that ask the store alone:

| reads of `beside` | asked for |
|---|---|
| `statement`; `voices`, `first_held`, `first_held_each`, `heads`, `where_naming`, `where_targeted_by_record`, `tombstoned`, `row_stub` | every statement; every row, held, named or tombstoned |
| `naming` | every row and every role there is |
| `where_sub`, `where_signer`, `where_occurrence_key`, `where_lane`, `of_key`, `open_of_key`, `addressed_to`, `public_key`, `revocations_for` | every key and `sub` there is |
| `family`, `subs_of_family`, `about`, `authored_in_family`, `at_address`, `objects`, `where_targeting` | every family, (family, `sub`), (family, author), (family, address), type; once |
| `statements_since`, `statement_ids_since`, `purge_executions_since` | the whole list, page by page, with its cursors |
| `tombstone_notices`, `tombstones_of`, `purge_execution` | every record and notice |
| `blob`, `blob_len`, `has_blob`, `blob_head`, `blob_provenance`, `blob_associations`, `blob_first_seen`, `blob_received_under`, `blob_is_a_disclosure`, `dag_chunks`, `chunk_positions`, `stored_range` | every blob, held or named by a tombstone, a link or a seal; the range is the last 100 bytes |
| `stream_chunks`, `stream_head`, `seals`, `seal_recipients` | every stream; once |
| `halt_latch`, `tree_cache_bytes`, `graph_node`, `graph_edges` | every accord; once; every node |

**What `beside` does not reach and the move must ask too:** the selector `RoomRoster`, `voice_proofs`, `root_edges_carried`, `fold_state` and `fold_held_page`, `list_announced_peers`, the three lists of routes, `list_dial_hints`, `blackhole_list`, `list_hard_case_events`, `community_dek_retain_past_epochs`,
`removal_acks_among`, `get_scope_blob`, `get_at_rest_grant_row`, `tree_cache_entries`, `streams_of_manifest`, `stream_manifests`, the reads of an agent's notes, the row of the content master and of its pair.

**Every kind of question is also asked once for something that is in neither store.** Both must say "none".

**Not asked for every row: `where_past`, `where_over`, `where_over_in`.** One such question walks a large part of the store. At 100,000 rows one `where_past` took 0.45 s on both stores together (ran, 20 of them), so all would take half a day.
Each step of such a walk is a question that is asked for every row (`heads`, `naming`, `where_naming`). So the move asks the three from **at most 100 starts, chosen by shape and the same on every run**: the row with the longest chain below it and the one with the longest above it, the widest fan each way, a row that names one not held, one that is named and not held, a merged one, one whose row is under a tombstone, one with several voices, a signed object,
the first and the last row; the rest is filled with the next longest and widest. **In layers 1 and 2 this is the one place with less than all rows.**

*How far it reaches.* A wrong name, a missing row or a wrong key is found all the same, by the reads that are asked for every row. **What can pass is a mistake in the walk's own code that shows in a shape which none of the starts has**: a walk that ends too early at some width, that visits a row twice, or that follows a name of one role
wrongly where only a chain of two such names tells. A switch asks all rows, for tests and for a host that has the time. A test plants a wrong walk from a row outside the chosen ones, and shows that the short form does not see it and the long one does.

**Layer 3: the readings above the store.** Those of `src/ask`, `src/present` and the engine (`room`, `may_receive`, `person_keys` and the rest) get everything from the reads of layer 2, the clock and the caller. If layer 2 is equal they must be. They are asked as a second look, with one fixed time: each that takes one argument for
every argument, `may_receive` for each row with its author, its recipient and the members of its room. All pairs would be the rows times the people. How long this takes is not measured. It is in the product and on. It is measured at both sizes before anybody proposes a switch. A switch would be the host's, and the answer then says what was not compared.

**A limit of layers 2 and 3:** they ask two backends of the same commit. A mistake in code that both share gives the same wrong answer on both sides and is not seen.

**What counts as the same:** the whole answer with its order, an error with its text. Two exceptions, each with its own test:

1. The generation's token and "what changed since": a new open begins anew, as after every open of the new store.
2. The order of a graph node's edges of one instant, which SQLite leaves open.

`beside` hides two more, and the move needs neither: the addresses of sealed words and the time when a blob was first held are carried over, so they must be equal. One known oddity is told apart: `ceg_row_names` can have names of a row that is not held, and `naming` answers it (`ROWS.md`, section 7, no. 1). My own test made such rows by
mistake and the comparison stopped at them (ran). The move allows this difference only for a row that the old store does not hold, and counts it.

**What a difference does:** the move ends. The answer names the read, its argument, and a hash and a length of each side, but no text. No mark is written, the old store stays in use, nothing in it is deleted. The host is told by the answer of the call and by a signal of the engine that it then opens. The copy is wiped when the old store
is opened. The same move is not tried again at each start: the program's version and the difference are written into a small file beside the old one, and only another version or the host's word begins again.

**How long it takes** (ran: optimised, one cloud machine with 4 cores, rows of 4.4 KB, the system's cache warm):

| | 17,000 rows | 100,000 rows |
|---|---|---|
| statements read, ids checked, put and synced | 1.2 s | 10.8 s |
| every text compared, byte for byte | 0.2 s | 1.7 s |
| 17 reads of statements for every argument, and the two paged lists | 12.5 s | 78.5 s |
| the old file emptied | 1.3 s | 10.4 s |

**Not in it:** the other facts, pieces, layer 3, a cold cache, a phone. For the bytes of files the time goes with their size, and each is read three times. The questions ran one after the other; they can go in several threads.

## 4. What was erased stays erased

### Where SQLite can still hold it, and why the move does not carry it over

| where | shown | can the move take it along? |
|---|---|---|
| free pages from before `secure_delete`, which came with v62.0.5 (`src/store/sqlite.rs:982`). Opening the file with it on wipes nothing, and nor does deleting everything else | ran | no. The move reads lines by SQL and never pages |
| the write-ahead file, as long as a reader keeps it from being cut (`src/store/sqlite_erasure_floor.rs`) | ran | no, for the same reason |
| a replaced word of a graph node in the write-ahead file | `AGENT.md`, section 10 | no |
| the planner's samples, `sqlite_stat4`, which hold keys of indexes in plain. Only in a build with that option: the bundled SQLite has it, the system's here has not | read | no. The move reads no `sqlite_` table |
| **a row under a tombstone that is still held**: a takedown that waits its 72 hours, or a cut that did not go through | read | **yes, and it must**: the act can be lifted, and the finalize has to find it. Its tombstone goes along, and the row is withheld on both |
| **a copy in another table**: a revocation's whole statement, a purge notice, the payload in a stub | read | yes. The old store keeps and serves these after an erasure by today's rule. Changing that is not the mover's |
| names of a row that is gone (`ceg_row_names`) | ran | no. The table is not moved |
| grants, seals and links of a blob that is gone (`BLOBS.md`, section 8) | read | yes. They hold hashes and wrapped keys, no text |
| **rows that are left in the old file** (section 1, (e) and (f)) | ran | they are not moved. The host says that they are deleted, or that it answers for them |
| **the copy itself**, if a move stopped half way and the old store was used and erased something | read | **this is the one real way.** Below |

**What makes it impossible:**

1. **The move takes lines and nothing else.** Every line comes from a table of (a) or (b), as it is while nobody else can write.
2. **The old store is never used beside a copy.** The one place that opens an SQLite address (`src/engine.rs:10365`) looks for a copy first. If there is one it takes the old file for itself, so that no move is running, wipes the copy and only then opens. "Wipes" is: write over, sync, delete, for a deleted file can be back after a power cut.
3. **Nothing may be in the new store that the old one does not have** (layer 1, the second way). It holds also if a program that does not know the move, an older release for example, used the old file in between. **The limit:** as long as only such a program runs, the text lies in the copy. The next start of the new one removes it.
4. After the move the tombstones, the withdrawals (they are statements) and the stubs are there, so a peer's copy is refused as before.

**An erasure that comes during the move** cannot be confirmed by the old store, for its file is held. It comes after the call, to the store that is then in use.

### The old file at the end

**It has to be emptied before the node serves from the new store.** Else the first erasure there would be confirmed while the text still lies in the old file.
The way is the same whether the file is to stay or to go, and each step is a transaction of SQLite, so a cut leaves nothing half done:

1. Drop the triggers and indexes of the moved tables, then delete their lines, 500 at a time, with `secure_delete` on. Cut the write-ahead file after each step. Then drop the tables, and the empty ones of list (f).
2. Fill the free pages with zeros: a table of zeros is written until no page is free, and deleted. This reaches the text from before v62.0.5, which step 1 does not.
3. `VACUUM`, with its temporary data in memory. By then only what stays is left.

Ran: a file of 633 MB with 100,000 rows had no trace of their text after step 1, and 2.9 MB after step 3. The write-ahead file was never above 19 MB, where dropping a table in one step makes it as large as the table. Free pages with text from a time without
`secure_delete` had none after step 2.

If nothing of lists (e) and (f) is left, the rest is a small file with the mark. **It stays there** and is not deleted: an older Persist that is started again finds the mark and stops. Without the file it would begin an empty node with a new content key.

**What the design promises:** when the call returns with "moved", no moved text is in the old file, its write-ahead file, or free pages of it, and no power cut brings it back.
**What it cannot promise:** old cells of flash, blocks that a file system or an earlier `VACUUM` gave back, snapshots and backups. Persist does not promise that for any erasure today. A backup of the old file is the host's to delete, and the answer of the call says that.

If the emptying fails for good (a bad disk), the node serves from the new store, and says loudly at every open that the old file still holds text. The next start tries again.

## 5. The three shapes

**A phone** (17,000 rows, no folder for temporary files, a read-only root). Everything lies in the old file's folder: the file, its write-ahead file, the new folder. The move's connection sets `temp_store = MEMORY`, sorts ids only, and builds no index. The new store makes no temporary file. In memory are the ids and times, about 100 bytes for
each statement, a batch, and the cache of the index: 8 MB for the copy, since a small one makes the index write many times as much to the flash, and 1 MB for the node after it (part C's measurement). An app can be killed at any moment, so a batch is short (256 rows took 18 to 28 ms here).

**100,000 rows.** As above, 100 s here with the emptying. The call tells the host how far it is after each batch, by the step, the count and the whole.

**A disk with too little room.** Before the first write the move works out what it needs and asks what is free:

    need = the statements' bytes + 2,500 for each statement
         + the pieces' bytes and a hundredth more + 1,000 for each other line and each piece
         + 64 MB, for a step of the index and the write-ahead file while the old file is emptied

Ran, for the first line: beside its 4.3 KB of text a statement took 2,150 bytes in a store of 17,000 and 1,560 in one of 100,000, for the index grows in steps. The other numbers are guesses, to be measured with the facts' code. For the 100,000 rows: about 745 MB with an old file of 633 MB.

- Too little: the answer is `NoRoom { need, free }`. Nothing was written, not even the folder, and the old store is opened as before.
- The system does not say what is free: the answer is `RoomUnknown { need }`, and only the host's word goes on.
- The disk fills up all the same: section 2. Wiping a file writes over it in place and needs no new room.
- The old store itself never needs room for the move before the mark. The emptying needs the 64 MB, which were counted before.

## 6. The tests, before the code

**What can be simulated and what is a real kill.** Until the mark the old file is only read. So steps 4 to 6 run with the new store on the crate's simulated disk (`src/store/ceg/on_sim.rs`): a cut after every operation, with the later writes there, missing or torn. The mark and the emptying are SQLite's on real files. There a child process ends itself
at a named point (all points, one after the other), and once for each step it is killed from outside at a random time. Power cuts of the real files: `design/ceg-store/bench/trace.c` records every write and sync of a process, SQLite's too, and `powercut.sh` replays them cut. It has to learn two stores in one folder. It knows no lost folder entries and no drive that lies about a sync.

After every stop the same is asked: exactly one store is in use, all its answers are those from before, and the next call ends the move.

| test | the mistake planted, to see it fail |
|---|---|
| a cut at every operation of steps 4 to 6, then the call again | a batch of pieces without its facts; the note "a copy" written last |
| a kill at every step, and at every batch of the emptying | the mark before the comparison; the emptying before the note "in use" |
| a power cut around the mark | the mark with `synchronous = NORMAL` |
| the table of "which store is in use", every line | the old store opened when the new folder is gone |
| 63.9.0 itself opens a marked file | the mark in a table that it does not read |
| the phone: a child in a read-only root, with one folder to write in, no `TMPDIR`, a small heap | `temp_store` left as it is, and the texts sorted |
| 100,000 rows, with the counts of the tables and the time printed | the page of a list ends one early |
| a volume of a fixed size: too little at the start; just enough; full at every hundredth write | the room worked out without the index; the copy left after "full" |
| an erasure of each kind before the move: a withdrawal, a takedown in its window and after it, a steward's purge, a members' removal, a row dropped whole, a word in the agent's graph, a deleted blob, a merged receipt whose row went. Then a peer offers each again, and all files of both stores are searched | tombstones left out; `finalized_at` not taken along; a stub left out |
| text in free pages from a time without `secure_delete`, a write-ahead file that was not cut, `sqlite_stat4` | step 2 of the emptying left out |
| an erasure that comes during the move: by a second process (refused, not confirmed); after a stop, in the old store, and then the move again; between the mark and the end | the copy kept when the old store is opened |
| the text of an erased row is not in the copy either, after a stop and an open of the old store | the copy deleted and not written over |
| a damaged old store: a page, one statement's bytes, a blob whose hash is wrong, a row that does not decode, a lost index entry | the ids not checked; an error of a read taken for "none" |
| each kind of damage left out by order, then an open: the loss is told | left out without an order |
| a walk from a row outside the chosen starts: not seen by the short form, seen by "all rows" | this is the plant itself |
| a rehearsal: nothing is left of the copy, no mark, and the answer is that of the real move after it | the mark written; the copy left |
| a damaged copy: a wrong bit, a lost segment, facts lost | the copy believed because its note is there |
| started twice at once; started with another process on the old file; a second reader | the count before the lock |
| every table: rows in each, one table at a time. **Built** (`tests/move_look.rs`) | the table left out of the count |
| every read of layers 1 and 2: one answer changed on the new side, one row left out, one too many | these are the plants themselves, by the wrapper of `tests/beside/planted.rs` |
| worlds of `tests/beside` made on SQLite, moved at a random step, then gone on with beside an SQLite that was not moved | the place of a merged statement taken from `first_held_us` |
| the room state opens after the move; a node with a lost master stays one with a lost master | a new master made when none is found |
| cursors of a peer and of an agent from before the move | the statements put in order of their ids |

**What is damaged in the old store** stops the move, and the old store goes on as it does today. The answer tells each: the table, the id or key, the kind, and what losing it means:

| kind | what losing it means |
|---|---|
| a statement of somebody else | a peer may send it again |
| a statement of this node's own | the only copy |
| a tombstone, or its header | what it withheld can come back |
| a piece | these bytes |
| a key, or a grant | what is sealed under it stays closed |
| any other fact | its line in the table `READS` of `src/store/ceg/lost.rs` |

Then the app decides: a door "go on without these", with their names. **Nothing is left out unasked**, and one that is named and not damaged is moved like the others (built so, not refused: a row can be whole again at the next call, and the host's list is then only too long). What was left out is written into the new store as a known loss and told at every open, by the signal for lost records. Its form is part S's.

## 7. What it needs, and who builds it

**In the store crate**, written on this branch behind a feature `mover` that is not in the default set, read by part B before it is merged: wipe a whole folder that no store has open (it takes the lock first, writes over, syncs, deletes, and does the rest after a cut), and the free room of the volume where a folder will be.

**From the backend (`src/store/ceg/`):**

1. For each space "a line of SQLite, as a fact", beside the encoder of the part that owns the space, so that there is one encoding. The list is `FACTS.md`.
2. Spaces for `ceg_accord_rescan` and `ceg_roster_proposals`, with their functions.
3. An open for the mover that does not do what an open does otherwise. `blobs::at_open` removes pieces without a row, which is right for a store in use and wrong for half a copy, if a cut falls between a piece and its fact.
4. The note `copy` / `in use` / `the old file is empty` in the space `DEVICE`, and an open that refuses "a copy".
5. The look for a copy in `build_backend` before an SQLite address is opened.
6. The signals: "moved", "the old file still holds text", and the known loss (part S).

| what | who |
|---|---|
| A. the look that writes nothing | step 4. **Built** |
| B. "steps": which store is in use, statements and pieces, the rehearsal, the mark, the emptying, the room, the kills and cuts | step 4 |
| C. "facts" | the parts of step 2, each for its own spaces, after step 2 stands on 63.9.0 |
| D. "answers": layer 2 as a module | the part "beside", after its long run |

**Windows and Mac:** SQLite's lock, the deletion of an open file, and "write over, then delete" differ there. Nothing of the move counts as shown on them until it ran there. To be run on the fork: `tests/move_look.rs` now; later the table of "which store is in use", the lock with two processes, the wiping, the emptying, and the kills.

## 8. What was decided, and what is open

Decided by the lead on 2026-12-29:

1. The host says which groups of (e) it uses. No engine with two files.
2. No way back after the mark, and a rehearsal beside it. The hosts live with such a step since 63.8.0: a store that the new version has opened does not open in the one before.
3. The host waits and serves nothing. It is told after each batch and can stop between two.
4. Of the 58 tables the 7 that something really reads stop the move.
5. A damaged row stops the move by itself. The app decides, by name.
6. Built on one process for each store. **The owner's question is still open.**
7. The small file with the mark stays.
8. Layer 3 is in the product and on.
9. The number is 9000.

Open: which groups the Server and the Agent in use still call, and what the Server's command shall do with a store that one process holds; and who deletes the traces that are left over when a purge names them (section 1, (e)).

## 8a. The look that writes nothing

`cargo run --release --features ceg,host --example look_before_move -- <store.db> [--uses a,b] [--left c,d]`. It prints names of tables and numbers. In Rust: `ciris_persist::store::moving::look::look`.

- **How the file is opened** depends on the write-ahead file (ran, on closed, serving and killed stores). With nothing in it the database is opened as one that nobody changes, and no file is touched. With something in it that way would give an old answer or none, so the look reads as any reader does.
  Then the database and the write-ahead file stay as they are, and SQLite writes its marks into the `-shm` file, or makes that file where a killed node left none.
- **Each count is a read of its own**, so that no long read keeps a serving node from cutting its write-ahead file, which is how an erasure ends.
- **It does not see:** damage, whether the ids fit the bytes, whether the times rise, other processes that have the file open. The real move looks at these.
- Tests: `tests/move_look.rs`, nine. 24 mistakes were planted and each was caught, among them: the write-ahead file not looked for, a read left open, a table out of the list, each condition of a row without a place, a word of a row in the output.
  They were planted in a small crate that has the same two source files and the same test on a store made from the migrations; Persist's own build runs the nine tests without a plant.

## 8b. The move of statements

**Built:** `src/store/moving/over.rs` (the door), `old.rs` (the SQLite side), `src/store/ceg/copy.rs` (the new store as a copy). A store with a row in a table of facts is refused by name, for the facts are not written yet. So no real node can be moved with it.

- `tests/move_over.rs`: every line of "which store is in use"; the answers of the old and the new store with their cursors; going on; a copy of another state; damage in the old store and in the copy; another process on the file; the rehearsal; what is left over; and **a kill at every step**. The process ends itself at each of its steps in turn. After each kill exactly one
  store was in use with every answer, and the next call ended the move.
- 16 mistakes were planted, all in one build of Persist and switched by a variable. The first tests saw 14 of them. No comparison at all, and free pages left as they were, passed. For the second the tests now look at the file just before it is made small: later the pages have left the file, and what was in them stays on the disk unseen.
- 10 more were planted with the later parts (left-over rows, the full disk, the power cut). Nine were seen at once. The tenth, a statement written before what belongs to it, passed the short run and was seen only with every cut; so the short run now also cuts a small store at every operation.
- **What now catches the three mistakes that the first tests let through:** the old file emptied before the mark, by the kill test, which asks the old store for its answers after each kill before the mark; no comparison, by `a_copy_that_is_not_the_same_changes_nothing`, which changes one bit of the copy behind its last batch; free pages left, by the kill test, which looks for the word in the file
  at the one step where no page is free.
- **A power cut under the new store** (simulated disk): `a_power_cut_under_the_new_store`. The ordinary run takes every operation on a store of 12 statements, then every third one on 300, and all kinds of disk around the mark. `CIRIS_MOVE_CUTS=all` takes every one of both. The old file is a real one, as it was before the mark or behind it.
- **A full disk** (simulated): too little room at the start, where nothing is written; and a disk that becomes full at nine points, after which the old store is in use and nothing of the copy is left. It found that a disk which is full while the index is written was told to the host as "the index is broken". It is told as "full" now. And a disk that became full just behind the mark was answered with "the old store is in use", which was wrong: that error has a name of its own now (`AfterTheChange`), and the old file is emptied first, which makes room.
- **A power cut under the files of both stores**, SQLite's too: `measure/power_cuts.sh`. It writes down all that a real move does to its files, and cuts at operations all along, with what was not safe there, missing or torn. After each cut one store is in use with every answer, the next call ends the move, and no text is left in the old file or beside it.
  A new, renamed or deleted name counts as safe at once there. On a store of 12 statements a move has 7,179 operations, nearly all in the emptying; every second one was cut, 3,589, and all went well. Later the move got more operations, since it writes over the `-wal` file: 2,824 of 8,472 were cut, and all 466 of a rehearsal. It begins with a store as a killed node leaves it, with many commits in the `-wal` file.
- **What it found: a text in the `-shm` file of the old store.** Where the first frame of the write-ahead file is not whole after a cut, SQLite's next reader copies a block of its own memory into that file, which it never cleared (`walIndexRecover`; read in 3.54.1, met with 3.45.1). The move's look is such a reader. So the rule:
- **The `-wal` and `-shm` files of the old store are written over before they go**, at the mark, at each step of the emptying and at the end of a rehearsal, and the look says if it found them (`Look::beside_bytes`). SQLite itself only cuts the `-wal` file, and then what was in it stays on the disk where nobody sees it.
  The `-wal` file is written over when all of it is in the database and synced, **its first 32 bytes first and synced alone**. Without that order a power cut can leave the beginning of the file whole and valid, and SQLite then puts old pages over newer ones. This was planted: after a rehearsal the old store, which is in use, was "malformed".
- **Damaged rows** (`damaged_rows_stop_it_and_are_left_out_only_by_name`). All are found before anything is written, and told together: the table, the key, and what is wrong (`Kind`): the bytes are not those of the id; the row's id beside whole bytes is another; SQLite gives something that is no bytes. `Broken::loses` says what it means to go on.
  The host names the ones to go on without (`How::without`). **Naming a row never loses it; only a row that is damaged and named is left out.** A row that is damaged and not named stops the move; one that is named and whole is moved. The new store keeps table, key and kind of what was left out, no text (the space `LEFT_AT_MOVE`). At each open the host hears `Signal::LeftAtMove` and finds the list in `News::left_at_move`, without the statements that somebody has offered again. **With a row of a table of facts among it the store counts as "records lost"** (part S asked for it): a tombstone that was left out must not read as a believed "none". So its answers are counted and a deletion that rests on "none" waits. That arm is tested at the open and not by a move, for the facts are not moved yet.
- **What the move does with "records lost":** two different cases.
  In the copy, before the mark: a copy that says it lost facts or statements is not gone on with. It is wiped and made anew from the old store, which is in use and whole; the host is told nothing, for nothing is lost.
  For a fact that the host orders to be left out: the move goes on to its end, since the host has decided, by name. The new store is in the state "records lost" from its first open on, and it tells the host at every open. It stops nothing but the deletions for good that rest on a "none".
- **Damage of the old file itself** (`Refused::FileDamaged`, by SQLite's `quick_check`, which also sees a row against the rules of its table) stops the move, and there is no going on, for no row can be named. The old store stays in use.
- **A kill from outside** at 40 times spread over a whole move (`a_kill_from_outside`): 14 before the mark, 24 behind it, 2 too late.
- 18 mistakes were planted in these last parts, and all are caught now. Three needed stronger tests first. A name of a row that is erased meanwhile, left in a stopped copy, and only the first name written down were not; the test has both now. The third was the `-wal` file written over in one go: it was seen only when a rehearsal was cut, too, with a kind of cut where the newest write alone has arrived. A mark that is not synced is seen by `power_cuts.sh` only, which the ordinary run does not have.
- **A host that still has the old store open** in the same process gets "in use", goes on with it, and can move it when it has closed it (`the_host_itself_has_it_open`). For async code the door is `move_store_async`.

**The phone's shape and 100,000 statements** (`measure/phone.sh`: the root read-only, no folder for temporary files, one small volume. The volume was in memory, and Persist itself was not optimised; so this shows that it works and what memory it takes, and says little of a phone's time):

| | 17,000 | 100,000 |
|---|---|---|
| the old file | 90 MB | 514 MB |
| copied | 1.8 s | 15.4 s |
| compared, line by line both ways | 0.4 s | 4.0 s |
| the old file emptied | 0.6 s | 4.5 s |
| the same, since the `-wal` file is written over at each step (a whole test suite ran beside it) | 2.2 s | 15.6 s |
| memory of the process at most | 49 MB | 57 MB |

Layer 2 and 3 are not in it, nor facts and pieces.

**The limit of writing over:** it is true of files as the system shows them, and says nothing of the medium. On flash, and on a file system that writes anew elsewhere (copy-on-write or log-structured), zeros need not reach the blocks that a file had. Only an encrypted volume answers that. It holds for the old SQLite file, what stands beside it, and a copy that is wiped.

**A host's own files in the new store's folder** stay as they are when a copy is wiped, and are named in the log. The store's files are taken by a list of their names (`mover::is_the_stores`).

**Why all empty tables go in one commit:** one for each would be some 450 commits, each with its sync. A kill inside it leaves the file as it was or without them; the 90 kills after the mark show it.

**For the text to a host about copies:** old files are brought back only into a copy of the store, never into the store in use. The store cannot tell a file of its log that somebody put back from a deletion that a power cut undid, so it deletes the file again. So a host that keeps a copy from before the update keeps and restores the whole folder, never single files.

## 9. What was run and what was only read

**Ran** (`measure/README.md` says how): the 152 tables and their lists; the order and the cursors of the feed; statements moved, and 19 reads of them compared for every argument (`where_past` and `where_over` for 20 rows each), at 2,000, 17,000 and 100,000 rows; the mark on 63.9.0's code; where SQLite keeps deleted text; the exclusive lock; the emptying of the two files, and of free pages.
The scripts for deleted text, the lock and the emptying used Python's SQLite 3.55, and the tests the system's 3.45.1.

**Ran since:** the look of section 8a and the move of statements of section 8b.

**Only read:** everything about the other facts and their encodings, the pieces, layer 3, what a stop leaves, who writes each table, `sqlite_stat4`. **Not tried at all:** a phone, Windows, a Mac, a store of a real node. A browser's store
(`HostStoreProfile::SingleProcess`) is not in this design.
