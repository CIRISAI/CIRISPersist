# Step 4: moving a store over

> **Since 64.0.0 an open of the store does this by itself**, and [../MOVE.md](../MOVE.md) says what a host and an operator see of it. This page is the record of how the move was made and tested. What has changed since:
>
> - Nobody is asked any more which tables a host still uses (`Uses`), which damaged rows it does without by name, or whether a volume without syncs will do. Every table of a host that is in use is moved; the reasons of the others stand in `src/store/moving/tables.rs`.
> - The old file keeps its content until the next start, or until something that is in it is erased (`src/store/ceg/older.rs`). Before, it was emptied right behind the mark.
> - Where the new store has lost something by then, its statements and bytes come back from the old file, and that stays from then on (the line 9003 behind the mark).
> - The questions to both stores (section 3) are asked in tests only, for SQLite's backend is gone from the product. The comparison line by line is always made.

It moves the SQLite store of Persist 63.10.0 into the CEG store, once and one way. What becomes of each table is in [FACTS.md](FACTS.md).

**How to read a claim.** "Ran" means that a script or a test showed it. "Read" means read in the code and not run. A claim without a mark is read. Where a line number stands it is of 6e032ead.

## Where step 4 stands (2026-12-31)

**The whole store is moved: the statements, this device's facts, and the bytes of its blobs.** Only a store that a host still uses for the agent's, the lens's or the audit's tables waits (section 1, (e)). No real node was moved, and none was looked at.

| part | where |
|---|---|
| the look that writes nothing | `src/store/moving/look.rs`, `tables.rs`; `examples/look_before_move.rs` |
| the move: the copy, going on where it was stopped, the comparison, the mark, the emptying, a rehearsal, going on without damaged rows by name | `src/store/moving/over.rs`, `old.rs`; `src/store/ceg/copy.rs`. Doors: `move_store`, `move_store_async`, `before_it_is_used` |
| what becomes of each line | `src/store/ceg/moved/`, in the form of `src/store/moving/facts.rs` |
| every read asked of both stores before the change | `src/store/moving/answers.rs` |
| the wipe of a copy | `ceg-store/src/files/mover.rs`, feature `mover`, in step 1 |
| what was left out, told at each open | the space `LEFT_AT_MOVE` (55), `News::left_at_move`, `Signal::LeftAtMove` |

**What ran on 31 December** (section 8c has the numbers; the kills and the cuts on macOS and Windows as well): the move of a store with something in every table that is moved; every kind of fact taken away, changed and added once more in a finished copy, each time found; a kill at each step and from
outside, and power cuts under the new store; and SQLite beside a store that was moved in the middle of a random world, compared to its end.

**The issue's boxes for step 4:**

| the box | |
|---|---|
| One way, from the SQLite store of the release it follows, going on where it was stopped, at any point | done, from 63.10.0's store |
| Every answer compared before the old file goes. Until then nothing is deleted | done: every read of the store that can tell, then every line of every moved table both ways |
| A phone's shape (17,000 rows, no folder for temporary files, a read-only root), 100,000 rows, and a disk with too little room, which must leave the old store working | the shape ran with statements and facts (section 8c), 100,000 with statements alone (section 8b); too little room is a test |
| What was erased stays erased | done, as far as files go: section 8b, "the limit of writing over" |

**Not tried:** a phone, a store of a real node. See section 9.

## In short

- **The host runs the move at its start, before it opens an engine.** While it runs nobody else can use either store. So no row and no erasure can come in between.
- **The old store is the one in use until one row is written into it, the mark.** That commit is the moment of the change. An older Persist
  refuses a file with the mark (ran on 63.9.0). Before the mark the move writes nothing into the old file, but for the migrations that every start runs.
- **The new folder is only a copy until then.** Whoever opens the old store again wipes the copy first. So no text that is erased meanwhile stays in it.
- **All is compared before the mark**: every read of the store that can tell, for everything there is to ask about, and then each line of each moved table, both ways. A difference stops
  the move, and the old store stays in use.
- **After the mark the old file is emptied before a node serves.** Otherwise an erasure in the new store would leave the text in the old file.
  So there is no way back after the mark. A rehearsal does all but the mark.
- **The host says which of the agent's, the lens's and the audit's tables it still uses through this engine.** One that it uses stops the move. What is in the others stays in the old file.
- How long it takes is in section 8c.

## 1. What is moved

The migrations V300 to V320 make **152 tables** (ran, `measure/tables.py`). The runner adds `refinery_schema_history`. Every table is in exactly one list:

(There was a list (c), of two tables that needed a space first. They have it now, and are in (b).)

| list | tables | what the move does |
|---|---|---|
| (a) the log | 1 | each statement, in order of arrival |
| (b) this device's facts and bytes | 39 | each line becomes a fact, a piece, or a proof |
| (d) made again | 6 | not moved. What they answer is compared |
| (e) left open by the issue | 46 | stay in the old file |
| (f) nobody writes them in 63.10.0 | 60 | 6 can still be read: a row there stops the move. The 54 others change no answer: deleted or kept by the host's word where they can hold text, else told |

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

39 tables. [FACTS.md](FACTS.md) has for each the spaces, what was looked at, and what is not carried over.

- **The content master is copied as its row is, and never made.** The owner's rule: the store makes no replacement key by itself. The names of an agent's graph are made with it. So where the graph has rows and the
  master cannot be had, the move does not begin and says why (`Stop::NoMaster`). A node without one is moved without one. The room state (`Engine::open_mls_state`) is a file of its own. It is not touched, and opens because the master is the same.
- **The keys the host told are in no store** (`set_local_device_keys`, `src/engine/own_copy_doors.rs:114`): the host tells them at each start. The same is true of the node's own key, the gate and the caps (`src/store/ceg/settings.rs`).
- **Rows of a moved table that have no place** stop the move like list (f): a key of an earlier edition, an attestation that is no hard case, a signed route
  (`KEYS.md`, section 5c).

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
| **called by the Agent at its start** | `accord_public_keys`: `register_public_key` of its authentication service. An agent's home uses the group `accord-keys`, and says so. This page had it under "no caller found" until 1 January 2027 |
| **no caller found, but Python has a door** | `content_symbols`, to delete only (`evict_fountain_content_hard_delete`) |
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
| nothing, or both, and there are rows | no move: the host has to say. There is no default |
| nothing, and there are no rows | the move goes on. **So a host that uses a group says it also where the table is empty**: the new store has no such table, and its first row would be an error |

Telemetry sums its rows up into nodes of the graph and deletes them. So its own table can be empty on a node that uses it: where such nodes stand in the graph the host is asked about telemetry (`Stop::Sums`). They are moved with the graph, whatever it says. The Agent reads them (`tsdb_query_summary_nodes`, `tsdb_prune_summaries`), so an agent's home uses telemetry.

**For the Agent, before step 5:** its adapter for the accord's metrics opens the store's file itself and reads `federation_attestations` (`ciris_accord_metrics/services.py`, where a local copy of sealed traces is switched on). After a move that table is not there, and while it reads, a move cannot take the file.

`trace_events_factor_rollup_meta` has one row in every new store (ran) and `store_edition_deletions` one on a node that came from before v62. Neither stops a move.

**What is kept is out of the reach of every later erasure.** On SQLite a steward's purge that names a trace deletes its rows. The new store keeps none and answers 0, and nobody looks into the old file any more. So telling is not enough, and the host has to choose.
It can say "delete" later, too: the next call then takes the rows out.

### (f) Nobody writes them

60 tables, what is left of the earlier forms. `measure/tables.py --earlier` prints each with who reads it, whether a row can hold somebody's text, and its columns. Looked at again on 63.10.0, which took 141 functions out of the store's traits.

- **11 can still be read, so a row there stops the move.** By a door, one of Python's, or at the engine's start: `federation_community_dek`, `federation_community_dek_member_grants`, `federation_stream_deks`, `canonical_role_withdrawal` (the Server has a route on it), `consent_peer_set`, `federation_peer_metadata`, `federation_location_proofs`. By a public
  function that no door leads to, and a host could call: `federation_identity_occurrences`, `federation_cosign_aliases`, `federation_role_withdrawals`, `wholeness_witness_corpus`, whose highest epoch is a guard against going back. **The host can say of each by its name that it does without what it answers**, and whether its rows are deleted or kept (`Uses::still_read`).
  Five of them were in the list of those that nobody reads until a review on 1 January; their rows were passed over.
- **4 are read only behind `admission::owner_of`**, which is an error on every backend: `federation_communities`, `federation_community_membership_widenings`, `federation_families`, `federation_family_membership_widenings`. Their rows change no answer
  and stop nothing. **Whoever mends that door has to look at this again.**
- **45 are read by nobody in this crate**, but perhaps by a function of the store's traits that nobody calls. Their rows, and those of the 4, change no answer. Where such a table can hold text the host has to say "delete" or "keep" for all of them together, as for a group. A row in one that can hold no text is told and stays.
- **13 of the 60 can hold a statement or evidence, 8 more can hold words** (a name, a note, a reason, what a host sealed of somebody's record).

How it was found: each table's name behind `INSERT`, `UPDATE`, `DELETE` and `SELECT` in `src`, and the callers as `step2/NOT-YET-DOORS.md` has them from the compiler. Two limits: a host can call the store's traits itself, which no search here sees; and SQL that puts a table's name together
is not found by its name. One such place is known: the two ledgers, `cirisnode_credits_ledger` and `cirisnode_expertise_ledger` (`src/store/sqlite.rs:16942`), are a projection of attestations of the earlier form, which nobody writes.

## 2. The order

The host calls one door, `store::moving::over::move_store`, at each start and before it opens an engine. It answers which store to open. After the move the call is one short look.
The new folder is always `<old file>.ceg`, so that whoever opens the old file finds a copy beside it. Where the address is a link, it is beside the file itself: one file has one folder, by whatever name it is opened.

**A rehearsal** is the same call with "do not mark": steps 0 to 6, then the copy is wiped. The answer says what a real move would have done: the counts, what would stop it, the room, the times, and each difference as a hash and a length. A node can be tried with it without risk.

| step | what | written to |
|---|---|---|
| 0 | look which store is in use (below). If the new one: go to step 8 | nothing |
| 1 | open the old file with this release's own code, which brings it to V320, and close it | the old file, as every start does |
| 2 | take the old file for this process alone (`locking_mode = EXCLUSIVE`, then a write transaction that writes nothing), and keep it to the end | nothing |
| 3 | count all 152 tables, check the old file, measure the room (section 5). Any "no" ends here | nothing |
| 4 | make the new folder and take its lock; the file `copy` in it, before anything else, with the line "a copy". If the volume says that it keeps no syncs: stop, unless the host has said that it takes that on (`How::without_syncs`) | the new folder |
| 5 | statements in batches of 256, in order of arrival; then the facts table by table in batches of 256, the bytes of a blob before the facts that name them | the new folder |
| 6 | close the new store and open it again; ask both stores, then compare line by line (section 3) | nothing that stays |
| 7 | **the mark** in the old file, and with it in one number how much the new store has: one commit with `synchronous = FULL`, then a checkpoint. **This is the moment of the change** | the old file |
| 8 | a second line, "in use", into the file `copy`, synced; then the file goes | the new folder |
| 9 | empty the old file (section 4). **Where this is another call than the one that compared, all of the new store is read before** | the old file |
| 10 | a line 9001 behind the mark: "emptied" | the old file |

**Why "a copy" is a file and not a record of the store.** A copy that was wiped in part, or is damaged, does not open as a store any more, and has to say all the same what it is. The wipe takes this file last. **The change is told in the same file**, by the second line, which is synced before the file goes: a deleted file can be back after a power cut,
and it says then that the store is in use. So nobody has to open a store to know whether it is one. Until 1 January 2027 the word for the change was a fact in the store, and an error while reading it was taken for "no": a store in use that did not open at that moment could have been wiped.
A folder without the file and with something in it is a store of its own: the move never wipes it. Files of no length are nothing: a wipe cuts each file to nothing before it deletes it, and a power cut can bring one back.

**The mark** is a line in `refinery_schema_history` with a version that no release has, for example 9000, `moved_to_the_ceg_store`. 63.9.0 stops at it: "migration V9000__moved_to_the_ceg_store is missing from the filesystem", and its tables are as before (ran; the rule is `plan`, `src/store/migration_runner.rs:273`).
So no earlier Persist takes the emptied file for a new node and makes itself a new content key. It has to be in the old file and not in the new store: were the new store the one to say it, an older release started after the change would go on with the old file, and there would be two truths.

**Which store is in use:**

| the mark in the old file | the new folder says | in use |
|---|---|---|
| no | nothing, or "a copy" | the old one |
| yes | "a copy" | the new one, and nobody has used it yet. The next call looks at all of it and goes on; if it is not whole it is made anew from the old file, which has all of it still |
| yes, or the old file is gone | "in use", or it has a store and no word | the new one |
| yes | nothing is there | **neither. An error that says so.** The old one is not opened and no new move begins: it may be empty |
| no | "in use", or it has a store and no word | the same error: somebody put an old file back |

"Gone" is only what the system says is not there. A link whose file is not there, a folder that may not be read, or something else of that name is an error: its volume can come back, and a new node would have been begun meanwhile.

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

**Going on after a stop.** How far the copy is stands in the copy itself, and no counter can disagree with it: a statement is there if its id is held with the same first-held time, bytes if they are held, a fact if its value is the same. The next call walks the old store in the same order and writes what is missing. Statements
that are there must be a beginning of the list. **If anything of the copy is not as the old store has it, at whatever point that shows, the copy is wiped and the move begins anew, once.**

| stopped | the next start finds | and does |
|---|---|---|
| in steps 1 to 3 | the old store, perhaps an empty folder | begins |
| in 4 to 6: a kill, a power cut | the old store untouched, a part of a copy that the store's own open has mended | goes on |
| a full disk in 4 to 6 | the call itself wipes and removes the copy, so its room is free again, and says how much was missing | the old store is used. The next start measures again |
| in 7 | the mark is there or not: one commit of SQLite | goes on from 6 or from 8 |
| between 7 and 8 | the mark, and a copy | reads all of the new store, and tells the host so (`At::Looking`), for much in blobs takes its time. As much as was compared, and all reads: goes on. Else makes it anew from the old file. What was there is wiped first, but for the file `copy`: at no moment does the folder say nothing of itself |
| before 9 began | the mark, and a store in use | asks it for each statement that the old file has, which it knows for ever, also an erased one; and reads all. Whole: the emptying begins. Not whole: **nothing goes out of the old file**, the new store is in use as it is, and the host is told at each start |
| in 9 and 10 | the line 9002, "being emptied" | the new store was found whole before that line. If its open finds no loss the emptying does what is left, without reading all again: so a host that is stopped at each start comes further each time |
| a full disk in 4 to 7, where less than three times the need was free | the small file `<file>.ceg-full` | says that there is too little room, until 16 MB more are free than that call had. With more free it was somebody else who filled it, and the next call begins again |

**A second start** while the first runs does not get the old file and answers "in use by another process". It changes nothing. So it is with any other process that has the old file open (ran, for the lock).
**Such a process exists today:** the Server's commands `config set` and `config get` open an engine on the home's store and do not ask whether a node runs ([CIRISServer#1163](https://github.com/CIRISAI/CIRISServer/issues/1163)). What it wrote between the look and the hold is seen, for the move looks and counts again once it holds the file. While the move holds the file the command waits up to 30 seconds (`busy_timeout`) and is then refused (read in `src/store/sqlite.rs`; ran with SQLite's own lock, not with that command), and after the mark a program of 63.9.0 is refused by the version. The old file's lock is the one that counts, since the new folder must not be made before the room is
measured. While the move holds the file, others can neither write nor read it (ran). They wait up to the 30 s of their `busy_timeout` and get an error. **No erasure is confirmed that the move does not see.**

**Every door that opens an SQLite file asks the move first** (`SqliteBackend::open` and the two that go through it, and the one for a host alone), also for an address that begins with `file:`. And no new store begins in `<file>.ceg` while that file is there and was not moved, by an engine or by `CegBackend::open`: whoever has the new address and has not called the move is told so.

**If the host cannot wait** it stops the call between two batches and opens the old store. That open wipes the copy first, and the next move begins anew. This is dear, and it is right: with the old store in use an erasure
is confirmed there, and the copy would still have the text. A later form could copy beside a serving node. Then every erasure has to reach the copy before it is confirmed. I would not build that unless a phone's times ask for it.

## 3. How every answer is compared

In two ways, both on the new store after a close and an open, and both before the mark. The questions first, for an open can write something; the comparison line by line is behind everything, and sees that too.

**Every read of the store, for everything there is to ask about** (`src/store/moving/answers.rs`). Both stores are asked as Persist asks them, so this finds a wrong encoding, which the other way would pass. The lists of what to ask about come from the old store: each row that is held or named by anything, each statement, each pair of a named row
and its role, the families with their subjects, authors and addresses, each key, room, blob, stream, purge, tombstone, halt, node, rule, slot, agent and record of an agent, each node of the graph. Each list ends with something that neither store has. Both must say "none" to it.

- **A read that writes in the old store is not asked**, be it only that it was asked: `get_blob`, `get_blob_range`, `has_blob`, `manifest_blob`, `trace_id_of_blob`, and those that make a key where there is none. What they read is compared line by line.
- **The test `every_read_is_asked_or_named`** holds the list to what the new store answers: a read that a later release adds turns it red until it is asked or named with its reason.
- **A walk over names (`Past`, `Over`) goes through a large part of the store**, so it is asked from some 24 rows: those that are named most often, those that name most, and some spread over all. Each step of a walk is a question that is asked about every row. What can pass is a mistake in the walk's own code that shows in a shape which none of the
  starts has. **Which row states a digest** is looked for in the bytes of all statements, so it is asked about some 24 digests.
- **The old store is asked without the damaged rows that the host goes on without, and without names of rows that are not held**, which SQLite can have and the new store cannot. For that they are deleted in a transaction that is taken back at the end; nothing of it comes into the file (`Old::show_as_moved`).
- An answer that the old store itself gives otherwise when it is asked again goes by the clock and is not compared: a revocation of a time after the year 9999 is read back as the time of the read, by both. Which revocations such a key has, and in which order, is compared.
- **A message names no word that somebody chose**: a family is said as it is only where the Constitution has it, all other names as a hash.
- An error on both sides counts as the same, whatever its words. The test over all tables looks that each read gives an answer at least once.
- It runs on a thread of its own, one question after the other.
- **Damage in what is made again:** a name of a row that is no text is told with the row's statement. An event of a hard case whose own columns do not read is not told: the move ends with a difference, and the host cannot name the row. Nothing is lost by it, and the old store answers such an event with an error, too.

**Line by line, both ways, all rows.** For each table every line of the old one is looked for in the new, with all its facts, and bytes as bytes. Then the other way: the facts of each space, the statements and the bytes are counted, and **anything that the old store does not have is a difference**.

**What is not in the product: a comparison of the readings above the store** (`room`, `may_receive`, `person_keys` and the rest). They get everything from the reads above, the clock and the caller. If the reads are equal they must be. It is a test instead: `tests/beside.rs` moves one of two stores in the middle of a world, reads everything on both then, with these readings, and goes
on with the world (`a_moved_store_goes_on_as_the_one_that_stayed`).

**A limit of both:** two backends of the same commit are compared. A mistake in code that both share gives the same wrong answer on both sides and is not seen.

**What a difference does:** the move ends. The answer names the read and what it was asked about, by an id or the hash of a name, and no text. No mark is written, the old store stays in use, nothing in it is deleted, and the copy is wiped. **The same move is not tried again at each start:** the version of Persist and the difference are written into a small file beside
the old one (`<file>.ceg-differs`). The next call says so and does nothing. Another version begins again, a rehearsal does, and the host's word (`How::again`).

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
2. **The old store is never used beside a copy.** Every door that opens an SQLite file (`before_it_is_used` in `src/store/sqlite.rs`) looks for a copy first. If there is one it takes the old file for itself, so that no move is running, wipes the copy and only then opens. "Wipes" is: write over, sync, delete, for a deleted file can be back after a power cut.
3. **Nothing may be in the new store that the old one does not have** (section 3, line by line, the second way). It holds also if a program that does not know the move, an older release for example, used the old file in between. **The limit:** as long as only such a program runs, the text lies in the copy. The next start of the new one removes it.
4. After the move the tombstones, the withdrawals (they are statements) and the stubs are there, so a peer's copy is refused as before.

**An erasure that comes during the move** cannot be confirmed by the old store, for its file is held. It comes after the call, to the store that is then in use.

### The old file at the end

**It has to be emptied before the node serves from the new store.** Else the first erasure there would be confirmed while the text still lies in the old file.
The way is the same whether the file is to stay or to go, and each step is a transaction of SQLite, so a cut leaves nothing half done:

1. Write down that it begins. From then on the file is no whole store any more. Drop the empty tables and those with at most 500 lines and 64 KB, in one commit. Of each larger one: drop its triggers and indexes, then delete its lines, at most 500 and some 4 MB at a time, with `secure_delete` on. Cut the write-ahead file after each step. Then drop the table. (Up to 500 blobs went at once before, which could
   be 500 MB in the write-ahead file; ran: 40 of 1 MB keep it under 10 MB.)
2. Fill the free pages with zeros: a table of zeros is written until no page is free, and deleted. This reaches the text from before v62.0.5, which step 1 does not.
3. Write down that the file is emptied. From then on it is only about room.
4. `VACUUM`, with its temporary data in memory, where at most 16 MB stay: SQLite builds all that stays anew in memory and writes it into the write-ahead file. With more in it the file keeps its length. Its free pages are zeros, and what the host writes there later takes them first.

Ran: a file of 633 MB with 100,000 rows had no trace of their text after step 1, and 2.9 MB after the `VACUUM`. The write-ahead file was never above 19 MB, where dropping a table in one step makes it as large as the table. Free pages with text from a time without
`secure_delete` had none after step 2.

If nothing of lists (e) and (f) is left, the rest is a small file with the mark. **It stays there** and is not deleted: an older Persist that is started again finds the mark and stops. Without the file it would begin an empty node with a new content key.

**What the design promises:** when the call returns with "moved", no moved text is in the old file, its write-ahead file, or free pages of it, and no power cut brings it back.
**What it cannot promise:** old cells of flash, blocks that a file system or an earlier `VACUUM` gave back, snapshots and backups. Persist does not promise that for any erasure today. A backup of the old file is the host's to delete, and the answer of the call says that.

If the emptying fails for good (a bad disk), the node serves from the new store, and says loudly at every open that the old file still holds text. The next start tries again. The same where somebody has the old file open, or it does not read any more: **what is left of it
stops no node that was moved.** Only an old file that can be seen to have no mark does: that one was put back, and nobody but the host can say which store is meant. An engine that is opened on the old address without asking the move is refused as long as the new store is
beside it, also where the old file is gone.

## 5. The three shapes

**A phone** (17,000 rows, no folder for temporary files, a read-only root). Everything lies in the old file's folder: the file, its write-ahead file, the new folder. The move's connection sets `temp_store = MEMORY`, sorts ids only, and builds no index. The new store makes no temporary file. In memory are the ids and times, about 100 bytes for
each statement, a batch, and the cache of the index: 8 MB for the copy, since a small one makes the index write many times as much to the flash, and 1 MB for the node after it (part C's measurement). An app can be killed at any moment, so a batch is short (256 rows took 18 to 28 ms here).

**100,000 rows.** As above, 100 s here with the emptying. The call tells the host how far it is after each batch, by the step, the count and the whole.

**A disk with too little room.** Before the first write the move works out what it needs and asks what is free:

    need = the statements' bytes + 2,500 for each statement
         + the pieces' bytes and a hundredth more
         + what is in the other lines, and 1,000 for each
         + 64 MB, for a step of the index and the write-ahead file while the old file is emptied

Ran, for the first line: beside its 4.3 KB of text a statement took 2,150 bytes in a store of 17,000 and 1,560 in one of 100,000, for the index grows in steps. The other numbers are guesses, to be measured with the facts' code. For the 100,000 rows: about 745 MB with an old file of 633 MB.

- Too little: the answer is `NoRoom { need, free }`. Nothing was written, not even the folder, and the old store is opened as before.
- The system does not say what is free: the answer is `RoomUnknown { need }`, and only the host's word goes on.
- The disk fills up all the same: section 2. Wiping a file writes over it in place and needs no new room.
- The old store itself never needs room for the move before the mark. The emptying needs the 64 MB, which were counted before.

## 6. The tests, as they were planned before the code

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
| in every space of the new store: one fact taken out of the copy, one changed, one too many; the same with bytes. **Built** (`src/store/moving/tests.rs`) | the facts, the bytes or their counts not compared; the questions always answered the same |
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

## 7. Other systems

**Windows and Mac:** SQLite's lock, the deletion of an open file, and "write over, then delete" differ there. So `tests/move_look.rs` and all of `tests/move_over.rs` ran on macOS 15 (ARM and Intel) and on Windows, every kill and every cut among it (section 8c). Two tests of `move_over` are for Unix alone. A phone was not tried.

## 8. What was decided, and what is open

Decided on 2026-12-29:

1. The host says which groups of (e) it uses. No engine with two files.
2. No way back after the mark, and a rehearsal beside it. The hosts live with such a step since 63.8.0: a store that the new version has opened does not open in the one before.
3. The host waits and serves nothing. It is told after each batch and can stop between two.
4. Of the tables of an earlier form those that something can still read stop the move.
5. A damaged row stops the move by itself. The app decides, by name.
6. Built on one process for each store. **The owner's question is still open.**
7. The small file with the mark stays.
8. The readings above the store are compared in a test and not in the product (decided on 2026-12-31, against the first plan; section 3).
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

**What this part says of tests and numbers was so on 30 December, when only statements were moved.** The files are the same; section 8c has what came since.

- `tests/move_over.rs`: every line of "which store is in use"; the answers of the old and the new store with their cursors; going on; a copy of another state; damage in the old store and in the copy; another process on the file; the rehearsal; what is left over; and **a kill at every step**. The process ends itself at each of its steps in turn. After each kill exactly one
  store was in use with every answer, and the next call ended the move.
- 16 mistakes were planted, all in one build of Persist and switched by a variable. The first tests saw 14 of them. No comparison at all, and free pages left as they were, passed. For the second the tests now look at the file just before it is made small: later the pages have left the file, and what was in them stays on the disk unseen.
- 10 more were planted with the later parts (left-over rows, the full disk, the power cut). Nine were seen at once. The tenth, a statement written before what belongs to it, passed the short run. It costs the work that was done and gives no wrong answer, for the comparison finds it and the copy is made anew. So the test with power cuts asks since 31 December that a move goes on, and the list runs every cut for that one.
- **What now catches the three mistakes that the first tests let through:** the old file emptied before the mark, by the kill test, which asks the old store for its answers after each kill before the mark; no comparison, by `a_copy_that_is_not_the_same_changes_nothing`, which changes one bit of the copy behind its last batch; free pages left, by the kill test, which looks for the word in the file
  at the one step where no page is free.
- **A power cut under the new store** (simulated disk): `a_power_cut_under_the_new_store`. The ordinary run takes some of the operations on a store of 12 statements and on one of 300, and all kinds of disk around the mark (until 31 December every one of the first and every third of the second). `CIRIS_MOVE_CUTS=all` takes every one of both. The old file is a real one, as it was before the mark or behind it.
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

The questions are not in it, nor facts and bytes.

**The limit of writing over:** it is true of files as the system shows them, and says nothing of the medium. On flash, and on a file system that writes anew elsewhere (copy-on-write or log-structured), zeros need not reach the blocks that a file had. Only an encrypted volume answers that. It holds for the old SQLite file, what stands beside it, and a copy that is wiped.

**A host's own files in the new store's folder** stay as they are when a copy is wiped, and are named in the log. The store's files are taken by a list of their names (`mover::is_the_stores`).

**Why all empty and all small tables go in one commit:** one for each table and index would be hundreds of commits, each with its syncs. A kill inside it leaves the file as it was or without them; the 90 kills after the mark show it.

**For the text to a host about copies:** old files are brought back only into a copy of the store, never into the store in use. The store cannot tell a file of its log that somebody put back from a deletion that a power cut undid, so it deletes the file again. So a host that keeps a copy from before the update keeps and restores the whole folder, never single files.

## 8c. Facts, bytes and questions

**Each moved table has a part that says what its lines become** (`src/store/ceg/moved/`: `blobs`, `keys`, `erase`, `agent`, `rows`), in one form (`src/store/moving/facts.rs`): the lines by a `SELECT` with a fixed order, the columns by which a line is named to the
host, the facts, the bytes. So the copy, the comparison and the list of what does not read are one loop over all tables. Each part has a test that fills its tables with every kind of line, moves them, asks both stores, and checks that **no column is without a
fact**: it changes each column in turn, and some fact has to change.

**What the tests found, and how it is now:**

- **A read that writes.** Some of SQLite's reads write when they are asked: a blob's last use is noted, the pair of this device's keys is made at the first look. Asked of the old store they would have changed it. They are not asked; a test (`every_read_is_asked_or_named`)
  has the list with the reasons, and the connection refuses writes while the others are asked.
- **A question that made a master.** The graph asks for the content master and makes one where there is none, in the copy. The comparison behind the questions found it, which is why it comes last. The graph is asked only where the old store has a master.
- **Rows that the host left out by name still answered on the old side.** Both stores are shown without them now: in the old one inside a transaction that is taken back.
- **Times after the year 9999 and trees without an order** are answered by SQLite otherwise at each call. They are asked twice, and what SQLite itself does not repeat is not compared.
- **A graph on a device that never had a master.** The names of the graph are made with it, so such a store waits: the host goes on with the old one, opens the room state there, which makes the master, and moves at its next start. The random worlds met it.

**The ordinary run** (`tests/move_look.rs`, `tests/move_over.rs`, `store::moving` and `store::ceg::moved` in the library; about three minutes on one machine of GitHub's): 15 kills before the mark and every third of 156 steps behind it, 40 kills from outside, 124
power cuts under the new store, and in `store::moving::tests` one fact gone, one changed and one too many in each of the spaces. No question sees a wrong fact in some of them (`BLOB_ROOM`, `STREAM_COUNT`, `ROOT_CHILD`, `HALTS`, `CONTENT_KEM`, `ROUTES`); the
comparison line by line sees all.

**In full, in the fork** (`ceg-store/ci/fork-move.yml`; it starts on a branch `move/...` there), on `2fcb831d`, nine jobs, none red:

| what | where | result |
|---|---|---|
| every kill: 15 before the mark and 158 behind it | Linux, two Macs, Windows | after each one store is in use, whole, and the next call ends the move |
| every power cut under the new store: 328 for 12 statements, 583 for 300, the mark at step 241 of 299 and 498 of 554 | the same four | the same |
| cuts in the files of both stores: 1,773 of 8,865 operations of a move, all 539 of a rehearsal | Linux | the same |
| a phone's shape: 17,000 statements and 18,027 facts in an old file of 94 MB, a read-only root, one volume with 250 MB free | Linux | moved with 69 MB of memory, 59 MB since `c3fd1b128`; 189 MB were asked for and 89 MB used |
| forty random worlds with a moved side | Linux | no difference |
| planted mistakes: 71 in the move, 63 in what becomes of a line, 23 in the wipe | Linux | all seen |

**How long it takes:** the phone's shape took 106 s on a machine of GitHub's, built with optimisation, and **16 s since `c3fd1b128`**. Each read was measured. Nearly all of it went into the questions of section 3, and two of them grow with the square of the
store: 300 walks over names (39 s), and 343 searches for the row that states a digest, each through all statements (39 s). Some 24 of each are asked now; each step of a walk is a question of its own about every row, and the bytes of every statement are
compared. Another 18 s went into writing bytes as text to compare them. The comparison line by line takes less than a second. A phone is slower than that machine: that was not measured.
The look reckons with 1,000 bytes for a line of facts. By the numbers above that is more than enough.

**What an independent review found on 31 December**, by reading, with SQLite asked beside it. Each has a test now, and a planted mistake that the test sees:

- **A store with rows from v62.0.0 to v62.0.2 would never have moved.** SQLite's columns for the place that a row states and for whom it is came with v62.0.3 and are empty for such rows, so two of its answers are wrong about them: it gives a row that states `self` as open, and does
  not find one that is addressed. The new store reads the bytes. The questions reckon with it: SQLite's two answers are taken as they are with the columns filled, and any other difference still stops the move.
- **One question asked both stores for every statement at once**, some 150 MB for 17,000 rows. It is not asked any more; each statement is asked for by its id.
- **The `VACUUM` at the end built all in memory that the host keeps.** With much of it a phone would have been killed there at every start, behind the mark. See section 4.
- **An old file that was put back could be opened and written beside the new store** by somebody who does not ask the move first, and where the old file was gone an empty store was made in its place. Both are refused.
- **A reader of what the host keeps in the old file, or damage in it, stopped a node whose new store was sound.** It is told, and stops nothing.
- **A path that is a link to the file**: what stands beside the file was looked for beside the link, and stayed.
- And one that is small: an update of the old store that was killed in the middle left rows without their entries, and the difference counted for this version for good. The move waits now until the old store was opened to the end.

## 9. What was run and what was only read

**Ran** (`measure/README.md` says how): the 152 tables and their lists; the order and the cursors of the feed; the mark on 63.9.0's code; where SQLite keeps deleted text; the exclusive lock; the emptying of the two files, and of free pages; the look of section 8a, the move of statements of section 8b, facts, bytes and questions of section 8c.
The scripts for deleted text, the lock and the emptying used Python's SQLite 3.55, and the tests the system's 3.45.1.

**Only read:** who writes each table, `sqlite_stat4`. **Not tried at all:** a phone, a store of a real node. A browser's store (`HostStoreProfile::SingleProcess`) is not in this design.
