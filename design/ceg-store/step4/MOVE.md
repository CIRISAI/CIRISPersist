# Step 4: moving a store over

The design, before any code of it. It moves the SQLite store of Persist 63.9.0 into the CEG store.

**How to read a claim.** "Ran" means that a script or test in `measure/` showed it. "Read" means read in the code and not run. A claim without a
mark is read. Line numbers are of 6e032ead (`ceg-store/s2-on-639`, on `v63.9.0-kernel16` at 82beaad3). The store crate is that of `ceg-store/step1`
at 03ab3d0d. 63.9.0 has no tag yet, so every list here has to be made again on the tag; `measure/tables.py` fails if a migration brings a new table.

## In short

- **The host runs the move at its start, before it opens an engine.** While it runs nobody else can use either store. So no row and no erasure can come in between.
- **The old store is the one in use until one row is written into it, the mark.** That commit is the moment of the change. An older Persist
  refuses a file with the mark (ran on 63.9.0). Before the mark the move writes nothing into the old file, but for the migrations that every start runs.
- **The new folder is only a copy until then.** Whoever opens the old store again wipes the copy first. So no text that is erased meanwhile stays in it.
- **All is compared before the mark**: each line of each moved table, and every read of the store for every argument there is. A difference stops
  the move, and the old store stays in use.
- **After the mark the old file is emptied before a node serves.** Otherwise an erasure in the new store would leave the text in the old file.
  So there is no way back after the mark. Section 8, question 2.
- **For a node whose agent, lens or audit keeps rows in the same file the change must wait.** The new store has no place for these tables, and the engine cannot use both files.
  Section 8, question 1.
- Moving and comparing the statements took 14 s for 17,000 rows and 90 s for 100,000 on one cloud machine (ran). A phone was not measured.

## 1. What is moved

The migrations V300 to V320 make **152 tables** (ran, `measure/tables.py`). The runner adds `refinery_schema_history`. Every table is in exactly one list:

| list | tables | what the move does |
|---|---|---|
| (a) the log | 1 | each statement, in order of arrival |
| (b) this device's facts and bytes | 39 | each line becomes a fact, a piece, or a proof |
| (c) needed, and without a place in the new store | 2 | needs a space first. Until then a row there stops the move |
| (d) made again | 6 | not moved. What they answer is compared |
| (e) left open by the issue | 46 | stay in the old file |
| (f) nobody writes them in 63.9.0 | 58 | must be empty. A row there stops the move, with the table's name and the count |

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

- **Traces and the lens, 8:** `trace_events`, `trace_llm_calls`, `trace_thought_signatures`, the two `trace_events_factor_rollup_`, `cirislens_derived_calibration_bundles`, `cirislens_derived_detection_events`, `edge_detection_events`.
- **The audit, 4:** `cirislens_audit_log`, `cirislens_audit_archives`, `merkle_leaves`, `merkle_sth_log`.
- **Secrets, 6:** the four `cirislens_secrets_`, `cirislens_key_escrows`, `cirislens_pseudonyms`.
- **Tickets, certificates, token revocations, 3:** `cirislens_tickets`, `cirislens_wa_cert`, `cirislens_revoked_service_tokens`.
- **The agent's work, 12:** `cirislens_tasks`, `_thoughts`, `_service_correlations`, `_scheduled_tasks`, `_deferral_reports`, `_feedback_mappings`, `_incident_records`, `_creation_ceremonies`, `_continuity_awareness`, `_identity_sequences`, `_occurrence_registry`, `_maintenance_locks`.
- **Ledgers, 4:** the four `cirislens_ledger_`.
- **Telemetry, 2:** `cirisgraph_consolidation_locks`, `cirisgraph_telemetry_metrics`.
- **Others, 7:** `content_manifest`, `content_symbols`, `content_aggregation` (fountain content), `storage_budget_installed`, `accord_public_keys`, `retention_policies`, `store_edition_deletions`.

**What that means for "before the old file goes":** the file can go only when all 46 are empty. `trace_events_factor_rollup_meta` has one row in every new store (ran), and `store_edition_deletions` has one on each node that
came from before v62; neither says that somebody uses the file. With a row in any other the file has to stay, without what was moved. And then the engine
needs both files at once. It cannot do that today: it has one backend (`src/engine.rs:10340`), and the new one refuses these tables by name (`Engine::keeps_tables`).
**So such a node must not change over yet.** The move counts these rows first and says "waits for: <table>, <rows>", before it writes anything.

### (f) Nobody writes them

58 tables; `tables.py` prints them from its list `no writer`. Found by looking for each table's name behind `INSERT`, `UPDATE` and `DELETE` in `src`, and for who calls these functions. They are what is left of the earlier forms: families, communities, occurrences,
consent peers, cosigns, the outbound queue, goals, peer metadata, stream and room keys. An earlier 62.x may have written some. Whether real nodes have such rows I do not know: section 8, question 4.

## 2. The order

The host calls one door, for example `move_store(old address, new folder, how to tell)`, at each start and before it opens an engine. It answers which address to open. After the move the call is one short look.
The new folder lies beside the old file, for example `<old file>.ceg`.

| step | what | written to |
|---|---|---|
| 0 | look which store is in use (below). If the new one: go to step 8 | nothing |
| 1 | open the old file with 63.9.0's own code, which brings it to V320, and close it | the old file, as every start does |
| 2 | take the old file for this process alone (`locking_mode = EXCLUSIVE`, then a write transaction that writes nothing), and keep it to the end | nothing |
| 3 | count all 152 tables, check the old file, measure the room (section 5). Any "no" ends here | nothing |
| 4 | make the new folder and take its lock; the note "a copy, not in use": the first commit in it | the new folder |
| 5 | the content master; statements in batches of 256; pieces, each batch with its facts; the other facts by 1,000 | the new folder |
| 6 | close the new store and open it again; compare (section 3) | nothing |
| 7 | **the mark** in the old file: one commit with `synchronous = FULL`, then a checkpoint. **This is the moment of the change** | the old file |
| 8 | the note "in use" into the new store | the new folder |
| 9 | empty the old file (section 4) | the old file |
| 10 | the note "the old file is empty" | the new folder |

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

The backend's own open refuses a folder with the note "a copy", so a host that opens the new address too early gets an error and not half a store.

**Going on after a stop.** How far the copy is stands in the copy itself, and no counter can disagree with it: a statement is there if its id is held with the same first-held time, a piece if it is held, a fact if its value is the same. The next call walks the old store in the same order and writes what is missing. Statements
that are there must be a beginning of the list. If not, or if the copy has anything that the old store has not, the copy is wiped and the move begins anew.

| stopped | the next start finds | and does |
|---|---|---|
| in steps 1 to 3 | the old store, perhaps an empty folder | begins |
| in 4 to 6: a kill, a power cut | the old store untouched, a part of a copy that the store's own open has mended | goes on |
| a full disk in 4 to 6 | the call itself wipes and removes the copy, so its room is free again, and says how much was missing | the old store is used. The next start measures again |
| in 7 | the mark is there or not: one commit of SQLite | goes on from 6 or from 8 |
| in 8 to 10 | the mark | goes on; the emptying does what is left |

**A second start** while the first runs does not get the old file and answers "in use by another process". It changes nothing. So it is with any other process that has the old file open (ran, for the lock). The old file's lock is the one that counts, since the new folder must not be made before the room is
measured. While the move holds the file, others can neither write nor read it (ran). They wait up to the 30 s of their `busy_timeout` and get an error. **No erasure is confirmed that the move does not see.**

**If the host cannot wait** it stops the call between two batches and opens the old store. That open wipes the copy first, and the next move begins anew. This is dear, and it is right: with the old store in use an erasure
is confirmed there, and the copy would still have the text. A later form could copy beside a serving node. Then every erasure has to reach the copy before it is confirmed. I would not build that unless a phone's times ask for it.

## 3. How every answer is compared

In three layers, all on the new store after a close and an open, and all before the mark.

**Layer 1: line by line, both ways, all rows.** For each table of (a) and (b) every line of the old is looked for in the new, with all its columns, and bytes as bytes. Then the other way: each space, the statements and the pieces are counted, and
**anything that the old store does not have is a difference**. This finds what was lost and what came in too much. It uses the encoders of the backend, so it cannot find a mistake in one of them.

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
Each step of such a walk is a question that is asked for every row (`heads`, `naming`, `where_naming`). So the move walks each of the three once from every row that no held row names or that names none, up to 100 of each, and says how many it asked. **In layers 1 and 2 this is the one place with less than all rows.**

**Layer 3: the readings above the store.** Those of `src/ask`, `src/present` and the engine (`room`, `may_receive`, `person_keys` and the rest) get everything from the reads of layer 2, the clock and the caller. If layer 2 is equal they must be. They are asked as a second look, with one fixed time: each that takes one argument for
every argument, `may_receive` for each row with its author, its recipient and the members of its room. All pairs would be the rows times the people. How long this takes is not measured. If it is long I propose that it is a switch, on in tests and off on a phone.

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

If nothing of list (e) is left, the rest is a small file with the mark. **I propose to leave it there** and not to delete it: an older Persist that is started again finds the mark and stops. Without the file it would begin an empty node with a new content key.

**What the design promises:** when the call returns with "moved", no moved text is in the old file, its write-ahead file, or free pages of it, and no power cut brings it back.
**What it cannot promise:** old cells of flash, blocks that a file system or an earlier `VACUUM` gave back, snapshots and backups. Persist does not promise that for any erasure today. A backup of the old file is the host's to delete, and the answer of the call says that.

If the emptying fails for good (a bad disk), the node serves from the new store, and says loudly at every open that the old file still holds text. The next start tries again.

## 5. The three shapes

**A phone** (17,000 rows, no folder for temporary files, a read-only root). Everything lies in the old file's folder: the file, its write-ahead file, the new folder. The move's connection sets `temp_store = MEMORY`, sorts ids only, and builds no index. The new store makes no temporary file. In memory are the ids and times, about 100 bytes for
each statement, a batch, and 1 MB of cache for the index. An app can be killed at any moment, so a batch is short (256 rows took 18 to 28 ms here).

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
| a damaged copy: a wrong bit, a lost segment, facts lost | the copy believed because its note is there |
| started twice at once; started with another process on the old file; a second reader | the count before the lock |
| every table: one row in each of (c), (e), (f), one at a time | the table left out of the count |
| every read of layers 1 and 2: one answer changed on the new side, one row left out, one too many | these are the plants themselves, by the wrapper of `tests/beside/planted.rs` |
| worlds of `tests/beside` made on SQLite, moved at a random step, then gone on with beside an SQLite that was not moved | the place of a merged statement taken from `first_held_us` |
| the room state opens after the move; a node with a lost master stays one with a lost master | a new master made when none is found |
| cursors of a peer and of an agent from before the move | the statements put in order of their ids |

**What is damaged in the old store** stops the move, by name, before the copy. The old store then goes on as it does today. Whether a host may order "leave these out" is question 5.

## 7. What it needs, and who can build it

**From the store crate:**

1. A way to wipe a whole folder that no store has open: write over, sync, delete, and do the rest after a cut. It can be a function beside `SystemFiles`.
2. Free room on a volume before the folder is there. `SystemFiles::new` makes the folder (`ceg-store/src/files/system.rs:113`).

Nothing else: `put` takes batches and the caller's time, `change` many facts, `set_proofs` many proofs, `flush_every` and `index_cache` are settings, and `Store::check` can be asked after the copy.

**From the backend (`src/store/ceg/`):**

1. For each space of (b) a function "a line of SQLite, as a fact", beside the encoder of the part that owns the space, so that there is one encoding. The spaces for the children of a manifest have no writer yet.
2. Spaces for `ceg_accord_rescan` and `ceg_roster_proposals`, with their functions, and for signed routes if they are to be carried.
3. An open for the mover that does not do what an open does otherwise. `blobs::at_open` removes pieces without a row, which is right for a store in use and wrong for half a copy, if a cut falls between a piece and its fact.
4. The note `copy` / `in use` / `the old file is empty` in the space `DEVICE`, and an open that refuses "a copy".
5. The look for a copy in `build_backend` before an SQLite address is opened.
6. Two signals: "moved" and "the old file still holds text". And a public door beside `Engine`.

**From the comparison (`tests/beside`):** `reads.rs`, `bytes.rs`, `secrets.rs` and `roots.rs` as a module that the mover can use too. It is test code today, and the move needs layer 2 in the product.

**In three parts at once:**

| part | builds | begins with |
|---|---|---|
| "steps" | section 2, the statements and pieces, the mark, the emptying, the room; the kills and cuts | the table "which store is in use" as a test |
| "facts" | every space of (b) and (c), the count of the 152 tables, layer 1 | one row in every table |
| "answers" | layers 2 and 3, the list of what each read is asked for, the planted differences, the worlds that are moved and go on | the reads that `beside` lacks |

They meet in two things, to be written first: the list of tables with their class, and a type for one step that can be told, stopped and gone on with. The phone and the small disk come after "steps" and "facts".

## 8. Open questions, the heaviest first

1. **The agent's and the lens's tables.** A node with rows there cannot change over until the engine can use the new store for the statements and the old file for these tables, or until step 5 has given them a place. Which of the two? Also, `ceg` cannot be built with the Python surface (`src/lib.rs:63`), so a host in Python cannot run the move at all.
2. **There is no way back after the mark.** The other choice, to keep the old file for some days, means that an erasure in that time leaves the text on the disk. I propose no way back, since all answers were compared before. This is for the owner.
3. **The host waits, and serves nothing meanwhile.** I propose that. The other way, a copy beside a serving node, needs every erasure to reach the copy too.
4. **Rows in the 58 tables that nobody writes.** I propose that they stop the move, and that the lead then decides table by table. It would help to know, as counts only, whether real nodes have any.
5. **A damaged row in the old store.** By this design it stops the move for ever, and the old store serves on. May a host order "leave out these, by name"?
6. **One process.** The move wants everybody else off the old file, and afterwards the new store refuses a second process. For hosts where the agent, Edge and a lens each open the file this is the end of that way. It is the owner's open question already.
7. **The small file with the mark stays**, so that an older release stops. Or shall it go?
8. **Layer 3** on every node, or in tests only?
9. The number 9000 of the mark: it must stay above every migration to come.

## 9. What was run and what was only read

**Ran** (`measure/README.md` says how): the 152 tables and their lists; the order and the cursors of the feed; statements moved, and 19 reads of them compared for every argument (`where_past` and `where_over` for 20 rows each), at 2,000, 17,000 and 100,000 rows; the mark on 63.9.0's code; where SQLite keeps deleted text; the exclusive lock; the emptying of the two files, and of free pages.
The scripts for deleted text, the lock and the emptying used Python's SQLite 3.55, and the tests the system's 3.45.1.

**Only read:** everything about the other facts and their encodings, the pieces, layer 3, what a stop leaves, who writes each table, `sqlite_stat4`. **Not tried at all:** a power cut or a kill, a full disk, a read-only root, a phone, Windows, a Mac, a store of a real node. A browser's store
(`HostStoreProfile::SingleProcess`) is not in this design.
