# Step 2: the statement layer on the store

What the shell (part S) made, what it counted, and what it found. The plan is `ceg-store/PLAN.md`, "Step 2".
Each statement here says whether it was tested or only read.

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

**CI would fail on this branch as it is.** Nothing runs here, but it must be put right before step 2 goes to `main`:

- `cargo clippy --all-features` (`ci.yml`, `scripts/certify.sh`, `scripts/release.sh`) enables `ceg` and `pyo3`
  together and meets the `compile_error!`.
- `scripts/ci_feature_matrix.py` puts every new feature into the leg `rest`, which has `pyo3`. It does so with `ceg`
  and `ceg-under-test` now.

## What was tested, and what was only read

- Tested: one statement goes in through an `Engine` on `ceg::memory:` and comes back byte for byte; it is there after a
  close and an open on `ceg://<folder>`; a second open of the same folder is refused; a function that is not written
  says so by its name (`tests/ceg_shell.rs`).
- These tests were seen to fail. With one bit of the kept bytes changed, both statement tests fail. With `ceg://` opening
  a store in memory, only the one with the close and the open fails.
- `shell.py check` was given a copy with one function more in SQLite's version. It named it, and `write` added its stub.
- Tested by the mirror (below): the blocks, the arms, the addresses and the switch, for all that the tests reach.
- Clippy passes with warnings as errors, on the library and on `ceg_shell`, with `ceg,ceg-under-test,cirisaudit`.
- Only read: the lists "What is not a function of the statement's bytes", "What the store's API lacks" and "Two kinds of
  thing in one transaction". No power cut was tried on this backend. Nothing was built for macOS, Windows, a phone or
  `wasm32`; for `wasm32` only the list of crates was compared.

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

Every line changed in a file that existed. Lines were only added; none was changed or taken away.

| file | lines | what and why |
|---|---|---|
| `Cargo.toml` | 24 | the features `ceg` and `ceg-under-test`; the dependency on `ceg-store`; two `[profile.dev.package]` entries, because the ones in `ceg-store` do not count here |
| `Cargo.lock` | 19 | `ceg-store` and `redb` |
| `src/lib.rs` | 6 | the `compile_error!` for `ceg` with Python |
| `src/store/mod.rs` | 3 | `pub mod ceg` |
| `src/engine.rs` | 366 | the third entry of `BackendDispatch`, `AuditDispatch` and `EngineMaintenance`; 94 arms, each beside its SQLite arm and made by `shell.py engine`; 4 lines in `set_backend_node_key_id`, which asks for each backend by name; the addresses and the switch in `build_backend` |
| `src/engine/*_doors.rs`, seven files | 34 | an arm in each of the six `on_backend!`, and two in `claim_doors.rs` |
| `src/federation/mls_state_root_invariants.rs` | 6 | three arms. This is a test module of the library: without them no test of the library builds with `ceg` and `encrypted-kv` |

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
| when this device first held the statement, in **microseconds** | `ceg_statements.first_held_us` | `Put::first_held`. Its words say milliseconds. The store does not read it, so microseconds fit; the words should change |
| its place in the order of admission, in microseconds, always rising | `admitted_us` | the store's number gives the order. But the cursor of `edition2_statements_since` is the pair (time, statement id), and Edge holds such cursors. And the place **moves** when receipts are merged, while a number never does |
| receipts of a later copy | merged into `bytes` | **no way.** See below |
| the generation: a random token and a count, new at every insert, update **and delete** | `ceg_generation`, `ceg_changes`, by triggers | **no way.** See below |
| that a statement's proof was checked, and under which rules | `local_voice_proofs` (rules as text) | `set_proof` (rules as a number). It is a cache there and here |
| that a blob was received under a row | `local_blob_received` | a fact |
| that a trust edge's root was carried | `local_root_edges_carried` | a fact |

**In the other planned values:**

| value | what is this device's own |
|---|---|
| `FoldRecord` | all of it but `family`: the tier and the door it first arrived by, its plane and slot, why it is held, what the evaluation read, since when |
| `KeyProjection`, `RevocationProjection` | nothing in the value. They are worked out from held records. The place in the serve order of the keys' table is given at the write |
| `GenesisWrite` | nothing in the rows and objects. The occurrences bring a serve position and a settled roster receipt |
| `PlannedOccurrence` | the place in the serve order, the history of the pair, the roster receipt (`landed`) |
| `PlannedBlob`, `PlannedDag`, `PlannedSeal` | scope, tier, author, room and epoch as the caller gave them, the pin and the counters of reads |
| `PlannedLocalAttestation` | all of it. It is a row of this device and not a statement |
| `PlannedTraceErasure`, purge executions, tombstones | all of it |

**Bytes are not always kept as they came.** `receipts::held_bytes` takes away the presented disclosures and what is no
receipt before a statement is kept. The ids are the same before and after. So "byte for byte" is true of a statement
without those two, which are most.

## What the store's API lacks for this layer

Found while reading. Nothing in `ceg-store/` was changed.

1. **The bytes of a held statement can change, and `put` never writes a held one again.** SQLite merges the receipts
   of a later copy into the held bytes (`merge_receipts_sqlite`) and moves the statement to the end of the order. The
   store needs either "replace the text of this statement" or a place beside it for receipts. As a fact (key: the
   statement's id) they would need no change of the contract, and each read that gives bytes puts them back in.
2. **There is no public count of changes.** The plan says that the generation is the store's own count of commits.
   `Store` does not give one. And `feed` cannot say "changed since": an erased row keeps its number, so an erasure is
   not in what comes after a number. SQLite's generation changes at an erasure, and answers that `src/ask` keeps are
   dropped by it.
3. **One voice cannot be erased.** `erase` takes a row with all its voices. `put_edition2_genesis` drops single voices
   of a bundle by their statement ids (`drop_object_sqlite`), in the commit that writes the ones that replace them.
4. **`put` does not say what was new.** `put_edition2_statement` answers that. Asking `held` before is right only
   while nobody else puts the same statement. The function that is written here has that gap, and says so.
5. A drop in SQLite leaves nothing of the row. In the store an erased row keeps its number, its names and its keys. So
   each read of this layer has to leave out what is erased.

## Two kinds of thing in one transaction

By reading each function of SQLite that opens a write transaction. "Statement" is the first log, "fact" the second,
"bytes" a piece. The store's `put`, `erase`, `change` and the pieces are commits of their own today.

**A statement and facts:**

| function | what is written together |
|---|---|
| `put_edition2_genesis` | rows and bundle voices; the keys' projection and revocations; occurrences with their history and roster receipts; and voices dropped. All or nothing, and a test injects a fault before the commit |
| `drop_erased_row` | the row erased; its stub (what is kept of it); its fold record deleted |
| `drop_held_row` | the row erased; its fold record deleted |
| `purge_drop_tombstoned_row` | the row erased; its stub; its entry in the room's content |
| `purge_delete_tombstoned_statements` | the row erased, only while a tombstone names it: a fact read in the commit |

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

**Several facts** in one transaction are many. `Store::change` does them in one commit, so they are no question.

## The count

**The shell alone could not give the list.** Every test that takes an address asks for `edition2_generation` first, so
on the empty shell each one stops there. The first run said that one function stops 902 tests, and nothing about what
comes after it. So the script can also make a **mirror**: a throwaway copy of the repository where every function notes
its call and hands it over to an SQLite backend. There a test goes its whole way, and all it reaches is noted.

The mirror also tests the frame: the blocks, the arms, the addresses and the switch. Of 941 tests that take an address
890 pass through it. The other 51 fail for reasons that are in the tests, below. No other test
of those that pass on SQLite fails on it.

Measured on 2026-12-28 on Linux, 4 cores, at commit 75e438d and this branch. The features were all those that need neither
Postgres nor Python (`scrub-ner` left out too, since it loads a model from the network). `key_walk_needed` was not in
these runs, because its one test takes about 20 minutes. It passes on SQLite, and its functions are not in the count.

| tests that | |
|---|---|
| take an address | 941 |
| take an address and pass on the mirror | 890 |
| take an address and fail on the mirror | 51 |
| take an address and pass on the backend as it is | 18 |
| take an address and were not run on the backend as it is | 31 |
| take no address | 1866 |
| take no address and fail on the mirror | 0 |
| pass on SQLite and were not run on the mirror | 0 |
| do not pass on SQLite here | 0 |

- The 51 that fail on the mirror: 50 ask the engine for its SQLite backend by name (`sqlite_backend()`, or an entry of
  the list), and get none. Most of them would take any backend: they call one function of a trait on it, and have a
  branch for SQLite and one for Postgres. A third branch in 14 test files would let them run. Some need the connection
  itself: those in `src/retention/mod.rs`, `mls_state_root_invariants.rs`, `sqlite_conn_model.rs` and
  `edition_upgrade_invariants.rs`.
- The last of the 51 is `i1858`: `open_encrypted_kv` refuses the engine's own database file. On this backend it refuses
  nothing. The same rule for a folder would be "no file inside the store's folder". Nobody has written that yet.
- Six test files do not compile with `ceg` (`withdrawal_key_speaks`, `chunked_files`, `custody_receipts`,
  `ask_people_count`, `trace_run_kind`, `withdrawal_waits_for`). They have a `match` on `BackendDispatch` with an arm for
  each entry and none for others. In the mirror they were given a third arm. Here they are as they were, so the run of
  the backend as it is leaves them out. That is the row "were not run". They need 12 arms, or a decision.

### How far a count by tests goes

- **397 of the 477 functions are reached by no test that takes an address.** No such test can say whether they are
  right. Edge's suite (`StorePort`) may reach more; run with `CIRIS_CEG_NOT_YET` set, it says which.
- What SQLite's version of a function calls inside itself is not noted. I read the bodies of those that are reached. They
  add three functions: `purge_put_execution` needs `store_purge_execution`, `load_or_init_content_master` needs
  `load_or_init_content_master_row`, and `manifest_blob` needs `get_blob`.
- A test counts as "has all it reaches" if each function it called in the mirror is in the groups named. That is worked
  out, not run.

### The groups

| group | functions in it | reached | tests that reach it |
|---|---|---|---|
| rows | 30 | 28 | 939 |
| keys | 111 | 3 | 735 |
| fold | 31 | 5 | 248 |
| erase | 23 | 9 | 778 |
| sealed | 67 | 8 | 717 |
| blobs | 62 | 21 | 134 |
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
| rows + keys + fold + erase + sealed + blobs | 884 |
| rows + keys + fold + erase + sealed + blobs + rest | 890 |
| rows + keys + fold + erase + sealed + blobs + rest + audit | 890 |

| when all groups are written but this one | tests that have all they reach |
|---|---|
| rows | 1 |
| keys | 188 |
| fold | 665 |
| erase | 145 |
| sealed | 206 |
| blobs | 773 |
| rest | 884 |
| audit | 890 |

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
| `clear_active_halt`, `fold_state`, `get_active_halt`, `set_active_halt` | 72 | 889 |
| `dag_chunks_of_manifest`, `latest_stream_sth`, `store_planned_chunk_batch`, `store_planned_dag`, `store_stream_sth`, `stream_chunks`, `stream_manifests` | 79 | 890 |

### Each function that is reached

| function | group | trait | reached by | first for |
|---|---|---|---|---|
| `edition2_generation` | rows | FederationDirectory | 939 | 939 |
| `edition2_objects` | rows | FederationDirectory | 939 |  |
| `edition2_voices` | rows | FederationDirectory | 892 |  |
| `voice_proofs` | rows | FederationDirectory | 853 |  |
| `edition2_statements_about` | rows | FederationDirectory | 833 |  |
| `edition2_rows_where` | rows | FederationDirectory | 822 |  |
| `put_edition2_statement` | rows | FederationDirectory | 822 |  |
| `edition2_first_held_each` | rows | FederationDirectory | 821 |  |
| `edition2_rows_naming` | rows | FederationDirectory | 812 |  |
| `edition2_row_heads` | rows | FederationDirectory | 791 |  |
| `edition2_changed_since` | rows | FederationDirectory | 773 |  |
| `note_voice_proofs` | rows | FederationDirectory | 762 |  |
| `purge_tombstone_notices` | erase | FederationDirectory | 759 |  |
| `purge_tombstoned` | erase | FederationDirectory | 757 |  |
| `upsert_edition2_key_projection` | keys | FederationDirectory | 734 |  |
| `list_disclosure_seals` | sealed | FederationDirectory | 717 |  |
| `edition2_rows_of_family` | rows | FederationDirectory | 499 |  |
| `purge_row_stub` | erase | FederationDirectory | 322 |  |
| `edition2_statement` | rows | FederationDirectory | 272 |  |
| `fold_held` | fold | FederationDirectory | 241 |  |
| `put_edition2_genesis` | rows | FederationDirectory | 239 |  |
| `edition2_rows_authored_in_family` | rows | FederationDirectory | 218 |  |
| `edition2_statements_since` | rows | FederationDirectory | 132 |  |
| `note_blob_received` | rows | FederationDirectory | 132 |  |
| `store_planned_blob` | blobs | BlobWriteStore | 132 |  |
| `get_blob` | blobs | BlobStorage | 90 |  |
| `has_blob` | blobs | BlobStorage | 87 |  |
| `disclosure_seal_of` | sealed | FederationDirectory | 73 |  |
| `edition2_rows_at_address` | rows | FederationDirectory | 65 |  |
| `put_disclosure_seal` | sealed | FederationDirectory | 58 |  |
| `load_or_init_content_master` | sealed | BlobStorage | 45 |  |
| `purge_execution` | erase | FederationDirectory | 45 |  |
| `get_at_rest_grant` | sealed | BlobStorage | 44 |  |
| `blob_received_under` | rows | FederationDirectory | 37 |  |
| `lookup_public_key` | keys | FederationDirectory | 37 |  |
| `delete_blob` | blobs | BlobStorage | 24 |  |
| `list_settled_edition2_roster_proposals` | fold | FederationDirectory | 23 |  |
| `put_erasure_execution` | erase | FederationDirectory | 22 |  |
| `dag_streams_naming` | blobs | FederationDirectory | 20 |  |
| `edition2_rows_addressed_to` | rows | FederationDirectory | 19 |  |
| `edition2_rows_open_of_key` | rows | FederationDirectory | 19 |  |
| `root_edges_carried` | rows | FederationDirectory | 19 |  |
| `put_fold_record` | fold | FederationDirectory | 18 |  |
| `blob_head` | blobs | BlobStorage | 17 |  |
| `purge_put_execution` | erase | FederationDirectory | 16 |  |
| `dag_manifests_of_chunk` | blobs | FederationDirectory | 14 |  |
| `edition2_first_held_us` | rows | FederationDirectory | 14 |  |
| `stream_positions_of_chunk` | blobs | BlobStorage | 14 |  |
| `edition2_rows_of_key` | rows | FederationDirectory | 13 |  |
| `disclosure_seal_rows_at` | sealed | FederationDirectory | 11 |  |
| `tree_cache_note` | blobs | TreeCacheStore | 11 |  |
| `tree_cache_touch` | blobs | TreeCacheStore | 10 |  |
| `drop_erased_row` | erase | FederationDirectory | 8 |  |
| `edition2_subs_of_family` | rows | FederationDirectory | 7 |  |
| `get_at_rest_grant_row` | sealed | BlobStorage | 6 |  |
| `replace_at_rest_grant` | sealed | BlobStorage | 6 |  |
| `tree_cache_entries` | blobs | TreeCacheStore | 6 |  |
| `fold_held_page` | fold | FederationDirectory | 4 |  |
| `put_edition2_object` | rows | FederationDirectory | 4 |  |
| `removal_acks_among` | rest | RemovalAckStore | 4 |  |
| `tree_cache_delete_blob` | blobs | TreeCacheStore | 4 |  |
| `tree_cache_forget` | blobs | TreeCacheStore | 4 |  |
| `edition2_statement_ids_since` | rows | FederationDirectory | 3 |  |
| `removal_ack_put` | rest | RemovalAckStore | 3 |  |
| `clear_active_halt` | rest | FederationDirectory | 1 |  |
| `dag_chunks_of_manifest` | blobs | BlobStorage | 1 |  |
| `fold_state` | fold | FederationDirectory | 1 |  |
| `get_active_halt` | rest | FederationDirectory | 1 |  |
| `latest_stream_sth` | blobs | BlobStorage | 1 |  |
| `list_attestations` | rest | ReadEngine | 1 |  |
| `manifest_blob` | blobs | ManifestBlobs | 1 |  |
| `purge_drop_tombstoned_row` | erase | FederationDirectory | 1 |  |
| `purge_mark_finalized` | erase | FederationDirectory | 1 |  |
| `revocations_for_subject` | keys | FederationDirectory | 1 |  |
| `set_active_halt` | rest | FederationDirectory | 1 |  |
| `store_planned_chunk_batch` | blobs | BlobFloorStore | 1 |  |
| `store_planned_dag` | blobs | BlobWriteStore | 1 |  |
| `store_stream_sth` | blobs | BlobFloorStore | 1 |  |
| `stream_chunks` | blobs | BlobStorage | 1 |  |
| `stream_manifests` | blobs | BlobFloorStore | 1 |  |

## The proposal for the parts

The groups in the files already follow the count. Against the plan, `keys` lost what is sealed to a file of its own,
`sealed.rs`, and got the key projection from `fold`. The reason: the projection writes what `lookup_public_key` and
`revocations_for_subject` read. The seals of private words went to `sealed.rs` too, since a seal is written together
with a grant.

| part | files | functions reached | functions in all | why together |
|---|---|---|---|---|
| 1. rows | `rows.rs`, `rule.rs` | 28 | 30 | nothing passes without it. It has the generation, which the store cannot give yet |
| 2. what is worked out | `keys.rs`, `fold.rs` | 8 | 142 | key projection and fold records: facts only, and few of them are reached |
| 3. erasing | `erase.rs` | 9 | 23 | the look through the files after each. It waits for the lead's answer on "two kinds in one transaction" |
| 4. bytes and what seals them | `blobs.rs`, `sealed.rs` | 29 | 129 | `sealed` is needed early: `list_disclosure_seals` alone stands before most tests |
| 5. the rest | `rest.rs`, `audit.rs` | 6 | 135 | six small functions. Part 2 or 3 can take them |

So **four parts are enough for every test that takes an address**, and part 1 should come first by some hours: until
`edition2_generation` and the reads are in, no other part sees a test of its own pass. Until then a
part whose functions keep and read only what is their own can run its tests on a mirror where its group stays as it is
(`shell.py mirror COPY sealed`). That does not work for `erase` and for whatever reads statements.

The functions that nothing reaches should stay "not yet" until a caller shows itself. The error names the function, so
a caller cannot miss it. Many of them are among the 177 that step 5 takes out.

## The commands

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

`CARGO_PROFILE_DEV_DEBUG=0` halves the disk and costs the line numbers in a backtrace. A part needs it, or two feature
sets do not fit.
