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
