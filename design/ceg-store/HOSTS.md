# The doors a host takes, so that it names no backend

A host of Persist (CIRISServer, CIRISEdge) asked for a backend by its name in some places: `engine.sqlite_backend()`,
`engine.postgres_backend()`, a `match` over `engine.backend()`, or a `match` over a dispatch enum. On the new store (feature
`ceg`) those calls find nothing, or have no arm for it. CIRISServer 0.7.13 with the new store: 963 tests pass and 166 fail,
nearly all with `NoAuthBackend`. Its sign-in certificates were opened as `SqliteWaCertBackend::new(sqlite.conn_handle())`.

Each place has a door of the Engine now. The door is there on every backend; what the new store does not write yet (the
three trace reads, `trace_events_page`, the audit, the retention calls) answers with an error that says so, as listed below. **A host can change over to the doors while
it is still on SQLite.** It does not have to wait for the new store. The code is `src/engine/host_doors.rs`; the tests are
`tests/host_doors.rs`, and they run on every backend that is built.

## The places of CIRISServer 0.7.13, and what takes their place

| Place in CIRISServer 0.7.13 | What it asks for now | The door |
|---|---|---|
| `auth/store.rs` `wa_cert_backend` | the certificates, by SQLite or Postgres | `Engine::certificates()`. It is a `WaCertService`. |
| `auth/store.rs` `revocation_backend` | the revoked service tokens | `Engine::service_token_revocations()`. It is a `ServiceTokenRevocationService`. |
| `memory_api.rs` `Graph::of` | the graph, by SQLite or Postgres | `Engine::graph()`. It is a `GraphService`. |
| `backend.rs` `list_trace_summaries` | `ReadEngine` on a named backend | `Engine::list_trace_summaries(filter, cursor, limit, scope)` |
| `backend.rs` `count_traces` | the same | `Engine::count_traces(filter, scope)` |
| `backend.rs` `get_trace_summary` | the same | `Engine::get_trace_summary(trace_id, scope)` |
| `backend.rs` `content_kem_pubkeys` | `load_or_init_content_kem_identity` on a named backend | `Engine::content_encryption_pubkeys()`. It gives `federation::EncryptionPubkeys`, and no `Option`. |
| `compose.rs` `arm_backend_node_key` | `set_node_key_id` on a named backend | `Engine::set_node_key_id(&str)`. Read it back with `engine.federation_directory().node_key_id()`. |
| `rooms.rs` 2769 (`blob_cohort_scope`, to look without a mark) | the blob plane of SQLite | `Engine::has_blobs(&[id])`. It was there already, and it marks none as used. See below. |
| `rooms.rs` 10224 (`blobs::get`) | the blob plane of SQLite | `Engine::blob(&id)`. It was there already. |
| `rooms.rs` 5058 and 10246 (`cut_if_withdrawn`) | the blob plane of SQLite | `Engine::cut_withdrawn_file_blob(&row, node)`. It was there already. |
| `backend.rs` 192 and 195 (`provision_engine_occurrence`) | both backends, by name | **No door.** It still asks for a backend by name, and today it always ends in an error. |
| `traces/store.rs` 180 (`get_blob`) | `match engine.backend()` | `Engine::blob(&id)`. It was there already. Read the note below. |
| `traces/store.rs` 300 (`fetch_trace_events_page`) | `match engine.backend()` | `Engine::trace_events_page(after, limit, agent_id_hash)` |
| `store_maintenance.rs` 50 (`match engine.maintenance()`) | one arm for each backend | `engine.maintenance().maintain().await`. `EngineMaintenance` is a `MaintenanceService` itself. |
| CIRISEdge 47.11.1 `store_port/persist/blobs.rs` 483 | `match engine.backend()`, one arm for SQLite and "unavailable" for the rest | **Not changed by these doors.** Edge's blob calls fail on the new store until Edge takes `Engine::blob` and `Engine::has_blobs` there. |
| CIRISEdge `load_or_init_content_kem_identity` | the public halves of the content keys | `Engine::content_encryption_pubkeys()`. It is only in a test there. |

`AuditDispatch` is an `AuditService` itself in the same way: `engine.audit_service().record_entry(entry).await`, with no `match`.

What the values are. `EngineCertificates`, `EngineServiceTokenRevocations` and `EngineGraph` are structs of their own, in
`ciris_persist::engine::host_doors`. Each has a private enum inside, so no host can match on it. Each can be cloned and
handed to other threads. Where SQLite and Postgres have a service of their own, the door holds it. Where it is the new
store, the door holds the store.

### Two notes

**`has_blobs` marks none as used.** The task said that `has_blobs` marks a blob as used. It does not: it asks
`holds_blob`, which is a look and not a use, on all three backends. The store's own `has_blob` does mark (SQLite and Postgres
count `access_count`). So no new door was built for this place. `tests/host_doors.rs`
(`a_look_at_bytes_marks_none_as_used`) reads the count before and after `has_blobs`, and it is the same. The new store keeps no
count of uses, so there it is only the answer that is tested.

**`blob` and a blob held by reference.** `traces/store.rs` gets a `BlobBody` and refuses a body that is kept elsewhere with
an error. `Engine::blob` answers `None` for a blob that is not held whole and inline. A host that needs that error can ask
`Engine::blob_range` or keep the check on its side. The bytes of an inline blob are the same.

## What the new store does for these doors

The new store keeps the certificates and the revoked service tokens as this device's own facts, and answers as SQLite
does for what is unique (the `jwt_kid`), what an upsert keeps (`created`), the parent that has to exist, the limits and the
order of a list, the instants (cut to the microsecond) and the JSON columns (kept as their text). Where a record cannot be
read, a list or a search answers with the error, as SQLite does for a row it cannot read; an upsert of the certificate, or a
recording of the same token, writes over it. The code is `src/store/ceg/certs.rs` and `revoked_tokens.rs`; the spaces
are `WA_CERT` (59), `WA_CERT_KID` (60) and `REVOKED_TOKEN` (61) in `spaces.rs`. A key holds the SHA-256 of a
certificate's id, of a `jwt_kid` or of a token's hash, and never the text. The record is the value. Each write is one change
of facts under the one lock of the backend, and the check of the `jwt_kid` is made under it, so two writers cannot both
take one kid.

`list_keys_by_identity_type` and `blob_cohort_scope` are written too. They said "not yet" before.

### What is different from SQLite

- Two certificates with one OAuth pair: SQLite finds the one that came first, and so does the new store. Postgres says nothing of the order.
- The new store finds a certificate by the OAuth pair by reading all of them. The directory is small.
- A JSON value nested deeper than SQLite can read back is refused at the write (`InvalidArgument`); SQLite writes it and then
  cannot read it.
- A year of five digits: SQLite writes it and then fails to read it. The new store reads it. It is not copied.
- A certificate whose record cannot be read keeps its `jwt_kid` taken, for another certificate, until it is written anew.
- `trace_events_page` takes no scope and gives the rows of every audience, as the backend's own call did.
- **On the new store `count_traces`, `list_trace_summaries` and `get_trace_summary` still say `ceg: not yet: <name>`.** The doors
  reach them and pass the error on. `trace_events_page` says `this store keeps no trace rows` (CIRISPersist#1389): the new store keeps no trace rows at all. A host that scores capacity from the traces does not get
  its counts on the new store until those three are written.
- The audit reads and the retention calls (`set_retention`, `get_retention`, `list_retention`, `run_retention`) say `not yet`
  too, and so does `prune_audit_chain`. `record_entry` says `this store keeps no audit`. `maintain` is written. `design/ceg-store/step2/NOT-YET.md` has the list.
- `list_keys_by_identity_type` is in the order of the bytes of the key ids on SQLite and on the new store. Postgres orders them by
  the collation of its database, so a key id that starts with a capital letter can stand elsewhere.

## What a host sees that builds with the feature `ceg`

- **One arm more** in a `match` over `BackendDispatch`, over `AuditDispatch` and over `EngineMaintenance`. A host that
  uses the doors above has no such `match`.
- **Three errors that say a content key is not there.** They are not new with these doors; a host that opens the new store meets them:
  - `BlobError::ContentKeyMissing(KeyMissing)`: a call that needs the node's content master or its content KEM identity, where one is lost.
  - `KVError::ContentKeyMissing(KeyMissing)`: the same, at `open_mls_state`.
  - `KVError::ContentMasterMadeAnew { made, remedy, source }`: a new content master was made, and a file of the old one is not back.

  `Engine::content_encryption_pubkeys()` gives the first of them where the key pair is lost and not made again.
  What they carry and what a host does is in `STEP2.md`, "What a host is told".

## Two programs on one store

A store belongs to one process at a time; the next one is told `Locked`. The lock is the system's, so it goes when its process ends, in any way. (A child
that is just being started can keep it a moment longer, and one made by `fork` that starts no program of its own can keep it until it ends.)

- **Leave the file `lock` in the store's folder alone.** If it is deleted or replaced while the store is open, a second program can open the store too.
- **On an iPhone keep the store in the app's own folder**, not in one that the app shares with its extensions. The extension could open the store
  at the same time. And iOS can end an app that is suspended with a file lock (`0xdead10cc`): developers report that for shared folders, and the store holds its
  lock as long as it is open.
- If an iPhone refuses the lock, the store opens all the same, keeps a second open in the same process out by itself, and says in the log that other programs
  are not kept out. In the app's own folder there are none. Everywhere else a store without a lock does not open.

## Resetting a node

The store of `x.db` is the folder `x.db.ceg`. The old file keeps its name, and it holds the old content until the start after the move has
emptied it. So a host that deletes a node's data goes in this order:

1. Close the engine, and wait until it is closed.
2. Delete the old file, with its `-wal` and `-shm`.
3. Delete the folder, whole.

In another order a reset that is cut off half way can leave the old file without the folder, and the next start finds an old store to move:
what the person deleted would be back. In this order the worst is a reset that is not finished. A call that does all of it is to come
(CIRISPersist#1447).
