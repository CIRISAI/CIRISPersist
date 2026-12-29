# What each function writes, and whether it has the lock

From a run and not from reading: the whole suite (2,638 tests, features `sqlite test-anchor ceg ceg-under-test`) and the tests of the agent's
graph (`cirisgraph`), on 2026-12-29, with `CIRIS_CEG_WATCH=<file>`. That variable, only with `ceg-under-test`, adds a line to the file for each
way in which a function wrote. `watched.rs` does it. A test gets the same with `for_tests().watch()` and then `calls()`, in order.

The names are those with which a function asks for the store: `purge_put_execution` is `store_purge_execution`. `x*` is one or more.

## In short

- **Every write has the lock, but for one**: `note_voice_proofs`. What it keeps waits for the next commit of facts (`later.rs`), and only where 4,096 wait it writes by itself.
- **No function took the lock twice in one call.**
- **Three that only read took it**: `stream_chunks` always; `has_blob` and `get_blob` in the rare cases that `STEP2.md` names.
  `get_blob_range` and `held_blob_is_a_disclosure` go the way of `get_blob` (`work::read`), and no test met that there (read).
- **Nine functions make more than one write.** All others make one or none.

## More than one write

| function | its writes, at most | what is left out, and when |
|---|---|---|
| `put_edition2_genesis` | `erase_voice*`, `put`, `change` | no voice goes; nothing is new; no held one gets a receipt |
| `put_edition2_statement` | `change`, `put` | usually one of the two. Both only after a drop that was cut: the receipts it left go first |
| `drop_erased_row` | `change`, `erase`, `change` | no stub and no fold record; no receipts were merged |
| `purge_drop_tombstoned_row` | `change`, `erase`, `change` | the same |
| `store_planned_blob` | `remove_piece*`, `put_piece`, `change` | no note of a delete is left; the bytes are elsewhere |
| `store_planned_dag` | `remove_piece*`, `put_piece*`, `change` | the same |
| `store_planned_chunk_batch` | `remove_piece*`, `put_piece*`, `change` | the same |
| `delete_blob` | `remove_piece*`, `change`, `remove_piece*` | no note is left; there is no row, and only the piece goes |
| `discard_trace_blob` | `remove_piece*`, `change`, `remove_piece*` | the same; nothing, if a statement keeps the bytes |

The first `remove_piece*` clears the notes of earlier deletes (`settle`). `tree_cache_delete_blob` and `delete_blob_unless_claimed` are `delete_blob`.

## One write

- `change`: `agent_record_gone`, `agent_record_granted`, `agent_record_note`, `clear_active_halt`, `load_or_init_content_kem_identity`,
  `load_or_init_content_master_row`, `note_blob_received`, `prune_announced_peers_not_seen_since`, `prune_transport_destinations_not_seen_since`,
  `purge_mark_finalized`, `purge_put_execution`, `put_at_rest_grant`, `put_disclosure_seal`, `put_erasure_execution`, `put_fold_record`,
  `record_announced_peer`, `removal_ack_put`, `remove_transport_destination`, `replace_at_rest_grant`, `set_active_halt`,
  `set_agent_record_feed`, `set_agent_record_origin`, `set_agent_record_view`, `stamp_at_rest_grant`, `store_planned_destination`, `store_stream_sth`,
  `tree_cache_forget`, `tree_cache_note`, `tree_cache_touch`, `upsert_edition2_key_projection`. And of the graph `delete_node`, `drop_edge`,
  `upsert_edge`, `upsert_node`.
- `put`, or a `change` for a receipt: `put_edition2_object`.
- `remove_piece`: `has_blob`.

Written since that run, and seen in the crate's own tests, with the lock:

- `drop_held_row`: `change` (a note of the voices to go), `erase`, `change` (merged receipts), `change` (the fold record and the note).
- `put_scope_blob`: one `change`.
