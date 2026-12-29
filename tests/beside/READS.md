# Layer 2 of the move: which reads, asked for what

The list for `design/ceg-store/step4/MOVE.md` (branch `ceg-store/s4-move`), section 3. **Made by reading the code at 0121ce17b;
nothing here has been run.** The module comes later. It will hold one list of reads for the mover and for `tests/beside`.

Each question goes to the old store and to its moved copy. The answers must be the same, with their order; an error counts by
its text. Each kind of question is also asked for something that neither store holds.

## 1. The arguments, taken from the OLD store

| name here | what it is |
|---|---|
| statements | every statement id |
| rows | every row that is held, named by a held row, or in a tombstone or a stub |
| keys | every signer, occurrence key, `sub`, addressee, and key of the key table |
| families | every family held, and every one Persist registers |
| addresses | every blob held, or named by a tombstone, a link, a seal, a grant or the tree cache |
| streams | every stream that has a head, a chunk or a link |
| notices | every purge notice |
| rooms | every group id that a held row states |

An argument that only the NEW store has is not asked for here. Layer 1 finds it: it counts each space both ways.

## 2. What is asked

"has" means `tests/beside` asks it today (in brackets its name there, where it is another one). "new" means nobody asks it yet.

### Statements and rows

| read | asked for | |
|---|---|---|
| `edition2_statement` | statements | has |
| `edition2_voices`, `edition2_first_held_us`, `edition2_first_held_each`, `edition2_row_heads` | rows | has |
| `edition2_rows_where`: `Sub`, `Signer`, `OccurrenceKey`, `LaneRows` | keys, lanes | has |
| the same: `Naming`, `TargetedByRecord`; `Targeting` | rows; once | has |
| the same: `Past`, `Over`, `OverIn` | chosen starts, not all rows (MOVE.md says which) | has |
| the same: `RoomRoster` | rooms | new |
| `edition2_rows_of_family`, `edition2_subs_of_family` | families; pages of 1 and of many | has |
| `edition2_rows_naming` | rows with every role | has |
| `edition2_rows_of_key`, `_open_of_key`, `_addressed_to` | keys, page by page to the end | has |
| `edition2_rows_at_address`, `_authored_in_family`, `edition2_statements_about` | each pair a held row states | has |
| `edition2_statements_since`, `edition2_statement_ids_since` | from the start to the end; then from each cursor given | has |
| `edition2_objects` | every type | has |
| `first_row_stating` | the digests that held rows state | new |
| `voice_proofs` | the rules of today, and every other in the table | new |
| `root_edges_carried` | rows, in lots | new |

### Purges

| read | asked for | |
|---|---|---|
| `purge_tombstoned`, `purge_row_stub` | rows | has |
| `purge_tombstone_notices` | every plane and record of a tombstone; rows | has |
| `purge_tombstones_of`, `purge_execution` | notices | has |
| `list_purge_executions_since` | to the end, page by page | has, but only from the start |
| `list_canonical_withdrawals` | once: both say none | new |

### Fold, keys, routes, the accord

| read | asked for | |
|---|---|---|
| `fold_state`, `fold_held` | rows | new |
| `fold_held_page` | to the end | new; `beside` asks `held_rows_listed` above it, which was always empty |
| `fold_slot_rows`, `fold_slot_held` | every slot of the fold table | new |
| `lookup_public_key`, `revocations_for` | keys | has |
| `revocations_for_subject` | the hash of each key | new |
| `list_settled_edition2_roster_proposals` | keys | new; the new store says none until its table has a space |
| `get_halt_latch` | every accord family | has |
| `get_active_halt` | every accord family | new |
| `removal_acks_among` | every removal request | new |
| `list_announced_peers`, `peer_quota_observation` | once | new |
| the three lists of `transport_destinations`, unfolded | once; keys; destinations | new |

### Bytes

| read | asked for | |
|---|---|---|
| `get_blob`, `blob_len`, `has_blob`, `blob_head`, `blob_provenance`, `blob_associations`, `blob_received_under`, `held_blob_is_a_disclosure` | addresses | has |
| `blob_first_seen_ms` | addresses, the VALUE | has, but `beside` compares only whether there is one |
| `get_blob_range` | addresses: the last 100 bytes | has |
| `dag_chunks_of_manifest`, `stream_positions_of_chunk` | addresses | has |
| `streams_of_manifest`, `dag_manifests_of_chunk`, `dag_streams_naming` | addresses | new |
| `stream_chunks`, `latest_stream_sth` | streams | has |
| `stream_manifests`, `stream_named_digests` | streams | new |
| `trace_id_of_blob` | addresses | new |
| `list_disclosure_seals` | once, WITH the address | has, but `beside` hides the address |
| `disclosure_seal_of`; `disclosure_seal_rows_at` | digests of seals; their addresses | new; the second is asked underneath |
| `list_at_rest_grant_recipients` | addresses | has, for seals only |
| `get_at_rest_grant`, `get_at_rest_grant_row` | each address with each recipient | new |
| `tree_cache_entries` | once | new; `beside` asks its sum |
| `get_scope_blob` | every record and symbol | new; SQLite WRITES the time of the read, see section 4 |

### Agent and node

| read | asked for | |
|---|---|---|
| `get_node`, `get_edges_for_node` | every node and scope | has |
| `agent_record_noted` | rows of the notes | new |
| `agent_record_versions`, `agent_record_view` | each agent with each name | new |
| `agent_records_noted`, `agent_record_writers`, `agent_records_to_grant`, `agent_records_forgotten_beside`, `agent_record_origin`, `agent_record_feed` | each agent | new |
| `agent_record_readers` | once | new |
| `dial_hints_for`, `list_dial_hints` | keys; once | new |
| `blackhole_list` | once | new |
| `list_hard_case_events` | once, without a filter | new |
| `community_dek_retain_past_epochs` | each line of its table | new |
| `execute_attestation_query`, tier `federation` | once: both say none | new |
| the content master and the key pair | once; equal or not, never a value | new; a careful one, see section 4 |

## 3. What is not asked, and why

- `edition2_generation`, `edition2_changed_since`: a new open begins anew on both sides.
- The readings above the store (`room`, `may_receive`, `person_keys` and the rest): layer 3 of the move.
- 47 reads that both lists missed and that still say "not yet" on the new store; `step2/NOT-YET.md` has them by name. There is no
  second answer. A row in a table they read stops the move, or is told and stays in the old file.
- `list_held_fountain_content`: refused by name. The new store does not keep it.

## 4. What this layer cannot see

1. **Both backends are of one commit.** A mistake in code that both share gives one wrong answer twice.
2. **Facts that no read of the store shows.** Found by looking for each space's readers in `src/store/ceg`:
   - `STREAM_COUNT` (`federation_stream_epoch_counts`): only the next append reads it.
   - `STREAM`, its "abandoned": only the next append reads it.
   - `ROOT_CHILD`: only a deletion reads it. (`CHILD_ROOT`, the way up, is seen by `dag_manifests_of_chunk`.)

   A wrong one shows days later, at a write or a deletion. **Only layer 1 guards them, so layer 1 must have a plant for each.**
3. **A read that writes.** SQLite's `get_scope_blob` sets `last_accessed_at`. The old store must not change while it is compared, so
   this one goes to a copy, or after everything else, or is left to layer 1. To decide. Asking for the content master must not make
   one where there is none (`load_or_init_...` would): a way to look without making is needed on both sides.
4. **An empty answer on both sides proves little.** The answer of the layer therefore has, for each read, how often it was asked and
   how often the answer held something. A read that never held anything is told by name.
