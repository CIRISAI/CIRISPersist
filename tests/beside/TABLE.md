# What the worlds called and compared

Counted on 121 worlds with 126,921 steps (1,000 of them in worlds of an agent), 5,784,398 reads of each side,
seeds 8001 to 8200, both stores on a disk, no difference. The calls are counted by the compiler's coverage. Each number is of one side.
Made by scripts from the run; the numbers are of the test as of 30 December 2026, and of the store then in `ceg-store/s2-shell`.

**150 of the 186 functions that the new store answers are called and compared in the worlds; 36 are named below with their reason.**
(Of the 510 functions of its traits 324 are "not yet" or "not kept". An older count said 191: five queries of the graph were in it that are "not yet" by a decision on record.)

## Not called in the worlds

| function | trait | why, and what compares it |
|---|---|---|
| `removal_ack_put` | RemovalAckStore | a person answers a removal request that counts; in the worlds none counted: `tests/ceg_last_cuts.rs`, `tests/silence.rs` |
| `admission_cx` | AttestationStore | a setting of the backend, no fact of the store; this store hands it to itself |
| `blob_admission_gate` | BlobWriteStore | a setting of the backend, no fact of the store; this store hands it to itself |
| `own_holder_key_id` | HeldBlobScope | a setting of the backend, no fact of the store; this store hands it to itself |
| `peer_quota_observation` | FederationDirectory | a setting of the backend, no fact of the store; this store hands it to itself |
| `perceptual_hash_matcher` | BlobStorage | a setting of the backend, no fact of the store; this store hands it to itself |
| `withdraws_delegation_depth` | FederationDirectory | a setting of the backend, no fact of the store; this store hands it to itself |
| `pause_after_tombstone_precheck` | BlobFloorStore | a test's seam |
| `list_attestations` | ReadEngine | about the CEG, and always none on both: what would write one is "not yet" |
| `list_identity_occurrences_by_occurrence_key` | FederationDirectory | about the CEG, and always none on both: what would write one is "not yet" |
| `clear_active_halt` | FederationDirectory | called by tests alone, to set a scene |
| `put_edition2_object` | FederationDirectory | called by tests alone, to set a scene |
| `blackhole_rules_surface` | FederationDirectory | no caller, and goes with step 5 |
| `community_dek_retain_past_epochs` | BlobStorage | no caller, and goes with step 5 |
| `edge_detection_surface` | FederationDirectory | no caller, and goes with step 5 |
| `withdrawn_bytes_evictor` | FederationDirectory | no caller, and goes with step 5 |
| `evict_fountain_content_hard_delete` | Backend | not kept: it says so without looking (`not_kept.rs`) |
| `evict_fountain_content_hard_delete` | FederationDirectory | not kept: it says so without looking (`not_kept.rs`) |
| `evict_fountain_content_to_tier` | Backend | not kept: it says so without looking (`not_kept.rs`) |
| `evict_fountain_content_to_tier` | FederationDirectory | not kept: it says so without looking (`not_kept.rs`) |
| `record_entry` | AuditService | not kept: the audit refuses |
| `list_signed_transport_destinations_for` | FederationDirectory | nothing writes one, on SQLite neither |
| `list_signed_transport_destinations_since` | FederationDirectory | nothing writes one, on SQLite neither |
| `put_signed_transport_destination` | FederationDirectory | nothing writes one, on SQLite neither |
| `fold_slot_held` | FederationDirectory | the bytes that a held row of the old kind keeps back: no door leads there: `tests/slots_and_symbols.rs`, on each store alone |
| `fold_slot_rows` | FederationDirectory | the bytes that a held row of the old kind keeps back: no door leads there: `tests/slots_and_symbols.rs`, on each store alone |
| `manifest_blob` | ManifestBlobs | the claim of a build with its manifest's bytes: `tests/claim_build.rs`, `tests/build_blob_flow.rs`, each on its own |
| `manifest_blobs_surface` | FederationDirectory | the claim of a build with its manifest's bytes: `tests/claim_build.rs`, `tests/build_blob_flow.rs`, each on its own |
| `vacuum_substrate` | MaintenanceService | the upkeep's own part, which the worlds call as a whole (`maintain`) |
| `delete_traces_for_agent_id_hash` | Backend | traces, compared by `tests/beside_traces.rs` |
| `insert_trace_events_batch` | Backend | traces, compared by `tests/beside_traces.rs` |
| `insert_trace_llm_calls_batch` | Backend | traces, compared by `tests/beside_traces.rs` |
| `store_trace_blob` | Backend | traces, compared by `tests/beside_traces.rs` |
| `trace_blob_held` | Backend | traces, compared by `tests/beside_traces.rs` |
| `discard_trace_blob` | Backend | traces, where a batch fails half way, or a purge names one: nothing of mine asks it |
| `purge_delete_tombstoned_trace` | FederationDirectory | traces, where a batch fails half way, or a purge names one: nothing of mine asks it |

## Called and compared

| function | trait | new store | SQLite |
|---|---|---|---|
| `agent_record_feed` | AgentRecordNotes | 492 | 492 |
| `agent_record_gone` | AgentRecordNotes | 216 | 216 |
| `agent_record_granted` | AgentRecordNotes | 1,210 | 1,210 |
| `agent_record_note` | AgentRecordNotes | 839 | 839 |
| `agent_record_noted` | AgentRecordNotes | 5,686 | 5,686 |
| `agent_record_origin` | AgentRecordNotes | 1,202 | 1,202 |
| `agent_record_readers` | AgentRecordNotes | 490 | 490 |
| `agent_record_versions` | AgentRecordNotes | 17,361 | 17,361 |
| `agent_record_view` | AgentRecordNotes | 9,388 | 9,388 |
| `agent_record_writers` | AgentRecordNotes | 494 | 494 |
| `agent_records_forgotten_beside` | AgentRecordNotes | 492 | 492 |
| `agent_records_noted` | AgentRecordNotes | 389 | 389 |
| `agent_records_to_grant` | AgentRecordNotes | 877 | 877 |
| `set_agent_record_feed` | AgentRecordNotes | 492 | 492 |
| `set_agent_record_origin` | AgentRecordNotes | 20 | 20 |
| `set_agent_record_view` | AgentRecordNotes | 836 | 836 |
| `attesting_identity_type` | AttestationStore | 227 | 227 |
| `store_planned_hard_case` | AttestationStore | 219 | 219 |
| `blackhole_list` | BlackholeRules | 3,695 | 3,695 |
| `blackhole_prune_expired` | BlackholeRules | 50 | 50 |
| `blackhole_record_hit` | BlackholeRules | 45 | 45 |
| `blackhole_remove` | BlackholeRules | 44 | 44 |
| `blackhole_upsert` | BlackholeRules | 105 | 105 |
| `store_stream_sth` | BlobFloorStore | 1,172 | 1,172 |
| `stream_manifests` | BlobFloorStore | 133,695 | 133,695 |
| `stream_producer` | BlobFloorStore | 114,514 | 114,514 |
| `streams_of_manifest` | BlobFloorStore | 901 | 901 |
| `tombstone_plane_present` | BlobFloorStore | 8,029 | 8,029 |
| `blob_associations` | BlobStorage | 21,899 | 21,899 |
| `blob_first_seen_ms` | BlobStorage | 21,843 | 21,843 |
| `blob_head` | BlobStorage | 144,031 | 159,410 |
| `blob_provenance` | BlobStorage | 21,906 | 21,906 |
| `community_dek_set_retain_past_epochs` | BlobStorage | 106 | 106 |
| `dag_chunks_of_manifest` | BlobStorage | 20,167 | 20,167 |
| `delete_blob` | BlobStorage | 953 | 953 |
| `get_at_rest_grant` | BlobStorage | 23,963 | 23,963 |
| `get_at_rest_grant_row` | BlobStorage | 1,739 | 1,739 |
| `get_blob` | BlobStorage | 372,822 | 372,822 |
| `get_blob_range` | BlobStorage | 6,620 | 11,264 |
| `get_scope_blob` | BlobStorage | 2,448 | 2,448 |
| `has_blob` | BlobStorage | 119,029 | 119,470 |
| `inline_bytes_cap` | BlobStorage | 8,050 | 10,196 |
| `latest_stream_sth` | BlobStorage | 124,801 | 124,801 |
| `list_at_rest_grant_recipients` | BlobStorage | 10,749 | 10,749 |
| `load_content_kem_private_halves` | BlobStorage | 9,765 | 9,765 |
| `load_or_init_content_kem_identity` | BlobStorage | 1,051 | 10,816 |
| `load_or_init_content_master` | BlobStorage | 24,859 | 45,440 |
| `load_or_init_content_master_row` | BlobStorage | 142,651 | 45,440 |
| `put_at_rest_grant` | BlobStorage | 27 | 27 |
| `put_scope_blob` | BlobStorage | 860 | 860 |
| `replace_at_rest_grant` | BlobStorage | 905 | 905 |
| `stamp_at_rest_grant` | BlobStorage | 33 | 33 |
| `stream_chunk_at` | BlobStorage | 35,129 | 37,371 |
| `stream_chunks` | BlobStorage | 17,131 | 17,131 |
| `stream_positions_of_chunk` | BlobStorage | 21,077 | 21,077 |
| `delete_blob_unless_claimed` | BlobWriteStore | 561 | 561 |
| `store_planned_blob` | BlobWriteStore | 4,312 | 4,312 |
| `store_planned_dag` | BlobWriteStore | 1,172 | 1,172 |
| `store_purge_execution` | DirectoryStore | 469 | 469 |
| `drop_edge` | DropEdge | 2,402 | 0 |
| `as_dyn_directory` | FederationDirectory | 128,076 | 128,076 |
| `blob_received_under` | FederationDirectory | 72,908 | 72,908 |
| `dag_manifests_of_chunk` | FederationDirectory | 76,449 | 76,449 |
| `dag_streams_naming` | FederationDirectory | 49,093 | 49,093 |
| `dial_hints_for` | FederationDirectory | 4,643 | 4,643 |
| `disclosure_seal_of` | FederationDirectory | 148,648 | 148,648 |
| `disclosure_seal_rows_at` | FederationDirectory | 294,463 | 294,463 |
| `drop_erased_row` | FederationDirectory | 670 | 670 |
| `drop_held_row` | FederationDirectory | 1,319 | 1,319 |
| `edition2_changed_since` | FederationDirectory | 257,002 | 257,512 |
| `edition2_first_held_each` | FederationDirectory | 4,871,841 | 4,871,102 |
| `edition2_first_held_us` | FederationDirectory | 201,203 | 201,203 |
| `edition2_generation` | FederationDirectory | 6,389,975 | 6,390,614 |
| `edition2_objects` | FederationDirectory | 260,038 | 259,943 |
| `edition2_row_heads` | FederationDirectory | 432,956 | 432,737 |
| `edition2_rows_addressed_to` | FederationDirectory | 34,287 | 34,287 |
| `edition2_rows_at_address` | FederationDirectory | 250,311 | 250,311 |
| `edition2_rows_authored_in_family` | FederationDirectory | 193,754 | 193,779 |
| `edition2_rows_naming` | FederationDirectory | 3,837,456 | 3,837,197 |
| `edition2_rows_of_family` | FederationDirectory | 395,186 | 395,196 |
| `edition2_rows_of_key` | FederationDirectory | 225,971 | 225,971 |
| `edition2_rows_open_of_key` | FederationDirectory | 136,779 | 136,779 |
| `edition2_rows_where` | FederationDirectory | 7,714,905 | 7,714,840 |
| `edition2_statement` | FederationDirectory | 313,681 | 313,681 |
| `edition2_statement_ids_since` | FederationDirectory | 12,391 | 12,391 |
| `edition2_statements_about` | FederationDirectory | 2,565,089 | 2,565,877 |
| `edition2_statements_since` | FederationDirectory | 31,863 | 31,863 |
| `edition2_subs_of_family` | FederationDirectory | 27,708 | 27,708 |
| `edition2_voices` | FederationDirectory | 7,226,199 | 7,223,874 |
| `first_row_stating` | FederationDirectory | 32,910 | 32,910 |
| `fold_held` | FederationDirectory | 665,403 | 665,014 |
| `fold_held_page` | FederationDirectory | 6,785 | 6,785 |
| `fold_state` | FederationDirectory | 91,098 | 91,098 |
| `get_active_halt` | FederationDirectory | 20,754 | 20,754 |
| `get_halt_latch` | FederationDirectory | 29,689 | 29,689 |
| `held_blob_is_a_disclosure` | FederationDirectory | 13,276 | 13,276 |
| `list_all_transport_destinations_unfolded` | FederationDirectory | 3,695 | 3,695 |
| `list_announced_peers` | FederationDirectory | 3,739 | 3,739 |
| `list_canonical_withdrawals` | FederationDirectory | 165 | 165 |
| `list_dial_hints` | FederationDirectory | 1,359 | 1,359 |
| `list_disclosure_seals` | FederationDirectory | 7,626 | 7,626 |
| `list_hard_case_events` | FederationDirectory | 3,733 | 3,733 |
| `list_purge_executions_since` | FederationDirectory | 13,586 | 13,586 |
| `list_settled_edition2_roster_proposals` | FederationDirectory | 219 | 219 |
| `list_transport_destinations_by_destination_unfolded` | FederationDirectory | 1,606 | 1,606 |
| `list_transport_destinations_for_unfolded` | FederationDirectory | 633 | 633 |
| `lookup_public_key` | FederationDirectory | 47,413 | 47,413 |
| `node_key_id` | FederationDirectory | 99,575 | 99,575 |
| `note_blob_received` | FederationDirectory | 5,485 | 5,485 |
| `note_voice_proofs` | FederationDirectory | 65,832 | 65,806 |
| `purge_drop_tombstoned_row` | FederationDirectory | 1,126 | 1,126 |
| `purge_execution` | FederationDirectory | 55,312 | 55,312 |
| `purge_mark_finalized` | FederationDirectory | 406 | 406 |
| `purge_put_execution` | FederationDirectory | 469 | 469 |
| `purge_row_stub` | FederationDirectory | 510,851 | 510,715 |
| `purge_tombstone_notices` | FederationDirectory | 749,501 | 749,501 |
| `purge_tombstoned` | FederationDirectory | 402,811 | 402,811 |
| `purge_tombstones_of` | FederationDirectory | 183,688 | 183,688 |
| `put_dial_hints` | FederationDirectory | 808 | 808 |
| `put_disclosure_seal` | FederationDirectory | 682 | 682 |
| `put_edition2_genesis` | FederationDirectory | 125 | 125 |
| `put_edition2_statement` | FederationDirectory | 102,843 | 102,843 |
| `put_erasure_execution` | FederationDirectory | 4,069 | 4,069 |
| `put_fold_record` | FederationDirectory | 3,005 | 3,005 |
| `put_transport_destination` | FederationDirectory | 161 | 161 |
| `record_announced_peer` | FederationDirectory | 156 | 156 |
| `record_hard_case` | FederationDirectory | 227 | 227 |
| `remove_dial_hints` | FederationDirectory | 182 | 182 |
| `remove_transport_destination` | FederationDirectory | 65 | 65 |
| `revocations_for_subject` | FederationDirectory | 11,263 | 11,263 |
| `root_edges_carried` | FederationDirectory | 1,200 | 1,200 |
| `set_active_halt` | FederationDirectory | 7,220 | 7,220 |
| `stream_named_digests` | FederationDirectory | 2,342 | 2,342 |
| `trace_id_of_blob` | FederationDirectory | 11,961 | 11,961 |
| `upsert_edition2_key_projection` | FederationDirectory | 5,316 | 5,316 |
| `voice_proofs` | FederationDirectory | 4,631 | 5,153 |
| `delete_node` | GraphService | 508 | 25 |
| `get_edges_for_node` | GraphService | 49,092 | 0 |
| `get_node` | GraphService | 49,425 | 0 |
| `upsert_edge` | GraphService | 2,348 | 0 |
| `upsert_node` | GraphService | 3,201 | 0 |
| `archive_expired` | MaintenanceService | 114 | 0 |
| `maintain` | MaintenanceService | 114 | 0 |
| `removal_acks_among` | RemovalAckStore | 43,242 | 43,242 |
| `store_planned_destination` | TransportStore | 156 | 156 |
| `tree_cache_delete_blob` | TreeCacheStore | 561 | 561 |
| `tree_cache_entries` | TreeCacheStore | 1,882 | 1,882 |
| `tree_cache_forget` | TreeCacheStore | 561 | 561 |
| `tree_cache_note` | TreeCacheStore | 742 | 742 |
| `tree_cache_touch` | TreeCacheStore | 5,066 | 5,066 |

SQLite's 0 for the graph and the upkeep: there another type has the function, and this count does not see it. Both sides were asked.

## The kinds of step

| step | times |
|---|---|
| a statement through Ask | 36,722 |
| a statement through Put | 27,369 |
| a statement through Peer | 18,338 |
| a statement through Engine | 12,467 |
| Receive | 4,475 |
| Accord | 4,208 |
| Chunk | 3,033 |
| Node | 2,865 |
| Manifest | 2,274 |
| Edge | 2,235 |
| Own: the words of a row come later | 1,740 |
| KeepBytes | 1,280 |
| Mark | 1,151 |
| Dial | 898 |
| Symbol | 860 |
| TreeBytes | 858 |
| BuildBytes | 579 |
| Own: rows short of their count lapse | 529 |
| Finalize | 490 |
| Purge | 439 |
| Forget | 402 |
| Cut | 373 |
| Evict | 277 |
| Undial | 182 |
| agent: put a node | 170 |
| Own: a route to a node | 161 |
| Takedown | 157 |
| Own: a peer announces itself | 156 |
| Own: peers and routes not seen for a while go | 150 |
| Reopen | 138 |
| Kill | 127 |
| Own: a blob's key is wrapped | 126 |
| Own: the store's own upkeep | 114 |
| Own: how many past keys a room keeps | 106 |
| Own: a node is shut out | 105 |
| agent: put a record | 103 |
| agent: meet | 101 |
| agent: sync | 82 |
| Own: a route to a node is taken away | 65 |
| Own: a person answers a removal request | 65 |
| Own: the look for contradictions | 65 |
| agent: forget a node | 65 |
| agent: cross | 63 |
| agent: put an edge | 62 |
| Remove | 56 |
| Own: the node's content key | 56 |
| TakedownSweep | 56 |
| agent: forget a record | 55 |
| agent: the owner's device hears | 51 |
| Own: shut out nodes whose time is over | 50 |
| Own: a shut out node knocks | 45 |
| Own: a node is let in again | 44 |
| agent: sync all | 39 |
| WithdrawalSweep | 35 |
| agent: close and open | 33 |
| agent: a node in the graph alone | 24 |
| agent: put a record blindly | 22 |
| agent: an edge in the graph alone | 20 |
| agent: the owner takes a record away | 20 |
| agent: put a node over another version | 19 |
| agent: a node goes from the graph alone | 18 |
| agent: the second key is added | 16 |
| agent: the owner binds the agent | 15 |
| agent: cross again | 5 |
| agent: the binding ends | 5 |
| agent: put a node that is too large | 5 |
| agent: the second key is ended, nothing held good | 4 |
| agent: the second key is ended | 2 |
| agent: put a record that is too large | 1 |

## The steps that erase

Before each both stores are asked what there is; one with nothing to erase is mostly left out ("idle").

| step | did something | of | idle, not given | more than one list holds? |
|---|---|---|---|---|
| Cut | 157 (42 %) | 373 | 661 | yes: a file of 300 chunks |
| Evict | 136 (49 %) | 277 | 0 | no: some dozen file trees at most |
| Finalize | 285 (58 %) | 490 | 647 | yes: the end of that purge, 1,050 rows |
| Forget | 272 (67 %) | 402 | 196 | no: one node; its edges are few |
| Lapse | 506 (95 %) | 529 | 148 | yes: 1,050 rows with one voice (a page holds 1,000) |
| PruneSeen | 145 (96 %) | 150 | 53 | yes: 1,050 routes and 600 peers, in two calls |
| PruneShutOut | 38 (76 %) | 50 | 104 | yes: 600 nodes |
| Purge | 241 (54 %) | 439 | 0 | yes: 1,050 rows in one steward's purge |
| Remove | 29 (51 %) | 56 | 236 | no: it takes one row |
| Takedown | 118 (75 %) | 157 | 488 | by the takedown sweep below |
| TakedownSweep | 44 (78 %) | 56 | 205 | yes: 300 notices in one sweep |
| Undial | 140 (76 %) | 182 | 281 | no: one node |
| the withdrawal sweep | its report does not say what went | 35 | | yes: 1,250 withdrawn rows |
| the store's own upkeep | the lines of keys that ended | 114 | | yes: 600 keys |
| the erasure of an agent's traces | `tests/beside_traces.rs` | | | yes: 6,700 of 20,100 |

"Yes" is `a_step_that_erases_takes_more_than_one_list`: both stores took all of it, and every read after it was the same.

## The differences on purpose, by name

| what | times in this run |
|---|---|
| after an open the new store cannot say what changed before it | 28,478 |
| SQLite gives a place in the feed a second time, after the newest statement was dropped and while the clock is not ahead of it; the new store does not. The world ends there | 1 |
| the new store ends a purge by its sweep where the host asked, was let, and the disk refused; SQLite waits for the host (`beside_open_close.rs`) | a made scene |
| a door that deletes meets a statement that cannot be read: both refuse and nothing goes; SQLite gives the error of the read, the new store `takedown_content_unbound`, which can be tried again and names the rows (`beside_open_close.rs`) | a made scene |
| after a loss: a header made again has as its time the instant of its place in the list of purges, at most 100 microseconds after the clock | 0 (6 in one world of a loss) |
| SQLite's upkeep takes the time from the system's clock, the new store's from the host's. On a node they are one clock; the worlds run SQLite's own statement at their time | 114 |
| `Engine::purge_was_looked_at` is `false` on SQLite by its page; asked at each end of a purge, where nothing was damaged: `false` on both | 490 |

## Reads that were always empty

`canonical_withdrawals`, `root_edges`, `settled_proposals`, `trace_id_of_blob`. `small.rs` says what would fill each.

## The regions of `src/store/ceg`

```
src/store/ceg: 23407 regions, reached 13151, not reached 10256 (56.2 %)

by file: reached/regions
  traits.rs: 358/1899
  erase.rs: 1418/2872
  own_keys.rs: 392/1367
  blobs.rs: 1541/2257
  rest.rs: 532/1196
  blobs/left.rs: 201/862
  lost.rs: 165/817
  keys.rs: 563/1026
  mod.rs: 329/643
  agent_records.rs: 670/972
  sealed.rs: 424/695
  held.rs: 763/1002
  damaged.rs: 126/351
  graph.rs: 465/689
  fold.rs: 232/454
  blobs/from_manifests.rs: 0/205
  rows.rs: 1408/1606
  blobs/work.rs: 303/495
  look.rs: 812/969
  upkeep.rs: 191/319
  rest/doors.rs: 375/470
  settings.rs: 56/145
  blobs/facts.rs: 299/345
  halt_record.rs: 115/159
  rest/peers.rs: 399/441
  noted.rs: 137/167
  footprint.rs: 160/189
  files.rs: 120/146
  shared.rs: 44/60
  later.rs: 114/129
  rule.rs: 339/347
  spaces.rs: 0/8
  quiet.rs: 91/96

called, with the most regions not reached:
  113 of 137 not reached: at_open (erase.rs:352)
  104 of 112 not reached: damaged (damaged.rs:148)
  73 of 148 not reached: judged (blobs/left.rs:310)
  66 of 213 not reached: put (held.rs:252)
  64 of 90 not reached: wrapped_under_older (own_keys.rs:303)
  56 of 68 not reached: header_to_stay (erase.rs:849)
  51 of 56 not reached: another_row (blobs/left.rs:388)
  49 of 132 not reached: set_active_halt (rest.rs:363)
  45 of 102 not reached: delete (blobs/work.rs:206)
  45 of 53 not reached: waits (erase.rs:650)

```

Not reached is mostly what only a damaged store runs (`at_open`, `damaged`, `judged`, `header_to_stay`, `another_row`, `waits`, `own_keys.rs`, `blobs/left.rs`,
`lost.rs`): the worlds after a loss reach that, and they are not in this count.
