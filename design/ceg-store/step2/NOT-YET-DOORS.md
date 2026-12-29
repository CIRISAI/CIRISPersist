# Which doors reach what still answers "not yet"

Made by `callers.py` from the compiler's MIR: do not change it by hand. 316 functions.

| group | functions |
|---|---|
| (a) nothing in the crate calls it, but a backend's own functions | 277 |
| (b) called, but from no `pub` function of `Engine`, `ask`, `present` or `edition2` | 14 |
| (c) reached from one of these | 25 |
| (c1) from a `pub` method of `Engine`, or from a function that a host is known to call | 22 |
| (c2) from a `pub` function that another `pub` function of the crate reaches | 2 |
| (c3) only from `pub` functions that nothing known calls | 1 |
| of (c): from a door that Edge's adapter names | 0 |

Behind a door stands who is known to call it: `E` Edge's adapter, `P` the Python bindings, `t` a test. Without a letter nobody is
known to. The letters go by the door's name.

SQLite's versions of (c) call 4 more of (a) and (b) inside: `attesting_identity_type`, `list_communities_for_member`, `list_families_for_member`, `store_planned_hard_case`. Whoever writes (c) in SQLite's way
needs them too.

A host can also call the traits themselves, through `Engine::backend()` or `Engine::federation_directory()`. No search in this
crate sees that. Edge's adapter names seven functions there, and all are written.

"Reached" means that there is a way through the code, not that a host ever takes it.

Beside these: `count_edges`, `count_nodes`, `count_nodes_by_type`, `delete_node`, `pinned_blob_bytes`, `put_edition2_genesis`, `query_nodes`, `storage_summary`, `storage_summary_with_table_bytes`, `store_planned_chunk_batch`, `traverse_k_hop`. They are in no trait, or say "not yet" on one way through them.

## (c), from a door that Edge's adapter names

| function | trait | Edge's doors that reach it | SQLite's version also calls |
|---|---|---|---|

## (c), the others

| function | trait | group | `pub` of `Engine` | `pub` in `ask`, `present`, `edition2` | SQLite's version also calls |
|---|---|---|---|---|---|
| `accord_skips` | `FederationDirectory` | c1 | `accord_rescan_needed` | `rescan_needed (P)` | - |
| `admission_community_key_ids` | `Backend` | c1 | `receive_and_persist (Pt)`, `receive_and_persist_with (Pt)` | - | `list_communities_for_member` |
| `admission_family_key_ids` | `Backend` | c1 | `receive_and_persist (Pt)`, `receive_and_persist_with (Pt)` | - | `list_families_for_member` |
| `blackhole_list` | `BlackholeRules` | c1 | `blackhole_list (t)` | - | - |
| `blackhole_prune_expired` | `BlackholeRules` | c1 | `blackhole_prune_expired` | - | - |
| `blackhole_record_hit` | `BlackholeRules` | c1 | `blackhole_record_hit` | - | - |
| `blackhole_remove` | `BlackholeRules` | c1 | `blackhole_remove` | - | - |
| `blackhole_upsert` | `BlackholeRules` | c1 | `blackhole_upsert` | - | - |
| `clear_accord_skip` | `FederationDirectory` | c1 | `ack_accord_rescan (P)` | `ack_rescan (P)` | - |
| `community_dek_set_retain_past_epochs` | `BlobStorage` | c1 | `community_dek_set_retain_past_epochs` | - | - |
| `drop_held_row` | `FederationDirectory` | c3 | - | `lapse_short_counted_rows` | - |
| `execute_attestation_query` | `FederationDirectory` | c1 | `delegations_to`, `nodes_stewarded_by (t)` | `delegation_row`, `handler_for (t)` | - |
| `get_attestation` | `FederationDirectory` | c1 | - | `lookup_by_id`, `recheck (t)`, `room_of (t)` | - |
| `key_edition` | `FederationDirectory` | c2 | - | `refuse_edition2_row_signer`, `refuse_edition2_signer` | - |
| `list_attestations_referencing` | `FederationDirectory` | c2 | - | `delegation_row`, `proposal_withdrawn` | - |
| `list_canonical_withdrawals` | `FederationDirectory` | c1 | `list_canonical_withdrawals (P)` | - | - |
| `list_identity_occurrence_revocations_for` | `FederationDirectory` | c1 | `receive_and_persist (Pt)`, `receive_and_persist_with (Pt)` | `delivered_to_requester`, `proposal_withdrawn` | - |
| `list_identity_occurrences_for` | `FederationDirectory` | c1 | `nodes_stewarded_by (t)`, `receive_and_persist (Pt)`, `receive_and_persist_with (Pt)` | `delivered_to_requester`, `handler_for (t)`, `proposal_withdrawn` | - |
| `list_signed_identity_occurrences_for` | `FederationDirectory` | c1 | `receive_and_persist (Pt)`, `receive_and_persist_with (Pt)` | `delivered_to_requester`, `proposal_withdrawn` | - |
| `lookup_community` | `FederationDirectory` | c1 | `receive_and_persist (Pt)`, `receive_and_persist_with (Pt)` | `hold_window_secs`, `lapse_short_counted_rows` | - |
| `lookup_family` | `FederationDirectory` | c1 | `receive_and_persist (Pt)`, `receive_and_persist_with (Pt)` | - | - |
| `note_accord_skip` | `FederationDirectory` | c1 | `apply_replicated_statement_at_feed (Pt)` | `apply_replicated_statement_at_feed (Pt)`, `note_skip` | - |
| `purge_delete_tombstoned_trace` | `FederationDirectory` | c1 | `purge_finalize (t)`, `takedown_sweep (t)`, `takedown_tombstone (t)` | `execute (t)`, `finalize (t)`, `sweep (t)` | - |
| `record_hard_case` | `FederationDirectory` | c1 | `record_equivocations (t)` | - | `attesting_identity_type`, `store_planned_hard_case` |
| `resolve_identity_for_occurrence` | `Backend` | c1 | `receive_and_persist (Pt)`, `receive_and_persist_with (Pt)` | - | `list_identity_occurrence_revocations_for`, `list_identity_occurrences_for`, `list_signed_identity_occurrences_for` |

## (b)

| function | trait | other `pub` functions that reach it |
|---|---|---|
| `community_dek_blob_epoch` | `BlobStorage` | `content_claim_scope` |
| `community_dek_minters_granting` | `BlobStorage` | `resolve` |
| `cosign_alias` | `FederationDirectory` | `resolve_withdraws_target` |
| `list_composers_referencing_any` | `FederationDirectory` | `act_retracted`, `age_band`, `age_band_fine` |
| `list_cosign_aliases` | `FederationDirectory` | `act_retracted` |
| `list_stranded_blob_epochs` | `BlobStorage` | `rebind_stranded_for_authors` |
| `list_targeted_by_dimension_prefix` | `FederationDirectory` | `act_retracted` |
| `lookup_role_withdrawal` | `FederationDirectory` | `has_accord_conferred_role`, `has_accord_conferred_role_over_roster` |
| `purge_scan_attestations` | `FederationDirectory` | `resolve_selection`, `scan_attestations` |
| `purge_trace_ids_for_llm_model` | `FederationDirectory` | `resolve_selection` |
| `purge_trace_ids_signed_by` | `FederationDirectory` | `resolve_selection` |
| `put_public_key` | `FederationDirectory` | `apply_replicated_key_record`, `put_accord_conferred_key`, `register_accord_holder`, `register_accord_holder_as` and 1 more |
| `rebind_blob_epoch_minter_cas` | `BlobStorage` | `rebind_stranded_for_authors` |
| `stream_key_state` | `BlobStorage` | `held_owner` |

## (a)

`abandon_stream_floor`, `aggregate_audit_chain`, `aggregate_llm_costs`, `aggregate_scoring_factors`, `aggregate_scoring_factors_batch`, `aggregate_scoring_factors_stream`, `aggregate_scrub_stats`, `announce_held_blob`, `apply_replicated_key_record`, `archive_expired`, `attestation_type_census`, `attestations_binding_content`, `attestations_binding_content_with_placements`, `attesting_identity_type`, `blob_cohort_scope`, `blob_crypto_tier`, `blob_key_grant_dirty`, `blob_key_grant_watermark`, `blob_list_key_grant_dirty`, `blob_mark_key_grant_emitted`, `cancel_outbound`, `claim_pending_outbound`, `clear_occurrence_projection`, `communities_containing`, `community_dek_bind_blob_epoch`, `community_dek_blob_binding`, `community_dek_bump_epoch`, `community_dek_communities`, `community_dek_current_epoch`, `community_dek_epoch_object_count`, `community_dek_epochs`, `community_dek_get_self_retention`, `community_dek_has_member_grant`, `community_dek_key_grant_dirty`, `community_dek_key_grant_watermark`, `community_dek_key_state`, `community_dek_list_key_grant_dirty`, `community_dek_mark_key_grant_emitted`, `community_dek_member_grant_epochs`, `community_dek_member_grant_recipients`, `community_dek_member_grant_wrap`, `community_dek_member_grants_for_epoch`, `community_dek_minted_at`, `community_dek_put_member_grant`, `community_dek_put_member_grants`, `community_dek_put_self_retention`, `community_dek_retain_past_epochs`, `community_dek_set_key_state`, `community_roster_signers`, `composer_replay_held`, `conscience_override_rates`, `corpus_shape`, `cosign_receipt`, `count_identity_changes`, `count_overrides`, `count_traces`, `cross_agent_divergence`, `current_sth`, `dag_link_backfill_cursor`, `delete_attestation`, `drop_group_projection_row`, `edition2_roster_proposal`, `enqueue_outbound`, `evict_actor`, `evict_known_wire_hashes`, `evict_known_wire_hashes_before`, `evict_scope_blobs`, `evict_selected_room_epochs`, `family_roster_signers`, `fold_any_refolding`, `fold_dependents`, `fold_slot_all_rows`, `freshness_floor`, `get_calibration_bundle_by_version`, `get_current_calibration_bundle`, `get_goal`, `get_repository_statistics`, `get_retention`, `get_trace_detail`, `get_trace_summary`, `group_plane_present`, `hash_chain_gaps`, `heartbeat_shared_instance`, `held_blob_claim_window`, `held_blob_cohort_scope`, `held_claim_scope`, `key_grant_held_owner`, `key_grant_pending_delete`, `key_grant_pending_list`, `key_grant_pending_put`, `known_wire_hash_contains`, `last_witness_epoch_for_peer`, `link_dag_chunks_if_exact`, `list_at_rest_blobs_for_recipients`, `list_at_rest_grants`, `list_attestations_by_dimension_citing`, `list_attestations_citing_by_dimension`, `list_attestations_for`, `list_attestations_for_migration`, `list_attestations_since`, `list_communities_for_member`, `list_community_membership_revocations_for`, `list_community_membership_widenings_for`, `list_consent_peers`, `list_consent_peers_for`, `list_consent_revocations`, `list_cosign_signatures`, `list_delivery_receipts_for`, `list_derived_hex`, `list_entries`, `list_expired_attestation_ids`, `list_families_for_member`, `list_family_membership_revocations_for`, `list_family_membership_widenings_for`, `list_federation_keys`, `list_goals`, `list_hard_case_events`, `list_identity_occurrence_history_by_occurrence`, `list_key_plane_wire_hashes_since`, `list_key_registration_history`, `list_keys_by_identity_type`, `list_known_wire_hashes_since`, `list_lineage_head_cosigns_for`, `list_live_consent_grants_by`, `list_live_consent_grants_for`, `list_llm_calls`, `list_local_tier_attestations`, `list_location_proofs_for`, `list_open_cosign_receipts`, `list_open_edition2_roster_proposals`, `list_open_self_roster_proposals`, `list_outbound`, `list_retention`, `list_revocations`, `list_scope_blob_symbols`, `list_settled_self_roster_proposals`, `list_signed_communities_since`, `list_signed_community_membership_revocations_since`, `list_signed_community_membership_widenings_since`, `list_signed_families_since`, `list_signed_family_membership_revocations_since`, `list_signed_family_membership_widenings_since`, `list_signed_location_proofs_since`, `list_stored_delivery_receipts_for`, `list_tasks`, `list_trace_summaries`, `list_trusted_keys`, `list_unlinked_chunk_dags`, `list_wholeness_witnesses_for_peer`, `list_widening_candidates`, `list_withdrawals_since`, `list_witness_peer_ids`, `lookup_freshness_floor`, `lookup_identity_for_occurrence`, `lookup_keys_for_identity`, `lookup_shared_instance_lease`, `lookup_signed_community`, `lookup_trust`, `maintain`, `manifest_children`, `mark_ack_received`, `mark_replay_resolved`, `mark_transport_delivered`, `mark_transport_failed`, `match_ack_to_outbound`, `minter_of_blob`, `next_chain_position`, `note_cosign_alias`, `note_edition2_roster_proposal`, `note_self_roster_proposal`, `outbound_counts`, `outbound_status`, `peer_metadata_for`, `promote_adopted_manifest_to_dag`, `prune_audit_chain`, `purge_delete_tombstoned_attestation`, `purge_delete_tombstoned_statements`, `purge_trace_row_counts`, `put_calibration_bundle`, `put_delivery_receipt`, `put_delivery_receipt_edition2`, `put_fold_reason`, `put_identity_occurrence_edition2`, `put_identity_occurrence_revocation_edition2`, `put_revocation`, `put_touch_claim`, `put_touch_claim_local`, `put_wholeness_witness`, `query_by_correlation_id`, `read_consent_peer_rows`, `read_consent_revocation_candidates`, `read_expired_attestation_ids`, `read_group_object`, `read_group_plane`, `read_group_plane_object`, `read_key_plane_wire_hashes`, `read_key_registration_history`, `read_live_consent_grant_candidates`, `read_renditions`, `read_stream_chunk_hashes`, `rebind_stranded_blob_epochs`, `record_manifest_child`, `record_role_withdrawal`, `release_shared_instance_lease`, `remove_peer_record`, `repair_withdraws_depth`, `replay_abandoned`, `retract_projected_trust`, `run_migrations`, `run_retention`, `seal_stream`, `seal_stream_with_scope`, `set_aside_form_refused`, `set_dag_link_backfill_cursor`, `set_retention`, `settle_cosign_receipt`, `settle_edition2_roster_proposal`, `settle_self_roster_proposal`, `store_delivery_receipt`, `store_edition2_occurrence`, `store_family_signature`, `store_known_wire_hash`, `store_planned_announcement`, `store_planned_community`, `store_planned_community_revocation`, `store_planned_community_widening`, `store_planned_dag_over_held`, `store_planned_family`, `store_planned_family_revocation`, `store_planned_family_widening`, `store_planned_hard_case`, `store_planned_local_attestation`, `store_planned_local_occurrence`, `store_planned_occurrence`, `store_planned_peer_record`, `store_planned_seal`, `store_planned_touch_claim`, `store_planned_touch_claim_local`, `store_planned_trust_grant`, `store_planned_witness`, `store_projected_trust`, `store_stream_dek`, `store_stream_dek_grants`, `store_trust_revocation`, `stream_consistency_proof`, `stream_dek_close`, `stream_dek_evict_room_chunks`, `stream_dek_grants`, `stream_dek_grants_for_recipient`, `stream_dek_insert`, `stream_dek_key_grant_watermark`, `stream_dek_list`, `stream_dek_list_for_recipients`, `stream_dek_list_key_grant_dirty`, `stream_dek_mark_key_grant_emitted`, `stream_dek_put_grants`, `stream_inclusion_proof`, `sweep_ack_timeouts`, `sweep_expired_claims`, `sweep_ttl_expired`, `temporal_drift`, `test_seam_put_identity_occurrence`, `trace_agent_id_hash`, `trust_direction_held_among`, `trust_granter`, `try_acquire_shared_instance`, `try_claim_event`, `unconclude_attestation`, `update_peer_alias`, `update_peer_notes`, `update_peer_policy`, `update_peer_trust`, `vacuum_substrate`, `verify_chain`, `vote_window_first_held`, `withdraw_location_proof`, `withdraws_admission_depth`
