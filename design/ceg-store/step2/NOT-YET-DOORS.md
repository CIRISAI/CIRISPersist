# Which doors reach what still answers "not yet"

Made by `callers.py` from the compiler's MIR: do not change it by hand. 346 functions.

| group | functions |
|---|---|
| (a) nothing in the crate calls it, but a backend's own functions | 282 |
| (b) called, but from no `pub` function of `Engine`, `ask`, `present` or `edition2` | 15 |
| (c) reached from one of these | 49 |
| of (c): from a door that Edge's adapter names | 1 |

SQLite's versions of (c) call 5 more of (a) and (b) inside: `attesting_identity_type`, `list_communities_for_member`, `list_families_for_member`, `store_planned_fountain_content`, `store_planned_hard_case`. Whoever writes (c) in SQLite's way
needs them too.

A host can also call the traits themselves, through `Engine::backend()` or `Engine::federation_directory()`. No search in this
crate sees that. Edge's adapter names seven functions there, and all are written.

"Reached" means that there is a way through the code, not that a host ever takes it.

Beside these: `count_edges`, `count_nodes`, `count_nodes_by_type`, `delete_node`, `evict_fountain_content_hard_delete_federation_directory`, `evict_fountain_content_to_tier_federation_directory`, `list_held_fountain_content_federation_directory`, `pinned_blob_bytes`, `put_edition2_genesis`, `query_nodes`, `storage_summary`, `storage_summary_with_table_bytes`, `store_planned_chunk_batch`, `store_space`, `traverse_k_hop`. They are in no trait, or say "not yet" on one way through them.

## (c), from a door that Edge's adapter names

| function | trait | Edge's doors that reach it | SQLite's version also calls |
|---|---|---|---|
| `put_dial_hints` | `FederationDirectory` | `record_dial_hints` | - |

## (c), the others

| function | trait | `pub` of `Engine` | `pub` in `ask`, `present`, `edition2` | SQLite's version also calls |
|---|---|---|---|---|
| `accord_skips` | `FederationDirectory` | `accord_rescan_needed` | `rescan_needed` | - |
| `admission_community_key_ids` | `Backend` | `receive_and_persist`, `receive_and_persist_with` | - | `list_communities_for_member` |
| `admission_family_key_ids` | `Backend` | `receive_and_persist`, `receive_and_persist_with` | - | `list_families_for_member` |
| `blackhole_list` | `BlackholeRules` | `blackhole_list` | - | - |
| `blackhole_prune_expired` | `BlackholeRules` | `blackhole_prune_expired` | - | - |
| `blackhole_record_hit` | `BlackholeRules` | `blackhole_record_hit` | - | - |
| `blackhole_remove` | `BlackholeRules` | `blackhole_remove` | - | - |
| `blackhole_upsert` | `BlackholeRules` | `blackhole_upsert` | - | - |
| `clear_accord_skip` | `FederationDirectory` | `ack_accord_rescan` | `ack_rescan` | - |
| `community_dek_set_retain_past_epochs` | `BlobStorage` | `community_dek_set_retain_past_epochs` | - | - |
| `delete_traces_for_agent_id_hash` | `Backend` | `delete_traces_for_agent_id_hash` | - | - |
| `dial_hints_for` | `FederationDirectory` | `dial_hints_for` | `dial_hints_for` | - |
| `distinct_requesters` | `ReadEngine` | `distinct_requesters` | `people_count` | - |
| `drop_held_row` | `FederationDirectory` | - | `lapse_short_counted_rows` | - |
| `evict_fountain_content_hard_delete` | `FederationDirectory` | `evict_fountain_content_hard_delete` | - | - |
| `evict_fountain_content_to_tier` | `FederationDirectory` | `evict_fountain_content_to_tier` | - | - |
| `execute_attestation_query` | `FederationDirectory` | `delegations_to`, `nodes_stewarded_by` | `delegation_row`, `handler_for` | - |
| `fold_slot_held` | `FederationDirectory` | - | `bytes_servable` | - |
| `fold_slot_rows` | `FederationDirectory` | - | `bytes_servable` | - |
| `get_aggregation` | `Backend` | `get_aggregation` | - | - |
| `get_attestation` | `FederationDirectory` | - | `lookup_by_id`, `recheck`, `room_of` | - |
| `get_detection_events` | `DerivedSchema` | `get_detection_events` | - | - |
| `get_edge_detection_events` | `DerivedSchema` | `get_edge_detection_events` | - | - |
| `get_fountain_content` | `Backend` | `get_fountain_content` | - | - |
| `get_installed_storage_budget` | `Backend` | `get_installed_storage_budget` | - | - |
| `get_scope_blob` | `BlobStorage` | `get_scope_blob` | - | - |
| `key_edition` | `FederationDirectory` | - | `refuse_edition2_row_signer`, `refuse_edition2_signer` | - |
| `list_aggregations_at_level` | `Backend` | `list_aggregations_at_level` | - | - |
| `list_attestations_referencing` | `FederationDirectory` | - | `delegation_row`, `proposal_withdrawn` | - |
| `list_canonical_withdrawals` | `FederationDirectory` | `list_canonical_withdrawals` | - | - |
| `list_dial_hints` | `FederationDirectory` | `list_dial_hints` | `list_dial_hints` | - |
| `list_held_fountain_content` | `FederationDirectory` | `list_held_fountain_content` | - | - |
| `list_identity_occurrence_revocations_for` | `FederationDirectory` | `receive_and_persist`, `receive_and_persist_with` | `delivered_to_requester`, `proposal_withdrawn` | - |
| `list_identity_occurrences_by_occurrence_key` | `FederationDirectory` | `receive_and_persist`, `receive_and_persist_with` | `delivered_to_requester`, `proposal_withdrawn` | - |
| `list_identity_occurrences_for` | `FederationDirectory` | `nodes_stewarded_by`, `receive_and_persist`, `receive_and_persist_with` | `delivered_to_requester`, `handler_for`, `proposal_withdrawn` | - |
| `list_signed_identity_occurrences_for` | `FederationDirectory` | `receive_and_persist`, `receive_and_persist_with` | `delivered_to_requester`, `proposal_withdrawn` | - |
| `lookup_community` | `FederationDirectory` | `receive_and_persist`, `receive_and_persist_with` | `hold_window_secs`, `lapse_short_counted_rows` | - |
| `lookup_family` | `FederationDirectory` | `receive_and_persist`, `receive_and_persist_with` | - | - |
| `note_accord_skip` | `FederationDirectory` | `apply_replicated_statement_at_feed` | `apply_replicated_statement_at_feed`, `note_skip` | - |
| `purge_delete_tombstoned_trace` | `FederationDirectory` | `purge_finalize`, `takedown_sweep`, `takedown_tombstone` | `execute`, `finalize`, `sweep` | - |
| `put_aggregated_tier` | `Backend` | `put_aggregated_tier` | - | `store_planned_fountain_content` |
| `put_fountain_content` | `Backend` | `put_fountain_content` | - | `store_planned_fountain_content` |
| `put_scope_blob` | `BlobStorage` | `put_scope_blob` | - | - |
| `record_hard_case` | `FederationDirectory` | `record_equivocations` | - | `attesting_identity_type`, `store_planned_hard_case` |
| `remove_dial_hints` | `FederationDirectory` | `remove_dial_hints` | `remove_dial_hints` | - |
| `resolve_identity_for_occurrence` | `Backend` | `receive_and_persist`, `receive_and_persist_with` | - | `list_identity_occurrence_revocations_for`, `list_identity_occurrences_by_occurrence_key`, `list_identity_occurrences_for`, `list_signed_identity_occurrences_for` |
| `served_traces` | `ReadEngine` | `distinct_requesters`, `owner_change_in` | `owner_change_in`, `people_count` | - |
| `trace_agents` | `ReadEngine` | `trace_agents` | - | - |

## (b)

| function | trait | other `pub` functions that reach it |
|---|---|---|
| `community_dek_blob_epoch` | `BlobStorage` | `content_claim_scope` |
| `community_dek_minters_granting` | `BlobStorage` | `resolve` |
| `cosign_alias` | `FederationDirectory` | `resolve_withdraws_target` |
| `list_composers_referencing_any` | `FederationDirectory` | `act_retracted`, `age_band`, `age_band_fine` |
| `list_cosign_aliases` | `FederationDirectory` | `act_retracted` |
| `list_installed_storage_budgets` | `Backend` | - |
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

`abandon_stream_floor`, `aggregate_audit_chain`, `aggregate_llm_costs`, `aggregate_scoring_factors`, `aggregate_scoring_factors_batch`, `aggregate_scoring_factors_stream`, `aggregate_scrub_stats`, `announce_held_blob`, `apply_replicated_key_record`, `archive_expired`, `attestation_type_census`, `attestations_binding_content`, `attestations_binding_content_with_placements`, `attesting_identity_type`, `blob_cohort_scope`, `blob_crypto_tier`, `blob_key_grant_dirty`, `blob_key_grant_watermark`, `blob_list_key_grant_dirty`, `blob_mark_key_grant_emitted`, `cancel_outbound`, `claim_pending_outbound`, `clear_occurrence_projection`, `communities_containing`, `community_dek_bind_blob_epoch`, `community_dek_blob_binding`, `community_dek_bump_epoch`, `community_dek_communities`, `community_dek_current_epoch`, `community_dek_epoch_object_count`, `community_dek_epochs`, `community_dek_get_self_retention`, `community_dek_has_member_grant`, `community_dek_key_grant_dirty`, `community_dek_key_grant_watermark`, `community_dek_key_state`, `community_dek_list_key_grant_dirty`, `community_dek_mark_key_grant_emitted`, `community_dek_member_grant_epochs`, `community_dek_member_grant_recipients`, `community_dek_member_grant_wrap`, `community_dek_member_grants_for_epoch`, `community_dek_minted_at`, `community_dek_put_member_grant`, `community_dek_put_member_grants`, `community_dek_put_self_retention`, `community_dek_retain_past_epochs`, `community_dek_set_key_state`, `community_roster_signers`, `composer_replay_held`, `conscience_override_rates`, `corpus_shape`, `cosign_receipt`, `count_identity_changes`, `count_overrides`, `count_traces`, `cross_agent_divergence`, `current_sth`, `dag_link_backfill_cursor`, `delete_attestation`, `drop_group_projection_row`, `edition2_roster_proposal`, `enqueue_outbound`, `evict_actor`, `evict_known_wire_hashes`, `evict_known_wire_hashes_before`, `evict_scope_blobs`, `evict_selected_room_epochs`, `family_roster_signers`, `fetch_trace_events_page`, `fold_any_refolding`, `fold_dependents`, `fold_slot_all_rows`, `freshness_floor`, `get_calibration_bundle_by_version`, `get_current_calibration_bundle`, `get_goal`, `get_repository_statistics`, `get_retention`, `get_trace_detail`, `get_trace_summary`, `group_plane_present`, `hash_chain_gaps`, `heartbeat_shared_instance`, `held_blob_claim_window`, `held_blob_cohort_scope`, `held_claim_scope`, `key_grant_held_owner`, `key_grant_pending_delete`, `key_grant_pending_list`, `key_grant_pending_put`, `known_wire_hash_contains`, `last_witness_epoch_for_peer`, `link_dag_chunks_if_exact`, `list_at_rest_blobs_for_recipients`, `list_at_rest_grants`, `list_attestations_by_dimension_citing`, `list_attestations_citing_by_dimension`, `list_attestations_for`, `list_attestations_for_migration`, `list_attestations_since`, `list_communities_for_member`, `list_community_membership_revocations_for`, `list_community_membership_widenings_for`, `list_consent_peers`, `list_consent_peers_for`, `list_consent_revocations`, `list_cosign_signatures`, `list_delivery_receipts_for`, `list_derived_hex`, `list_entries`, `list_expired_attestation_ids`, `list_families_for_member`, `list_family_membership_revocations_for`, `list_family_membership_widenings_for`, `list_federation_keys`, `list_fountain_decay_candidates`, `list_goals`, `list_hard_case_events`, `list_identity_occurrence_history_by_occurrence`, `list_key_plane_wire_hashes_since`, `list_key_registration_history`, `list_keys_by_identity_type`, `list_known_wire_hashes_since`, `list_lineage_head_cosigns_for`, `list_live_consent_grants_by`, `list_live_consent_grants_for`, `list_llm_calls`, `list_local_tier_attestations`, `list_location_proofs_for`, `list_open_cosign_receipts`, `list_open_edition2_roster_proposals`, `list_open_self_roster_proposals`, `list_outbound`, `list_retention`, `list_revocations`, `list_scope_blob_symbols`, `list_settled_self_roster_proposals`, `list_signed_communities_since`, `list_signed_community_membership_revocations_since`, `list_signed_community_membership_widenings_since`, `list_signed_families_since`, `list_signed_family_membership_revocations_since`, `list_signed_family_membership_widenings_since`, `list_signed_location_proofs_since`, `list_stored_delivery_receipts_for`, `list_tasks`, `list_trace_summaries`, `list_trusted_keys`, `list_unlinked_chunk_dags`, `list_wholeness_witnesses_for_peer`, `list_widening_candidates`, `list_withdrawals_since`, `list_witness_peer_ids`, `lookup_freshness_floor`, `lookup_identity_for_occurrence`, `lookup_keys_for_identity`, `lookup_shared_instance_lease`, `lookup_signed_community`, `lookup_trust`, `maintain`, `manifest_children`, `mark_ack_received`, `mark_replay_resolved`, `mark_transport_delivered`, `mark_transport_failed`, `match_ack_to_outbound`, `minter_of_blob`, `next_chain_position`, `note_cosign_alias`, `note_edition2_roster_proposal`, `note_self_roster_proposal`, `outbound_counts`, `outbound_status`, `peer_metadata_for`, `promote_adopted_manifest_to_dag`, `prune_audit_chain`, `purge_delete_tombstoned_attestation`, `purge_delete_tombstoned_statements`, `purge_trace_row_counts`, `put_calibration_bundle`, `put_delivery_receipt`, `put_delivery_receipt_edition2`, `put_edge_detection_event`, `put_fold_reason`, `put_identity_occurrence_edition2`, `put_identity_occurrence_revocation_edition2`, `put_installed_storage_budget`, `put_revocation`, `put_touch_claim`, `put_touch_claim_local`, `put_wholeness_witness`, `query_by_correlation_id`, `read_consent_peer_rows`, `read_consent_revocation_candidates`, `read_expired_attestation_ids`, `read_group_object`, `read_group_plane`, `read_group_plane_object`, `read_key_plane_wire_hashes`, `read_key_registration_history`, `read_live_consent_grant_candidates`, `read_renditions`, `read_stream_chunk_hashes`, `rebind_stranded_blob_epochs`, `record_manifest_child`, `record_role_withdrawal`, `release_shared_instance_lease`, `remove_peer_record`, `repair_withdraws_depth`, `replay_abandoned`, `retract_projected_trust`, `run_migrations`, `run_retention`, `seal_stream`, `seal_stream_with_scope`, `set_aside_form_refused`, `set_dag_link_backfill_cursor`, `set_retention`, `settle_cosign_receipt`, `settle_edition2_roster_proposal`, `settle_self_roster_proposal`, `store_delivery_receipt`, `store_edition2_occurrence`, `store_family_signature`, `store_known_wire_hash`, `store_planned_announcement`, `store_planned_community`, `store_planned_community_revocation`, `store_planned_community_widening`, `store_planned_dag_over_held`, `store_planned_family`, `store_planned_family_revocation`, `store_planned_family_widening`, `store_planned_fountain_content`, `store_planned_hard_case`, `store_planned_local_attestation`, `store_planned_local_occurrence`, `store_planned_occurrence`, `store_planned_peer_record`, `store_planned_seal`, `store_planned_touch_claim`, `store_planned_touch_claim_local`, `store_planned_trust_grant`, `store_planned_witness`, `store_projected_trust`, `store_stream_dek`, `store_stream_dek_grants`, `store_trust_revocation`, `stream_consistency_proof`, `stream_dek_close`, `stream_dek_evict_room_chunks`, `stream_dek_grants`, `stream_dek_grants_for_recipient`, `stream_dek_insert`, `stream_dek_key_grant_watermark`, `stream_dek_list`, `stream_dek_list_for_recipients`, `stream_dek_list_key_grant_dirty`, `stream_dek_mark_key_grant_emitted`, `stream_dek_put_grants`, `stream_inclusion_proof`, `sweep_ack_timeouts`, `sweep_expired_claims`, `sweep_ttl_expired`, `temporal_drift`, `test_seam_put_identity_occurrence`, `trace_agent_id_hash`, `trust_direction_held_among`, `trust_granter`, `try_acquire_shared_instance`, `try_claim_event`, `unconclude_attestation`, `update_peer_alias`, `update_peer_notes`, `update_peer_policy`, `update_peer_trust`, `vacuum_substrate`, `verify_chain`, `vote_window_first_held`, `withdraw_location_proof`, `withdraws_admission_depth`
