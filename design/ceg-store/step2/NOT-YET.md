# The functions that still answer "not yet"

Made by `shell.py not-yet`: do not change it by hand. **313 of the 482 functions** of the store's traits. A call gives the
error `ceg: not yet: <name>`, and with `CIRIS_CEG_NOT_YET=<file>` it is noted there. No test of this repository that
takes an address meets one of them.

| trait | not yet | functions |
|---|---|---|
| `AttestationStore` | 8 | `attesting_identity_type`, `composer_replay_held`, `delete_attestation`, `repair_withdraws_depth`, `set_aside_form_refused`, `store_planned_hard_case`, `store_planned_local_attestation`, `trace_agent_id_hash` |
| `AuditService` | 5 | `current_sth`, `list_entries`, `next_chain_position`, `query_by_correlation_id`, `verify_chain` |
| `Backend` | 18 | `admission_community_key_ids`, `admission_family_key_ids`, `delete_traces_for_agent_id_hash`, `evict_fountain_content_hard_delete`, `evict_fountain_content_to_tier`, `fetch_trace_events_page`, `get_aggregation`, `get_fountain_content`, `get_installed_storage_budget`, `list_aggregations_at_level`, `list_fountain_decay_candidates`, `list_held_fountain_content`, `list_installed_storage_budgets`, `put_aggregated_tier`, `put_fountain_content`, `put_installed_storage_budget`, `resolve_identity_for_occurrence`, `run_migrations` |
| `BackendStore` | 1 | `store_planned_fountain_content` |
| `BlackholeRules` | 5 | `blackhole_list`, `blackhole_prune_expired`, `blackhole_record_hit`, `blackhole_remove`, `blackhole_upsert` |
| `BlobFloorStore` | 3 | `store_delivery_receipt`, `store_stream_dek`, `store_stream_dek_grants` |
| `BlobStorage` | 47 | `abandon_stream_floor`, `community_dek_bump_epoch`, `community_dek_communities`, `community_dek_current_epoch`, `community_dek_epoch_object_count`, `community_dek_epochs`, `community_dek_get_self_retention`, `community_dek_has_member_grant`, `community_dek_key_grant_dirty`, `community_dek_key_grant_watermark`, `community_dek_key_state`, `community_dek_list_key_grant_dirty`, `community_dek_mark_key_grant_emitted`, `community_dek_member_grant_epochs`, `community_dek_member_grant_recipients`, `community_dek_member_grant_wrap`, `community_dek_member_grants_for_epoch`, `community_dek_minted_at`, `community_dek_minters_granting`, `community_dek_put_member_grant`, `community_dek_put_member_grants`, `community_dek_put_self_retention`, `community_dek_retain_past_epochs`, `community_dek_set_key_state`, `community_dek_set_retain_past_epochs`, `evict_actor`, `evict_scope_blobs`, `list_delivery_receipts_for`, `list_stored_delivery_receipts_for`, `list_stranded_blob_epochs`, `put_delivery_receipt`, `rebind_stranded_blob_epochs`, `seal_stream_with_scope`, `stream_consistency_proof`, `stream_dek_close`, `stream_dek_evict_room_chunks`, `stream_dek_grants`, `stream_dek_grants_for_recipient`, `stream_dek_insert`, `stream_dek_key_grant_watermark`, `stream_dek_list`, `stream_dek_list_for_recipients`, `stream_dek_list_key_grant_dirty`, `stream_dek_mark_key_grant_emitted`, `stream_dek_put_grants`, `stream_inclusion_proof`, `stream_key_state` |
| `BlobWriteStore` | 3 | `store_planned_announcement`, `store_planned_dag_over_held`, `store_planned_seal` |
| `CommunityStore` | 3 | `store_planned_community`, `store_planned_community_revocation`, `store_planned_community_widening` |
| `ConsentStore` | 6 | `read_consent_peer_rows`, `read_consent_revocation_candidates`, `read_live_consent_grant_candidates`, `store_planned_trust_grant`, `store_trust_revocation`, `trust_granter` |
| `DerivedSchema` | 6 | `get_calibration_bundle_by_version`, `get_current_calibration_bundle`, `get_detection_events`, `get_edge_detection_events`, `put_calibration_bundle`, `put_edge_detection_event` |
| `DirectoryStore` | 2 | `store_known_wire_hash`, `store_planned_peer_record` |
| `EvidenceStore` | 3 | `store_planned_touch_claim`, `store_planned_touch_claim_local`, `store_planned_witness` |
| `FamilyStore` | 4 | `store_family_signature`, `store_planned_family`, `store_planned_family_revocation`, `store_planned_family_widening` |
| `FederationDirectory` | 140 | `accord_skips`, `apply_replicated_key_record`, `attestation_type_census`, `attestations_binding_content`, `attestations_binding_content_with_placements`, `clear_accord_skip`, `clear_occurrence_projection`, `communities_containing`, `community_roster_signers`, `cosign_alias`, `cosign_receipt`, `dial_hints_for`, `drop_held_row`, `edition2_roster_proposal`, `evict_fountain_content_hard_delete`, `evict_fountain_content_to_tier`, `evict_known_wire_hashes`, `execute_attestation_query`, `family_roster_signers`, `fold_any_refolding`, `fold_dependents`, `fold_slot_all_rows`, `fold_slot_held`, `fold_slot_rows`, `freshness_floor`, `get_attestation`, `get_goal`, `heartbeat_shared_instance`, `key_edition`, `key_grant_held_owner`, `known_wire_hash_contains`, `last_witness_epoch_for_peer`, `list_attestations_by_dimension_citing`, `list_attestations_citing_by_dimension`, `list_attestations_for_migration`, `list_attestations_referencing`, `list_attestations_since`, `list_canonical_withdrawals`, `list_communities_for_member`, `list_community_membership_revocations_for`, `list_community_membership_widenings_for`, `list_composers_referencing_any`, `list_consent_peers`, `list_consent_peers_for`, `list_consent_revocations`, `list_cosign_aliases`, `list_cosign_signatures`, `list_derived_hex`, `list_dial_hints`, `list_expired_attestation_ids`, `list_families_for_member`, `list_family_membership_revocations_for`, `list_family_membership_widenings_for`, `list_goals`, `list_hard_case_events`, `list_held_fountain_content`, `list_identity_occurrence_history_by_occurrence`, `list_identity_occurrence_revocations_for`, `list_identity_occurrences_by_occurrence_key`, `list_identity_occurrences_for`, `list_key_plane_wire_hashes_since`, `list_key_registration_history`, `list_keys_by_identity_type`, `list_known_wire_hashes_since`, `list_lineage_head_cosigns_for`, `list_live_consent_grants_by`, `list_live_consent_grants_for`, `list_local_tier_attestations`, `list_location_proofs_for`, `list_open_cosign_receipts`, `list_open_edition2_roster_proposals`, `list_open_self_roster_proposals`, `list_settled_self_roster_proposals`, `list_signed_communities_since`, `list_signed_community_membership_revocations_since`, `list_signed_community_membership_widenings_since`, `list_signed_families_since`, `list_signed_family_membership_revocations_since`, `list_signed_family_membership_widenings_since`, `list_signed_identity_occurrences_for`, `list_signed_location_proofs_since`, `list_targeted_by_dimension_prefix`, `list_trusted_keys`, `list_wholeness_witnesses_for_peer`, `list_widening_candidates`, `list_withdrawals_since`, `list_witness_peer_ids`, `lookup_community`, `lookup_family`, `lookup_freshness_floor`, `lookup_identity_for_occurrence`, `lookup_keys_for_identity`, `lookup_role_withdrawal`, `lookup_shared_instance_lease`, `lookup_signed_community`, `lookup_trust`, `note_accord_skip`, `note_cosign_alias`, `note_edition2_roster_proposal`, `note_self_roster_proposal`, `peer_metadata_for`, `purge_delete_tombstoned_attestation`, `purge_delete_tombstoned_statements`, `purge_delete_tombstoned_trace`, `purge_scan_attestations`, `purge_trace_ids_for_llm_model`, `purge_trace_ids_signed_by`, `purge_trace_row_counts`, `put_delivery_receipt_edition2`, `put_dial_hints`, `put_fold_reason`, `put_identity_occurrence_edition2`, `put_identity_occurrence_revocation_edition2`, `put_public_key`, `put_revocation`, `put_touch_claim`, `put_touch_claim_local`, `put_wholeness_witness`, `read_group_plane_object`, `record_hard_case`, `record_role_withdrawal`, `release_shared_instance_lease`, `remove_dial_hints`, `remove_peer_record`, `retract_projected_trust`, `settle_cosign_receipt`, `settle_edition2_roster_proposal`, `settle_self_roster_proposal`, `store_projected_trust`, `test_seam_put_identity_occurrence`, `trust_direction_held_among`, `try_acquire_shared_instance`, `unconclude_attestation`, `update_peer_alias`, `update_peer_notes`, `update_peer_policy`, `update_peer_trust`, `vote_window_first_held`, `withdraw_location_proof`, `withdraws_admission_depth` |
| `GroupPlaneStore` | 4 | `drop_group_projection_row`, `group_plane_present`, `read_group_object`, `read_group_plane` |
| `KeyPlaneStore` | 1 | `read_key_plane_wire_hashes` |
| `MaintenanceService` | 8 | `archive_expired`, `get_retention`, `list_retention`, `maintain`, `prune_audit_chain`, `run_retention`, `set_retention`, `vacuum_substrate` |
| `OccurrenceStore` | 3 | `store_edition2_occurrence`, `store_planned_local_occurrence`, `store_planned_occurrence` |
| `OutboundQueue` | 13 | `cancel_outbound`, `claim_pending_outbound`, `list_outbound`, `mark_ack_received`, `mark_replay_resolved`, `mark_transport_delivered`, `mark_transport_failed`, `outbound_counts`, `outbound_status`, `replay_abandoned`, `sweep_ack_timeouts`, `sweep_expired_claims`, `sweep_ttl_expired` |
| `ReadEngine` | 26 | `aggregate_audit_chain`, `aggregate_llm_costs`, `aggregate_scoring_factors`, `aggregate_scoring_factors_batch`, `aggregate_scoring_factors_stream`, `aggregate_scrub_stats`, `conscience_override_rates`, `corpus_shape`, `count_identity_changes`, `count_overrides`, `count_traces`, `cross_agent_divergence`, `distinct_requesters`, `get_repository_statistics`, `get_trace_detail`, `get_trace_summary`, `hash_chain_gaps`, `list_attestations_for`, `list_federation_keys`, `list_llm_calls`, `list_revocations`, `list_tasks`, `list_trace_summaries`, `served_traces`, `temporal_drift`, `trace_agents` |
| `ReadPlanStore` | 1 | `read_key_registration_history` |
| `RoomEvictionStore` | 1 | `evict_selected_room_epochs` |
| `SweepStore` | 2 | `evict_known_wire_hashes_before`, `read_expired_attestation_ids` |

Written, but one way through them says "not yet":

- `announce_held_blob`: announce_held_blob
- `blob_cohort_scope`: blob_cohort_scope
- `blob_crypto_tier`: blob_crypto_tier
- `blob_key_grant_dirty`: blob_key_grant_dirty
- `blob_key_grant_watermark`: blob_key_grant_watermark
- `blob_list_key_grant_dirty`: blob_list_key_grant_dirty
- `blob_mark_key_grant_emitted`: blob_mark_key_grant_emitted
- `community_dek_bind_blob_epoch`: community_dek_bind_blob_epoch
- `community_dek_blob_binding`: community_dek_blob_binding
- `community_dek_blob_epoch`: community_dek_blob_epoch
- `dag_link_backfill_cursor`: dag_link_backfill_cursor
- `delete_node`: graph delete_node (only marked)
- `enqueue_outbound`: enqueue_outbound
- `get_scope_blob`: get_scope_blob
- `held_blob_claim_window`: held_blob_claim_window
- `held_blob_cohort_scope`: held_blob_cohort_scope
- `held_claim_scope`: held_claim_scope
- `key_grant_pending_delete`: key_grant_pending_delete
- `key_grant_pending_list`: key_grant_pending_list
- `key_grant_pending_put`: key_grant_pending_put
- `link_dag_chunks_if_exact`: link_dag_chunks_if_exact
- `list_at_rest_blobs_for_recipients`: list_at_rest_blobs_for_recipients
- `list_at_rest_grants`: list_at_rest_grants
- `list_scope_blob_symbols`: list_scope_blob_symbols
- `list_unlinked_chunk_dags`: list_unlinked_chunk_dags
- `manifest_children`: manifest_children
- `match_ack_to_outbound`: match_ack_to_outbound
- `minter_of_blob`: minter_of_blob
- `promote_adopted_manifest_to_dag`: promote_adopted_manifest_to_dag
- `put_edition2_genesis`: put_edition2_genesis_projections
- `put_scope_blob`: put_scope_blob
- `read_renditions`: read_renditions
- `read_stream_chunk_hashes`: read_stream_chunk_hashes
- `rebind_blob_epoch_minter_cas`: rebind_blob_epoch_minter_cas
- `record_manifest_child`: record_manifest_child
- `seal_stream`: seal_stream
- `set_dag_link_backfill_cursor`: set_dag_link_backfill_cursor
- `store_planned_chunk_batch`: store_planned_chunk_batch
- `try_claim_event`: try_claim_event
