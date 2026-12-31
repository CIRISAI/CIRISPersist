# The functions that still answer "not yet"

Made by `shell.py not-yet`: do not change it by hand. **172 of the 345 functions** of the store's traits. A call gives the
error `ceg: not yet: <name>`, and with `CIRIS_CEG_NOT_YET=<file>` it is noted there. No test of this repository that
takes an address meets one of them.

| trait | not yet | functions |
|---|---|---|
| `AttestationStore` | 5 | `composer_replay_held`, `repair_withdraws_depth`, `set_aside_form_refused`, `store_planned_local_attestation`, `trace_agent_id_hash` |
| `AuditService` | 6 | `current_sth`, `list_entries`, `next_chain_position`, `query_by_correlation_id`, `try_claim_event`, `verify_chain` |
| `Backend` | 4 | `admission_community_key_ids`, `admission_family_key_ids`, `resolve_identity_for_occurrence`, `run_migrations` |
| `BlobFloorStore` | 2 | `read_stream_chunk_hashes`, `store_delivery_receipt` |
| `BlobStorage` | 24 | `blob_cohort_scope`, `community_dek_blob_epoch`, `community_dek_bump_epoch`, `community_dek_current_epoch`, `community_dek_epoch_object_count`, `community_dek_has_member_grant`, `community_dek_key_state`, `community_dek_member_grant_epochs`, `community_dek_minters_granting`, `community_dek_put_member_grant`, `community_dek_put_member_grants`, `community_dek_set_key_state`, `evict_actor`, `held_blob_claim_window`, `list_delivery_receipts_for`, `list_stored_delivery_receipts_for`, `list_stranded_blob_epochs`, `minter_of_blob`, `promote_adopted_manifest_to_dag`, `put_delivery_receipt`, `rebind_blob_epoch_minter_cas`, `rebind_stranded_blob_epochs`, `seal_stream`, `seal_stream_with_scope` |
| `BlobWriteStore` | 2 | `store_planned_dag_over_held`, `store_planned_seal` |
| `CommunityStore` | 3 | `store_planned_community`, `store_planned_community_revocation`, `store_planned_community_widening` |
| `ConsentStore` | 4 | `read_consent_peer_rows`, `read_consent_revocation_candidates`, `read_live_consent_grant_candidates`, `trust_granter` |
| `DerivedSchema` | 3 | `get_calibration_bundle_by_version`, `get_current_calibration_bundle`, `put_calibration_bundle` |
| `DirectoryStore` | 2 | `store_known_wire_hash`, `store_planned_peer_record` |
| `EvidenceStore` | 1 | `store_planned_witness` |
| `FamilyStore` | 4 | `store_family_signature`, `store_planned_family`, `store_planned_family_revocation`, `store_planned_family_widening` |
| `FederationDirectory` | 63 | `accord_skips`, `apply_replicated_key_record`, `attestations_binding_content`, `clear_accord_skip`, `cosign_alias`, `family_roster_signers`, `fold_dependents`, `fold_slot_all_rows`, `freshness_floor`, `get_attestation`, `heartbeat_shared_instance`, `key_edition`, `last_witness_epoch_for_peer`, `list_attestations_citing_by_dimension`, `list_attestations_for_migration`, `list_attestations_referencing`, `list_attestations_since`, `list_communities_for_member`, `list_community_membership_revocations_for`, `list_community_membership_widenings_for`, `list_composers_referencing_any`, `list_consent_peers`, `list_consent_revocations`, `list_cosign_aliases`, `list_cosign_signatures`, `list_families_for_member`, `list_identity_occurrence_history_by_occurrence`, `list_identity_occurrence_revocations_for`, `list_identity_occurrences_for`, `list_key_plane_wire_hashes_since`, `list_keys_by_identity_type`, `list_live_consent_grants_by`, `list_local_tier_attestations`, `list_open_cosign_receipts`, `list_open_edition2_roster_proposals`, `list_signed_community_membership_revocations_since`, `list_signed_community_membership_widenings_since`, `list_signed_families_since`, `list_signed_family_membership_revocations_since`, `list_signed_family_membership_widenings_since`, `list_signed_identity_occurrences_for`, `list_signed_location_proofs_since`, `list_targeted_by_dimension_prefix`, `list_wholeness_witnesses_for_peer`, `list_widening_candidates`, `lookup_community`, `lookup_family`, `lookup_identity_for_occurrence`, `lookup_role_withdrawal`, `lookup_signed_community`, `note_accord_skip`, `purge_scan_attestations`, `purge_trace_ids_for_llm_model`, `purge_trace_ids_signed_by`, `put_delivery_receipt_edition2`, `put_public_key`, `put_revocation`, `put_wholeness_witness`, `remove_peer_record`, `settle_edition2_roster_proposal`, `settle_self_roster_proposal`, `try_acquire_shared_instance`, `withdraws_admission_depth` |
| `GroupPlaneStore` | 3 | `drop_group_projection_row`, `group_plane_present`, `read_group_plane` |
| `HeldBlobScope` | 2 | `held_blob_cohort_scope`, `held_claim_scope` |
| `KeyPlaneStore` | 1 | `read_key_plane_wire_hashes` |
| `MaintenanceService` | 5 | `get_retention`, `list_retention`, `prune_audit_chain`, `run_retention`, `set_retention` |
| `OutboundQueue` | 15 | `cancel_outbound`, `claim_pending_outbound`, `enqueue_outbound`, `list_outbound`, `mark_ack_received`, `mark_replay_resolved`, `mark_transport_delivered`, `mark_transport_failed`, `match_ack_to_outbound`, `outbound_counts`, `outbound_status`, `replay_abandoned`, `sweep_ack_timeouts`, `sweep_expired_claims`, `sweep_ttl_expired` |
| `ReadEngine` | 23 | `aggregate_audit_chain`, `aggregate_llm_costs`, `aggregate_scoring_factors`, `aggregate_scoring_factors_batch`, `aggregate_scoring_factors_stream`, `aggregate_scrub_stats`, `conscience_override_rates`, `corpus_shape`, `count_identity_changes`, `count_overrides`, `count_traces`, `cross_agent_divergence`, `get_repository_statistics`, `get_trace_detail`, `get_trace_summary`, `hash_chain_gaps`, `list_attestations_for`, `list_federation_keys`, `list_llm_calls`, `list_revocations`, `list_tasks`, `list_trace_summaries`, `temporal_drift` |

Written, but one way through them says "not yet":

- `delete_node`: graph delete_node (only marked)
- `execute_attestation_query`: execute_attestation_query
- `put_edition2_genesis`: put_edition2_genesis_projections
- `store_planned_chunk_batch`: store_planned_chunk_batch
