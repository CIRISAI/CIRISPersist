# v62 baseline: tests and benchmarks at this commit

## 1. Commit

- HEAD: 050855cce9e33c94fa2c47979760f621d0ed14ae
- Crate version (Cargo.toml): "61.4.2"

## 2. Test counts per file

| path | #[test] | #[tokio::test] | #[ignore |
|---|---|---|---|
| src/ast_gate_parity.rs | 3 | 0 | 0 |
| src/audit/composite_entry_invariants.rs | 0 | 2 | 0 |
| src/audit/host_seams_invariants.rs | 1 | 2 | 0 |
| src/audit/hybrid_head_1233_invariants.rs | 0 | 5 | 0 |
| src/audit/merkle_leaf.rs | 3 | 0 | 0 |
| src/audit/merkle_store.rs | 12 | 4 | 0 |
| src/audit/mod.rs | 2 | 0 | 0 |
| src/audit/postgres.rs | 0 | 10 | 0 |
| src/audit/sqlite.rs | 0 | 11 | 0 |
| src/audit/types.rs | 4 | 0 | 0 |
| src/audit/verify.rs | 2 | 0 | 0 |
| src/cache/admission.rs | 5 | 0 | 0 |
| src/cache/key.rs | 6 | 0 | 0 |
| src/cache/lru.rs | 7 | 0 | 0 |
| src/cache/mod.rs | 13 | 0 | 0 |
| src/ceg/aggregates/repository.rs | 4 | 0 | 0 |
| src/ceg/list/drive_query_invariants.rs | 1 | 3 | 0 |
| src/ceg/list/federation.rs | 9 | 0 | 0 |
| src/ceg/list/trace_admission_invariants.rs | 0 | 2 | 0 |
| src/cirisnode/federation_announcement.rs | 19 | 0 | 0 |
| src/cirisnode/media_sharing.rs | 7 | 0 | 0 |
| src/cirisnode/mod.rs | 1 | 0 | 0 |
| src/cirisnode/rows_invariants.rs | 0 | 8 | 0 |
| src/cirisnode/rows.rs | 3 | 1 | 0 |
| src/cirisnode/types.rs | 4 | 0 | 0 |
| src/continuity_awareness/mod.rs | 1 | 0 | 0 |
| src/continuity_awareness/postgres.rs | 0 | 9 | 0 |
| src/continuity_awareness/sqlite.rs | 0 | 9 | 0 |
| src/continuity_awareness/types.rs | 3 | 0 | 0 |
| src/correlations/mod.rs | 1 | 0 | 0 |
| src/correlations/postgres.rs | 0 | 9 | 0 |
| src/correlations/sqlite.rs | 0 | 12 | 0 |
| src/correlations/types.rs | 8 | 0 | 0 |
| src/creation_ceremonies/mod.rs | 1 | 0 | 0 |
| src/creation_ceremonies/postgres.rs | 0 | 7 | 0 |
| src/creation_ceremonies/sqlite.rs | 0 | 7 | 0 |
| src/creation_ceremonies/types.rs | 7 | 0 | 0 |
| src/deferral_reports/mod.rs | 1 | 0 | 0 |
| src/deferral_reports/postgres.rs | 0 | 7 | 0 |
| src/deferral_reports/sqlite.rs | 0 | 7 | 0 |
| src/deferral_reports/types.rs | 3 | 0 | 0 |
| src/derived/detection_row.rs | 3 | 0 | 0 |
| src/encrypted_kv.rs | 10 | 15 | 0 |
| src/engine.rs | 1 | 139 | 0 |
| src/federation/accord_quorum.rs | 2 | 0 | 0 |
| src/federation/admission.rs | 99 | 5 | 0 |
| src/federation/adopt_batch_invariants.rs | 0 | 13 | 4 |
| src/federation/affiliation_floor_invariants.rs | 0 | 3 | 0 |
| src/federation/affiliation_invariants.rs | 1 | 5 | 0 |
| src/federation/affiliation_licence_invariants.rs | 2 | 6 | 0 |
| src/federation/age.rs | 9 | 0 | 0 |
| src/federation/amendment_digest_invariants.rs | 0 | 2 | 0 |
| src/federation/android_custody_invariants.rs | 7 | 0 | 0 |
| src/federation/at_rest_cascade.rs | 16 | 0 | 0 |
| src/federation/attestation_admit_invariants.rs | 0 | 2 | 0 |
| src/federation/attestation_apply_invariants.rs | 0 | 4 | 0 |
| src/federation/attestation_apply.rs | 7 | 5 | 0 |
| src/federation/attestation_fold_invariants.rs | 2 | 4 | 0 |
| src/federation/attestation_query_invariants.rs | 1 | 6 | 0 |
| src/federation/attester_key_unknown_invariants.rs | 0 | 1 | 0 |
| src/federation/audience_scan_invariants.rs | 0 | 6 | 3 |
| src/federation/backdated_withdrawal_invariants.rs | 0 | 4 | 0 |
| src/federation/blackhole.rs | 3 | 0 | 0 |
| src/federation/blob_admit.rs | 0 | 1 | 0 |
| src/federation/blob_pointer.rs | 9 | 0 | 0 |
| src/federation/blobs.rs | 16 | 4 | 0 |
| src/federation/blob_surface_gates.rs | 21 | 1 | 0 |
| src/federation/bounded_planes_invariants.rs | 0 | 6 | 0 |
| src/federation/bounded_reads_invariants.rs | 0 | 1 | 0 |
| src/federation/bounded_reads_table.rs | 8 | 3 | 0 |
| src/federation/bundle_only_invariants.rs | 0 | 2 | 0 |
| src/federation/bytes_plane_tombstone_invariants.rs | 0 | 5 | 0 |
| src/federation/canonical_at_rest.rs | 13 | 0 | 0 |
| src/federation/capacity_consent_invariants.rs | 1 | 5 | 0 |
| src/federation/capacity.rs | 6 | 0 | 0 |
| src/federation/chunk_dag_cascade.rs | 3 | 0 | 0 |
| src/federation/claim_signing_invariants.rs | 4 | 6 | 0 |
| src/federation/cohort.rs | 3 | 0 | 0 |
| src/federation/community_dek.rs | 2 | 0 | 0 |
| src/federation/community_trust_consent_invariants.rs | 0 | 2 | 0 |
| src/federation/composer_gate_invariants.rs | 0 | 4 | 0 |
| src/federation/composer_rank_invariants.rs | 0 | 3 | 0 |
| src/federation/consensus.rs | 12 | 0 | 0 |
| src/federation/consent_basis_invariants.rs | 0 | 3 | 0 |
| src/federation/consent_by_humans_invariants.rs | 1 | 6 | 0 |
| src/federation/consent_by_humans.rs | 2 | 0 | 0 |
| src/federation/consent_grammar.rs | 30 | 0 | 0 |
| src/federation/consent_peer_set.rs | 2 | 0 | 0 |
| src/federation/consent.rs | 10 | 0 | 0 |
| src/federation/consent_scope_invariants.rs | 3 | 9 | 0 |
| src/federation/consent_scope.rs | 3 | 0 | 0 |
| src/federation/consent_sweep_plan_invariants.rs | 3 | 6 | 0 |
| src/federation/consent_sweep_principals_invariants.rs | 0 | 3 | 0 |
| src/federation/content_class.rs | 3 | 0 | 0 |
| src/federation/content_grant_owner_invariants.rs | 0 | 4 | 0 |
| src/federation/cosign_invariants.rs | 1 | 0 | 0 |
| src/federation/countersign_actor_invariants.rs | 0 | 2 | 0 |
| src/federation/countersign_two_node_invariants.rs | 0 | 4 | 0 |
| src/federation/countersign_withdrawal_invariants.rs | 0 | 2 | 0 |
| src/federation/cross_room_invariants.rs | 0 | 2 | 0 |
| src/federation/custody_ack_invariants.rs | 0 | 13 | 0 |
| src/federation/custody_ack.rs | 2 | 0 | 0 |
| src/federation/dag_link_invariants.rs | 1 | 3 | 0 |
| src/federation/delegation_cycle_invariants.rs | 0 | 3 | 0 |
| src/federation/delegation_term_invariants.rs | 2 | 2 | 0 |
| src/federation/deletion_window.rs | 6 | 2 | 0 |
| src/federation/device_readd_invariants.rs | 0 | 10 | 0 |
| src/federation/directory_double_1232_invariants.rs | 0 | 2 | 0 |
| src/federation/doors_takedown_invariants.rs | 3 | 25 | 0 |
| src/federation/durability_invariants.rs | 1 | 3 | 0 |
| src/federation/durability.rs | 1 | 0 | 0 |
| src/federation/edition2/accord_bundle_only_invariants.rs | 0 | 4 | 0 |
| src/federation/edition2/accord_rescan_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/admission_fold_invariants.rs | 1 | 5 | 0 |
| src/federation/edition2/admission_unit_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/baked_genesis_invariants.rs | 2 | 14 | 0 |
| src/federation/edition2/bundle_root_acceptance_invariants.rs | 0 | 10 | 0 |
| src/federation/edition2/ceremony_invariants.rs | 17 | 8 | 0 |
| src/federation/edition2/composer_invariants.rs | 0 | 4 | 0 |
| src/federation/edition2/composite.rs | 1 | 0 | 0 |
| src/federation/edition2/composite_verify_invariants.rs | 0 | 4 | 0 |
| src/federation/edition2/conferral_act_instant_invariants.rs | 1 | 4 | 0 |
| src/federation/edition2/contact_invariants.rs | 1 | 4 | 0 |
| src/federation/edition2/content_door_invariants.rs | 1 | 4 | 0 |
| src/federation/edition2/crossing_producer_invariants.rs | 0 | 14 | 0 |
| src/federation/edition2/detection_producer_invariants.rs | 0 | 6 | 0 |
| src/federation/edition2/door_invariants.rs | 6 | 0 | 0 |
| src/federation/edition2/doors_shut_invariants.rs | 1 | 2 | 0 |
| src/federation/edition2/earlier_form_refusal_invariants.rs | 1 | 2 | 0 |
| src/federation/edition2/emit_digest_invariants.rs | 4 | 2 | 0 |
| src/federation/edition2/emit.rs | 4 | 0 | 0 |
| src/federation/edition2/erasure_producer_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/external_claim_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/fixture_genesis_invariants.rs | 9 | 6 | 0 |
| src/federation/edition2/fixture_switch.rs | 17 | 5 | 0 |
| src/federation/edition2/fold_gc4_invariants.rs | 1 | 3 | 0 |
| src/federation/edition2/fold_gc8_invariants.rs | 1 | 3 | 0 |
| src/federation/edition2/fold_invariants.rs | 3 | 9 | 0 |
| src/federation/edition2/gc3_fold_invariants.rs | 1 | 4 | 0 |
| src/federation/edition2/gc5_fold_invariants.rs | 2 | 10 | 0 |
| src/federation/edition2/genesis_invariants.rs | 5 | 0 | 0 |
| src/federation/edition2/genesis_store_invariants.rs | 5 | 14 | 0 |
| src/federation/edition2/group_codec_invariants.rs | 3 | 0 | 0 |
| src/federation/edition2/group_id.rs | 2 | 0 | 0 |
| src/federation/edition2/group_invariants.rs | 0 | 20 | 0 |
| src/federation/edition2/group_serve_invariants.rs | 0 | 10 | 0 |
| src/federation/edition2/group_tips_invariants.rs | 0 | 4 | 0 |
| src/federation/edition2/halt_invariants.rs | 3 | 4 | 0 |
| src/federation/edition2/halt_lifecycle_invariants.rs | 0 | 18 | 0 |
| src/federation/edition2/hard_case_producer_invariants.rs | 1 | 6 | 0 |
| src/federation/edition2/head_rule_invariants.rs | 0 | 12 | 0 |
| src/federation/edition2/head_rule.rs | 12 | 0 | 0 |
| src/federation/edition2/identity_template_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/ingest_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/key_chain_invariants.rs | 10 | 2 | 0 |
| src/federation/edition2/liveness_invariants.rs | 6 | 0 | 0 |
| src/federation/edition2/occurrence_invariants.rs | 2 | 6 | 0 |
| src/federation/edition2/occurrence_node_bearing_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/occurrence_roster_invariants.rs | 0 | 18 | 0 |
| src/federation/edition2/occurrence_route_invariants.rs | 0 | 8 | 0 |
| src/federation/edition2/occurrence_tx_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/open_legacy_invariants.rs | 1 | 2 | 0 |
| src/federation/edition2/owner_binding_rule_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/pair_verify_removed_invariants.rs | 0 | 3 | 0 |
| src/federation/edition2/payloads_invariants.rs | 37 | 6 | 0 |
| src/federation/edition2/peer_rooting_invariants.rs | 0 | 6 | 0 |
| src/federation/edition2/peer_rooting.rs | 3 | 0 | 0 |
| src/federation/edition2/produce_invariants.rs | 3 | 7 | 0 |
| src/federation/edition2/producer_invariants.rs | 1 | 15 | 1 |
| src/federation/edition2/projection_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/pure_gates_invariants.rs | 3 | 8 | 0 |
| src/federation/edition2/rebind_held_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/receipts_invariants.rs | 4 | 4 | 0 |
| src/federation/edition2/recovery_halt_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/recovery_signer_invariants.rs | 1 | 2 | 0 |
| src/federation/edition2/relay_eligibility_invariants.rs | 0 | 4 | 0 |
| src/federation/edition2/room_content.rs | 1 | 0 | 0 |
| src/federation/edition2/root_grant_invariants.rs | 0 | 30 | 0 |
| src/federation/edition2/root_grant_production_charter_invariants.rs | 0 | 8 | 0 |
| src/federation/edition2/root_is_the_bundle_invariants.rs | 0 | 4 | 0 |
| src/federation/edition2/rootless_mesh_invariants.rs | 0 | 16 | 0 |
| src/federation/edition2/rootless_parties_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/scope_resolution_invariants.rs | 1 | 4 | 0 |
| src/federation/edition2/second_signer_invariants.rs | 3 | 6 | 0 |
| src/federation/edition2/second_signer_voice_invariants.rs | 2 | 6 | 0 |
| src/federation/edition2/serve_wait_invariants.rs | 0 | 4 | 0 |
| src/federation/edition2/signing_domain_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/signing_domain.rs | 2 | 0 | 0 |
| src/federation/edition2/standing_invariants.rs | 1 | 4 | 0 |
| src/federation/edition2/typed_codec_invariants.rs | 9 | 0 | 0 |
| src/federation/edition2/typed_invariants.rs | 0 | 36 | 0 |
| src/federation/edition2/typed_purge_rooted_invariants.rs | 0 | 2 | 0 |
| src/federation/edition2/verdict_invariants.rs | 0 | 12 | 0 |
| src/federation/edition2/verify_vectors_replay.rs | 11 | 4 | 0 |
| src/federation/edition2/voices_invariants.rs | 0 | 18 | 0 |
| src/federation/edition2/wait_invariants.rs | 1 | 2 | 0 |
| src/federation/edition2/weight_column_invariants.rs | 3 | 6 | 0 |
| src/federation/edition2/window_invariants.rs | 0 | 2 | 0 |
| src/federation/envelope.rs | 5 | 0 | 0 |
| src/federation/epoch_minter_invariants.rs | 1 | 17 | 0 |
| src/federation/epoch_minter.rs | 1 | 0 | 0 |
| src/federation/erasable.rs | 17 | 2 | 0 |
| src/federation/family_dissolution_invariants.rs | 1 | 1 | 0 |
| src/federation/family_roster_invariants.rs | 0 | 2 | 0 |
| src/federation/family_rules.rs | 9 | 0 | 0 |
| src/federation/floor_party_invariants.rs | 0 | 2 | 0 |
| src/federation/freshness.rs | 2 | 0 | 0 |
| src/federation/gc7_fold_invariants.rs | 0 | 6 | 0 |
| src/federation/genesis/mod.rs | 1 | 3 | 0 |
| src/federation/goal_invariants.rs | 0 | 8 | 0 |
| src/federation/goal_projection.rs | 2 | 0 | 0 |
| src/federation/goal.rs | 6 | 0 | 0 |
| src/federation/governance_policy.rs | 4 | 0 | 0 |
| src/federation/grant_scope_invariants.rs | 0 | 10 | 0 |
| src/federation/grant_supersede_invariants.rs | 0 | 1 | 0 |
| src/federation/group_amendment_invariants.rs | 0 | 1 | 0 |
| src/federation/group_amendment.rs | 2 | 0 | 0 |
| src/federation/group_membership_change.rs | 3 | 0 | 0 |
| src/federation/group_plane_invariants.rs | 0 | 1 | 0 |
| src/federation/group_plane.rs | 6 | 0 | 0 |
| src/federation/hard_case_edition2_invariants.rs | 3 | 4 | 0 |
| src/federation/hard_case_occupant_invariants.rs | 0 | 2 | 0 |
| src/federation/hard_case.rs | 11 | 0 | 0 |
| src/federation/hardware_attestation.rs | 29 | 0 | 0 |
| src/federation/held_settle_invariants.rs | 1 | 4 | 0 |
| src/federation/holder_claim_index_invariants.rs | 1 | 3 | 0 |
| src/federation/holding_claim_invariants.rs | 5 | 7 | 0 |
| src/federation/identity_aggregate.rs | 6 | 0 | 0 |
| src/federation/identity_amendment.rs | 1 | 0 | 0 |
| src/federation/instant_form_invariants.rs | 6 | 1 | 0 |
| src/federation/invariant.rs | 3 | 4 | 0 |
| src/federation/kernel_adapter_invariants.rs | 0 | 3 | 1 |
| src/federation/kernel_pass2_invariants.rs | 1 | 0 | 0 |
| src/federation/key_digest.rs | 1 | 0 | 0 |
| src/federation/key_grant_fold_invariants.rs | 0 | 3 | 0 |
| src/federation/key_grant_invariants.rs | 5 | 37 | 0 |
| src/federation/key_grant_rows_invariants.rs | 0 | 5 | 0 |
| src/federation/key_grant.rs | 4 | 0 | 0 |
| src/federation/key_person.rs | 7 | 0 | 0 |
| src/federation/key_plane_invariants.rs | 0 | 4 | 0 |
| src/federation/key_plane_retired_invariants.rs | 1 | 0 | 0 |
| src/federation/key_record_plan_invariants.rs | 2 | 0 | 0 |
| src/federation/key_segment_invariants.rs | 0 | 2 | 0 |
| src/federation/kg_burst_measure.rs | 0 | 2 | 3 |
| src/federation/ledger_projection/decimal.rs | 2 | 0 | 0 |
| src/federation/ledger_projection_invariants.rs | 0 | 6 | 0 |
| src/federation/ledger_projection.rs | 2 | 0 | 0 |
| src/federation/licensure_chain_invariants.rs | 0 | 3 | 0 |
| src/federation/licensure.rs | 13 | 0 | 0 |
| src/federation/lineage_head_invariants.rs | 1 | 0 | 0 |
| src/federation/lineage_witness.rs | 2 | 0 | 0 |
| src/federation/load_bearing.rs | 12 | 0 | 0 |
| src/federation/local_door_divergence_invariants.rs | 0 | 2 | 0 |
| src/federation/location.rs | 10 | 0 | 0 |
| src/federation/malformed_reasons_1114_invariants.rs | 1 | 0 | 0 |
| src/federation/media_source_invariants.rs | 1 | 8 | 0 |
| src/federation/media_source.rs | 20 | 0 | 0 |
| src/federation/membership_acceptance_invariants.rs | 0 | 10 | 0 |
| src/federation/membership_fold_invariants.rs | 0 | 2 | 0 |
| src/federation/mesh_config.rs | 25 | 6 | 0 |
| src/federation/migration.rs | 13 | 0 | 0 |
| src/federation/mls_state_root_invariants.rs | 0 | 10 | 0 |
| src/federation/moderation_instant_invariants.rs | 0 | 2 | 0 |
| src/federation/moderation_walk_asof_invariants.rs | 0 | 8 | 0 |
| src/federation/mutation_survivors_1188_invariants.rs | 3 | 0 | 0 |
| src/federation/namespace/cc_manifests.rs | 5 | 0 | 0 |
| src/federation/namespace/conformance.rs | 2 | 0 | 0 |
| src/federation/namespace/family_table.rs | 4 | 0 | 0 |
| src/federation/namespace/key_segment.rs | 3 | 0 | 0 |
| src/federation/namespace/matcher.rs | 11 | 0 | 0 |
| src/federation/namespace/mod.rs | 47 | 11 | 0 |
| src/federation/namespace/registry.rs | 27 | 0 | 0 |
| src/federation/namespace/supersets.rs | 33 | 0 | 0 |
| src/federation/nested_manifest_invariants.rs | 4 | 4 | 0 |
| src/federation/node_gives_no_consent_invariants.rs | 0 | 5 | 0 |
| src/federation/node_seat_invariants.rs | 0 | 1 | 0 |
| src/federation/node_state.rs | 6 | 0 | 0 |
| src/federation/occurrence_consent_invariants.rs | 0 | 1 | 0 |
| src/federation/occurrence_history_invariants.rs | 0 | 1 | 0 |
| src/federation/occurrence_principal_invariants.rs | 1 | 0 | 0 |
| src/federation/open_admission_invariants.rs | 0 | 3 | 0 |
| src/federation/operational.rs | 4 | 0 | 0 |
| src/federation/owner_audience_invariants.rs | 0 | 7 | 0 |
| src/federation/owner_binding_audience_invariants.rs | 0 | 2 | 0 |
| src/federation/owner_binding_draft_invariants.rs | 0 | 14 | 0 |
| src/federation/ownership_reclaim.rs | 5 | 6 | 0 |
| src/federation/perceptual_hash.rs | 1 | 2 | 0 |
| src/federation/precedence.rs | 9 | 0 | 0 |
| src/federation/purge_digest_v2_invariants.rs | 2 | 0 | 0 |
| src/federation/put_audience_invariants.rs | 0 | 8 | 0 |
| src/federation/quarantine.rs | 13 | 12 | 0 |
| src/federation/rc14_vendor_invariants.rs | 2 | 0 | 0 |
| src/federation/rc20_rules_invariants.rs | 3 | 4 | 0 |
| src/federation/rc5_adopts_invariants.rs | 0 | 1 | 0 |
| src/federation/rc7_accord_invariants.rs | 0 | 1 | 0 |
| src/federation/rc7_vendor_invariants.rs | 0 | 3 | 0 |
| src/federation/rc8_vendor_invariants.rs | 6 | 4 | 0 |
| src/federation/read_probe.rs | 0 | 1 | 0 |
| src/federation/regime.rs | 5 | 4 | 0 |
| src/federation/register.rs | 13 | 1 | 0 |
| src/federation/renditions.rs | 5 | 2 | 0 |
| src/federation/repair_invariants.rs | 0 | 2 | 0 |
| src/federation/replication/admission.rs | 30 | 6 | 0 |
| src/federation/replication_audience_invariants.rs | 0 | 10 | 0 |
| src/federation/replication/cache_mode.rs | 12 | 0 | 0 |
| src/federation/replication/disk_pressure.rs | 8 | 3 | 0 |
| src/federation/replication/eviction.rs | 6 | 0 | 0 |
| src/federation/replication/hold.rs | 6 | 0 | 0 |
| src/federation/replication/mod.rs | 5 | 0 | 0 |
| src/federation/replication_policy.rs | 2 | 0 | 0 |
| src/federation/replication/trust_scoring.rs | 4 | 0 | 0 |
| src/federation/restatement_supersede_invariants.rs | 0 | 7 | 0 |
| src/federation/retain_by_principals_invariants.rs | 1 | 2 | 0 |
| src/federation/retraction_invariants.rs | 0 | 2 | 0 |
| src/federation/reverse_quorum.rs | 40 | 0 | 0 |
| src/federation/revoke_countersign_1226_invariants.rs | 0 | 2 | 0 |
| src/federation/room_moderation_invariants.rs | 0 | 6 | 0 |
| src/federation/room_roster_authority_invariants.rs | 2 | 8 | 0 |
| src/federation/room_roster_invariants.rs | 0 | 5 | 0 |
| src/federation/room_takedown_invariants.rs | 0 | 6 | 0 |
| src/federation/rooting.rs | 2 | 0 | 0 |
| src/federation/roster_head_invariants.rs | 1 | 10 | 0 |
| src/federation/row_type_invariants.rs | 6 | 10 | 0 |
| src/federation/schema_resolver.rs | 12 | 1 | 0 |
| src/federation/scope_classifier_invariants.rs | 0 | 2 | 0 |
| src/federation/scores_form_family_1174_invariants.rs | 3 | 2 | 0 |
| src/federation/scores_read_audit.rs | 17 | 0 | 0 |
| src/federation/scores.rs | 10 | 0 | 0 |
| src/federation/seal_author_paths_invariants.rs | 0 | 6 | 0 |
| src/federation/seal_author_wrap_invariants.rs | 0 | 8 | 0 |
| src/federation/sealed_dag_adopt_invariants.rs | 0 | 2 | 0 |
| src/federation/seat_door_invariants.rs | 0 | 6 | 0 |
| src/federation/self_at_login.rs | 12 | 0 | 0 |
| src/federation/self_collective_invariants.rs | 1 | 4 | 0 |
| src/federation/self_registration_restart_invariants.rs | 0 | 4 | 0 |
| src/federation/self_roster_invariants.rs | 2 | 6 | 0 |
| src/federation/self_roster.rs | 2 | 0 | 0 |
| src/federation/serve_feeds_1163_1190_invariants.rs | 3 | 4 | 0 |
| src/federation/serve_seat_owner_invariants.rs | 0 | 4 | 0 |
| src/federation/session_claim.rs | 9 | 0 | 0 |
| src/federation/signed_object_1098_invariants.rs | 0 | 2 | 0 |
| src/federation/signer_cells_invariants.rs | 0 | 2 | 0 |
| src/federation/silo_projection_invariants.rs | 0 | 9 | 0 |
| src/federation/slash_countersign_invariants.rs | 0 | 2 | 0 |
| src/federation/slashing_duty_invariants.rs | 0 | 2 | 0 |
| src/federation/sqlite_open.rs | 0 | 1 | 0 |
| src/federation/steward_purge_invariants.rs | 3 | 39 | 0 |
| src/federation/steward_purge.rs | 1 | 1 | 0 |
| src/federation/sth_form_invariants.rs | 1 | 8 | 0 |
| src/federation/stream_epoch_dek_invariants.rs | 2 | 16 | 0 |
| src/federation/stream_key_invariants.rs | 2 | 19 | 0 |
| src/federation/stream_receipt.rs | 5 | 0 | 0 |
| src/federation/stream_seal.rs | 12 | 0 | 0 |
| src/federation/stream_sth_producer_invariants.rs | 0 | 4 | 0 |
| src/federation/stream_sth.rs | 9 | 0 | 0 |
| src/federation/subject_erasure_invariants.rs | 0 | 6 | 0 |
| src/federation/subject_erasure.rs | 2 | 0 | 0 |
| src/federation/subject_read_1225_invariants.rs | 0 | 2 | 0 |
| src/federation/substrate_machine.rs | 4 | 5 | 0 |
| src/federation/sweep_placement_invariants.rs | 1 | 4 | 0 |
| src/federation/takedown_countersign_invariants.rs | 0 | 2 | 0 |
| src/federation/takedown_reversal_invariants.rs | 0 | 6 | 0 |
| src/federation/takedown_tombstone.rs | 2 | 0 | 0 |
| src/federation/tier_ingest.rs | 0 | 2 | 0 |
| src/federation/topology.rs | 4 | 0 | 0 |
| src/federation/touch_local_invariants.rs | 0 | 5 | 0 |
| src/federation/transform.rs | 35 | 0 | 0 |
| src/federation/transport_rebind.rs | 1 | 0 | 0 |
| src/federation/transport_routes_invariants.rs | 0 | 6 | 0 |
| src/federation/trust_root_hardware_invariants.rs | 0 | 2 | 0 |
| src/federation/trust_root.rs | 16 | 0 | 0 |
| src/federation/two_path.rs | 22 | 0 | 0 |
| src/federation/types.rs | 27 | 0 | 0 |
| src/federation/v51_invariants.rs | 0 | 6 | 0 |
| src/federation/v601_asks_invariants.rs | 2 | 2 | 0 |
| src/federation/v62_coverage_invariants.rs | 0 | 60 | 0 |
| src/federation/verify_coord.rs | 10 | 0 | 0 |
| src/federation/verify_v23_vectors.rs | 3 | 0 | 0 |
| src/federation/vote_by_person_invariants.rs | 1 | 2 | 0 |
| src/federation/weighted_rubric_invariants.rs | 0 | 2 | 0 |
| src/federation/wire_index.rs | 5 | 0 | 0 |
| src/federation/withdrawn_content_invariants.rs | 2 | 22 | 0 |
| src/federation/withdraws_order_roster_receipt_invariants.rs | 1 | 2 | 0 |
| src/federation/withdraw_statement_invariants.rs | 0 | 8 | 0 |
| src/feedback_mappings/mod.rs | 1 | 0 | 0 |
| src/feedback_mappings/postgres.rs | 0 | 7 | 0 |
| src/feedback_mappings/sqlite.rs | 0 | 7 | 0 |
| src/feedback_mappings/types.rs | 3 | 0 | 0 |
| src/ffi/capsule_names.rs | 4 | 0 | 0 |
| src/ffi/directory_capsule.rs | 54 | 1 | 0 |
| src/ffi/executor_capsule.rs | 5 | 0 | 0 |
| src/ffi/outbound_queue_capsule.rs | 6 | 0 | 0 |
| src/ffi/pyo3/capsule_names_1242_tests.rs | 2 | 0 | 0 |
| src/ffi/pyo3.rs | 50 | 4 | 0 |
| src/ffi/pyo3/wait_taxonomy_tests.rs | 2 | 0 | 0 |
| src/ffi/signer_capsule.rs | 6 | 0 | 0 |
| src/ffi/teardown.rs | 2 | 0 | 0 |
| src/ffi/wheel_hybrid_kex.rs | 8 | 0 | 0 |
| src/ffi/wheel_key_grant.rs | 6 | 0 | 0 |
| src/ffi/wheel_locale_merkle.rs | 3 | 0 | 0 |
| src/ffi/wheel_reconsider_dos.rs | 5 | 0 | 0 |
| src/ffi/wheel_skill_import.rs | 1 | 0 | 0 |
| src/fountain/admit.rs | 1 | 0 | 0 |
| src/fountain/aggregation.rs | 5 | 0 | 0 |
| src/fountain/decay.rs | 8 | 0 | 0 |
| src/fountain/eviction.rs | 4 | 0 | 0 |
| src/fountain/retention.rs | 4 | 0 | 0 |
| src/fountain/storage_contention.rs | 8 | 0 | 0 |
| src/fountain/types.rs | 3 | 0 | 0 |
| src/future_size_gate.rs | 1 | 1 | 0 |
| src/graph/mod.rs | 2 | 0 | 0 |
| src/graph/postgres.rs | 0 | 5 | 0 |
| src/graph/sqlite.rs | 1 | 17 | 0 |
| src/graph/types.rs | 6 | 0 | 0 |
| src/host/seams_invariants.rs | 5 | 3 | 0 |
| src/incident/mod.rs | 2 | 0 | 0 |
| src/incident/postgres.rs | 0 | 4 | 0 |
| src/incident/sqlite.rs | 0 | 6 | 0 |
| src/incident/types.rs | 9 | 0 | 0 |
| src/ingest.rs | 2 | 15 | 0 |
| src/ingest/trace_anchor.rs | 0 | 2 | 0 |
| src/ingest/trace_schema_310_invariants.rs | 3 | 8 | 0 |
| src/ingest/trace_statement_invariants.rs | 5 | 18 | 0 |
| src/journal.rs | 3 | 0 | 0 |
| src/kernel/consensus.rs | 1 | 0 | 0 |
| src/kernel/content_invariants.rs | 1 | 2 | 0 |
| src/kernel/head.rs | 2 | 0 | 0 |
| src/kernel/key_end.rs | 4 | 0 | 0 |
| src/kernel/law.rs | 2 | 0 | 0 |
| src/kernel/owner.rs | 4 | 0 | 0 |
| src/kernel/trust.rs | 2 | 0 | 0 |
| src/kernel/view.rs | 2 | 0 | 0 |
| src/ledgers/mod.rs | 1 | 0 | 0 |
| src/ledgers/postgres.rs | 0 | 5 | 0 |
| src/ledgers/sqlite.rs | 0 | 12 | 0 |
| src/ledgers/standard.rs | 12 | 0 | 0 |
| src/legacy_migration/mod.rs | 1 | 0 | 0 |
| src/legacy_migration/postgres.rs | 2 | 9 | 0 |
| src/legacy_migration/sqlite.rs | 0 | 8 | 0 |
| src/legacy_migration/types.rs | 8 | 0 | 0 |
| src/lib.rs | 1 | 0 | 0 |
| src/maintenance_locks/mod.rs | 1 | 0 | 0 |
| src/maintenance_locks/postgres.rs | 0 | 9 | 0 |
| src/maintenance_locks/sqlite.rs | 0 | 9 | 0 |
| src/maintenance_locks/types.rs | 9 | 0 | 0 |
| src/maintenance/mod.rs | 1 | 0 | 0 |
| src/maintenance/postgres.rs | 0 | 5 | 0 |
| src/maintenance/sqlite.rs | 0 | 6 | 0 |
| src/maintenance/vocabulary.rs | 9 | 4 | 0 |
| src/manifest/mod.rs | 6 | 0 | 0 |
| src/observe/caller_1235_tests.rs | 4 | 3 | 0 |
| src/observe/mod.rs | 0 | 1 | 0 |
| src/observe/tests.rs | 10 | 6 | 0 |
| src/occurrence/mod.rs | 1 | 0 | 0 |
| src/occurrence/postgres.rs | 0 | 7 | 0 |
| src/occurrence/sqlite.rs | 0 | 7 | 0 |
| src/occurrence/types.rs | 2 | 0 | 0 |
| src/outbound/counts_invariants.rs | 0 | 2 | 0 |
| src/outbound/sqlite_open.rs | 0 | 1 | 0 |
| src/pipeline/classify/mod.rs | 9 | 0 | 0 |
| src/pipeline/extract/json_path.rs | 7 | 0 | 0 |
| src/pipeline/extract/static_extract.rs | 7 | 0 | 0 |
| src/pipeline/inline_text.rs | 5 | 0 | 0 |
| src/pipeline/mod.rs | 4 | 9 | 0 |
| src/pipeline/scrub/fields.rs | 3 | 0 | 0 |
| src/pipeline/scrub/mod.rs | 5 | 0 | 0 |
| src/pipeline/scrub/ner.rs | 5 | 0 | 0 |
| src/pipeline/scrub/regex.rs | 12 | 0 | 0 |
| src/pipeline/scrub/walker.rs | 5 | 0 | 0 |
| src/pipeline/scrub/xlm_r_loader.rs | 2 | 0 | 0 |
| src/pipeline/types.rs | 4 | 0 | 0 |
| src/pipeline/wire_envelope.rs | 5 | 0 | 0 |
| src/queue.rs | 0 | 4 | 0 |
| src/registry_key_escrows/mod.rs | 1 | 0 | 0 |
| src/registry_key_escrows/postgres.rs | 0 | 1 | 0 |
| src/registry_key_escrows/sqlite.rs | 0 | 3 | 0 |
| src/retention/mod.rs | 4 | 10 | 0 |
| src/scheduled_tasks/mod.rs | 1 | 0 | 0 |
| src/scheduled_tasks/postgres.rs | 0 | 7 | 0 |
| src/scheduled_tasks/sqlite.rs | 0 | 8 | 0 |
| src/scheduled_tasks/types.rs | 6 | 0 | 0 |
| src/schema/envelope.rs | 10 | 0 | 0 |
| src/schema/events.rs | 6 | 0 | 0 |
| src/schema/mod.rs | 2 | 0 | 0 |
| src/schema/trace_format.rs | 3 | 0 | 0 |
| src/schema/trace.rs | 14 | 0 | 0 |
| src/schema/version.rs | 10 | 0 | 0 |
| src/schema/wire_datetime.rs | 5 | 0 | 0 |
| src/scope/admission.rs | 0 | 2 | 0 |
| src/scope/caller.rs | 3 | 0 | 0 |
| src/scope/sql.rs | 10 | 0 | 0 |
| src/scrub/mod.rs | 9 | 0 | 0 |
| src/secrets/client.rs | 2 | 7 | 0 |
| src/secrets/crypto.rs | 9 | 0 | 0 |
| src/secrets/hardware.rs | 6 | 0 | 0 |
| src/secrets/mod.rs | 1 | 0 | 0 |
| src/secrets/postgres.rs | 0 | 6 | 0 |
| src/secrets/sqlite.rs | 0 | 11 | 0 |
| src/secrets/types.rs | 7 | 0 | 0 |
| src/secrets/wire.rs | 3 | 0 | 0 |
| src/sequence/mod.rs | 3 | 0 | 0 |
| src/sequence/postgres.rs | 0 | 6 | 0 |
| src/sequence/sqlite.rs | 0 | 6 | 0 |
| src/server/edition2.rs | 1 | 5 | 0 |
| src/server/mod.rs | 0 | 5 | 0 |
| src/server/pipeline.rs | 0 | 29 | 0 |
| src/server/pipeline_writer_invariants.rs | 0 | 2 | 0 |
| src/server/secrets/authz_invariants.rs | 1 | 2 | 0 |
| src/server/secrets.rs | 0 | 10 | 0 |
| src/service_token_revocation/mod.rs | 1 | 0 | 0 |
| src/service_token_revocation/postgres.rs | 0 | 6 | 0 |
| src/service_token_revocation/sqlite.rs | 0 | 6 | 0 |
| src/service_token_revocation/types.rs | 2 | 0 | 0 |
| src/signing/mod.rs | 5 | 2 | 0 |
| src/store/attestation_page_order_pg_invariants.rs | 0 | 2 | 0 |
| src/store/backend_suite.rs | 0 | 51 | 0 |
| src/store/crypto_cardinality.rs | 3 | 0 | 0 |
| src/store/decompose.rs | 20 | 0 | 0 |
| src/store/edition_baseline.rs | 1 | 2 | 0 |
| src/store/edition_upgrade_invariants.rs | 1 | 12 | 0 |
| src/store/foreign_runtime_1231_invariants.rs | 8 | 0 | 0 |
| src/store/fountain_read.rs | 1 | 0 | 0 |
| src/store/host_seams_gate.rs | 5 | 0 | 0 |
| src/store/link_not_held_invariants.rs | 1 | 1 | 0 |
| src/store/migration_immutability.rs | 6 | 0 | 1 |
| src/store/migration_runner.rs | 5 | 1 | 0 |
| src/store/migration_timing.rs | 2 | 0 | 0 |
| src/store/one_connection_pool_invariants.rs | 1 | 4 | 0 |
| src/store/parity.rs | 15 | 0 | 1 |
| src/store/pool_checkout_gate.rs | 2 | 0 | 0 |
| src/store/postgres.rs | 8 | 301 | 2 |
| src/store/postgres_runtime_connect.rs | 5 | 0 | 0 |
| src/store/restatement_key_gate.rs | 3 | 0 | 0 |
| src/store/schema_parity.rs | 9 | 0 | 0 |
| src/store/scope_bind.rs | 4 | 0 | 0 |
| src/store/sqlite_conn_model.rs | 16 | 12 | 1 |
| src/store/sqlite.rs | 0 | 434 | 3 |
| src/store/sqlite_write_tx_1238_invariants.rs | 2 | 2 | 0 |
| src/store/test_backend.rs | 0 | 2 | 1 |
| src/store/tree_read.rs | 1 | 0 | 0 |
| src/store/types.rs | 5 | 0 | 0 |
| src/tasks/mod.rs | 1 | 0 | 0 |
| src/tasks/postgres.rs | 0 | 14 | 0 |
| src/tasks/sqlite.rs | 0 | 19 | 0 |
| src/tasks/types.rs | 6 | 0 | 0 |
| src/telemetry/mod.rs | 3 | 0 | 0 |
| src/telemetry/postgres.rs | 0 | 9 | 0 |
| src/telemetry/sqlite.rs | 0 | 17 | 0 |
| src/telemetry/types.rs | 5 | 0 | 0 |
| src/test_cfg.rs | 1 | 0 | 0 |
| src/test_pg.rs | 6 | 1 | 0 |
| src/thoughts/mod.rs | 1 | 0 | 0 |
| src/thoughts/postgres.rs | 0 | 15 | 0 |
| src/thoughts/sqlite.rs | 0 | 16 | 0 |
| src/thoughts/types.rs | 7 | 0 | 0 |
| src/tickets/mod.rs | 1 | 0 | 0 |
| src/tickets/postgres.rs | 0 | 9 | 0 |
| src/tickets/sqlite.rs | 0 | 10 | 0 |
| src/tickets/types.rs | 10 | 0 | 0 |
| src/trace_summary_contract.rs | 4 | 0 | 0 |
| src/verify/canonical.rs | 30 | 0 | 0 |
| src/verify/canonical_validation.rs | 22 | 0 | 0 |
| src/verify/ed25519.rs | 6 | 0 | 0 |
| src/verify/named_key.rs | 1 | 0 | 0 |
| src/verify/utc.rs | 1 | 0 | 0 |
| src/wa_cert/mod.rs | 1 | 0 | 0 |
| src/wa_cert/postgres.rs | 0 | 14 | 0 |
| src/wa_cert/sqlite.rs | 0 | 14 | 0 |
| src/wa_cert/types.rs | 7 | 0 | 0 |
| src/wire_vocabulary.rs | 3 | 0 | 0 |
| src/witness/admit.rs | 2 | 0 | 0 |
| src/witness/compare.rs | 5 | 0 | 0 |
| src/witness/types.rs | 2 | 0 | 0 |
| tests/accord_holder_real_custody.rs | 5 | 0 | 0 |
| tests/aggregation_tier.rs | 0 | 4 | 0 |
| tests/av4_timestamp_round_trip.rs | 0 | 5 | 0 |
| tests/conformance_vectors_v19_7.rs | 4 | 1 | 0 |
| tests/dedup_shard.rs | 0 | 4 | 0 |
| tests/downstream_fixture_surface.rs | 0 | 2 | 0 |
| tests/fountain_content.rs | 0 | 6 | 0 |
| tests/keyring_stranded_restore.rs | 1 | 0 | 0 |
| tests/legacy_v2_dag_writer.rs | 0 | 2 | 0 |
| tests/qa_harness.rs | 0 | 16 | 0 |
| tests/scores_shape_witness.rs | 0 | 2 | 0 |
| tests/scrub_treatment_690.rs | 2 | 0 | 0 |
| tests/self_roster_test_window_1111.rs | 0 | 4 | 0 |
| tests/trace_anchor_prelude.rs | 0 | 2 | 0 |
| tests/unreadable_arm_reachable.rs | 0 | 2 | 0 |
| tests/wholeness_witness.rs | 1 | 7 | 0 |
| tests/window_bound_wiring_605.rs | 0 | 2 | 0 |
| tests/wire_format_fixtures.rs | 9 | 0 | 0 |
| **TOTAL** | **2293** | **3009** | **21** |

## 3. Ignored tests by reason

| count | reason |
|---|---|
| 5 | #[ignore = "v62: location_proof:v1 card pending (CC next edition)"] |
| 4 | #[ignore = "timing, run by hand"] |
| 2 | #[ignore = "scale measurement at the canonical's sizes (~4 min to seed); run with --ignored"] |
| 2 | #[ignore = "measurement"] |
| 1 | #[ignore = "writes evidence/migration_checksums.tsv; run deliberately"] |
| 1 | #[ignore] // TODO(cut-a-refs): the door's reading of refs.target is slice A's. |
| 1 | #[ignore = "scale measurement at the canonical's sizes; run with --ignored"] |
| 1 | #[ignore = "report: run with --ignored --nocapture"] |
| 1 | #[ignore = "profiling aid"] |
| 1 | #[ignore = "bench: ~1 min, prints a table; FSD/SQLITE_CONNECTION_MODEL.md §8"] |
| 1 | #[ignore] |
| 1 | //! Every test is `#[ignore]`; run with `--ignored --nocapture`. Prints |

## 4. Host-door / two-node style suites

| path | tests (test+tokio) |
|---|---|
| src/federation/v62_coverage_invariants.rs | 60 |
| src/federation/edition2/payloads_invariants.rs | 43 |
| src/federation/steward_purge_invariants.rs | 42 |
| src/federation/key_grant_invariants.rs | 42 |
| src/federation/edition2/typed_invariants.rs | 36 |
| src/federation/edition2/root_grant_invariants.rs | 30 |
| src/federation/doors_takedown_invariants.rs | 28 |
| src/federation/edition2/ceremony_invariants.rs | 25 |
| src/federation/withdrawn_content_invariants.rs | 24 |
| src/ingest/trace_statement_invariants.rs | 23 |
| src/federation/stream_key_invariants.rs | 21 |
| src/federation/edition2/group_invariants.rs | 20 |
| src/federation/edition2/genesis_store_invariants.rs | 19 |
| src/federation/stream_epoch_dek_invariants.rs | 18 |
| src/federation/epoch_minter_invariants.rs | 18 |
| src/federation/edition2/voices_invariants.rs | 18 |
| src/federation/edition2/occurrence_roster_invariants.rs | 18 |
| src/federation/edition2/halt_lifecycle_invariants.rs | 18 |
| src/federation/row_type_invariants.rs | 16 |
| src/federation/edition2/rootless_mesh_invariants.rs | 16 |
| src/federation/edition2/producer_invariants.rs | 16 |
| src/federation/edition2/baked_genesis_invariants.rs | 16 |
| src/federation/edition2/fixture_genesis_invariants.rs | 15 |
| src/federation/owner_binding_draft_invariants.rs | 14 |
| src/federation/edition2/crossing_producer_invariants.rs | 14 |
| src/store/edition_upgrade_invariants.rs | 13 |
| src/federation/custody_ack_invariants.rs | 13 |
| src/federation/adopt_batch_invariants.rs | 13 |
| src/federation/holding_claim_invariants.rs | 12 |
| src/federation/edition2/verdict_invariants.rs | 12 |
| src/federation/edition2/key_chain_invariants.rs | 12 |
| src/federation/edition2/head_rule_invariants.rs | 12 |
| src/federation/edition2/gc5_fold_invariants.rs | 12 |
| src/federation/edition2/fold_invariants.rs | 12 |
| src/federation/consent_scope_invariants.rs | 12 |
| src/ingest/trace_schema_310_invariants.rs | 11 |
| src/federation/roster_head_invariants.rs | 11 |
| src/federation/edition2/pure_gates_invariants.rs | 11 |
| src/federation/room_roster_authority_invariants.rs | 10 |
| src/federation/replication_audience_invariants.rs | 10 |
| src/federation/rc8_vendor_invariants.rs | 10 |
| src/federation/mls_state_root_invariants.rs | 10 |
| src/federation/membership_acceptance_invariants.rs | 10 |
| src/federation/grant_scope_invariants.rs | 10 |
| src/federation/edition2/produce_invariants.rs | 10 |
| src/federation/edition2/group_serve_invariants.rs | 10 |
| src/federation/edition2/bundle_root_acceptance_invariants.rs | 10 |
| src/federation/device_readd_invariants.rs | 10 |
| src/federation/claim_signing_invariants.rs | 10 |
| src/federation/sth_form_invariants.rs | 9 |
| src/federation/silo_projection_invariants.rs | 9 |
| src/federation/media_source_invariants.rs | 9 |
| src/federation/edition2/weight_column_invariants.rs | 9 |
| src/federation/edition2/typed_codec_invariants.rs | 9 |
| src/federation/edition2/second_signer_invariants.rs | 9 |
| src/federation/consent_sweep_plan_invariants.rs | 9 |
| tests/wholeness_witness.rs | 8 |
| src/store/foreign_runtime_1231_invariants.rs | 8 |
| src/host/seams_invariants.rs | 8 |
| src/federation/withdraw_statement_invariants.rs | 8 |
| src/federation/self_roster_invariants.rs | 8 |
| src/federation/seal_author_wrap_invariants.rs | 8 |
| src/federation/put_audience_invariants.rs | 8 |
| src/federation/nested_manifest_invariants.rs | 8 |
| src/federation/moderation_walk_asof_invariants.rs | 8 |
| src/federation/goal_invariants.rs | 8 |
| src/federation/edition2/second_signer_voice_invariants.rs | 8 |
| src/federation/edition2/root_grant_production_charter_invariants.rs | 8 |
| src/federation/edition2/receipts_invariants.rs | 8 |
| src/federation/edition2/occurrence_route_invariants.rs | 8 |
| src/federation/edition2/occurrence_invariants.rs | 8 |
| src/federation/affiliation_licence_invariants.rs | 8 |
| src/cirisnode/rows_invariants.rs | 8 |
| src/federation/serve_feeds_1163_1190_invariants.rs | 7 |
| src/federation/restatement_supersede_invariants.rs | 7 |
| src/federation/rc20_rules_invariants.rs | 7 |
| src/federation/owner_audience_invariants.rs | 7 |
| src/federation/instant_form_invariants.rs | 7 |
| src/federation/hard_case_edition2_invariants.rs | 7 |
| src/federation/edition2/hard_case_producer_invariants.rs | 7 |

## 5. Backends

| cfg | lines in src/ and tests/ |
|---|---|
| cfg(feature = "sqlite") | 1464 |
| cfg(feature = "postgres") | 1290 |

Env var names used for test database DSN:

- "CIRIS_PERSIST_TEST_PG_URL" (15 uses)
- "CIRIS_PERSIST_TEST_PG_TEMPLATE" (1 uses)

Files reading a PG DSN env var directly:

- src/audit/merkle_store.rs
- src/audit/postgres.rs
- src/continuity_awareness/postgres.rs
- src/correlations/postgres.rs
- src/creation_ceremonies/postgres.rs
- src/deferral_reports/postgres.rs
- src/engine.rs
- src/federation/admission.rs
- src/federation/deletion_window.rs
- src/federation/edition2/accord_bundle_only_invariants.rs
- src/federation/edition2/accord_rescan_invariants.rs
- src/federation/edition2/baked_genesis_invariants.rs
- src/federation/edition2/bundle_root_acceptance_invariants.rs
- src/federation/edition2/contact_invariants.rs
- src/federation/edition2/head_rule_invariants.rs
- src/federation/edition2/relay_eligibility_invariants.rs
- src/federation/edition2/root_is_the_bundle_invariants.rs
- src/federation/edition2/rootless_mesh_invariants.rs
- src/federation/edition2/rootless_parties_invariants.rs
- src/federation/edition2/second_signer_invariants.rs
- src/federation/edition2/serve_wait_invariants.rs
- src/federation/edition2/wait_invariants.rs
- src/federation/erasable.rs
- src/federation/genesis/mod.rs
- src/federation/key_grant_fold_invariants.rs
- src/federation/key_grant_invariants.rs
- src/federation/key_grant_rows_invariants.rs
- src/federation/kg_burst_measure.rs
- src/federation/mesh_config.rs
- src/federation/ownership_reclaim.rs
- src/federation/quarantine.rs
- src/federation/rc7_vendor_invariants.rs
- src/federation/rc8_vendor_invariants.rs
- src/federation/regime.rs
- src/federation/replication_audience_invariants.rs
- src/federation/scores_read_audit.rs
- src/federation/seal_author_paths_invariants.rs
- src/federation/seal_author_wrap_invariants.rs
- src/federation/seat_door_invariants.rs
- src/federation/self_registration_restart_invariants.rs
- src/federation/sth_form_invariants.rs
- src/federation/substrate_machine.rs
- src/federation/tier_ingest.rs
- src/federation/transport_routes_invariants.rs
- src/feedback_mappings/postgres.rs
- src/ffi/directory_capsule.rs
- src/ffi/pyo3/capsule_names_1242_tests.rs
- src/ffi/pyo3.rs
- src/graph/postgres.rs
- src/incident/postgres.rs
- src/ledgers/postgres.rs
- src/legacy_migration/postgres.rs
- src/maintenance_locks/postgres.rs
- src/maintenance/postgres.rs
- src/maintenance/vocabulary.rs
- src/occurrence/postgres.rs
- src/registry_key_escrows/postgres.rs
- src/retention/mod.rs
- src/scheduled_tasks/postgres.rs
- src/secrets/postgres.rs
- src/sequence/postgres.rs
- src/server/edition2.rs
- src/service_token_revocation/postgres.rs
- src/store/foreign_runtime_1231_invariants.rs
- src/store/link_not_held_invariants.rs
- src/store/postgres.rs
- src/store/postgres_runtime_connect.rs
- src/tasks/postgres.rs
- src/telemetry/postgres.rs
- src/test_pg.rs
- src/thoughts/postgres.rs
- src/tickets/postgres.rs
- src/wa_cert/postgres.rs
- tests/aggregation_tier.rs
- tests/dedup_shard.rs
- tests/fountain_content.rs
- tests/qa_harness.rs
- tests/self_roster_test_window_1111.rs
- tests/trace_anchor_prelude.rs
- tests/wholeness_witness.rs

Files using the test_pg:: helper (count): 278; tests/ files among them:


## 6. Benchmarks

| file | bench_function | benchmark_group | criterion_group! |
|---|---|---|---|
| benches/attestation_read.rs | "door_exact_dimension") "v62_exact_dimension") "v61_4_1_exact_dimension") "door_dimension_prefix") "v62_dimension_prefix") "v61_4_1_dimension_prefix")  | "attestation_read"  | criterion_group!(benches, attestation_read)  |
| benches/attestation_read_sql.rs |  |  |  |
| benches/calibration.rs | "calibration/splitmix64_10m" "calibration/dram_random_walk_500k"  |  |  |
| benches/canonicalize.rs | label)  | "canonicalize_python"  | criterion_group!(benches, canonicalize_python)  |
| benches/common.rs |  |  |  |
| benches/consensus_eval.rs |   | "consensus_eval"  | criterion_group!(benches, consensus_eval)  |
| benches/dedup_key.rs | n) "dedup_key_per_row"  | "decompose"  | criterion_group!(benches, decompose_throughput, dedup_key_only)  |
| benches/encrypted_kv.rs | "xchacha_open_in_memory" "plaintext_open_in_memory" "xchacha_put" "xchacha_get" "plaintext_put" "plaintext_get"  | "encrypted_kv_cold_boot" "encrypted_kv_per_op"  | criterion_group!(benches, cold_boot, per_op)  |
| benches/engine_cold_start.rs | "sqlite_open_and_migrate"  | "engine_cold_start"  | criterion_group!(benches, engine_cold_start)  |
| benches/ingest_pipeline.rs |   | "ingest_pipeline"  | criterion_group!(benches, ingest_pipeline_sweep)  |
| benches/kernel_paths.rs | case path "{path}/{case}") "valid_root" "uncharted_root" "reach_tip" "reach_miss" case "reoffer_noop" "recovery_bundle_v2" ) "deletion_window" "guardianship"  | "owner_of" "ab_switched" "trust_root_valid" "delegation_walk" "held_head" "accord_recovery" "admission_door" "fold_recompute"  |  |
| benches/occurrence_registry.rs | "register_occurrence" "heartbeat_occurrence"   | "occurrence_registry"  | criterion_group!(benches, occurrence_registry)  |
| benches/projection.rs | "publish_sweep" "self_live" "unrecognized_scope"  | "projection_for" "projection_for"  | criterion_group!(benches, bench_publish_sweep, bench_single_cases)  |
| benches/queue.rs |   | "queue_submit"  | criterion_group!(benches, queue_submit_throughput)  |
| benches/read_engine_analytics.rs |     | "read_engine_analytics"  | criterion_group!(benches, read_engine_analytics)  |
| benches/scores_read.rs | "list_scores_seek"   "resolve_scores_fold"  | "scores_read"  | criterion_group!(benches, scores_read)  |
| benches/secrets_crypto.rs |    | "secrets_encrypt" "secrets_decrypt"  | criterion_group!(benches, secrets_crypto)  |
| benches/sequence_contention.rs | "next_sequence" "contended"  | "sequence_contention_sqlite" "sequence_contention_postgres"  | criterion_group!(benches, sequence_contention_sqlite)  |
| benches/sign.rs | "sign_256_bytes" "sign_1024_bytes" "sign_16384_bytes"  |  | criterion_group!(benches, sign_short, sign_typical, sign_large)  |
| benches/storage_floor.rs | "block_on_noop" "spawn_blocking_noop" "raw_sqlite_write" "next_sequence_full"  | "storage_floor"  | criterion_group!(benches, storage_floor)  |

[[bench]] entries from Cargo.toml (first two names below are the lib/bin target mis-parsed, ignore):

- "ciris-persist" | 
- "ciris_persist" | 
- "ingest_pipeline" | ["sqlite"]
- "calibration" | (none)
- "canonicalize" | (none)
- "sign" | (none)
- "dedup_key" | (none)
- "queue" | ["sqlite", "queue"]
- "sequence_contention" | ["sqlite", "cirislens_sequence"]
- "engine_cold_start" | ["sqlite"]
- "read_engine_analytics" | ["sqlite"]
- "scores_read" | ["sqlite"]
- "attestation_read" | ["sqlite"]
- "secrets_crypto" | ["secrets"]
- "occurrence_registry" | ["sqlite", "cirislens_occurrence"]
- "storage_floor" | ["sqlite", "cirislens_sequence"]
- "encrypted_kv" | ["encrypted-kv"]
- "projection" | (none)
- "consensus_eval" | (none)
- "kernel_paths" | ["sqlite", "test-anchor"]

## 7. Certify and gate scripts

Source: scripts/certify.sh (grep, not run). Modes at line 159 (full|quick|prebuild|build|keys|fingerprint ...).

Feature legs (LEGS=): LEGS="core cirisaudit secrets cirisnode cirisgraph telemetry rest test-anchor"

All verdict keys (ALL_KEYS=, AXIS_KEYS derived from ci_feature_matrix.py, not expanded):

"$LEGS default python fmt clippy pyi featmatrix wheelfeat docver pyo3sqlite dirdouble astgates weaver bitschanged mutmatrix mutscopes cachetrim cacheunits evidencetsv evidenceptr evidenceptrcc earlierform onethreshold oneconsent onestanding sizetest sizereport floortoken$AXIS_KEYS"

Gate scripts (first header comment line):

- scripts/ast_gates.sh: ast_gates.sh — the from-disk gates ported to ast-grep (CIRISPersist#1026).  
- scripts/bits_changed.sh: bits_changed.sh — did the bits change? (CIRISPersist#1029)  
- scripts/bits_changed_test.sh: bits_changed_test.sh — witnesses for scripts/bits_changed.sh (CIRISPersist#1029). Offline: fixture wheels are minimal zips (dist-info METADATA + WHEEL only) and 
- scripts/build_manifest.sh: build_manifest.sh — sign, check and register persist's CanonicalBuild v2 manifests. The one copy of that logic: ci.yml's tag-gated `build-manifest` 
- scripts/certify.sh: LOCAL CERTIFICATION — three tiers, one verdict discipline.  
- scripts/check_vendored_cc.sh: check_vendored_cc.sh — the ship-time gate on the vendored CC manifests.  
- scripts/ci_env.sh: ci_env.sh — the build environment every LOCAL gate shares with CI. Sourced, never executed: `certify.sh`, `hooks/pre-push` and `fingerprint_check.sh` 
- scripts/csd4_coverage.py: csd4_coverage.py — CC's CSD/4 chain joined to persist's evidence, 
- scripts/earlier_form_doors.py: earlier_form_doors.py — no write door admits an object of the earlier 
- scripts/evidence_pointers.py: evidence_pointers.py — every evidence pointer must name a DEFINITION that 
- scripts/evidence_pointers_test.py: evidence_pointers_test.py — witnesses for scripts/evidence_pointers.py  
- scripts/manifest_diff.py: manifest_diff.py — the family diff between two vendored namespace registries.  
- scripts/mutants_diff.sh: mutants_diff.sh — cargo-mutants over the lines a branch changed (CIRISPersist#934, #1076 slice T). 
- scripts/mutants_matrix.py: mutants_matrix.py — scope files in, detection matrix out (CIRISPersist#1024). 
- scripts/one_consent.py: one_consent.py: a node is its owner's writer, never its consent (no cargo).  
- scripts/one_standing.py: one_standing.py: who stands where, and how many must agree, is answered 
- scripts/one_threshold.py: one_threshold.py: a strict majority has ONE spelling (no cargo). 
- scripts/powerset.sh: FEATURE POWERSET — compile-only sweep of every feature set up to a depth (CIRISPersist#1025). 
- scripts/preflight_trust_root.py: preflight_trust_root.py — the release pre-flight's registry trust-root check. 
- scripts/unvalidated_witnesses.py: unvalidated_witnesses.py — witnesses in a mutation scope that killed nothing.  
- scripts/wasm_node_gate.sh: wasm_node_gate.sh — v62.0.0 (slice D, readiness P12; FSD WASM_NODE §4.1).  
- scripts/weaver_check.sh: weaver_check.sh — the telemetry registry gate (CIRISPersist#1027).  

## 8. Kernel dependency

```
697:# `ciris-kernel`: no_std, zero dependencies, its rules the Constitution's
700:ciris-kernel = { git = "https://github.com/CIRISAI/CIRISKernel", tag = "kernel-v0.2.2", version = "0.2" }
--- Cargo.lock
846:name = "ciris-kernel"
847-version = "0.2.2"
848-source = "git+https://github.com/CIRISAI/CIRISKernel?tag=kernel-v0.2.2#08028c41a1c7c7be093ddafee3f8fb90fbd6deb1"
849-
```

| src file | lines with ciris_kernel:: |
|---|---|
| src/kernel/view.rs | 11 |
| src/kernel/consensus.rs | 6 |
| src/kernel/trust.rs | 5 |
| src/kernel/owner.rs | 5 |
| src/kernel/law.rs | 4 |
| src/kernel/key_end.rs | 4 |
| src/kernel/head.rs | 3 |
| src/kernel/content.rs | 3 |
| src/kernel/content_invariants.rs | 2 |
| src/federation/delegation_cycle_invariants.rs | 2 |
| src/store/edition_baseline.rs | 1 |
| src/federation/consensus.rs | 1 |

## Notes

- Section 2 `#[ignore` total (21) counts every line matching `#[ignore`, including one `//!` doc-comment line and one `// TODO` trailing form; 20 are real attributes at most (NOT DETERMINED exactly without reading each).
- Section 2 counts attribute lines, not executed cases; `#[test]` inside macro-generated or `proptest!` bodies are not counted.
- benches/attestation_read_sql.rs has no bench_function/group/criterion_group! match and no `[[bench]]` entry (NOT DETERMINED how it is driven); benches/common.rs is a helper.
- Sections 3-5 are grep-only; no build or test was run.
