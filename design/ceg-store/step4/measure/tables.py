"""Every table of the SQLite store of 63.9.0 and what the move does with it. It fails if a migration brings a table that is not in a list."""
import glob, os, re, sqlite3
here = os.path.dirname(os.path.abspath(__file__))
db = sqlite3.connect(":memory:")
for f in sorted(glob.glob(here + "/../../../../migrations/sqlite/lens/V*.sql"), key=lambda f: int(re.search(r"V(\d+)__", f)[1])):
    db.executescript(open(f).read())
tabs = [n for (n,) in db.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%' order by 1")]
C={
'log':'ceg_statements',
'fact':'''federation_blobs federation_blob_associations federation_community_blob_epoch federation_dag_chunks federation_streams federation_stream_chunks federation_stream_epoch_counts federation_stream_sth federation_manifest_children federation_blob_key_grants federation_content_master federation_content_kem_identity disclosure_seals file_tree_cache federation_scope_blobs local_blob_received
local_root_edges_carried ceg_fold_state ceg_fold_reads federation_keys federation_revocations accord_active_halt local_removal_acks announced_peers transport_destinations ceg_dial_hints blackhole_rules federation_community_dek_epoch purge_executions purge_tombstones purge_row_stubs federation_attestations local_agent_records local_agent_record_views local_agent_record_origins local_agent_record_feed cirisgraph_nodes cirisgraph_edges local_voice_proofs''',
'noplace':'ceg_accord_rescan ceg_roster_proposals',
'again':'ceg_row_names ceg_room_rows ceg_generation ceg_changes attestation_subjects hard_case_events',
'open':'''cirislens_audit_archives cirislens_audit_log merkle_leaves merkle_sth_log
trace_events trace_llm_calls trace_thought_signatures trace_events_factor_rollup_1h trace_events_factor_rollup_meta
cirislens_derived_calibration_bundles cirislens_derived_detection_events edge_detection_events
cirislens_secrets_access_log cirislens_secrets_filter_config cirislens_secrets_master_key_meta cirislens_secrets_secrets cirislens_key_escrows cirislens_pseudonyms
cirislens_tickets cirislens_wa_cert cirislens_revoked_service_tokens
cirislens_tasks cirislens_thoughts cirislens_service_correlations cirislens_scheduled_tasks cirislens_deferral_reports cirislens_feedback_mappings cirislens_incident_records cirislens_creation_ceremonies cirislens_continuity_awareness cirislens_identity_sequences cirislens_occurrence_registry cirislens_maintenance_locks
cirislens_ledger_checkpoints cirislens_ledger_entry_ranges cirislens_ledger_fork_evidence cirislens_ledger_heads
cirisgraph_consolidation_locks cirisgraph_telemetry_metrics
content_manifest content_symbols content_aggregation storage_budget_installed store_edition_deletions accord_public_keys retention_policies''',
}
C['no writer']='''accord_decision accord_participation accord_proposal accord_proposal_nonce_claim blob_renditions
canonical_role_withdrawal ceg_content_answers ceg_content_end_tips ceg_content_ends ceg_room_content
cirisnode_credits_ledger cirisnode_expertise_ledger cirisnode_federation_delivery_attestations cirisnode_promotion_attestations cirisnode_scheduled_takedown_actions
consent_peer_set consent_peer_set_for dag_link_backfill_cursor edge_outbound_queue federation_attestations_form_refused
federation_communities federation_community_dek federation_community_dek_member_grants federation_community_membership_revocations federation_community_membership_widenings
federation_cosign_aliases federation_cosign_pending federation_cosign_signatures federation_families federation_family_membership_revocations
federation_family_membership_widenings federation_group_tips federation_group_versions federation_identity_occurrence_history federation_identity_occurrence_revocations
federation_identity_occurrences federation_key_grant_pending federation_key_registration_history federation_lineage_head_cosigns federation_location_proofs
federation_peer_metadata federation_revocation_quorum_state federation_role_withdrawals federation_self_roster_proposals federation_stream_dek_grants
federation_stream_deks federation_stream_delivery_receipts federation_trust_direction_held federation_trust_grants federation_vote_windows
federation_withdraws_admission_depths freshness_floor goals identity_canonical_binding known_wire_hashes
shared_instance_leases signed_wire_index wholeness_witness_corpus'''
D = {k: v.split() for k, v in C.items()}
named = [t for v in D.values() for t in v]
assert len(named) == len(set(named)), "a table is in two lists"
assert set(named) == set(tabs), set(named) ^ set(tabs)
for k, v in D.items():
    print(len(v), k)
print(len(tabs), "in all")
print("with a row in a new store:", [t for t in tabs if db.execute(f'select count(*) from "{t}"').fetchone()[0]])
