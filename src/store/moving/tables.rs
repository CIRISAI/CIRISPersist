//! Every table of an SQLite store, and what the move does with it (`design/ceg-store/step4/MOVE.md`, section 1).
//!
//! 152 tables are made by the migrations V300 to V320, and each is here once. A table that is not in the list is not Persist's: it stays in the old file, and nothing touches it.

/// The last migration of the release that the move starts from. An older store is brought to it first.
pub const FROM: i32 = 320;

/// What becomes of the rows of a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// The held statements: they go into the log, in order of arrival.
    Statements,
    /// This device's facts, and bytes. Each line becomes a fact, a piece or a proof.
    Facts,
    /// Not moved: the new store works it out from what is moved.
    MadeAgain,
    /// Not carried over, for this reason. Its rows go with the content of the old file, and how many they are is in the log.
    Left(&'static str),
}

const EARLIER: &str = "of an earlier form: no release since 62 writes it";
const DERIVED: &str = "worked out from the traces, and is again";
const MEASURED: &str = "measurements of the agent, which it makes anew";
const LOCK: &str = "a lock between processes, and a store has one process now";
const NOBODY: &str = "no host writes it";
const OWN: &str = "SQLite's own";

/// Every table, by name.
#[rustfmt::skip]
pub const TABLES: [(&str, Class); 152] = {
    use Class::{Facts, Left, MadeAgain, Statements};
    [
        ("accord_active_halt", Facts),
        ("accord_decision", Left(EARLIER)),
        ("accord_participation", Left(EARLIER)),
        ("accord_proposal", Left(EARLIER)),
        ("accord_proposal_nonce_claim", Left(EARLIER)),
        ("accord_public_keys", Facts),
        ("announced_peers", Facts),
        ("attestation_subjects", MadeAgain),
        ("blackhole_rules", Facts),
        ("blob_renditions", Left(EARLIER)),
        ("canonical_role_withdrawal", Left(EARLIER)),
        ("ceg_accord_rescan", Facts),
        ("ceg_changes", MadeAgain),
        ("ceg_content_answers", Left(EARLIER)),
        ("ceg_content_end_tips", Left(EARLIER)),
        ("ceg_content_ends", Left(EARLIER)),
        ("ceg_dial_hints", Facts),
        ("ceg_fold_reads", Facts),
        ("ceg_fold_state", Facts),
        ("ceg_generation", MadeAgain),
        ("ceg_room_content", Left(EARLIER)),
        ("ceg_room_rows", MadeAgain),
        ("ceg_roster_proposals", Facts),
        ("ceg_row_names", MadeAgain),
        ("ceg_statements", Statements),
        ("cirisgraph_consolidation_locks", Left(LOCK)),
        ("cirisgraph_edges", Facts),
        ("cirisgraph_nodes", Facts),
        ("cirisgraph_telemetry_metrics", Left(MEASURED)),
        ("cirislens_audit_archives", Left(NOBODY)),
        ("cirislens_audit_log", Facts),
        ("cirislens_continuity_awareness", Left(NOBODY)),
        ("cirislens_creation_ceremonies", Left(MEASURED)),
        ("cirislens_deferral_reports", Facts),
        ("cirislens_derived_calibration_bundles", Left(DERIVED)),
        ("cirislens_derived_detection_events", Left(DERIVED)),
        ("cirislens_feedback_mappings", Left(NOBODY)),
        ("cirislens_identity_sequences", Left(NOBODY)),
        ("cirislens_incident_records", Left(MEASURED)),
        ("cirislens_key_escrows", Left(NOBODY)),
        ("cirislens_ledger_checkpoints", Left(NOBODY)),
        ("cirislens_ledger_entry_ranges", Left(NOBODY)),
        ("cirislens_ledger_fork_evidence", Left(NOBODY)),
        ("cirislens_ledger_heads", Left(NOBODY)),
        ("cirislens_maintenance_locks", Left(LOCK)),
        ("cirislens_occurrence_registry", Left(NOBODY)),
        ("cirislens_pseudonyms", Left(NOBODY)),
        ("cirislens_revoked_service_tokens", Facts),
        ("cirislens_scheduled_tasks", Left(NOBODY)),
        ("cirislens_secrets_access_log", Facts),
        ("cirislens_secrets_filter_config", Facts),
        ("cirislens_secrets_master_key_meta", Facts),
        ("cirislens_secrets_secrets", Facts),
        ("cirislens_service_correlations", Facts),
        ("cirislens_tasks", Facts),
        ("cirislens_thoughts", Facts),
        ("cirislens_tickets", Facts),
        ("cirislens_wa_cert", Facts),
        ("cirisnode_credits_ledger", Left(EARLIER)),
        ("cirisnode_expertise_ledger", Left(EARLIER)),
        ("cirisnode_federation_delivery_attestations", Left(EARLIER)),
        ("cirisnode_promotion_attestations", Left(EARLIER)),
        ("cirisnode_scheduled_takedown_actions", Left(EARLIER)),
        ("consent_peer_set", Left(EARLIER)),
        ("consent_peer_set_for", Left(EARLIER)),
        ("content_aggregation", Left(NOBODY)),
        ("content_manifest", Left(NOBODY)),
        ("content_symbols", Left(NOBODY)),
        ("dag_link_backfill_cursor", Left(EARLIER)),
        ("disclosure_seals", Facts),
        ("edge_detection_events", Left(DERIVED)),
        ("edge_outbound_queue", Left(EARLIER)),
        ("federation_attestations", Facts),
        ("federation_attestations_form_refused", Left(EARLIER)),
        ("federation_blob_associations", Facts),
        ("federation_blob_key_grants", Facts),
        ("federation_blobs", Facts),
        ("federation_communities", Left(EARLIER)),
        ("federation_community_blob_epoch", Facts),
        ("federation_community_dek", Left(EARLIER)),
        ("federation_community_dek_epoch", Left(EARLIER)),
        ("federation_community_dek_member_grants", Left(EARLIER)),
        ("federation_community_membership_revocations", Left(EARLIER)),
        ("federation_community_membership_widenings", Left(EARLIER)),
        ("federation_content_kem_identity", Facts),
        ("federation_content_master", Facts),
        ("federation_cosign_aliases", Left(EARLIER)),
        ("federation_cosign_pending", Left(EARLIER)),
        ("federation_cosign_signatures", Left(EARLIER)),
        ("federation_dag_chunks", Facts),
        ("federation_families", Left(EARLIER)),
        ("federation_family_membership_revocations", Left(EARLIER)),
        ("federation_family_membership_widenings", Left(EARLIER)),
        ("federation_group_tips", Left(EARLIER)),
        ("federation_group_versions", Left(EARLIER)),
        ("federation_identity_occurrence_history", Left(EARLIER)),
        ("federation_identity_occurrence_revocations", Left(EARLIER)),
        ("federation_identity_occurrences", Left(EARLIER)),
        ("federation_key_grant_pending", Left(EARLIER)),
        ("federation_key_registration_history", Left(EARLIER)),
        ("federation_keys", Facts),
        ("federation_lineage_head_cosigns", Left(EARLIER)),
        ("federation_location_proofs", Left(EARLIER)),
        ("federation_manifest_children", Facts),
        ("federation_peer_metadata", Left(EARLIER)),
        ("federation_revocation_quorum_state", Left(EARLIER)),
        ("federation_revocations", Facts),
        ("federation_role_withdrawals", Left(EARLIER)),
        ("federation_scope_blobs", Left(EARLIER)),
        ("federation_self_roster_proposals", Left(EARLIER)),
        ("federation_stream_chunks", Facts),
        ("federation_stream_dek_grants", Left(EARLIER)),
        ("federation_stream_deks", Left(EARLIER)),
        ("federation_stream_delivery_receipts", Left(EARLIER)),
        ("federation_stream_epoch_counts", Facts),
        ("federation_stream_sth", Facts),
        ("federation_streams", Facts),
        ("federation_trust_direction_held", Left(EARLIER)),
        ("federation_trust_grants", Left(EARLIER)),
        ("federation_vote_windows", Left(EARLIER)),
        ("federation_withdraws_admission_depths", Left(EARLIER)),
        ("file_tree_cache", Facts),
        ("freshness_floor", Left(EARLIER)),
        ("goals", Left(EARLIER)),
        ("hard_case_events", MadeAgain),
        ("identity_canonical_binding", Left(EARLIER)),
        ("known_wire_hashes", Left(EARLIER)),
        ("local_agent_record_feed", Facts),
        ("local_agent_record_origins", Facts),
        ("local_agent_record_views", Facts),
        ("local_agent_records", Facts),
        ("local_blob_received", Facts),
        ("local_removal_acks", Facts),
        ("local_root_edges_carried", Facts),
        ("local_voice_proofs", Facts),
        ("merkle_leaves", Facts),
        ("merkle_sth_log", Facts),
        ("purge_executions", Facts),
        ("purge_row_stubs", Facts),
        ("purge_tombstones", Facts),
        ("retention_policies", Left(NOBODY)),
        ("shared_instance_leases", Left(EARLIER)),
        ("signed_wire_index", Left(EARLIER)),
        ("storage_budget_installed", Left(NOBODY)),
        ("store_edition_deletions", Left(OWN)),
        ("trace_events", Facts),
        ("trace_events_factor_rollup_1h", Left(DERIVED)),
        ("trace_events_factor_rollup_meta", Left(OWN)),
        ("trace_llm_calls", Facts),
        ("trace_thought_signatures", Facts),
        ("transport_destinations", Facts),
        ("wholeness_witness_corpus", Left(EARLIER)),
    ]
};

/// **The tables of which a damaged line keeps its place in the new store, as a record that cannot be read.** In each of them a line that is missing would let
/// somebody in, or open what is closed (`store::ceg::moved::sign_in`). Of an agent's secrets: a change of the master key would put a key away that a missing one is
/// under, a missing key would be taken for none, and without the settings a text goes on unsearched (`store::ceg::tables::secrets`).
///
/// **What the move of an agent's four tables of secrets still needs** (`cirislens_secrets_*`; a store that has some is not moved yet):
/// - The line has to be read with its `rowid` as a column of that name, of the table `cirislens_secrets_secrets` alone. `SELECT *` leaves it out. Secrets of one
///   moment keep their order by it, and the next one gets the number behind the highest.
/// - A damaged line of these three has to be found in a second reading and written as a record that cannot be read, in its own place. That is its
///   key, `Table::at(&[..])` of its `secret_uuid`, `key_ref` or `config_id`. So its key has to be read without the rest of it.
/// - Who looked at a secret keeps the number (`log_id`), and the highest one that SQLite ever gave is in `sqlite_sequence`.
/// - The upkeep that drops looks after 30 days does not empty the old file first, so an old file that is still held keeps the names in its own access log.
pub(super) const KEEP_THEIR_PLACE: &[&str] = &[
    "cirislens_wa_cert",
    "cirislens_revoked_service_tokens",
    "cirislens_secrets_secrets",
    "cirislens_secrets_master_key_meta",
    "cirislens_secrets_filter_config",
];
