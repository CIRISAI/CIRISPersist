//! Every table of the SQLite store at V320, and what the move does with it (`design/ceg-store/step4/MOVE.md`, section 1).
//!
//! `tests/move_look.rs` compares the list with the store that the migrations make.

/// The migration that the move starts from: the last one of Persist 63.10.0.
pub const FROM: i32 = 320;

/// What the move does with a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// The held statements: they go into the log, in order of arrival.
    Statements,
    /// This device's facts, and bytes. Each line becomes a fact, a piece or a proof.
    Facts,
    /// Not moved: the new store works it out from what is moved.
    MadeAgain,
    /// Stays in the old file. The host says whether it still uses it.
    Host(Group),
    /// SQLite's or Persist's own, with a row where nobody uses it. Stays in the old file and stops nothing.
    Own,
    /// Of an earlier form: nothing in this release writes it.
    Earlier {
        /// Who reads it. A row that nobody reads stays in the old file and stops nothing.
        read_by: ReadBy,
        /// Whether a row can hold somebody's text, by its columns.
        text: Holds,
    },
}

/// Who reads a table that nobody writes, as found by the callers in this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadBy {
    /// A door of the engine leads there, or one of Python's.
    Door,
    /// Only behind a door that is an error on every backend today (`admission::owner_of`). So its rows change no answer, and stop nothing.
    Shut,
    /// A public function that no door leads to. A host could call it, and perhaps one that writes there, too.
    Public,
    /// Nothing in this crate, but perhaps a function of the store's traits that nobody calls.
    Nobody,
}

/// What text a row can hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holds {
    /// A signed statement or evidence, whole or as it was made.
    Statement,
    /// Words that somebody chose: a name, a note, a reason. Also what a host sealed of somebody's record.
    Words,
    /// Ids, hashes, keys, numbers and times.
    Neither,
}

/// The tables that the issue leaves open, by who uses them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Group {
    /// Trace rows, detections and what is worked out from them.
    Traces,
    /// The audit's entries and its tree.
    Audit,
    /// Secrets, escrows and pseudonyms.
    Secrets,
    /// Tickets.
    Tickets,
    /// Certificates of wise authorities.
    Certificates,
    /// Revoked service tokens.
    TokenRevocations,
    /// An agent's tasks, thoughts, correlations and the like.
    Work,
    /// Ledgers.
    Ledgers,
    /// Metrics.
    Telemetry,
    /// Fountain content.
    Fountain,
    /// Storage budgets.
    Budgets,
    /// The accord's keys of the earlier form.
    AccordKeys,
    /// Retention policies.
    Retention,
}

impl Group {
    /// All of them.
    pub const ALL: [Self; 13] = [
        Self::Traces,
        Self::Audit,
        Self::Secrets,
        Self::Tickets,
        Self::Certificates,
        Self::TokenRevocations,
        Self::Work,
        Self::Ledgers,
        Self::Telemetry,
        Self::Fountain,
        Self::Budgets,
        Self::AccordKeys,
        Self::Retention,
    ];

    /// Its name, as a host writes it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Traces => "traces",
            Self::Audit => "audit",
            Self::Secrets => "secrets",
            Self::Tickets => "tickets",
            Self::Certificates => "certificates",
            Self::TokenRevocations => "token-revocations",
            Self::Work => "work",
            Self::Ledgers => "ledgers",
            Self::Telemetry => "telemetry",
            Self::Fountain => "fountain",
            Self::Budgets => "budgets",
            Self::AccordKeys => "accord-keys",
            Self::Retention => "retention",
        }
    }
}

/// Every table, by name.
#[rustfmt::skip]
pub const TABLES: [(&str, Class); 152] = {
    use Class::{Earlier, Facts, Host, MadeAgain, Own, Statements};
    [
        ("accord_active_halt", Facts),
        ("accord_decision", Earlier { read_by: ReadBy::Nobody, text: Holds::Statement }),
        ("accord_participation", Earlier { read_by: ReadBy::Nobody, text: Holds::Statement }),
        ("accord_proposal", Earlier { read_by: ReadBy::Nobody, text: Holds::Statement }),
        ("accord_proposal_nonce_claim", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("accord_public_keys", Host(Group::AccordKeys)),
        ("announced_peers", Facts),
        ("attestation_subjects", MadeAgain),
        ("blackhole_rules", Facts),
        ("blob_renditions", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("canonical_role_withdrawal", Earlier { read_by: ReadBy::Door, text: Holds::Neither }),
        ("ceg_accord_rescan", Facts),
        ("ceg_changes", MadeAgain),
        ("ceg_content_answers", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("ceg_content_end_tips", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("ceg_content_ends", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("ceg_dial_hints", Facts),
        ("ceg_fold_reads", Facts),
        ("ceg_fold_state", Facts),
        ("ceg_generation", MadeAgain),
        ("ceg_room_content", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("ceg_room_rows", MadeAgain),
        ("ceg_roster_proposals", Facts),
        ("ceg_row_names", MadeAgain),
        ("ceg_statements", Statements),
        ("cirisgraph_consolidation_locks", Host(Group::Telemetry)),
        ("cirisgraph_edges", Facts),
        ("cirisgraph_nodes", Facts),
        ("cirisgraph_telemetry_metrics", Host(Group::Telemetry)),
        ("cirislens_audit_archives", Host(Group::Audit)),
        ("cirislens_audit_log", Host(Group::Audit)),
        ("cirislens_continuity_awareness", Host(Group::Work)),
        ("cirislens_creation_ceremonies", Host(Group::Work)),
        ("cirislens_deferral_reports", Host(Group::Work)),
        ("cirislens_derived_calibration_bundles", Host(Group::Traces)),
        ("cirislens_derived_detection_events", Host(Group::Traces)),
        ("cirislens_feedback_mappings", Host(Group::Work)),
        ("cirislens_identity_sequences", Host(Group::Work)),
        ("cirislens_incident_records", Host(Group::Work)),
        ("cirislens_key_escrows", Host(Group::Secrets)),
        ("cirislens_ledger_checkpoints", Host(Group::Ledgers)),
        ("cirislens_ledger_entry_ranges", Host(Group::Ledgers)),
        ("cirislens_ledger_fork_evidence", Host(Group::Ledgers)),
        ("cirislens_ledger_heads", Host(Group::Ledgers)),
        ("cirislens_maintenance_locks", Host(Group::Work)),
        ("cirislens_occurrence_registry", Host(Group::Work)),
        ("cirislens_pseudonyms", Host(Group::Secrets)),
        ("cirislens_revoked_service_tokens", Host(Group::TokenRevocations)),
        ("cirislens_scheduled_tasks", Host(Group::Work)),
        ("cirislens_secrets_access_log", Host(Group::Secrets)),
        ("cirislens_secrets_filter_config", Host(Group::Secrets)),
        ("cirislens_secrets_master_key_meta", Host(Group::Secrets)),
        ("cirislens_secrets_secrets", Host(Group::Secrets)),
        ("cirislens_service_correlations", Host(Group::Work)),
        ("cirislens_tasks", Host(Group::Work)),
        ("cirislens_thoughts", Host(Group::Work)),
        ("cirislens_tickets", Host(Group::Tickets)),
        ("cirislens_wa_cert", Host(Group::Certificates)),
        ("cirisnode_credits_ledger", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("cirisnode_expertise_ledger", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("cirisnode_federation_delivery_attestations", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("cirisnode_promotion_attestations", Earlier { read_by: ReadBy::Nobody, text: Holds::Statement }),
        ("cirisnode_scheduled_takedown_actions", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("consent_peer_set", Earlier { read_by: ReadBy::Door, text: Holds::Neither }),
        ("consent_peer_set_for", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("content_aggregation", Host(Group::Fountain)),
        ("content_manifest", Host(Group::Fountain)),
        ("content_symbols", Host(Group::Fountain)),
        ("dag_link_backfill_cursor", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("disclosure_seals", Facts),
        ("edge_detection_events", Host(Group::Traces)),
        ("edge_outbound_queue", Earlier { read_by: ReadBy::Nobody, text: Holds::Statement }),
        ("federation_attestations", Facts),
        ("federation_attestations_form_refused", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("federation_blob_associations", Facts),
        ("federation_blob_key_grants", Facts),
        ("federation_blobs", Facts),
        ("federation_communities", Earlier { read_by: ReadBy::Shut, text: Holds::Words }),
        ("federation_community_blob_epoch", Facts),
        ("federation_community_dek", Earlier { read_by: ReadBy::Door, text: Holds::Neither }),
        ("federation_community_dek_epoch", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("federation_community_dek_member_grants", Earlier { read_by: ReadBy::Door, text: Holds::Neither }),
        ("federation_community_membership_revocations", Earlier { read_by: ReadBy::Nobody, text: Holds::Words }),
        ("federation_community_membership_widenings", Earlier { read_by: ReadBy::Shut, text: Holds::Neither }),
        ("federation_content_kem_identity", Facts),
        ("federation_content_master", Facts),
        ("federation_cosign_aliases", Earlier { read_by: ReadBy::Public, text: Holds::Neither }),
        ("federation_cosign_pending", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("federation_cosign_signatures", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("federation_dag_chunks", Facts),
        ("federation_families", Earlier { read_by: ReadBy::Shut, text: Holds::Words }),
        ("federation_family_membership_revocations", Earlier { read_by: ReadBy::Nobody, text: Holds::Words }),
        ("federation_family_membership_widenings", Earlier { read_by: ReadBy::Shut, text: Holds::Neither }),
        ("federation_group_tips", Earlier { read_by: ReadBy::Nobody, text: Holds::Statement }),
        ("federation_group_versions", Earlier { read_by: ReadBy::Nobody, text: Holds::Statement }),
        ("federation_identity_occurrence_history", Earlier { read_by: ReadBy::Nobody, text: Holds::Statement }),
        ("federation_identity_occurrence_revocations", Earlier { read_by: ReadBy::Nobody, text: Holds::Statement }),
        ("federation_identity_occurrences", Earlier { read_by: ReadBy::Public, text: Holds::Statement }),
        ("federation_key_grant_pending", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("federation_key_registration_history", Earlier { read_by: ReadBy::Nobody, text: Holds::Statement }),
        ("federation_keys", Facts),
        ("federation_lineage_head_cosigns", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("federation_location_proofs", Earlier { read_by: ReadBy::Door, text: Holds::Statement }),
        ("federation_manifest_children", Facts),
        ("federation_peer_metadata", Earlier { read_by: ReadBy::Door, text: Holds::Words }),
        ("federation_revocation_quorum_state", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("federation_revocations", Facts),
        ("federation_role_withdrawals", Earlier { read_by: ReadBy::Public, text: Holds::Neither }),
        ("federation_scope_blobs", Earlier { read_by: ReadBy::Nobody, text: Holds::Words }),
        ("federation_self_roster_proposals", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("federation_stream_chunks", Facts),
        ("federation_stream_dek_grants", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("federation_stream_deks", Earlier { read_by: ReadBy::Door, text: Holds::Neither }),
        ("federation_stream_delivery_receipts", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("federation_stream_epoch_counts", Facts),
        ("federation_stream_sth", Facts),
        ("federation_streams", Facts),
        ("federation_trust_direction_held", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("federation_trust_grants", Earlier { read_by: ReadBy::Nobody, text: Holds::Words }),
        ("federation_vote_windows", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("federation_withdraws_admission_depths", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("file_tree_cache", Facts),
        ("freshness_floor", Earlier { read_by: ReadBy::Nobody, text: Holds::Statement }),
        ("goals", Earlier { read_by: ReadBy::Nobody, text: Holds::Words }),
        ("hard_case_events", MadeAgain),
        ("identity_canonical_binding", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("known_wire_hashes", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("local_agent_record_feed", Facts),
        ("local_agent_record_origins", Facts),
        ("local_agent_record_views", Facts),
        ("local_agent_records", Facts),
        ("local_blob_received", Facts),
        ("local_removal_acks", Facts),
        ("local_root_edges_carried", Facts),
        ("local_voice_proofs", Facts),
        ("merkle_leaves", Host(Group::Audit)),
        ("merkle_sth_log", Host(Group::Audit)),
        ("purge_executions", Facts),
        ("purge_row_stubs", Facts),
        ("purge_tombstones", Facts),
        ("retention_policies", Host(Group::Retention)),
        ("shared_instance_leases", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("signed_wire_index", Earlier { read_by: ReadBy::Nobody, text: Holds::Neither }),
        ("storage_budget_installed", Host(Group::Budgets)),
        ("store_edition_deletions", Own),
        ("trace_events", Host(Group::Traces)),
        ("trace_events_factor_rollup_1h", Host(Group::Traces)),
        ("trace_events_factor_rollup_meta", Own),
        ("trace_llm_calls", Host(Group::Traces)),
        ("trace_thought_signatures", Host(Group::Traces)),
        ("transport_destinations", Facts),
        ("wholeness_witness_corpus", Earlier { read_by: ReadBy::Public, text: Holds::Neither }),
    ]
};
