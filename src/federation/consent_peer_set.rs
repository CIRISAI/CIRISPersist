//! v21.0.0 (CIRISPersist#502 E7) — the `consent_peer_set` projection (V109):
//! the node's LIVE `consent:replication:v1` peer grants, revocation-folded.
//!
//! # The hole this closes
//!
//! `consent:replication:v1` is a directed `scores` attestation: the node
//! attests it (`attesting_key_id` = node), and the peers it consents to
//! replicate to ride `subject_key_ids`. CIRISServer's
//! `replication_peers_from_consent` (`src/peer.rs`, `CONSENT_DIMENSION =
//! "consent:replication:v1"`) read this via `list_attestations_by(node) →
//! filter dimension == CONSENT_DIMENSION → flat_map(subject_key_ids)` — but
//! never folded a subsequent `withdraws`/`recants` against the grant, so a
//! peer whose consent was revoked kept receiving replication forever
//! (`TODO(consent revocation)`).
//!
//! # The fix
//!
//! `put_attestation` maintains `consent_peer_set` IN the same write as the
//! attestation insert (mirrors the V106 `attestation_subjects` projection):
//!
//! - a grant ([`is_consent_replication_grant`]) upserts one row per
//!   `subject_key_ids[]` peer, `(node_key_id, peer_key_id)` keyed;
//! - a structural composer ([`super::precedence::is_structural_composer`])
//!   whose envelope's `references_attestation_id`
//!   ([`revocation_fold_target`]) names a grant DELETEs every row this
//!   projection sourced from that grant (`source_attestation_id`).
//!
//! So a server-side reader does a trivial already-revocation-filtered
//! SELECT instead of re-deriving the fold itself. DERIVED / rebuildable:
//! this table is a read accelerator over `federation_attestations`, not new
//! authority — it can be reconstructed at any time from a full replay of
//! the `consent:replication:v1` grants and their withdraws/recants.

/// The consent-replication grant dimension. `attesting_key_id` = the
/// granting node; `subject_key_ids` = the peers it consents to replicate
/// to. A `withdraws`/`recants` referencing a grant's `attestation_id`
/// revokes every peer that grant named (see [`revocation_fold_target`]).
pub const DIMENSION: &str = "consent:replication:v1";

/// True iff `row` is a live `consent:replication:v1` grant — the
/// projection's upsert input (one row per `row.subject_key_ids[]` peer).
#[must_use]
pub fn is_consent_replication_grant(row: &super::Attestation) -> bool {
    crate::federation::admission::envelope_dimension(&row.attestation_envelope) == Some(DIMENSION)
}
