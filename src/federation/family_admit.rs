//! v61 (CIRISPersist#934, S4b) — **the family doors, decided once.**
//!
//! `put_family`, `put_family_local`, `put_family_membership_revocation` and
//! `put_family_membership_widening` were written twice, in
//! `store/{sqlite,postgres}.rs`, with the same gates in the same order (the
//! community plane's twin moved in v57, `community_admit`). Each door is now
//! one function here; a backend implements [`FamilyStore`]: the SQL, the
//! serve position (V130), the dialect's JSON encodings. It decides nothing.
//!
//! # Which instant each plan reads
//!
//! The roster plans judge standing at the row's own `effective_at` (the #908
//! family half); the widening's future-dating bound is the row's
//! `effective_at` against the clock (`reject_future_dated_family_widening`,
//! unchanged).

use super::group_plane::{self, GroupPlaneStore, GroupPlaneTable, GroupRowLink, GroupSigned};
use super::types::{
    Family, FamilyMember, GroupSupersedeProof, RosterCosignature, SignedFamily,
    SignedFamilyMembershipRevocation, SignedFamilyMembershipWidening,
};
use super::{Error, FederationDirectory};

/// The verified authority signature a signed family carries onto its row.
#[derive(Debug, Clone)]
pub(crate) struct PlannedFamilySignature {
    /// The family the row is.
    pub(crate) family_key_id: String,
    /// `authority_key_id`.
    pub(crate) authority_key_id: String,
    /// `scrub_signature_classical`.
    pub(crate) scrub_signature_classical: String,
    /// `scrub_signature_pqc`.
    pub(crate) scrub_signature_pqc: Option<String>,
    /// v49.0.0 (#910.5) — a first copy of an amended version keeps its proof.
    pub(crate) supersede_proof: Option<GroupSupersedeProof>,
    /// v52.0.0 (#955, V162) — the founding members' consent.
    pub(crate) cosignatures: Vec<RosterCosignature>,
}

/// The family executor. Storage only.
#[async_trait::async_trait]
pub(crate) trait FamilyStore: FederationDirectory + GroupPlaneStore + Sized {
    /// Insert the family row (its hash set) at a fresh serve position.
    async fn store_planned_family(&self, row: Family) -> Result<(), Error>;

    /// Attach the verified authority signature, the proof and the
    /// co-signatures to the family row, re-stamping its serve position: the
    /// signed serve cursor admits the row with this statement.
    async fn store_family_signature(&self, planned: PlannedFamilySignature) -> Result<(), Error>;

    /// Insert the revocation row (its hash set), idempotent on its
    /// three-part key. `true`: a new row landed.
    async fn store_planned_family_revocation(
        &self,
        revocation: &SignedFamilyMembershipRevocation,
    ) -> Result<bool, Error>;

    /// Insert the widening row (its hash set), idempotent on its three-part
    /// key.
    async fn store_planned_family_widening(
        &self,
        widening: &SignedFamilyMembershipWidening,
    ) -> Result<(), Error>;
}
