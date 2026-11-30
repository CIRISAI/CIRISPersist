//! v57.0.0 (CIRISPersist#934 step 2) — **the community and roster doors,
//! decided once.**
//!
//! # What was here before
//!
//! Four doors were written three times, once in each of
//! `store/{memory,sqlite,postgres}.rs`, byte-identical in their gate SEQUENCE
//! by the #670 scan (`store::parity`) and different only in the write:
//!
//! - `put_community` and `apply_replicated_community`, both one per-backend
//!   body (`put_community_at_door`, v50.0.0): settle, authorship, the #926
//!   trust-root door, the protocol form, the #1034 affiliation config, the
//!   geographic admission, the #925/#927 infrastructure conformance, the
//!   steward binding, the occupied-id route, then the insert and its #758
//!   verdict;
//! - `put_community_membership_revocation` and
//!   `put_community_membership_widening`, the roster planes: authorship, the
//!   future-skew bound, the #908 roster authority, the #925 founder gates;
//!
//! # The shape
//!
//! Each door is one shared function here (`*_planned`; the replicated
//! community door is [`apply_replicated_community_planned`] over the same body): the held-row settle,
//! the one clock read, the plan, then the executor. The plans
//! ([`plan_put_community`], [`plan_put_community_membership_revocation`],
//! [`plan_put_community_membership_widening`]) hold every admission gate and
//! read the directory through the trait only. They read no clock: the door
//! passes [`PlanInstants`]. [`CommunityStore`] is what a backend implements:
//! the row mapping, the SQL, the transaction, the wire index. It decides
//! nothing.
//!
//! The occupied-id route of a community record (v49.0.0, #910.5) splits the
//! same way: [`group_amendment::plan_occupied_community`] decides what an
//! occupied id gets (a no-op, a supersede this node's state authorizes, a
//! trust-root chain), and [`group_amendment::apply_occupied_community`]
//! writes it through the shared supersede door after the plan returns.
//!
//! # Which instant each gate reads
//!
//! - community record: `received_at` for the geographic admission (in-force
//!   location proofs) and the #925/#927 conformance (the founders'
//!   node-bearing), both read the clock before #934 and are #1049
//!   candidates; `fold_at` (the record's head instant) is read by no gate.
//! - revocation and widening: `received_at` for the future-skew bound;
//!   `fold_at` (the row's `effective_at`, its signed instant) for the #908
//!   roster authority and both #925 founder gates, which judged at
//!   `effective_at` before #934.
//! - listing: `received_at` for the future-skew bound; nothing reads
//!   `fold_at`.
//!
//! `store::parity`'s `PLAN_INSTANTS` pins this table from the plan bodies.

use super::attestation_admit::PlanInstants;
use super::group_amendment::{
    self, CommunityDoor, CommunityWrite, OccupiedCommunity, OccupiedRoute,
    ReplicatedCommunityOutcome,
};
use super::hard_case::HardCaseEvent;
use super::types::{
    CommunityMember, SignedCommunity, SignedCommunityMembershipRevocation,
    SignedCommunityMembershipWidening,
};
use super::{Error, FederationDirectory};

/// A community record the plan admitted, before the occupied-id route ran.
pub(crate) struct PlannedCommunity {
    community: SignedCommunity,
    occupied: OccupiedCommunity,
}

/// A community record to insert, exactly as the executor stores it.
pub(crate) struct CommunityInsert {
    /// The record, its `persist_row_hash` stamped.
    pub(crate) community: SignedCommunity,
}

/// What the executor's insert found.
pub(crate) enum StoredCommunity {
    /// The row landed, and its wire index.
    Inserted,
    /// The id was taken by the time of the insert; nothing was written.
    /// Carries the STORED row's `persist_row_hash`, read inside the write.
    Occupied {
        /// The stored row's hash, for the #758 verdict.
        stored_persist_row_hash: String,
    },
}

/// An admitted community-membership revocation, exactly as stored.
pub(crate) struct PlannedCommunityRevocation {
    /// The signed row, its `persist_row_hash` stamped.
    pub(crate) revocation: SignedCommunityMembershipRevocation,
    /// The CEG §7.8 removal event, written in the same transaction.
    pub(crate) removal_event: HardCaseEvent,
    /// v61.3.0 (CIRISPersist#1252) — the shortfall refusal when the ONLY
    /// refusal was the consensus count: the door holds the event or returns it.
    pub(crate) short: Option<Error>,
}

/// An admitted community-membership widening, exactly as stored.
pub(crate) struct PlannedCommunityWidening {
    /// The signed row, its `persist_row_hash` stamped.
    pub(crate) widening: SignedCommunityMembershipWidening,
    /// v61.3.0 (CIRISPersist#1252) — as [`PlannedCommunityRevocation::short`].
    pub(crate) short: Option<Error>,
}

/// The community-plane executor: what a backend does for the shared plans.
/// Storage only: every refusal is a plan's. (A missing room or member key on
/// memory is its stand-in for the SQL backends' foreign keys.)
#[async_trait::async_trait]
pub(crate) trait CommunityStore:
    FederationDirectory + super::group_plane::GroupPlaneStore + Sized
{
    /// Insert a planned community record with its authority signature,
    /// supersede proof, co-signatures and lineage, then index it. An id taken
    /// by the time of the insert writes nothing and reports the stored hash.
    async fn store_planned_community(
        &self,
        planned: CommunityInsert,
    ) -> Result<StoredCommunity, Error>;

    /// Store a planned revocation: the row, its removal event and the
    /// rotation-on-removal epoch bump in one transaction, idempotent on the
    /// `(community, removed, effective_at)` key (a repeat commits nothing),
    /// then the wire index.
    async fn store_planned_community_revocation(
        &self,
        planned: PlannedCommunityRevocation,
    ) -> Result<(), Error>;

    /// Store a planned widening, idempotent on its three-part key, then the
    /// wire index.
    async fn store_planned_community_widening(
        &self,
        planned: PlannedCommunityWidening,
    ) -> Result<(), Error>;

    /// Test-only (PR #921 review, F3): apply the rival community write armed
    /// for `at`, if any, through this backend's own replicated door.
    #[cfg(test)]
    async fn rival_community_write_at(
        &self,
        at: crate::store::test_hooks::RivalPoint,
    ) -> Result<(), Error>;
}

/// The row as inserted: its hash stamped. v61 (CIRISPersist#991): no
/// framed wire-index locator; the record rides as its `group:roster:v1` row.
fn community_insert(mut community: SignedCommunity) -> Result<CommunityInsert, Error> {
    community.community.persist_row_hash =
        super::types::compute_persist_row_hash(&community.community)?;
    Ok(CommunityInsert { community })
}

/// v61 S2 (CC 4.5.13; the release lead's ruling) — **the removal window
/// under `open:self_admit`.** Each counted voice of a removal signs within
/// [`OPEN_SELF_ADMIT_REMOVAL_WINDOW_SECS`](super::consensus::OPEN_SELF_ADMIT_REMOVAL_WINDOW_SECS)
/// of the removal's asserted instant (`removed_at`). A
/// [`RosterCosignature`](super::types::RosterCosignature) carries no signed
/// instant of its own (every scrub covers the same `signing_envelope`), so
/// no cosignature can show when it was given. The fallback is the ruling's: a
/// bound on receipt, at the local door only. A removal more than the window
/// from `received_at` is refused [`Error::RosterAuthorityUnauthorized`] /
/// [`ROSTER_REMOVAL_OUTSIDE_WINDOW`](super::ROSTER_REMOVAL_OUTSIDE_WINDOW).
/// The replicated door does not ask: a peer's receipt clock is no witness to
/// when the voices signed, and refusing a removal another node admitted in
/// time would fork the roster.
///
/// A resignation (the removed member among the signers) is a member's own
/// act, not a counted removal, and is not bounded. Any other protocol, and a
/// room this node does not hold, pass.
pub(crate) async fn check_open_self_admit_removal_window<D>(
    dir: &D,
    revocation: &SignedCommunityMembershipRevocation,
    received_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), Error>
where
    D: FederationDirectory + ?Sized,
{
    let row = &revocation.community_membership_revocation;
    let Some(community) = dir.lookup_community(&row.community_key_id).await? else {
        return Ok(());
    };
    if community.consensus_protocol != super::types::consensus_protocol::OPEN_SELF_ADMIT {
        return Ok(());
    }
    let signers =
        super::roster_row_signer_set(&revocation.authority_key_id, &revocation.cosignatures);
    if signers.contains(&row.removed_identity_key_id) {
        return Ok(());
    }
    let window = chrono::Duration::seconds(super::consensus::OPEN_SELF_ADMIT_REMOVAL_WINDOW_SECS);
    // v61.3.0 (CIRISPersist#1252) — a held removal is bounded on THIS node's
    // first receipt of it (the hold's received_at), not on the instant its
    // executor re-offers the assembled event.
    let received_at = super::cosign::executing_received_at().unwrap_or(received_at);
    let skew = received_at - row.removed_at;
    if skew > window || -skew > window {
        tracing::debug!(
            community_key_id = %row.community_key_id,
            removed_at = %row.removed_at,
            received_at = %received_at,
            "open:self_admit removal outside its window"
        );
        return Err(Error::RosterAuthorityUnauthorized {
            group_key_id: row.community_key_id.clone(),
            offered_authority_key_id: revocation.authority_key_id.clone(),
            rule: super::ROSTER_REMOVAL_OUTSIDE_WINDOW,
            shortfall: None,
        });
    }
    Ok(())
}
