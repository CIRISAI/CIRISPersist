//! v49.0.0 (CIRISPersist#910 item 5, `FSD/archive/ROOM_ROSTER_AUTHORITY.md` §10) — a
//! group amendment replicates.
//!
//! Once membership and roles ride the widening planes, what is left on a
//! family or community record — its name, `consensus_protocol`, a community's
//! `policy_blob` — changes only through `supersede_*_with_quorum`. Before
//! v49.0.0 that rewrite reached no peer: the replicated `put_family` kept its
//! first copy and `put_community` refused a differing record (#758).
//!
//! A superseded record now carries a [`GroupSupersedeProof`], and the
//! replicated door routes an occupied id through [`route_occupied_family`] /
//! [`plan_occupied_community`] — one decision for both group kinds:
//!
//! - no stored row: the caller inserts, as before;
//! - identical content (the same `persist_row_hash`): a no-op, as before;
//! - differing content with no proof: refused ([`Error::Conflict`], the #758
//!   shape — now for families too, which used to keep their first copy
//!   silently on SQL and overwrite on memory);
//! - a proof naming a prior version this node does not hold: refused as
//!   STALE ([`Error::Conflict`]; retryable — the intermediate version may not
//!   have arrived) — v62.0.0 (kernel pass 2, I2811): only when the version's
//!   own `prev_head_digest` names the held head (or none). A version naming
//!   another version, whose proof names that same version, is a TIP (CC
//!   2.7.8): it passes the same checks against THIS node's head and is held
//!   beside it ([`ReplicatedCommunityOutcome::HeldAsTip`]); the head does
//!   not move;
//! - otherwise the change envelope must describe the offered record and
//!   [`FederationDirectory::verify_membership_quorum`] must admit it against
//!   THIS node's prior roster under the group's own protocol. Then the record
//!   is applied as a supersede (version bump + history row). Every check
//!   re-derives from the receiving node's verified state; the proof carries
//!   no authority of its own.

use super::edition2::fold::{self, reason, Dep};
use super::types::{GroupSupersedeProof, SignedFamily};
use super::{Error, FederationDirectory};

/// v50.0.0 (CIRISPersist#931) — the typed outcome of
/// [`FederationDirectory::apply_replicated_community`]. The refusals are
/// typed, so a replication cursor records them and advances.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicatedCommunityOutcome {
    /// No record under this id; stored.
    Inserted,
    /// The identical record was already held.
    Unchanged,
    /// A differing record under an occupied id carried a supersede proof this
    /// node's own state authorizes; applied as a supersede.
    Superseded,
    /// Not admitted; nothing changed.
    Refused {
        /// Why.
        reason: ReplicatedCommunityRefusal,
    },
    /// v62.0.0 (kernel pass 2, I2811; CC 2.7.8) — the version names another
    /// version than the held head: held as a tip beside it
    /// (`federation_group_tips`); the head did not move. APPENDED.
    HeldAsTip,
}

/// v50.0.0 (CIRISPersist#931) — why a replicated community record was refused.
/// Closed, snake_case, APPEND-ONLY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicatedCommunityRefusal {
    /// A differing record under an occupied id with no proof, or a proof over
    /// a prior version this node does not hold ([`Error::Conflict`]).
    ConflictingRecord,
    /// v50.0.0 (final check) — the record would supersede a CONFORMANT
    /// stored infrastructure record with a non-conformant one (a weakening
    /// supersede, CC 3.2).
    DegradesConformance,
    /// v61 (CIRISPersist#1148) — THIS node is not in the record's audience
    /// (`replication_audience::may_receive_community_record` for its own
    /// key): a replicated door stores only what this node may receive.
    /// APPENDED.
    NotInAudience,
}

/// The shape both group kinds share for the decision.
struct Offer<'a> {
    kind: &'static str,
    group_key_id: &'a str,
    offered_hash: String,
    member_key_ids: std::collections::BTreeSet<&'a str>,
    consensus_protocol: &'a str,
    /// A family's `consensus_protocol_entrenched`; `None` for a community.
    entrenched: Option<bool>,
    proof: Option<&'a GroupSupersedeProof>,
    /// v62.0.0 (kernel pass 2) — the version's own signed `prev_head_digest`:
    /// the version it succeeds, which its proof must name.
    prev_head_digest: &'a str,
    /// v52.0.0 (#956) — when the amendment's only change removes one member
    /// from the held family record: that member and the held record. Its
    /// signature alone authorizes it.
    self_leave: Option<(&'a str, &'a super::types::Family)>,
}

/// What this node holds under the offered id.
struct Stored {
    persist_row_hash: String,
    entrenched: bool,
}

/// The history row's `change_authorization` — the same shape the local
/// `supersede_*_with_quorum` records.
fn authorization(offer: &Offer<'_>) -> serde_json::Value {
    let proof = offer
        .proof
        .expect("admit_amendment returned true only with a proof");
    serde_json::json!({
        "change_envelope": proof.change_envelope,
        "quorum_signatures": proof.quorum_signatures,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(entrenched: bool) -> serde_json::Value {
        serde_json::json!({ "consensus_protocol_entrenched": entrenched })
    }
}
