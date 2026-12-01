//! v62: type shim. The quarantine fold was deleted; the types kept methods name remain.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// The read-time answer, with the evidence that produced it. The fold names
/// its marker — a state without its row sends the reader to the wrong layer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct QuarantineFold {
    /// The key the fold is about.
    pub key_id: String,
    /// The derived state.
    pub state: QuarantineState,
    /// The governing marker's `attestation_id`, or `None` when
    /// [`QuarantineState::NotQuarantined`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_id: Option<String>,
    /// The governing marker's author — WHO withheld (or released).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// The `delegates_to` id the author acted under (#570 ask 3's attribution,
    /// carried on the marker so it survives replication).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_id: Option<String>,
    /// The governing marker's `asserted_at` — when the state took effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_at: Option<DateTime<Utc>>,
    /// The grounds the author recorded. Never interpreted by persist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grounds: Option<String>,
    /// Every marker about this key that has taken effect, sorted — the fold
    /// names its whole evidence set, not only the winner. This is the
    /// enumeration a compromised-authority review reads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub marker_ids: Vec<String>,
}

/// What this node's held markers say about one key, right now.
///
/// A derived STATE, not a sentence — a pure function of held rows, recomputed
/// at read time, converging on every node without coordination once the rows
/// have travelled. Exactly the sense in which
/// [`ConsentState::Revoked`](super::hard_case::ConsentState::Revoked) and
/// [`ReverseQuorumStanding::Reversed`](super::reverse_quorum::ReverseQuorumStanding::Reversed)
/// are derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineState {
    /// No marker about this key has taken effect here.
    NotQuarantined,
    /// The governing marker is a [`DIMENSION_WITHHELD`] — the serve paths
    /// withhold.
    Withheld,
    /// The governing marker is a [`DIMENSION_RELEASED`] — a quarantine was
    /// raised and lifted. Distinct from [`Self::NotQuarantined`] on purpose:
    /// "never withheld" and "withheld and released" are different facts, and
    /// an operator reviewing a key deserves to see the second one.
    Released,
}

/// Outcome of a marker admission attempt. `Refused` is a **policy** outcome,
/// not an error: a marker arrives unsolicited on a replication plane, so every
/// gate failure resolves deterministically and safe-to-re-offer rather than
/// aborting a loop. Backend/IO failures still surface as `Err`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineOutcome {
    /// Admitted and stored.
    Admitted,
    /// Not admitted; nothing was written.
    Refused {
        /// WHICH policy branch refused.
        reason: QuarantineRefusalReason,
    },
}

/// **WHICH branch refused** a quarantine or release marker.
///
/// Closed, snake_case serde tokens, [`Self::as_str`] returning the SAME token,
/// no `Other`/`Unspecified` catch-all — the
/// [`KeyRefusalReason`](super::register::KeyRefusalReason) discipline #565
/// shipped. **The token set is the downstream contract and this mapping is
/// APPEND-ONLY.** Add variants; never re-spell one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineRefusalReason {
    /// The row's envelope `dimension` is neither [`DIMENSION_WITHHELD`] nor
    /// [`DIMENSION_RELEASED`]. Wrong door.
    DimensionMismatch,
    /// The envelope is missing a field the fold needs —
    /// [`field::QUARANTINES`] or [`field::COMMUNITY_ID`] on either form, or
    /// [`field::RELEASES`] on a release.
    MalformedEnvelope,
    /// The envelope carries no [`field::DELEGATION_ID`]. An act that does not
    /// carry its own authority is indistinguishable from an unauthorized one
    /// once the actor is gone (#570 ask 3) — and a marker outlives the session
    /// that raised it by construction, so this is the plane where it matters
    /// most.
    Unattributed,
    /// The row's `attested_key_id` is not the key named by
    /// [`field::QUARANTINES`]. The fold finds markers by
    /// `list_attestations_for(quarantined_key)`, so a marker filed elsewhere
    /// would be stored, durable, and permanently inert — the preserve set must
    /// equal the verified set, and a marker nobody can find is not a marker.
    NotFiledAgainstSubject,
    /// The key named by [`field::QUARANTINES`] is not registered on this node.
    /// Nothing can be withheld that this node cannot name, and admitting the
    /// marker would create a rule about a key whose rows can never arrive
    /// (they would be FK-refused).
    SubjectKeyUnknown,
    /// The author's own scrub signature did not verify against pubkeys
    /// resolved from THIS node's directory.
    UnverifiableSignature,
    /// The author holds no live [`slash`](super::admission::DELEGATION_SCOPE_SLASH)
    /// duty for the named community — not a steward-bound named moderator, and
    /// not reachable from one by a `slash`-bearing `delegates_to` chain. The
    /// gate that makes "held implies authorized" true on the serve path.
    SlashUnauthorized,
    /// A release's [`field::RELEASES`] does not resolve to a
    /// [`DIMENSION_WITHHELD`] row this node holds against the SAME key. Tested
    /// here exactly as [`fold_quarantine`] tests it, so a release cannot be
    /// admitted under one rule and re-priced under another.
    MarkerUnknown,
}
