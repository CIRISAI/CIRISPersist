//! v62.0.0 (PR-fix1; CC 3.2 T8, CC 5.3.4) — **is this peer Rooted for this
//! reader?** The edition-2 replacement for v61's `root_binding`, whose
//! scrub-pair walk could never confirm an edition-2 key (removed in BH-fix1
//! with `RootingVerdict` and `ProvenanceChain`).
//!
//! # The rule (CC rc21 3.2 T1–T8)
//!
//! T8 states the standing verdict once, as `V(rows, t)`: "a live conferral
//! chain runs from the self-root the evaluating node inherits (T1) through
//! its owner's `trust:accepts:v1` edge (T3) to a root", whose charter carries
//! a pre-rotation commitment and the `infra:serve` + `infra:attest` scopes,
//! whose lineage has a current head (T6), and whose active founder set is
//! live (T7). For a PEER that is read as: the peer's key is Rooted FOR THIS
//! READER iff
//!
//! 1. the peer holds a live conferral under some root `R` on one of T2's two
//!    planes — the **ceremony** plane (a holder or a serve seat of the
//!    genesis bundle in force: the accord's count, CC 4.2.1) or the
//!    **delegation** plane (a live `trust:confers:v1` grant `delegates_to(R →
//!    peer)` bearing `infra:serve`); and
//! 2. `R` passes the READER's own chain (T3): the reader's owner's live
//!    `trust:accepts:v1` edge to `R` (the reader's own edge while its owner
//!    has signed none), `R`'s live labelled self-charter, and `R`'s chain
//!    verdict (the stored chain from an accord birth, its witnessed head).
//!    For the ceremony plane `R` is a root the reader accepts whose chain is
//!    accord-born (the shipped default is `ciris-canonical`, whose founders
//!    are the accord holders, CC 4.4.3.34).
//!
//! Then T7's margin over `R`'s founders splits `Rooted` from `Stalled`
//! ("every leg of Rooted holds except the margin: valid and non-admitting").
//!
//! What is NEVER a leg (T4, T8): drill staleness, the 90-day heartbeat, the
//! halt latch, holder custody (an admission gate at the seating row). `V`
//! takes rows only and is evaluated at a signer-stamped instant — `at_ms`
//! here — never the reader's clock. A row not held WAITS (CC 2.7.3):
//! [`PeerRooting::CannotTellYet`], never `NotRooted`.
//!
//! # What crosses before Rooted (CC 5.3.4)
//!
//! A `NotRooted` peer is not dropped: the bootstrap kinds, the allegiance
//! facts, the pairing plane, rows addressed to the peer and a bounded
//! cohort's deliveries to it as a member all still cross. Only what the node
//! serves to a third party — a federation-tier row, a self-authored row about
//! someone other than the peer — waits for `Rooted`.
//!
//! # One machine
//!
//! Nothing here re-derives a leg. It composes:
//! - the genesis in force ([`super::genesis::genesis_in_force`]: `is_holder`,
//!   `is_canonical`);
//! - key liveness ([`super::ingest::held_keys_for_kid`] →
//!   [`HeldKeys::liveness`](super::liveness::HeldKeys::liveness));
//! - the delegation plane's live conferral rows
//!   (`trust_root::live_conferral_rows`, the body the capability walk reads);
//! - the reader's accepted roots and T3 legs (`trust_root::accepted_roots_of`,
//!   `trust_root::chain_legs_of`, the body `own_chain_to` reads);
//! - the trust root's read verdict for that reader
//!   (`canonical_community::reader_standing`, the body `stored_standing_at`
//!   reads);
//! - T7's margin, inside that read verdict (`compute_standing`: Rooted iff
//!   the active founders reach M + 1, TR-fix1).

use ciris_crypto::composite::CompositePublicKey;
use ciris_verify_core::edition2::{identity_ref, Digest32, MissingKey};
use serde::{Deserialize, Serialize};

use super::liveness::Liveness;
use crate::federation::{Error, FederationDirectory};

/// The key a peer claims to speak with: what the reader holds for it. Every
/// form is compared against the peer's LIVE `key:record` at `at_ms` (agreed
/// with Edge, 2026-11-20). A comparison is an identity MATCH, never a
/// signature verify.
#[derive(Debug, Clone, Copy)]
pub enum ClaimedKey<'a> {
    /// The composite ML-DSA-65 + Ed25519 public key: compared byte for byte
    /// with the record's key.
    Composite(&'a CompositePublicKey),
    /// The key's thumbprint (its COSE `kid`): compared with the record's kid.
    Kid(Digest32),
    /// **Transitional** (Edge on v62.0 holds only the key id and the Ed25519
    /// half at announce time, and carries the composite from v62.1): the
    /// Ed25519 half, compared with the record key's Ed25519 half
    /// (`edition2::composite::ed25519_public`). An identity match, not a lone
    /// verify (no signature is checked against it). Retire it once Edge
    /// carries the composite.
    Ed25519Half([u8; 32]),
}

// Verify 23.3.2's `CompositePublicKey` is not `PartialEq`: a claimed key is
// equal when its form and its bytes are (the composite by `as_bytes`).
impl PartialEq for ClaimedKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Composite(a), Self::Composite(b)) => a.as_bytes() == b.as_bytes(),
            (Self::Kid(a), Self::Kid(b)) => a == b,
            (Self::Ed25519Half(a), Self::Ed25519Half(b)) => a == b,
            _ => false,
        }
    }
}
impl Eq for ClaimedKey<'_> {}

/// [`ClaimedKey`] as it crosses a wire (the capsule op, the Python verb): the
/// composite's bytes owned. [`Self::as_claim`] parses them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "form", content = "bytes", rename_all = "snake_case")]
pub enum ClaimedKeyWire {
    /// [`ClaimedKey::Composite`]: `CompositePublicKey::as_bytes`.
    Composite(Vec<u8>),
    /// [`ClaimedKey::Kid`].
    Kid(Digest32),
    /// [`ClaimedKey::Ed25519Half`] (transitional).
    Ed25519Half([u8; 32]),
}

/// A wire claim whose composite bytes are no composite public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotACompositeKey;

impl ClaimedKeyWire {
    /// The parsed composite, when this is one.
    ///
    /// # Errors
    /// The bytes are no composite public key.
    pub fn composite(&self) -> Result<Option<CompositePublicKey>, NotACompositeKey> {
        match self {
            Self::Composite(b) => CompositePublicKey::from_bytes(b)
                .map(Some)
                .map_err(|_| NotACompositeKey),
            Self::Kid(_) | Self::Ed25519Half(_) => Ok(None),
        }
    }

    /// The claim, borrowing `parsed` ([`Self::composite`]'s answer) for the
    /// composite form.
    #[must_use]
    pub fn as_claim<'a>(&self, parsed: Option<&'a CompositePublicKey>) -> Option<ClaimedKey<'a>> {
        match self {
            Self::Composite(_) => parsed.map(ClaimedKey::Composite),
            Self::Kid(k) => Some(ClaimedKey::Kid(*k)),
            Self::Ed25519Half(h) => Some(ClaimedKey::Ed25519Half(*h)),
        }
    }
}

/// Which of CC 3.2 T2's two planes carried the peer's conferral.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plane {
    /// A count by a family roster: the genesis bundle in force.
    Ceremony,
    /// A live `delegates_to(root → peer)` grant bearing the scope.
    Delegation,
}

/// What seats the peer under the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootedVia {
    /// A holder of the genesis bundle in force (the accord, CC 4.2.1).
    AccordHolder,
    /// A serve seat (`serve_nodes`) of the genesis bundle in force.
    ServeSeat,
    /// A live `trust:confers:v1` grant of `infra:serve` from the root.
    ConferredSeat,
}

/// The peer's live `key:record` at `at_ms`, as a wire-safe summary of
/// Verify's `edition2::keys::KeyRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerKeyRecord {
    /// The identity-ref of the recorded key (its kid).
    pub key_identity_ref: String,
    /// The composite public key, lowercase hex.
    pub key_hex: String,
    /// The record's `identity_type` (the key's statement about itself).
    pub identity_type: Vec<String>,
    /// The record's `asserted_at` (POSIX ms).
    pub asserted_at_ms: u64,
    /// The record's `valid_until` (POSIX ms), if it ends.
    pub valid_until_ms: Option<u64>,
}

impl PeerKeyRecord {
    fn of(r: &ciris_verify_core::edition2::keys::KeyRecord) -> Self {
        PeerKeyRecord {
            key_identity_ref: identity_ref(&r.kid),
            key_hex: hex::encode(r.key.as_bytes()),
            identity_type: r.identity_type.clone(),
            asserted_at_ms: r.asserted_at,
            valid_until_ms: r.valid_until,
        }
    }
}

/// Why a peer is not Rooted for this reader. Each variant serializes with its
/// [`Self::as_str`] token under `"token"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "token")]
pub enum NotRootedReason {
    /// The peer's key is live, but it is neither a holder nor a serve seat of
    /// the bundle in force and holds no live `infra:serve` conferral. An
    /// ordinary node — not a fault. `owned`: an owner-binding names its owner.
    #[serde(rename = "peer_no_conferral")]
    NoConferral {
        /// An owner-binding counts for the peer's key.
        owned: bool,
    },
    /// The reader's governing acceptor holds no `trust:accepts:v1` edge to
    /// the root (`root`: the root the conferral needs; `None` for a ceremony
    /// seat when the reader accepts no root at all).
    #[serde(rename = "no_acceptance_edge")]
    NoAcceptanceEdge {
        /// The root, when one is named.
        root: Option<String>,
    },
    /// The reader's acceptance edge to `root`, or `root`'s charter, is
    /// withdrawn, recanted, tombstoned or expired.
    #[serde(rename = "edge_or_charter_withdrawn")]
    EdgeOrCharterWithdrawn {
        /// The root.
        root: String,
    },
    /// `root`'s live charter misses its pre-rotation commitment or a scope of
    /// `infra:serve` / `infra:attest` (or no labelled charter is held).
    #[serde(rename = "charter_missing_commitment_or_scope")]
    CharterMissingCommitmentOrScope {
        /// The root.
        root: String,
    },
    /// Persist-local: `root`'s stored chain does not root (not accord-born,
    /// non-conformant, an earlier-form chain while those doors are shut).
    #[serde(rename = "root_chain_not_rooted")]
    RootChainNotRooted {
        /// The root.
        root: String,
        /// The chain verdict's reason, in words.
        detail: String,
    },
    /// The peer's id names no key (it is not an identity-ref).
    #[serde(rename = "unknown_key")]
    UnknownKey,
    /// The claimed key is not the peer's live key.
    #[serde(rename = "pubkey_mismatch")]
    PubkeyMismatch,
    /// A revocation of the peer's key is in effect at `at_ms` (final).
    #[serde(rename = "key_revoked")]
    Revoked,
    /// Every held record of the peer's key is invalid.
    #[serde(rename = "key_invalid")]
    Invalid,
    /// Attach time only ([`attach_reading`], never [`peer_rooting`]): the
    /// root's head carries fewer than its witness quorum of counted
    /// cosignatures (CC 3.2 T4a `trust_root_head_unwitnessed`).
    #[serde(rename = "trust_root_head_unwitnessed")]
    HeadDewitnessed {
        /// The root.
        root: String,
    },
    /// Attach time only: the newest counted cosignature is older than the
    /// root's `attach_window_secs` (CC 3.2 T4a `trust_root_head_stale`).
    #[serde(rename = "trust_root_head_stale")]
    HeadStale {
        /// The root.
        root: String,
    },
    /// Attach time only: the lineage is frozen as equivocation (CC 3.2 T6,
    /// `hard_case:lineage_equivocation`).
    #[serde(rename = "lineage_equivocation")]
    LineageFrozen {
        /// The root.
        root: String,
    },
}

impl NotRootedReason {
    /// The reason's stable token, for logs (the serialized `"token"`).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NoConferral { .. } => "peer_no_conferral",
            Self::NoAcceptanceEdge { .. } => "no_acceptance_edge",
            Self::EdgeOrCharterWithdrawn { .. } => "edge_or_charter_withdrawn",
            Self::CharterMissingCommitmentOrScope { .. } => "charter_missing_commitment_or_scope",
            Self::RootChainNotRooted { .. } => "root_chain_not_rooted",
            Self::UnknownKey => "unknown_key",
            Self::PubkeyMismatch => "pubkey_mismatch",
            Self::Revoked => "key_revoked",
            Self::Invalid => "key_invalid",
            Self::HeadDewitnessed { .. } => "trust_root_head_unwitnessed",
            Self::HeadStale { .. } => "trust_root_head_stale",
            Self::LineageFrozen { .. } => "lineage_equivocation",
        }
    }
}

/// What the reader does not hold yet (CC 2.7.3: a row not held waits). Each
/// variant serializes with its [`Self::as_str`] token under `"token"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "token")]
pub enum CannotTellYet {
    /// No genesis bundle is in force here (none held, or a fork of the
    /// genesis), or the root the reader accepts is not held.
    #[serde(rename = "no_genesis_or_root_lineage_held")]
    NoGenesisOrRootLineageHeld,
    /// The peer's key record (or a record, bundle or voice its chain needs)
    /// is not held. Kids are identity-refs; other ids are `record:<hex>`,
    /// `bundle:<hex>`.
    #[serde(rename = "key_record_not_held")]
    KeyRecordNotHeld {
        /// What is missing.
        missing: Vec<String>,
    },
    /// The reader node's own key record is not held, so its owner-binding
    /// (which the node's key cosigns, CC 3.2) cannot be read.
    #[serde(rename = "reader_owner_binding_not_held")]
    ReaderOwnerBindingNotHeld,
    /// The peer's records are held but none covers `at_ms` (retryable).
    #[serde(rename = "key_not_covered")]
    NotCovered,
}

impl CannotTellYet {
    /// The stable token, for logs (the serialized `"token"`).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NoGenesisOrRootLineageHeld => "no_genesis_or_root_lineage_held",
            Self::KeyRecordNotHeld { .. } => "key_record_not_held",
            Self::ReaderOwnerBindingNotHeld => "reader_owner_binding_not_held",
            Self::NotCovered => "key_not_covered",
        }
    }
}

/// **The peer verdict** (CC 3.2 T8's states, for a peer). JSON:
/// `{"state": "rooted" | "stalled" | "not_rooted" | "cannot_tell_yet", …}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PeerRooting {
    /// Every leg holds: serve the federation tier to this peer.
    Rooted {
        /// The root the reader's chain reaches.
        root: String,
        /// The plane of the peer's conferral.
        plane: Plane,
        /// What seats the peer.
        via: RootedVia,
        /// The peer's live key record at `at_ms`.
        record: PeerKeyRecord,
    },
    /// Every leg of `Rooted` holds except T7's margin over the root's
    /// founders: valid and non-admitting (CC 3.2 T7). Serving is unchanged
    /// (T7: "serve, vouch, manifest validity … unchanged"); the root admits
    /// no new roster change or ceremony conferral.
    Stalled {
        /// The root.
        root: String,
        /// The plane of the peer's conferral.
        plane: Plane,
        /// What seats the peer.
        via: RootedVia,
        /// The peer's live key record at `at_ms`.
        record: PeerKeyRecord,
    },
    /// A leg fails; see the reason. Not a fault for an ordinary node.
    NotRooted {
        /// Why.
        reason: NotRootedReason,
    },
    /// A row the verdict needs is not held: it waits (CC 2.7.3).
    CannotTellYet {
        /// What is missing.
        missing: CannotTellYet,
    },
}

impl PeerRooting {
    /// The verdict's token, for logs: `rooted`, `community_liveness_stalled`
    /// (the CC 3.4.2 hard case's name), or the reason's / the wait's token.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rooted { .. } => "rooted",
            Self::Stalled { .. } => "community_liveness_stalled",
            Self::NotRooted { reason } => reason.as_str(),
            Self::CannotTellYet { missing } => missing.as_str(),
        }
    }

    /// **May the federation tier cross to this peer** — what the node
    /// serves to a third party: a federation-tier row, a self-authored row
    /// about someone other than the peer (CC rc21 5.3.4 "What waits for
    /// Rooted")? True for `Rooted` and for `Stalled`: a stalled root is
    /// valid, and "serve, vouch, manifest validity … unchanged" (CC 3.2 T7
    /// l.1240; "a node whose acceptance edge is written into `Stalled` is
    /// federated").
    ///
    /// ```
    /// use ciris_persist::federation::edition2::peer_rooting::{
    ///     CannotTellYet, NotRootedReason, PeerRooting,
    /// };
    /// let ordinary = PeerRooting::NotRooted {
    ///     reason: NotRootedReason::NoConferral { owned: true },
    /// };
    /// assert!(!ordinary.federation_tier_may_cross());
    /// assert!(ordinary.mesh_planes_may_cross());
    /// let pre_genesis = PeerRooting::CannotTellYet {
    ///     missing: CannotTellYet::NoGenesisOrRootLineageHeld,
    /// };
    /// assert!(!pre_genesis.federation_tier_may_cross());
    /// assert!(pre_genesis.mesh_planes_may_cross());
    /// let forged = PeerRooting::NotRooted {
    ///     reason: NotRootedReason::PubkeyMismatch,
    /// };
    /// assert!(!forged.mesh_planes_may_cross());
    /// ```
    #[must_use]
    pub fn federation_tier_may_cross(&self) -> bool {
        matches!(self, Self::Rooted { .. } | Self::Stalled { .. })
    }

    /// **May the mesh planes cross to this peer** (CC rc21 5.3.4 "What
    /// crosses before Rooted"): the bootstrap kinds and the allegiance facts,
    /// the pairing plane, rows addressed to the peer, and a bounded cohort's
    /// deliveries to it as a member. True for every verdict except a key
    /// that is not the peer's live key: `unknown_key`, `pubkey_mismatch`,
    /// `key_revoked`, `key_invalid`. Rootless is a supported state (the
    /// agent does not run, the P2P mesh does): a host MUST NOT drop a peer,
    /// refuse pairing, refuse a cohort-delivered row or refuse a dial
    /// because the peer is not Rooted.
    #[must_use]
    pub fn mesh_planes_may_cross(&self) -> bool {
        !matches!(
            self,
            Self::NotRooted {
                reason: NotRootedReason::UnknownKey
                    | NotRootedReason::PubkeyMismatch
                    | NotRootedReason::Revoked
                    | NotRootedReason::Invalid
            }
        )
    }
}

/// The arm one root's reading gives (pure; the table test ports
/// `formal/trust_root/TrustRootVerdict.tla`'s `V`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Arm {
    Rooted,
    Stalled,
    NotRooted(NotRootedReason),
}

/// `at_ms` as an instant.
fn instant(at_ms: u64) -> Result<chrono::DateTime<chrono::Utc>, Error> {
    i64::try_from(at_ms)
        .ok()
        .and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
        .ok_or_else(|| Error::InvalidArgument(format!("peer_rooting: at_ms {at_ms} is no instant")))
}

/// What a `Waiting` reading waits on, as ids.
fn missing_ids(missing: &[MissingKey]) -> Vec<String> {
    missing
        .iter()
        .map(|m| match m {
            MissingKey::Kid(k) | MissingKey::CoveringRecord { kid: k, .. } => identity_ref(k),
            MissingKey::Voice { kid, .. } => identity_ref(kid),
            MissingKey::Record(r) => format!("record:{}", hex::encode(r)),
            MissingKey::Bundle(b) => format!("bundle:{}", hex::encode(b)),
            // v62.0.0 (PIN-fix5b; CIRISVerify 23.4.1) — a composer's target row
            // (a key-chain reading never yields it; named if one does).
            MissingKey::Row(r) => format!("row:{}", hex::encode(r)),
            // `MissingKey` is non_exhaustive.
            other => format!("{other:?}"),
        })
        .collect()
}

/// Does `claimed` name the key `record` records?
fn claim_matches(
    claimed: &ClaimedKey<'_>,
    record: &ciris_verify_core::edition2::keys::KeyRecord,
) -> bool {
    match claimed {
        ClaimedKey::Composite(key) => record.key.as_bytes() == key.as_bytes(),
        ClaimedKey::Kid(kid) => record.kid == *kid,
        // An identity MATCH of the Ed25519 half (transitional), never a
        // signature verify: no LONE_VERIFY pattern is reached here.
        ClaimedKey::Ed25519Half(half) => {
            super::composite::ed25519_public(&record.key).is_some_and(|h| h == *half)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legs(accepted: bool, edge_held: bool, charter: CharterLeg) -> ChainLegs {
        ChainLegs {
            accepted,
            edge_held,
            charter,
        }
    }

    /// The model's `V` (`formal/trust_root/TrustRootVerdict.tla`, CC rc21):
    /// `IF edgeHead = 0 THEN NotRooted ELSE IF ~HasCurrentHead THEN NotRooted
    /// ELSE IF Live THEN Rooted ELSE Stalled`.
    fn model_v(edge: bool, current_head: bool, live: bool) -> &'static str {
        if !edge || !current_head {
            "NotRooted"
        } else if live {
            "Rooted"
        } else {
            "Stalled"
        }
    }

    fn state(a: &Arm) -> &'static str {
        match a {
            Arm::Rooted => "Rooted",
            Arm::Stalled => "Stalled",
            Arm::NotRooted(_) => "NotRooted",
        }
    }

    /// **I2213** (pure) — [`arm`] is the model's `V` case for case over every
    /// (edge, current head, live) instant-free state, with the model's
    /// constant charter (complete); and its invariants: `Inv_vi` (no edge ⇒
    /// NotRooted), `Inv_T7` (Stalled ⇒ edge ∧ head ∧ ¬live). A charter short
    /// of a leg is NotRooted whatever the rest (T8 `NotRooted`). `Prop_ii`
    /// ("V does not read the clock") is structural: `arm` takes no instant.
    #[test]
    fn i2213_arm_is_the_models_v() {
        for edge in [false, true] {
            for head in [false, true] {
                for live in [false, true] {
                    for held in [false, true] {
                        let l = legs(edge, held || edge, CharterLeg::Complete);
                        let a = arm("r", head, "chain", Some(l), live);
                        assert_eq!(
                            state(&a),
                            model_v(edge, head, live),
                            "I2213: edge {edge} head {head} live {live}"
                        );
                        if !edge {
                            assert_eq!(state(&a), "NotRooted", "I2213 Inv_vi");
                        }
                        if state(&a) == "Stalled" {
                            assert!(edge && head && !live, "I2213 Inv_T7");
                        }
                        for c in [
                            CharterLeg::MissingCommitmentOrScope,
                            CharterLeg::NotLive,
                            CharterLeg::Absent,
                        ] {
                            let a = arm("r", head, "chain", Some(legs(edge, held, c)), live);
                            assert_eq!(state(&a), "NotRooted", "I2213: charter {c:?}");
                        }
                    }
                }
            }
        }
    }

    /// **I2214** (pure) — the reason [`arm`] names: no edge row toward the
    /// root is `no_acceptance_edge`; an edge row held but not live is
    /// `edge_or_charter_withdrawn`; a charter withdrawn is the same token; a
    /// charter short of its commitment or scope is
    /// `charter_missing_commitment_or_scope`; a chain that does not hold is
    /// `root_chain_not_rooted`. A Stalled arm's verdict token is the CC 3.4.2
    /// hard case's name.
    #[test]
    fn i2214_the_arm_names_its_reason() {
        let why = |a: Arm| match a {
            Arm::NotRooted(r) => r.as_str(),
            other => panic!("I2214: {other:?}"),
        };
        assert_eq!(
            why(arm(
                "r",
                true,
                "",
                Some(legs(false, false, CharterLeg::Complete)),
                true
            )),
            "no_acceptance_edge"
        );
        assert_eq!(
            why(arm(
                "r",
                true,
                "",
                Some(legs(false, true, CharterLeg::Complete)),
                true
            )),
            "edge_or_charter_withdrawn"
        );
        assert_eq!(
            why(arm(
                "r",
                true,
                "",
                Some(legs(true, true, CharterLeg::NotLive)),
                true
            )),
            "edge_or_charter_withdrawn"
        );
        assert_eq!(
            why(arm(
                "r",
                true,
                "",
                Some(legs(true, true, CharterLeg::MissingCommitmentOrScope)),
                true
            )),
            "charter_missing_commitment_or_scope"
        );
        assert_eq!(
            why(arm("r", false, "not accord-born", None, true)),
            "root_chain_not_rooted"
        );
        assert_eq!(arm("r", true, "", None, false), Arm::Stalled);
        let stalled = PeerRooting::Stalled {
            root: "r".into(),
            plane: Plane::Ceremony,
            via: RootedVia::AccordHolder,
            record: PeerKeyRecord {
                key_identity_ref: "k".into(),
                key_hex: String::new(),
                identity_type: vec!["accord_holder".into()],
                asserted_at_ms: 0,
                valid_until_ms: None,
            },
        };
        assert_eq!(stalled.as_str(), "community_liveness_stalled");
        assert!(
            stalled.federation_tier_may_cross(),
            "I2214: Stalled is valid (T7)"
        );
    }

    /// **I2215** (pure) — the JSON shape: `state`, then the arm's fields; a
    /// reason or a wait carries its `token`, equal to `as_str()`; every form
    /// round-trips.
    #[test]
    fn i2215_json_shape() {
        let cases = vec![
            PeerRooting::NotRooted {
                reason: NotRootedReason::NoConferral { owned: true },
            },
            PeerRooting::NotRooted {
                reason: NotRootedReason::PubkeyMismatch,
            },
            PeerRooting::NotRooted {
                reason: NotRootedReason::NoAcceptanceEdge { root: None },
            },
            PeerRooting::CannotTellYet {
                missing: CannotTellYet::KeyRecordNotHeld {
                    missing: vec!["k".into()],
                },
            },
            PeerRooting::CannotTellYet {
                missing: CannotTellYet::NoGenesisOrRootLineageHeld,
            },
        ];
        for c in cases {
            let j = serde_json::to_value(&c).expect("I2215: serialize");
            match &c {
                PeerRooting::NotRooted { reason } => {
                    assert_eq!(j["state"], "not_rooted");
                    assert_eq!(j["reason"]["token"], reason.as_str(), "I2215");
                }
                PeerRooting::CannotTellYet { missing } => {
                    assert_eq!(j["state"], "cannot_tell_yet");
                    assert_eq!(j["missing"]["token"], missing.as_str(), "I2215");
                }
                PeerRooting::Rooted { .. } | PeerRooting::Stalled { .. } => unreachable!(),
            }
            let back: PeerRooting = serde_json::from_value(j).expect("I2215: deserialize");
            assert_eq!(back, c, "I2215: round trip");
        }
        let claim = ClaimedKeyWire::Kid([7; 32]);
        let j = serde_json::to_value(&claim).unwrap();
        assert_eq!(j["form"], "kid", "I2215: the claim's form");
        assert_eq!(serde_json::from_value::<ClaimedKeyWire>(j).unwrap(), claim);
        assert_eq!(
            claim.as_claim(None),
            Some(ClaimedKey::Kid([7; 32])),
            "I2215: a kid needs no parse"
        );
        assert_eq!(
            ClaimedKeyWire::Composite(vec![1, 2, 3])
                .composite()
                .map(|k| k.map(|k| k.as_bytes().to_vec())),
            Err(NotACompositeKey),
            "I2215: three bytes are no composite key"
        );
    }
}
