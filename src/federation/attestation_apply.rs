//! v36.0.0 (CIRISPersist#624) — the **typed, pre-write replicated
//! ATTESTATION-plane apply**: the Key plane's #565 twin.
//!
//! # The asymmetry this closes
//!
//! The Key plane returns a typed, semantic outcome:
//! [`apply_replicated_key_record`](super::FederationDirectory::apply_replicated_key_record)
//! → [`ReplicatedKeyOutcome`](super::register::ReplicatedKeyOutcome) /
//! [`KeyRefusalReason`](super::register::KeyRefusalReason), decided BEFORE the
//! write. The Attestation plane had none:
//! [`put_attestation`](super::FederationDirectory::put_attestation) is
//! `Result<(), Error>`, so a same-id / different-bytes convergence conflict
//! was only discovered when the backend's UNIQUE index rejected the insert —
//! surfacing as `Error::Backend("insert attestation: UNIQUE constraint
//! failed: …")`, a **storage** classification for a **semantic** outcome.
//! CIRISEdge#459 measured the bill: 94 refusals in ~6 minutes on a production
//! canonical, all in one `federation_backend` bucket, indistinguishable from a
//! disk error.
//!
//! Three problems, named by #624:
//!
//! 1. **Cannot be counted** — one bucket for every storage failure.
//! 2. **Reads as a fault when it is a decision** — two producers minting the
//!    same id is the mesh working, not a node bug.
//! 3. **Reaches the DB to find out** — the verdict depended on the UNIQUE
//!    index EXISTING; a backend without it would silently accept the
//!    conflicting row.
//!
//! # Shape
//!
//! [`plan_replicated_attestation_apply`] is the **pure classification core**:
//! a function of `(existing row, incoming row)` only — no directory handle, no
//! backend, testable without either. The trait-level entry point
//! [`apply_replicated_attestation`](super::FederationDirectory::apply_replicated_attestation)
//! fetches the existing row, runs the plan, and only an incoming row the plan
//! ADMITS ever reaches `put_attestation` (whose full admission-gate stack
//! still binds — nothing is bypassed; this module adds a decision layer, not a
//! side door).
//!
//! The refusal-cause inventory below comes from the code, not from #624's
//! guess — the same discipline as #565, which expected six variants and
//! shipped nine. #624 named two causes (`ConflictingAttestation`, an
//! `AlreadyPresentIdentical` duplicate); the code yields **three refusal
//! reasons and four outcome states**, because the same-id-same-bytes re-offer
//! (#624's genesis case) is [`ReplicatedAttestationOutcome::Unchanged`] — an
//! outcome, not a refusal, exactly like the Key plane's `Unchanged` — and two
//! more states exist that no issue guessed: the store-step race
//! ([`AttestationRefusalReason::StoreConflict`], the twin of the Key plane's)
//! and the CEG §6.1 structural-composer replay
//! ([`ReplicatedAttestationOutcome::Deduplicated`]), which `put_attestation`
//! resolves as a **silent no-op `Ok`** — indistinguishable from an insert to
//! every caller until now.

use super::types::Attestation;
use super::Error;

/// v36.0.0 (CIRISPersist#624) — **WHICH policy branch refused** a replicated
/// Attestation-plane apply.
///
/// **Closed**, and every variant corresponds to exactly ONE condition in the
/// code — deliberately no `Other`/`Unspecified` catch-all (a catch-all
/// reintroduces the disjunction one name deeper — the
/// [`KeyRefusalReason`](super::register::KeyRefusalReason) discipline). Serde
/// tokens are snake_case and [`Self::as_str`] returns the SAME token, so a
/// consumer keys on a program constant and never on a message string.
///
/// **The token set is the downstream contract, and this mapping is
/// APPEND-ONLY.** CIRISEdge keys its receive-plane apply ledger on these
/// constants (the #565 adoption pattern: `attestation_outcome_to_apply` + an
/// `attestation_apply_refusals_by_reason` ledger). Add variants; never
/// re-spell one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationRefusalReason {
    /// The `attestation_id` is already held by a row asserting **different
    /// signed content** (a different `original_content_hash`) or the same
    /// content under a **different producer** (`attesting_key_id` /
    /// `scrub_key_id`). Two producers minted the same id — the CIRISEdge#459
    /// live case (88 distinct content hashes colliding on the fixed genesis
    /// ids). First-seen wins; a re-offer of this row can never succeed.
    ConflictingAttestation,
    /// The `attestation_id` is held by a row asserting **exactly what was
    /// offered** — same `original_content_hash` (the SHA-256 of the signed
    /// canonical envelope, which since #643 binds all seven typed columns via
    /// the row mirror) under the same producer pair — differing only in
    /// unsigned decoration (signature bytes from a re-sign — ML-DSA-65
    /// signing is randomized — `scrub_timestamp`, `tier` / `promoted_at`,
    /// `withdraws_admission_rule`, `additional_scrubs`).
    ///
    /// This is a *duplicate*, not a rejection: the receiver already holds
    /// exactly what was offered, and reporting it as a conflict sends the
    /// reader hunting for a convergence collision that is not there. A
    /// BYTE-identical re-offer never reaches here — it resolves
    /// [`ReplicatedAttestationOutcome::Unchanged`] at the `persist_row_hash`
    /// comparison. The exact twin of the Key plane's
    /// `AlreadyAnchoredIdentical` near-miss split.
    AlreadyPresentIdentical,
    /// The store step refused a duplicate `attestation_id` the plan did not
    /// see: a lost race between plan and act, or a directory that cannot
    /// answer [`get_attestation`](super::FederationDirectory::get_attestation)
    /// ([`Error::Unsupported`] — the plan-free fallback, mirroring the Key
    /// plane's plan-free default body). Fail-closed: the existing row is
    /// untouched, and the record is safe to re-offer — the next round's plan
    /// names the conflict precisely.
    StoreConflict,
    /// v58.0.0 (CIRISPersist#991) — a key-plane row (`key:record:v1`,
    /// `key:revocation:v1`, `identity:occurrence:v1`) whose family door did not
    /// apply its object; the door's own reason is logged with the row id.
    /// APPENDED.
    KeyPlaneRefused,
    /// v59.0.0 (CIRISPersist#1064, CIRISEdge) — a roster change the
    /// self-roster door holds as an OPEN proposal (`pending`): it may land
    /// when an answer arrives or the window closes, so a re-offer later can
    /// succeed. Split out of [`Self::KeyPlaneRefused`], which keeps the
    /// terminal reasons (a refused proposal, a family door's refusal).
    /// APPENDED.
    SelfRosterPending,
    /// v61 (CIRISPersist#991) — a group-plane row (`group:roster:v1`,
    /// `membership:{widening,removal,resignation}:v1`) whose typed door did
    /// not apply its object (a conflicting record, a weakening supersede, a
    /// held object that differs); the door's own reason is logged with the
    /// row id. APPENDED.
    GroupPlaneRefused,
    /// v61 (CIRISPersist#1148) — THIS node is not in the row's audience
    /// ([`super::replication_audience::may_receive`] for this node's own key,
    /// [`super::FederationDirectory::node_key_id`]): a replicated door stores
    /// only what this node may receive, so a canonical that joins no private
    /// community holds no trace of one, whichever peer pushes it. RETRYABLE:
    /// the audience can widen (the node's owner joins, the membership plane
    /// arrives), and a re-offer then lands. APPENDED.
    ///
    /// v62.0.0 (wave GC8; CC 2.7.5 rc21, ruling 11) — a **LOCAL decline**,
    /// never an admission verdict: "A node keeps a row only when it is in the
    /// row's audience as it reads it. A row it declines is not Invalid, and it
    /// may take the row once it is." Nothing is recorded against the row
    /// ([`Self::is_local_decline`]). Only the earlier form can reach it: an
    /// edition-2 row is applied as its statement and the fold decides it.
    NotInAudience,
    /// v62.0.0 (RL-fix1, lead ruling (B); CC 5.4: a node "carries none it
    /// cannot verify") — an accord row (a halt invocation, notify, drill or
    /// lifecycle row) offered to a node that holds NO genesis bundle, so no
    /// accord root to judge it under. Not kept, the store untouched, and the
    /// sender's cursor ADVANCES (a bundle never arrives down a feed, so a
    /// wait here would hold the feed forever). A LOCAL decline: the
    /// door called with the host's feed position records a watermark
    /// (`edition2::accord_rescan`), and the host re-pulls from it once a
    /// bundle is in force. APPENDED.
    AccordRootNotHeld,
}

impl AttestationRefusalReason {
    /// The **stable program token** for this reason — identical to the serde
    /// token, so a consumer that reads the wire and a consumer that holds the
    /// typed value key on the same constant.
    /// [`tests::refusal_reason_tokens_match_serde`] binds the two spellings
    /// together so they cannot drift. APPEND-ONLY (see the type doc).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ConflictingAttestation => "conflicting_attestation",
            Self::AlreadyPresentIdentical => "already_present_identical",
            Self::StoreConflict => "store_conflict",
            Self::KeyPlaneRefused => "key_plane_refused",
            Self::SelfRosterPending => "self_roster_pending",
            Self::GroupPlaneRefused => "group_plane_refused",
            Self::NotInAudience => "not_in_audience",
            Self::AccordRootNotHeld => "accord_root_not_held",
        }
    }

    /// v59.0.0 (CIRISPersist#1064) — may a later re-offer of the row succeed?
    /// `true` for [`Self::SelfRosterPending`] (the proposal may land) and
    /// [`Self::StoreConflict`] (a lost race: "safe to re-offer"); `false` for
    /// the terminal reasons. Beside `steward_purge::is_retryable`.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::SelfRosterPending
                | Self::StoreConflict
                | Self::NotInAudience
                | Self::AccordRootNotHeld
        )
    }

    /// v62.0.0 (wave GC8; CC 2.7.5 rc21, ruling 11) — is this a LOCAL
    /// decline (this node's own reading, e.g. of its audience) rather than a
    /// verdict on the row? A declined row is not Invalid: nothing is recorded
    /// against it, and it is taken once the local answer changes.
    #[must_use]
    pub const fn is_local_decline(&self) -> bool {
        matches!(self, Self::NotInAudience | Self::AccordRootNotHeld)
    }

    /// The reason a self-roster door's [`Error::SelfRosterNotLanded`] maps to:
    /// [`Self::SelfRosterPending`] while the proposal is open, else the
    /// terminal [`Self::KeyPlaneRefused`].
    #[must_use]
    pub fn of_self_roster_decision(decision: &str) -> Self {
        if decision == "pending" {
            Self::SelfRosterPending
        } else {
            Self::KeyPlaneRefused
        }
    }

    /// Every variant, in declaration order — the closed set, for exhaustive
    /// gates and for a consumer enumerating the taxonomy it must handle.
    pub const ALL: &'static [Self] = &[
        Self::ConflictingAttestation,
        Self::AlreadyPresentIdentical,
        Self::StoreConflict,
        Self::KeyPlaneRefused,
        Self::SelfRosterPending,
        Self::GroupPlaneRefused,
        Self::NotInAudience,
        Self::AccordRootNotHeld,
    ];
}

impl std::fmt::Display for AttestationRefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// v36.0.0 (CIRISPersist#624) — outcome of an
/// [`apply_replicated_attestation`](super::FederationDirectory::apply_replicated_attestation).
///
/// Serde tokens are snake_case strings (`"inserted"` / `"unchanged"` /
/// `"deduplicated"`); `Refused` carries its reason as
/// `{"refused":{"reason":"<token>"}}` — the same wire shape as
/// [`ReplicatedKeyOutcome`](super::register::ReplicatedKeyOutcome).
///
/// A `Refused` is a *policy* outcome, not an error: the anti-entropy
/// Attestation plane receives unsolicited rows, so a row that is not admitted
/// against the current corpus resolves to `Refused` (fail-closed,
/// deterministic) rather than aborting the apply loop. Admission-gate
/// failures on a FRESH insert (bad signature, quota, trust, dimension policy,
/// …) still surface as their typed [`Error`]s — each already carries its own
/// stable `kind()` token, and re-wrapping them here would be a second copy of
/// that taxonomy (the two-lists-that-disagree class).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicatedAttestationOutcome {
    /// New `attestation_id` — stored via `put_attestation` (exactly the
    /// direct write path, including its whole admission-gate stack).
    Inserted,
    /// The corpus already carries this exact row (`persist_row_hash`-equal
    /// re-offer) — idempotent no-op. **The genesis re-offer case**: every
    /// node ships the baked bundle, so a canonical re-offering
    /// `genesis-charter` / `genesis-grant:*` / `genesis-lifecycle` to a node
    /// that already holds them lands HERE, not in a refusal bucket.
    Unchanged,
    /// The CEG §6.1 structural-composer dedup: an equivalent
    /// `withdraws`/`recants`/`supersedes` — same `(references_attestation_id,
    /// attestation_type, attesting_key_id)` triple under a DIFFERENT id —
    /// already exists, so `put_attestation` resolved the replay as an
    /// idempotent no-op. No row was written. Before #624 this was
    /// indistinguishable from [`Self::Inserted`] (the backend returns a
    /// silent `Ok`), so an apply loop reported an insert that never
    /// happened.
    Deduplicated,
    /// v61.3.0 (CIRISPersist#1252) — this node holds the SAME ACT under
    /// another row: an assembled widening or removal carrying a different
    /// sufficient subset of its cosignatures (or other randomised ML-DSA
    /// bytes), or the same signer's other signature on a `cosign:*` row. The
    /// act is held, so nothing was written (for an assembled row, its id is
    /// recorded as an alias of the act) and no refusal is booked: a sender
    /// stops re-offering it. APPENDED (`DIRECTORY_ABI_VERSION` 13).
    HeldEquivalent,
    /// The row was NOT applied and the existing corpus is untouched.
    /// `reason` names the branch that fired — a closed enum, not a message
    /// string.
    Refused {
        /// WHICH policy branch refused.
        reason: AttestationRefusalReason,
    },
}

/// The classification half of the #624 apply — which action
/// [`apply_replicated_attestation`](super::FederationDirectory::apply_replicated_attestation)
/// takes for an incoming row given the currently-stored row.
///
/// `pub(crate)` like
/// [`ReplicatedKeyPlan`](super::register::ReplicatedKeyPlan): the plan is
/// where the policy branches actually are, so this is where each
/// [`AttestationRefusalReason`] is *produced*; the entry point carries it
/// through rather than re-deriving it (one predicate, one implementation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplicatedAttestationPlan {
    /// No row for `attestation_id` — insert via `put_attestation` (every
    /// admission gate still binds; nothing is bypassed for fresh rows).
    Insert,
    /// Byte-identical re-offer — no-op.
    Unchanged,
    /// Not admitted; leave the corpus untouched (fail-closed).
    Refused {
        /// WHICH policy branch refused.
        reason: AttestationRefusalReason,
    },
}

/// v36.0.0 (CIRISPersist#624) — the one constructor for a refused plan, so a
/// site cannot forget the reason (there is no reason-less way to build one).
const fn refused(reason: AttestationRefusalReason) -> ReplicatedAttestationPlan {
    ReplicatedAttestationPlan::Refused { reason }
}

/// v36.0.0 (CIRISPersist#624) — decide what a replicated Attestation-plane
/// apply does with `incoming`, **WITHOUT mutating anything and WITHOUT a
/// directory** — a pure function of `(existing, incoming)`, so the verdict
/// cannot depend on a storage constraint existing (problem 3 of #624) and the
/// three backends cannot hold three opinions of it.
///
/// Decision table:
///
/// - **no existing row** ⇒ [`ReplicatedAttestationPlan::Insert`] — the store
///   step is `put_attestation` itself, so every admission gate (genesis
///   reservation, quota, trust, envelope bindings, hybrid verify, the
///   directory-walk authority gates) still binds.
/// - **byte-identical re-offer** ⇒ [`ReplicatedAttestationPlan::Unchanged`].
///   Compared over [`compute_persist_row_hash`](super::types::compute_persist_row_hash)
///   of the incoming row with its envelope first canonicalized exactly as the
///   put door canonicalizes it (#647 canonical-at-rest; idempotent), so a
///   locally re-minted row and a wire re-offer of the stored row both compare
///   stably against the stored hash.
/// - **same signed assertion, same producer** (equal `original_content_hash`
///   — which covers the envelope and, via the #643 row mirror, all seven
///   typed columns — under equal `attesting_key_id` AND `scrub_key_id`),
///   differing only in unsigned decoration ⇒
///   [`AttestationRefusalReason::AlreadyPresentIdentical`].
/// - **anything else holding the id** ⇒
///   [`AttestationRefusalReason::ConflictingAttestation`] — different signed
///   content, or the same content under a different producer. First-seen
///   wins.
///
/// Malformed input that no policy can classify (an un-canonicalizable
/// envelope, a row that cannot serialize for hashing) surfaces as `Err` —
/// `Refused` is reserved for "well-formed but not admitted", exactly like the
/// Key plane's plan.
pub(crate) fn plan_replicated_attestation_apply(
    existing: Option<&Attestation>,
    incoming: &Attestation,
) -> Result<ReplicatedAttestationPlan, Error> {
    let Some(existing) = existing else {
        return Ok(ReplicatedAttestationPlan::Insert);
    };

    // Idempotent re-offer: byte-identical row. The envelope is canonicalized
    // first — the SAME normalization the put door applies before it computes
    // the stored hash (#647), and idempotent — so the comparison is between
    // like and like. `compute_persist_row_hash` drops the `persist_row_hash`
    // field itself, so a record arriving with the origin row's hash (or with
    // none) still compares stably.
    let incoming_hash = {
        let mut normalized = incoming.clone();
        super::canonical_at_rest::canonicalize_in_place(&mut normalized.attestation_envelope)?;
        super::types::compute_persist_row_hash(&normalized)?
    };
    if existing.persist_row_hash == incoming_hash {
        return Ok(ReplicatedAttestationPlan::Unchanged);
    }

    // The near-miss: the SAME signed assertion by the SAME producer, differing
    // only in unsigned decoration. `original_content_hash` is the SHA-256 of
    // the signed canonical envelope — the bytes both scrub signatures cover —
    // so equal hashes mean the CLAIM is identical; the producer pair pins WHO
    // made it. Split from the conflict because the remedies differ: a
    // duplicate needs nothing, a conflict needs a duplicity/convergence look.
    //
    // v50.0.0 (CIRISPersist#917 review) — the incoming hash is a CLAIM until
    // its envelope is hashed. Nothing upstream of the plan has verified it (a
    // settled row never reaches the write door's hybrid verify), so a peer
    // could copy the stored row's hash and producer pair onto a different
    // envelope and be booked a quiet duplicate. The stored row's hash was
    // verified against its envelope at admission; requiring the incoming
    // envelope to hash to the same value makes "same claim" a fact.
    if existing.original_content_hash == incoming.original_content_hash
        && existing.attesting_key_id == incoming.attesting_key_id
        && existing.scrub_key_id == incoming.scrub_key_id
        && envelope_content_hash(&incoming.attestation_envelope)? == incoming.original_content_hash
    {
        return Ok(refused(AttestationRefusalReason::AlreadyPresentIdentical));
    }

    Ok(refused(AttestationRefusalReason::ConflictingAttestation))
}

/// The SHA-256 (hex) of `envelope`'s CEG canonical bytes — what a row's
/// `original_content_hash` must equal, computed exactly as the federation-tier
/// verify computes it.
fn envelope_content_hash(envelope: &serde_json::Value) -> Result<String, Error> {
    use sha2::Digest as _;
    let canonical = crate::verify::canonical::ceg_produce_canonicalize(envelope)
        .map_err(|e| Error::InvalidArgument(format!("envelope canonicalize: {e}")))?;
    Ok(hex::encode(sha2::Sha256::digest(&canonical)))
}
