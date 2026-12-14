//! v13.0.0 (CIRISPersist#365, CC 3.4.7.2 `consent-counter`) — the
//! **Counter-RII `consent_role`** resolver.
//!
//! `federation_keys.consent_role` is the role token (see the
//! [`consent_role`](super::types::consent_role) vocabulary — `temporary`
//! / `partnered` / `anonymous` / `authorized_review` / `peer`, with
//! `unregistered` as the stored no-role default) that gates Counter-RII
//! probe detection (RATCHET `FSD/COUNTER_RII_DETECTION.md`; Lean
//! `ConsentGate.lean`). Per CC 3.4.7.2 it is a **`federation_keys`
//! identity field** — a sibling to `identity_type`, NOT an envelope
//! primitive — and the clause states implementations MAY now build the
//! substrate (no longer a reserved slot). The COLUMN itself already
//! shipped in V020 (v1.3.0, the CIRISAgent#760 §RC "consent role lock"
//! that CC 3.4.7.2 ratifies — `TEXT NOT NULL DEFAULT 'unregistered'`);
//! v13.0.0 puts it on the wire ([`KeyRecord::consent_role`](super::KeyRecord),
//! `None` ⇔ the stored `'unregistered'`) and exposes this resolver.
//!
//! **What persist owns (and does NOT own).** The three ratified
//! semantics split by responsibility:
//!
//! - **OQ-1 (non-recursive revocation — SUBSTRATE):** a subsequent
//!   revocation OVERWRITES the prior value; the field is flat, bounded,
//!   and carries NO embedded chain. Persist implements this as the
//!   natural UPDATE/overwrite of the single mutable V020 column via
//!   [`super::FederationDirectory::set_consent_role`] (revoke = set
//!   `None` = reset to `'unregistered'`). The field is excluded from
//!   `compute_persist_row_hash` so the overwrite never disturbs the
//!   signed-registration hash.
//! - **OQ-2 (`peer` blanket suppression — CONSUMER):** a `peer`
//!   `consent_role` escapes Counter-RII detection at any `trust_mode`.
//!   Persist STORES + EXPOSES the role; edge's `ProbePatternObserver`
//!   reads it (via [`consent_role_of`]) and suppresses the
//!   advisory-only `ratchet:flag:counter_rii:*` signal. Persist houses
//!   no detector, so it applies no suppression itself.
//! - **OQ-3 (`authorized_review` strict post-window — CONSUMER):** an
//!   `authorized_review` role is signal-eligible immediately at
//!   `t > window_end`. Same split — persist carries the role; the
//!   consumer enforces the window.
//!
//! So this module is the STORE + EXPOSE + OQ-1 half; OQ-2 / OQ-3 are
//! consumer-applied signals on the field persist now carries.

/// v20.0.0 (CIRISPersist#495 C3) — the consent-state dimension PREFIX
/// constants, single-sourced. Server-side consts (infohazard.rs / peer.rs)
/// and every persist SQL literal must speak THESE strings; drift meant
/// `list_consent_revocations` silently empty → revoked consent treated as
/// active → replication kept flowing to a peer that revoked. Versioned
/// dimensions extend the prefix (`consent:state:revoked:v1`).
pub mod consent_dimension {
    /// v31.0.0 (CIRISPersist#598) — the prefix of EVERY consent-STATE
    /// dimension, i.e. the exact axis both consent folds and the #598
    /// instant-binding gate key on. It was spelled as a bare `"consent:state:"`
    /// literal in three places (both folds and the gate that had to agree with
    /// them); a fold that saw a wider set than the gate is precisely how a
    /// row reaches the ordering without passing the binding.
    pub const STATE_PREFIX: &str = "consent:state:";
    /// Prefix of every granted-state dimension.
    pub const STATE_GRANTED_PREFIX: &str = "consent:state:granted";
    /// Prefix of every revoked-state dimension.
    pub const STATE_REVOKED_PREFIX: &str = "consent:state:revoked";
    /// Prefix of every expired-state dimension.
    pub const STATE_EXPIRED_PREFIX: &str = "consent:state:expired";
}

use super::attestation_query::{AttestationQuery, FOLD_PAGE};
use super::{Error, FederationDirectory};

/// v13.0.0 (CIRISPersist#365, CC 3.4.7.2) — resolve the Counter-RII
/// `consent_role` of `key_id`.
///
/// Returns `Ok(Some(role))` when the key exists and carries an assigned
/// role; `Ok(None)` when the key exists with no assigned role (the
/// stored `'unregistered'` default — including after an OQ-1
/// revoke-overwrite) **or** when `key_id` is absent. The resolver is
/// deliberately total: an absent key and a role-less key are both "no
/// assigned Counter-RII role", which a consumer treats identically
/// (detection applies normally, no suppression). The returned token is
/// one of the assigned [`consent_role`](super::types::consent_role)
/// tokens; the consumer interprets it — persist does not gate on the
/// value here.
pub async fn consent_role_of(
    dir: &dyn FederationDirectory,
    key_id: &str,
) -> Result<Option<String>, Error> {
    Ok(dir
        .lookup_public_key(key_id)
        .await?
        .and_then(|record| record.consent_role))
}

/// v16.1.0 (CIRISPersist#389) — the envelope's `dimension` string (the same
/// axis admission keys on), read straight off the stored
/// `attestation_envelope`. Shared by the consent folds
/// ([`resolve_consent_state`](super::FederationDirectory::resolve_consent_state)
/// / [`resolve_scoped_consent`](super::FederationDirectory::resolve_scoped_consent)).
pub fn envelope_dimension(a: &super::Attestation) -> Option<&str> {
    a.attestation_envelope
        .get("dimension")
        .and_then(|v| v.as_str())
}

/// v16.1.0 (CIRISPersist#389) — THE `consent:state:*` dimension → stance
/// classifier, the single mapping both consent folds share (so the closed-set
/// rule cannot drift). A `consent:state:*` value outside the closed set — or
/// no candidate at all — is `Unspecified` (forward-compat: an unknown stance
/// value never silently reads as granted).
pub fn consent_state_of(dimension: Option<&str>) -> super::hard_case::ConsentState {
    use super::hard_case::ConsentState;
    match dimension {
        Some(d) if d.starts_with(consent_dimension::STATE_GRANTED_PREFIX) => ConsentState::Granted,
        Some(d) if d.starts_with(consent_dimension::STATE_REVOKED_PREFIX) => ConsentState::Revoked,
        Some(d) if d.starts_with(consent_dimension::STATE_EXPIRED_PREFIX) => ConsentState::Expired,
        _ => ConsentState::Unspecified,
    }
}

/// v36.0.0 (CIRISPersist#642) — **THE CONSENT-CAUSAL EDGE**: the prior consent
/// statement that this one SUPERSEDES.
///
/// # Why an edge and not a smaller skew window
///
/// [`fold_ordering_key`] orders on a wall clock the PRODUCER chooses. #598
/// bound that instant to the signed envelope, so it can no longer be FORGED —
/// but the producer still picks it, and
/// [`crate::federation::admission::DEFAULT_MAX_TOUCH_SKEW`] (300s) is the width
/// of the remaining race: a grant minted up to five minutes ahead out-sorts a
/// revocation issued inside that window.
///
/// **300s is a defensible FRESHNESS window and a wrong ORDERING window.**
/// Kerberos, JWT `leeway`, SigV4 all use ~300s to ask *"is this credential
/// recent enough to accept?"* — a question whose refusal is fail-closed and
/// whose worst case is a retried request. This fold asks a different question:
/// *"which of two signed statements is later?"* That is last-writer-wins
/// conflict resolution on a producer-chosen key, and the distributed-systems
/// answer there is the opposite of a tuned tolerance — hybrid logical clocks
/// and dotted version vectors exist precisely because physical timestamps
/// cannot resolve conflicts safely (the canonical failure being the device an
/// hour ahead that wins every merge). So 300s → 60s would buy a smaller race
/// and cost real-world robustness: **the wrong axis, tightened.**
///
/// The right axis is causality, and this repo already ships it **on a
/// neighbouring CONSENT plane**: [`crate::federation::consent_peer_set`]
/// (v21.0.0, #502 E7) folds `consent:replication:v1` by exactly this rule — a
/// structural composer naming a grant through `references_attestation_id`
/// deletes what that grant authorized, with no clock anywhere in the fold. So
/// this is not a new mechanism, it is the `consent:state:*` plane adopting the
/// one its sibling has used since v21.0.0.
///
/// `supersedes` / `withdraws` / `recants` are first-class edge types
/// ([`crate::federation::types::attestation_type`]) that name their upstream
/// through the CEG §3.2 pointer
/// [`references_attestation_id`](crate::federation::envelope::paths::REFERENCES_ATTESTATION_ID)
/// — and until v36.0.0 the `consent:state:*` plane used none of them. **A revocation
/// that NAMES the grant it revokes is ordered causally: no clock, no race, no
/// window**, and it cannot be minted ahead of the fact, because naming a row
/// requires the row to exist first.
///
/// # The wire shape — a SEPARATE key, and why
///
/// A `consent:state:*` row carries the name in its envelope's
/// [`consent_supersedes`](crate::federation::envelope::paths::CONSENT_SUPERSEDES).
/// The row keeps its `scores` type and its `consent:state:*` dimension;
/// nothing else about it moves.
///
/// The first implementation reused the composer pointer
/// `references_attestation_id` — same meaning, no envelope cost — and **a gate
/// refused it.** CC 4.5.1.1 (rc3) admits that pointer's polysemy only as an OP
/// SPLIT enumerated per emitting operation, and the table holds exactly three
/// operations (`withdraws` / `recants` / `supersedes`). A consent statement is
/// a `scores` row, so reading the pointer there is a FOURTH reading — and the
/// ruling attaches a falsifier to exactly that case, with the remedy named:
/// *"the remedy is the field split, envelope cost accepted."*
/// `namespace::supersets::tests::every_pointer_read_is_discriminator_guarded`
/// is that falsifier made mechanical, and it fired.
///
/// So the constitution chose this wire shape, not convenience: the consent
/// plane takes its own slot and the composer pointer keeps its three admitted
/// readings. The cost is one envelope key and one
/// `ENVELOPE_VOCABULARY_SHA256` re-pin; the alternative was persist
/// unilaterally minting a fourth reading of a field a ruling exists to keep
/// unambiguous.
///
/// The key lives ONLY in the signed envelope and has **no row-column twin**,
/// which is why — unlike `asserted_at` (#598) — it needs no binding gate and
/// no migration: a relay cannot add, remove or repoint it without breaking the
/// signature it rides inside.
///
/// # Read on NON-GRANTS only
///
/// `granted` is the sole fail-OPEN stance (the same asymmetry
/// [`matches_scoped_query`] already applies to scope naming), so a grant's
/// pointer is not read here at all. It could only ever eliminate a restriction,
/// and [`fold_stance`]'s ratchet would discard that result anyway — so reading
/// it would be work that cannot change an answer. A subject re-opens consent
/// with an affirmative later GRANT that wins on its own signed instant, never
/// by pointing at the refusal it wants gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentCausalEdge<'a> {
    /// The envelope names no upstream (or the row is a grant, whose pointer
    /// this plane does not read). Clock ordering applies, unchanged.
    Absent,
    /// A usable name: the `attestation_id` of the consent statement this row
    /// supersedes.
    Names(&'a str),
    /// A non-grant carries a pointer this substrate cannot use: a non-string,
    /// the empty string, or the row's OWN id. **Not** treated as `Absent`:
    /// silently degrading a producer's causal claim back to clock ordering is
    /// exactly the fail-open #642 forbids, so an unusable edge is fail-closed
    /// through [`causal_rank`] like an unresolvable one.
    Unusable,
}

/// v36.0.0 (CIRISPersist#642) — read the [`ConsentCausalEdge`] off a consent
/// row. See that type for the whole design.
///
/// **The discriminator is checked HERE, not at the caller.** The lesson of
/// CC 4.5.1.1 — the ruling that made this a separate wire field — is that a
/// polysemous key read without its emitting discriminator is how a processor
/// ends up applying the wrong meaning. So this function refuses to read the key
/// at all unless the row states the operation that gives it meaning: a
/// `consent:state:*` dimension, and a non-`granted` one. `fold_stance` filters
/// to exactly that set already; the check is repeated here so a FUTURE caller
/// cannot resolve the key on a row that never claimed the operation.
#[must_use]
pub fn causal_edge(a: &super::Attestation) -> ConsentCausalEdge<'_> {
    use super::hard_case::ConsentState;
    // THE DISCRIMINATOR: this key is read only on a consent statement…
    let Some(dimension) = envelope_dimension(a) else {
        return ConsentCausalEdge::Absent;
    };
    if !dimension.starts_with(consent_dimension::STATE_PREFIX) {
        return ConsentCausalEdge::Absent;
    }
    // …and grants do not carry causal authority on this plane — see the type
    // doc.
    if consent_state_of(Some(dimension)) == ConsentState::Granted {
        return ConsentCausalEdge::Absent;
    }
    let Some(member) = a
        .attestation_envelope
        .get(crate::federation::envelope::paths::CONSENT_SUPERSEDES)
    else {
        return ConsentCausalEdge::Absent;
    };
    // An absent key and an explicit `null` both say "I make no causal claim"
    // — the same pairing `check_instant_binding` gives `expires_at`.
    if member.is_null() {
        return ConsentCausalEdge::Absent;
    }
    match member.as_str() {
        // A self-reference names no PRIOR statement, and left usable it would
        // eliminate the very row that carries it.
        Some(target) if !target.is_empty() && target != a.attestation_id => {
            ConsentCausalEdge::Names(target)
        }
        _ => ConsentCausalEdge::Unusable,
    }
}

/// v16.1.0 (CIRISPersist#389) — the scopes an envelope GENUINELY names: the
/// non-empty strings from a bare-string `"scope": "view"` or an array
/// `"scope": ["view", …]`. Junk shapes (`null`, `[]`, `""`, numbers, nested
/// objects) name NOTHING — which [`matches_scoped_query`] then resolves per
/// stance (a junk-scoped revoke leans BLANKET, a junk-scoped grant matches
/// nothing: both fail closed).
pub fn named_scopes(a: &super::Attestation) -> Vec<&str> {
    match a.attestation_envelope.get("scope") {
        Some(serde_json::Value::String(s)) if !s.is_empty() => vec![s.as_str()],
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

/// v44.8.0 (CIRISPersist#866 C1b) — what a scoped resolution returns: the
/// stance, and — when the covering grant is a `retain:<window>` — the instant
/// the window ends. `retain_until` is a lifecycle fact for the sweeps
/// (`fountain` eviction, the deletion-window watch); it never changes what
/// covers what. Past the window the stance is `Expired`: a bound the subject
/// signed in advance has the force of a lapse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScopedStance {
    /// The resolved stance for the query.
    pub state: super::hard_case::ConsentState,
    /// The end of the covering `retain:<window>`, if the winning row named
    /// one. `None` when no window bounds this stance.
    pub retain_until: Option<chrono::DateTime<chrono::Utc>>,
}

/// v44.8.0 (CIRISPersist#866 C3) — the instant a grant lapses on its own
/// terms: the earlier of its signed `expires_at` and the end of any
/// `retain:<window>` its scope names. `None` for a grant that never lapses.
/// One spelling, read by the expiry sweep (which records the lapse) and by
/// the fold (which admits the record through its edge).
#[must_use]
pub fn grant_lapse_instant(a: &super::Attestation) -> Option<chrono::DateTime<chrono::Utc>> {
    let window_end = named_scopes(a)
        .iter()
        .filter_map(|s| super::consent_scope::parse_scope_token(s).ok())
        .filter_map(|t| super::consent_scope::retain_until(&t, a.asserted_at))
        .min();
    match (a.expires_at, window_end) {
        (Some(e), Some(w)) => Some(e.min(w)),
        (Some(e), None) => Some(e),
        (None, w) => w,
    }
}

#[cfg(test)]
mod scoped_query_tests {
    use super::named_scopes;

    /// A minimal attestation whose envelope carries `dimension` + optional
    /// scope/content_class JSON — the only members the predicate reads.
    /// Built via serde (no `Default` on the substrate type by design).
    fn att(dim: &str, envelope_extras: serde_json::Value) -> crate::federation::Attestation {
        let mut env = serde_json::json!({ "id": "t", "dimension": dim });
        if let (Some(obj), Some(extra)) = (env.as_object_mut(), envelope_extras.as_object()) {
            for (k, v) in extra {
                obj.insert(k.clone(), v.clone());
            }
        }
        serde_json::from_value(serde_json::json!({
            "attestation_id": "a-1",
            "attesting_key_id": "s",
            "attested_key_id": "t",
            "attestation_type": "scores",
            "asserted_at": "2026-06-01T00:00:00Z",
            "attestation_envelope": env,
            "original_content_hash": "00",
            "scrub_signature_classical": "AA",
            "scrub_key_id": "s",
            "scrub_timestamp": "2026-06-01T00:00:00Z",
            "persist_row_hash": "",
            "cohort_scope": "self",
        }))
        .expect("minimal test attestation deserializes")
    }
    const GRANT: &str = "consent:state:granted:v1";
    const REVOKE: &str = "consent:state:revoked:v1";
    const EXPIRE: &str = "consent:state:expired:v1";
}
