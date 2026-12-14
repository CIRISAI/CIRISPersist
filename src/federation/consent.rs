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
