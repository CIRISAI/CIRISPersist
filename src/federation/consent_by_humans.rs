//! CIRISPersist#857 (`FSD/archive/CONSENT_BY_HUMANS.md`) — **consent is by humans,
//! for THIS machine.**
//!
//! The consent that governs what a machine may do with a HUMAN's data — ship
//! traces, replicate, analyze — is the human's, **on a row that names the
//! machine**. An agent still consents for itself within its own agency
//! (partnership acceptance, a shutdown request); that consent is its own and
//! this module leaves it exactly where it is. Every consumer used to perform
//! that walk for itself, and one performed it on the wrong axis for six
//! releases (CIRISServer 0.5.203–0.5.209: the write side keyed by the node,
//! the read side by the engine; zero traces from every split-key home; every
//! test green because the test asked with the key the writer used). The
//! substrate owns the identity model, so it answers the question.
//!
//! The walk is [`steward_bindings_of`](super::admission::steward_bindings_of)
//! — the one fold that already answers "which humans stand behind `k`" —
//! and nothing else (no fourth decider, #720). The operator's constraint
//! (2026-09-17): a human's consent is for THIS agent, never for every machine
//! the human stewards; so a steward's row counts for `k` only when it names
//! `k` in [`FOR_KEY_ID`].

use super::hard_case::ConsentState;
use super::{Error, FederationDirectory};

/// The member that names the machine a human-authored consent row is FOR.
/// On a `consent:replication:v1` grant it is `payload.for_key_id` (a member
/// of the closed grammar — `CONSENT_GRAMMAR_HASH` re-pinned for it); on a
/// `consent:state:*` row it is the envelope member `for_key_id`.
pub const FOR_KEY_ID: &str = "for_key_id";

/// `envelope.for_key_id` (state rows) or `envelope.payload.for_key_id`
/// (replication grants), whichever the row carries.
#[must_use]
pub fn for_key_id_of(envelope: &serde_json::Value) -> Option<&str> {
    envelope
        .get(FOR_KEY_ID)
        .and_then(|v| v.as_str())
        .or_else(|| envelope.get("payload")?.get(FOR_KEY_ID)?.as_str())
}

/// `k`'s own stance (the existing fold, unchanged) and, for each steward `p`,
/// the fold over `p`'s rows that name `k` — combined by
/// [`combine_principal_stances`]. A steward's row naming another key, or
/// none, is not in `k`'s universe and folds to `Unspecified` for `k`.
pub async fn resolve_scoped_consent_by_principals(
    _directory: &dyn FederationDirectory,
    _target_key_id: &str,
    _subject_key_id: &str,
    _scope: &str,
    _qualifier: Option<&str>,
    _now: chrono::DateTime<chrono::Utc>,
) -> Result<ConsentState, Error> {
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported {
        method: "resolve_scoped_consent_by_principals",
    })
}

/// v54.1.0 (CIRISPersist#1041) — how a consent row's author stands behind the
/// subject. Stable tokens (serde snake_case); append-only.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ConsentPrincipalPath {
    /// The subject's own rows (an agent consents for itself; a node's legacy
    /// machine-authored grants; a `user`-role subject is its own human).
    Subject,
    /// A steward the subject is an ACTIVE occurrence of (clause 2 of
    /// [`steward_bindings_of`](super::admission::steward_bindings_of)), on a
    /// row naming the subject in [`FOR_KEY_ID`].
    OccurrenceOf,
    /// A steward with a LIVE `delegates_to` to the subject (clause 3: an
    /// owner-binding to a person, any delegation to a node), on a row naming
    /// the subject in [`FOR_KEY_ID`].
    DelegatesTo,
}

impl ConsentPrincipalPath {
    /// The stable token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Subject => "subject",
            Self::OccurrenceOf => "occurrence_of",
            Self::DelegatesTo => "delegates_to",
        }
    }
}

/// v54.1.0 (CIRISPersist#1041) — one row a combined stance rests on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConsentBasisRow {
    /// The principal whose fold this row decided: the subject, or a steward.
    pub principal: String,
    /// How `principal` stands behind the subject (more than one when two
    /// steward clauses both hold).
    pub paths: Vec<ConsentPrincipalPath>,
    /// The deciding row's `attestation_id`: the grant that granted, the row
    /// that revoked, the grant whose window lapsed.
    pub attestation_id: String,
}

/// v54.1.0 (CIRISPersist#1041) — **which consent rows a stance rests on.**
///
/// Under the combine rule ([`combine_principal_stances`]) the combined state
/// is decided by every principal whose own fold reached it: for `Granted`,
/// each principal whose fold granted (any one suffices, so all are named); for
/// `Revoked`, each principal that revoked; for `Expired`, each principal whose
/// grant lapsed. `rows` names exactly those principals' deciding rows, the
/// subject first, then stewards by key. `Unspecified` has no basis and `rows`
/// is empty, which is how a gate gap reads apart from an expired grant.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConsentBasis {
    /// The deciding rows, see the type doc.
    pub rows: Vec<ConsentBasisRow>,
}

impl ConsentBasis {
    /// The basis of `state` over per-principal folds: each fold that reached
    /// `state` and kept a deciding row.
    fn of(state: ConsentState, folded: &[PrincipalFold]) -> Self {
        Self {
            rows: folded
                .iter()
                .filter(|f| f.stance.state == state)
                .filter_map(|f| {
                    Some(ConsentBasisRow {
                        principal: f.principal.clone(),
                        paths: f.paths.clone(),
                        attestation_id: f.governing.clone()?,
                    })
                })
                .collect(),
        }
    }

    /// The deciding rows' ids, in [`Self::rows`] order (the `evidence_refs` a
    /// scorer writes).
    #[must_use]
    pub fn attestation_ids(&self) -> Vec<&str> {
        self.rows
            .iter()
            .map(|r| r.attestation_id.as_str())
            .collect()
    }
}

/// One principal's fold for the subject: its stance, the row that decided
/// it, and how the principal stands behind the subject.
struct PrincipalFold {
    principal: String,
    paths: Vec<ConsentPrincipalPath>,
    stance: super::consent::ScopedStance,
    governing: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn for_key_id_is_read_from_either_placement() {
        let state =
            serde_json::json!({"dimension": "consent:state:granted:v1", "for_key_id": "agent-1"});
        let grant = serde_json::json!({"dimension": "consent:replication:v1", "payload": {"grants": "transfer", "attestation_prefixes": ["trace:"], "for_key_id": "agent-1"}});
        let none = serde_json::json!({"dimension": "consent:state:granted:v1"});
        assert_eq!(for_key_id_of(&state), Some("agent-1"));
        assert_eq!(for_key_id_of(&grant), Some("agent-1"));
        assert_eq!(for_key_id_of(&none), None);
    }
}
