//! v52.0.0 (CIRISPersist#946; CC 3.3.1 `consent:community_trust`, the capture
//! gate of the three-artifact trace-sharing chain) — **a node owner's
//! standing grant that the node's sealed reasoning traces may be captured**
//! for the community-trust plane, and the ONE fold that decides whether it
//! stands.
//!
//! The row is about the node (`attested_key_id == node`) and is the node's own
//! (`attesting_key_id == node`) or — v59.0.0 (CIRISPersist#1096, CC 3.3.1 rc9
//! `1a46e03`) — its owner's: a live roster key of the owner's fedID at the
//! grant's `asserted_at`. In both forms `subject_key_ids` names the node, the
//! agent key that acts on it and the key that was the node's owner
//! **at the grant's own `asserted_at`** — `owner_of(node)` resolved at that
//! instant over the replicated owner-binding rows, never the receiver's
//! current view — so the owner can always revoke it (their `withdraws` admits
//! on the CC 2.4.1.1 third-party path, rule 2) whatever ownership later
//! becomes, and every peer reaches the same verdict.
//!
//! **The fold (normative):** rows are grouped by `attested_key_id`. A
//! `withdraws` / `recants` is a BOUNDARY, not a deletion: the latest admitted
//! revocation's `asserted_at` is `R`, and every grant with `asserted_at ≤ R`
//! is out, whichever row the revocation named — so revoking the newest grant
//! never resurrects an older one. Among the grants after `R` (all of them, if
//! there is no revocation) the latest `asserted_at` wins, ties on the
//! smallest attestation id; no grant means no consent. Capture resumes only
//! on a FRESH grant asserted after `R`.

use super::attestation_query::{AttestationQuery, FOLD_PAGE};
use super::types::attestation_type;
use super::{Attestation, Error, FederationDirectory};

/// The canonical leaf (CC 3.1.7 R1 catalogue row).
pub const COMMUNITY_TRUST_DIMENSION: &str = "consent:community_trust:v1";
/// The family stem every version of the leaf shares.
pub const COMMUNITY_TRUST_PREFIX: &str = "consent:community_trust";

fn is_community_trust(row: &Attestation) -> bool {
    super::admission::envelope_dimension(&row.attestation_envelope)
        .is_some_and(|d| d == COMMUNITY_TRUST_PREFIX || d.starts_with("consent:community_trust:"))
}

/// v59.0.0 (CIRISPersist#1096) — the refusal token for a grant authored by a
/// key that is neither the node nor a live roster key of the node's owner at
/// the grant's `asserted_at` (`Error::InvalidArgument`, Python `ValueError`,
/// the type this gate's refusals always had).
pub const ATTESTER_NOT_OWNER: &str = "community_trust_attester_not_owner";
/// v59.0.0 (CIRISPersist#1096) — the refusal token for a NEW grant whose
/// `subject_key_ids` does not name all three parties: the node, its owner at
/// the grant's `asserted_at`, and the agent key that acts on the node.
pub const SUBJECTS_INCOMPLETE: &str = "community_trust_subjects_incomplete";

/// Does `subjects` name all three parties (CC 3.3.1 rc9 `1a46e03`): `node`,
/// one of `owners` (the owner at the grant's instant), and an agent key — a
/// held key of the `agent` role that is neither?
async fn names_three_parties(
    directory: &dyn FederationDirectory,
    subjects: &[String],
    node: &str,
    owners: &std::collections::BTreeSet<String>,
) -> Result<bool, Error> {
    if !subjects.iter().any(|s| s == node) {
        return Ok(false);
    }
    for s in subjects {
        if s == node || owners.contains(s) {
            continue;
        }
        if directory.lookup_public_key(s).await?.is_some_and(|k| {
            super::types::identity_type::set_contains(
                &k.identity_type,
                super::types::identity_type::AGENT,
            )
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The owners in force over `node` at `at`, as granters and as the selves
/// they signed as ([`self_of_at`](super::self_roster::self_of_at)): a second
/// device restating its self's binding names the same owner.
async fn owners_at(
    directory: &dyn FederationDirectory,
    node: &str,
    at: chrono::DateTime<chrono::Utc>,
) -> Result<std::collections::BTreeSet<String>, Error> {
    let granters = super::admission::owner_granters_in_force_at(directory, node, at).await?;
    let mut owners = granters.clone();
    for g in &granters {
        owners.insert(super::self_roster::self_of_at(directory, g, at).await?);
    }
    Ok(owners)
}

/// **The read door** — `Engine::community_trust_consent_for`, pyo3
/// `community_trust_consent_json`: the standing capture grant for `node`, if
/// any. Reads the rows about the node and folds them; never a stored verdict.
pub async fn community_trust_consent_for(
    directory: &dyn FederationDirectory,
    node: &str,
) -> Result<Option<Attestation>, Error> {
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported {
        method: "community_trust_consent_for",
    })
}

/// Test seam: the v52 gate (the owner alone in `subject_key_ids`) for the
/// grants about one node, to store the grandfathered shape a v58 node held.
/// Keyed by node, so no other test's grants see it.
#[cfg(test)]
pub(crate) mod test_support {
    static V52_NODES: std::sync::Mutex<std::collections::BTreeSet<String>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());

    /// Is the v52 shape admitted for grants about `node`?
    pub(crate) fn v52_shape(node: &str) -> bool {
        V52_NODES.lock().expect("v52 seam").contains(node)
    }
}
