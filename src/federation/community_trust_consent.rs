//! v52.0.0 (CIRISPersist#946; CC 3.3.1 `consent:community_trust`, the capture
//! gate of the three-artifact trace-sharing chain) — **a node owner's
//! standing grant that the node's sealed reasoning traces may be captured**
//! for the community-trust plane, and the ONE read that decides whether it
//! stands.
//!
//! The row is about the node (`sub` = the node) and is the node's own or its
//! owner's. **The v62 read** is [`crate::ask::consent::community_trust_consent`],
//! the same plumbing as capacity consent: the parties are the node and its
//! owner as ONE identity (every roster key of the owner, evicted ones too,
//! each row attributed to the person its signer speaks for AT THAT ROW), and
//! the Kernel's `consent_state` fold decides. It reads by CAUSAL PAST, never
//! by a signer-chosen instant: a withdrawal of a grant ends it whatever
//! `asserted_at` either row states, and a fresh grant stands only where it
//! names (in `refs.prev`) the withdrawal it follows. A row of any other key is
//! no party's and is never counted. An expired grant (`valid_until` past)
//! drops.
//!
//! **Honesty.** `None` is "no grant held HERE", never "no grant exists": a
//! grant whose past is not all held is not counted. A grant
//! counts only where its `subject_key_ids` names the node AND its owner (the
//! agent key is optional): this READ fails closed on it, whatever door
//! admitted the row.

use super::{Attestation, Error, FederationDirectory};

/// The canonical leaf (CC 3.1.7 R1 catalogue row).
pub const COMMUNITY_TRUST_DIMENSION: &str = "consent:community_trust:v1";
/// The family stem every version of the leaf shares.
pub const COMMUNITY_TRUST_PREFIX: &str = "consent:community_trust";

/// v59.0.0 (CIRISPersist#1096) — the refusal token for a grant authored by a
/// key that is neither the node nor a live roster key of the node's owner at
/// the grant's `asserted_at` (`Error::InvalidArgument`, Python `ValueError`,
/// the type this gate's refusals always had).
pub const ATTESTER_NOT_OWNER: &str = "community_trust_attester_not_owner";
/// v59.0.0 (CIRISPersist#1096) — the refusal token for a NEW grant whose
/// `subject_key_ids` does not name all three parties: the node, its owner at
/// the grant's `asserted_at`, and the agent key that acts on the node.
pub const SUBJECTS_INCOMPLETE: &str = "community_trust_subjects_incomplete";

/// **The read door** — `Engine::community_trust_consent_for`, pyo3
/// `community_trust_consent_json`: the standing capture grant for `node`, if
/// any (of a concurrent frontier, the row of the smallest id). Reads the rows
/// about the node and folds them; never a stored verdict.
///
/// # Errors
/// A directory read failure, or a held row that cannot be presented.
pub async fn community_trust_consent_for(
    directory: &dyn FederationDirectory,
    node: &str,
) -> Result<Option<Attestation>, Error> {
    let now_ms = crate::host::clock::now().timestamp_millis();
    let read = crate::ask::consent::community_trust_consent(directory, node, Some(now_ms))
        .await
        .map_err(|e| match e {
            crate::ask::seats::AskError::Directory(d) => *d,
            other => Error::Backend(format!("community_trust_consent: {other}")),
        })?;
    let Some(id) = read.basis.first() else {
        return Ok(None);
    };
    let row = match crate::ask::rows::load_row(directory, id).await {
        Ok(crate::ask::rows::Loaded::Row(r)) => r,
        Ok(_) => return Ok(None),
        Err(e) => return Err(Error::Backend(format!("community_trust_consent: {e}"))),
    };
    let Some(voice) = row.voices.first() else {
        return Ok(None);
    };
    let Some(bytes) = directory.edition2_statement(&voice.statement_id).await? else {
        return Ok(None);
    };
    let admitted = crate::ask::rows::decode_statement(&bytes).map_err(|why| {
        Error::Backend(format!(
            "community_trust_consent: a held grant does not decode: {why}"
        ))
    })?;
    super::edition2::ingest::attestation_of(&admitted, super::types::attestation_tier::FEDERATION)
        .map(Some)
}
