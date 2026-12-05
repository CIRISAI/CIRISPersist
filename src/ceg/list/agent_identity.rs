//! v62.0.5 (CIRISServer#931) — `TraceSummary::agent_identity_ref`: the
//! agent's identity reference in the form a statement's `iss` / `author`
//! takes (the RFC 9679 thumbprint URI), so a capacity scorer can name the
//! agent as a row's `sub` and refuse to score itself.
//!
//! `agent_key_id` is the trace's `signature_key_id`, a `federation_keys`
//! name (a 2.x agent signs as e.g. `ciris-agent-bootstrap-…`), not that
//! form. The rule, per distinct key on a page:
//!
//! 1. a key id that IS an identity reference (a v62 `key:record`
//!    projection writes `key_id = identity_ref(kid)`) is its own answer;
//! 2. otherwise the held `federation_keys` row's composite key
//!    (`mldsaPK || ed25519PK`), thumbprinted;
//! 3. `None` when the key is not held or its ML-DSA-65 half is not yet
//!    attached (hybrid-pending): no composite key, no thumbprint. The
//!    legacy `KeyRecord::identity_ref` is never used: a different shape.
//!
//! A held half that does not decode is a refusal (the read errors), not an
//! absence.
//!
//! **The admitted path is rule 1.** A trace admitted with its
//! `trace:complete:v1` statement has `signature_key_id` set to the admitted
//! row's verified `iss` (`ingest.rs`, the statement-signer rewrite), and a
//! row's `iss` is the signer's stable identity reference: it stays across a
//! rotation while `kid` moves (`ask::produce::Pen`). So every admitted
//! trace reads its agent's `iss`, with no key read.
//!
//! **Rotation, rule 2 only.** An earlier-form named key held by an upgraded
//! node resolves to the thumbprint of THAT key, which is the agent's `iss`
//! only if it never rotated. A trace kept by `keep_trace_local` carries the
//! name its agent wrote and, on a v62 node, reads `None`.

use std::collections::BTreeMap;

use crate::federation::FederationDirectory;
use crate::read::{Error, TraceSummary};

async fn resolve<D>(dir: &D, key_id: &str) -> Result<Option<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    if ciris_verify_core::edition2::is_identity_ref(key_id) {
        return Ok(Some(key_id.to_owned()));
    }
    let Some(rec) = dir
        .lookup_public_key(key_id)
        .await
        .map_err(|e| Error::Backend(format!("agent_identity_ref: key {key_id}: {e}")))?
    else {
        return Ok(None);
    };
    if rec.pubkey_ml_dsa_65_base64.is_none() {
        return Ok(None);
    }
    let composite = crate::federation::sth_form::PinnedKeys::of(&rec)
        .composite()
        .map_err(|e| Error::Backend(format!("agent_identity_ref: key {key_id}: {e}")))?;
    Ok(Some(crate::ceremony::identity_ref_of(&composite)))
}

/// The identity references among the DISTINCT `signing_key_id`s a trace read
/// returned (distinctness is the query's: nothing here dedups), sorted ascending by byte (one order on both backends, whatever
/// the database's collation). A key id that is a NAME (a kept-local trace
/// carries the name its agent wrote) names no agent and drops out: the rule-1
/// reading the `agent_identity_ref` filter and `distinct_requesters` share.
pub(crate) fn references_among(keys: Vec<String>) -> Vec<String> {
    let mut refs: Vec<String> = keys
        .into_iter()
        .filter(|k| ciris_verify_core::edition2::is_identity_ref(k))
        .collect();
    refs.sort();
    refs
}

/// Fill `agent_identity_ref` on every summary, resolving each distinct
/// `agent_key_id` once.
///
/// # Errors
/// [`Error::Backend`] when the key read fails or a held key does not decode.
pub(crate) async fn fill<D>(dir: &D, summaries: Vec<&mut TraceSummary>) -> Result<(), Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut seen: BTreeMap<String, Option<String>> = BTreeMap::new();
    for s in summaries {
        let Some(k) = s.agent_key_id.clone() else {
            s.agent_identity_ref = None;
            continue;
        };
        let r = match seen.get(&k) {
            Some(r) => r.clone(),
            None => {
                let r = resolve(dir, &k).await?;
                seen.insert(k, r.clone());
                r
            }
        };
        s.agent_identity_ref = r;
    }
    Ok(())
}
