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

/// The identity references the DISTINCT `signing_key_id`s of a trace read
/// resolve to, by the one resolver `fill` uses (rules 1-3), sorted ascending
/// by byte and deduplicated (two names can thumbprint to one reference). A
/// key that resolves to nothing names no agent and drops out.
///
/// # Errors
/// As [`resolve`].
pub(crate) async fn references_among<D>(dir: &D, keys: Vec<String>) -> Result<Vec<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut refs = std::collections::BTreeSet::new();
    for k in keys {
        if let Some(r) = resolve(dir, &k).await? {
            refs.insert(r);
        }
    }
    Ok(refs.into_iter().collect())
}

/// The `signing_key_id`s that resolve to `reference`: the reference itself
/// (rule 1) and every one of `named` (the distinct keys the store holds that
/// are not references) that [`resolve`] maps to it (rule 2). The filter's
/// reading of `agent_identity_ref`, through the one resolver.
///
/// # Errors
/// As [`resolve`].
pub(crate) async fn keys_of<D>(
    dir: &D,
    reference: &str,
    named: Vec<String>,
) -> Result<Vec<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = vec![reference.to_owned()];
    for k in named {
        if k != reference && resolve(dir, &k).await?.as_deref() == Some(reference) {
            out.push(k);
        }
    }
    Ok(out)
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
