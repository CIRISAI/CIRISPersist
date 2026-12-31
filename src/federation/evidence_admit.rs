//! v61 (CIRISPersist#934, S4a) — **the wholeness witness door, decided
//! once.**
//!
//! `put_wholeness_witness` was written twice, in
//! `store/{sqlite,postgres}.rs`, with the same gates in the same order. The
//! door is one function here; a backend implements [`EvidenceStore`]: the
//! SQL. It decides nothing. It stamps `admitted_at` with the door's one
//! clock read on both backends.

use chrono::{DateTime, Utc};

use super::{Error, FederationDirectory};

/// A wholeness witness the plan admitted, its integer columns checked into
/// the stored widths.
#[derive(Debug, Clone)]
pub(crate) struct PlannedWitness {
    /// The admitted witness.
    pub(crate) stored: crate::witness::StoredWitness,
    /// `epoch_id`, as stored.
    pub(crate) epoch_id: i64,
    /// `observed_at_unix_ms`, as stored.
    pub(crate) observed_at_unix_ms: i64,
    /// `claim_namespaces`, a JSON array of strings.
    pub(crate) claim_namespaces: serde_json::Value,
    /// The per-peer corpus cap ([`crate::witness::WITNESS_CORPUS_K`]).
    pub(crate) keep: i64,
    /// The door's receipt instant.
    pub(crate) admitted_at: DateTime<Utc>,
}

/// The evidence executor. Storage only.
#[async_trait::async_trait]
pub(crate) trait EvidenceStore: FederationDirectory + Sized {
    /// In ONE transaction: insert the witness (idempotent on
    /// `(peer_id, epoch_id, observed_at_unix_ms)`), then prune the peer's
    /// corpus to its newest [`PlannedWitness::keep`].
    async fn store_planned_witness(&self, planned: PlannedWitness) -> Result<(), Error>;
}

/// The door: every backend's `put_wholeness_witness`. Verify BEFORE persist
/// (N3 / RC8 / AV-9): on any failure nothing is written.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn put_wholeness_witness_planned<D: EvidenceStore>(
    dir: &D,
    witness: &ciris_verify_core::substrate::WholenessWitness,
    signature: &crate::verify::sig19::Sig19,
    pqc_key_id: &str,
    ed25519_pubkey_b64: &str,
    ml_dsa_65_pubkey_b64: Option<&str>,
    disclosed_leaves: Option<&[Vec<u8>]>,
) -> Result<(), Error> {
    let stored = crate::witness::admit_witness(
        witness,
        signature,
        pqc_key_id,
        ed25519_pubkey_b64,
        ml_dsa_65_pubkey_b64,
        disclosed_leaves,
    )?;
    let epoch_id = i64::try_from(stored.epoch_id)
        .map_err(|_| Error::Backend("witness epoch_id exceeds i64".into()))?;
    let observed_at_unix_ms = i64::try_from(stored.observed_at_unix_ms)
        .map_err(|_| Error::Backend("witness observed_at_unix_ms exceeds i64".into()))?;
    let claim_namespaces = serde_json::Value::Array(
        stored
            .claim_namespaces
            .iter()
            .cloned()
            .map(serde_json::Value::String)
            .collect(),
    );
    dir.store_planned_witness(PlannedWitness {
        stored,
        epoch_id,
        observed_at_unix_ms,
        claim_namespaces,
        keep: i64::try_from(crate::witness::WITNESS_CORPUS_K).unwrap_or(i64::MAX),
        admitted_at: crate::host::clock::now(),
    })
    .await
}
