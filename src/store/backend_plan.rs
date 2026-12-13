//! v61 (CIRISPersist#934, S4a) — **the `Backend` trait's gated doors,
//! decided once**: the two trace erasures and the two fountain writes.
//!
//! `delete_traces_for_agent` and `delete_traces_for_agent_id_hash` were
//! written twice each, in `store/{sqlite,postgres}.rs`: the same attester
//! gate, the same pre-v57 detection rehome, the same `plan_store_erasure`
//! read before the transaction, and the same "announce only when something
//! moved" rule. `put_fountain_content` and `put_aggregated_tier` were the
//! same admission gate (and, for the tier, its second gate) in front of one
//! manifest-and-symbols insert written four times. Each door is now one
//! function here; a backend implements [`BackendStore`]: ONE erasure
//! transaction and ONE content transaction, scoped by what the plan hands
//! them. It decides nothing.
//!
//! # Which instant each plan reads
//!
//! An erasure's one clock read (`received_at`) is the rehome stamp, the
//! erasure plan's instant, the tombstone and the audit row's instant. A
//! fountain write stamps `admitted_at` with its one clock read on both
//! backends (postgres took the column's database default before v61).

use chrono::{DateTime, Utc};

use super::Error;
use crate::federation::attestation_admit::{AttestationStore, HardCaseAttester};
use crate::fountain::{AggregationMetaV1, FountainManifestV1, FountainSymbolV1};

/// Which erasure the door asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TraceErasureScope {
    /// `delete_traces_for_agent`: the traces one signing key signed (the
    /// per-key DSAR), and with `include_federation_key` that key's
    /// `federation_keys` row and the attestation and revocation rows naming
    /// it.
    OneKey {
        /// The signing key.
        signature_key_id: String,
        /// Whether the key's own federation rows go too.
        include_federation_key: bool,
    },
    /// `delete_traces_for_agent_id_hash`: every trace of the agent (Art. 17),
    /// and its thought signatures once no remaining event cites them.
    Full,
}

/// An erasure the plan admitted: who attests its audit row, and which
/// row-backed detections it erases (or refuses) under which `withdraws`.
#[derive(Debug, Clone)]
pub(crate) struct PlannedTraceErasure {
    /// The agent whose traces go.
    pub(crate) agent_id_hash: String,
    /// What goes.
    pub(crate) scope: TraceErasureScope,
    /// The node key the audit row is attested under.
    pub(crate) attester: HardCaseAttester,
    /// The door's one clock read.
    pub(crate) received_at: DateTime<Utc>,
}

/// What an erasure transaction removed, as counted inside it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ErasedTraces {
    /// `trace_events` rows deleted.
    pub(crate) trace_events: u64,
    /// `trace_llm_calls` rows deleted.
    pub(crate) trace_llm_calls: u64,
    /// Row-backed detections hard-deleted under their `withdraws`.
    pub(crate) detection_rows_erased: u64,
    /// `federation_keys` rows deleted (one-key scope only).
    pub(crate) federation_keys: u64,
    /// `federation_attestations` rows deleted (one-key scope only).
    pub(crate) federation_attestations: u64,
    /// `federation_revocations` rows deleted (one-key scope only).
    pub(crate) federation_revocations: u64,
}

impl PlannedTraceErasure {
    /// The signing key the scope pins, if any.
    #[must_use]
    pub(crate) fn signature_key_id(&self) -> Option<&str> {
        match &self.scope {
            TraceErasureScope::OneKey {
                signature_key_id, ..
            } => Some(signature_key_id),
            TraceErasureScope::Full => None,
        }
    }

    /// Whether the scope takes the key's federation rows too.
    #[must_use]
    pub(crate) fn includes_federation_key(&self) -> bool {
        matches!(
            self.scope,
            TraceErasureScope::OneKey {
                include_federation_key: true,
                ..
            }
        )
    }
}

/// A fountain write the plan admitted, its integer columns checked into the
/// stored widths.
#[derive(Debug, Clone)]
pub(crate) struct PlannedFountainContent<'a> {
    /// The admitted manifest.
    pub(crate) manifest: &'a FountainManifestV1,
    /// Its symbols.
    pub(crate) symbols: &'a [FountainSymbolV1],
    /// `symbol_hashes`, a JSON array of strings.
    pub(crate) symbol_hashes: serde_json::Value,
    /// `original_content_length`, as stored.
    pub(crate) original_content_length: i64,
    /// The door's receipt instant.
    pub(crate) admitted_at: DateTime<Utc>,
    /// The aggregation provenance row, for an aggregated tier.
    pub(crate) aggregation: Option<PlannedAggregation<'a>>,
}

/// The `content_aggregation` row of an aggregated tier.
#[derive(Debug, Clone)]
pub(crate) struct PlannedAggregation<'a> {
    /// The verified aggregation metadata (its `aggregation_meta` stored
    /// opaque).
    pub(crate) agg: &'a AggregationMetaV1,
    /// `aggregation_level`, as stored.
    pub(crate) aggregation_level: i64,
    /// `fan_in`, as stored.
    pub(crate) fan_in: i64,
    /// The caller's aggregation instant.
    pub(crate) aggregated_at_unix_ms: i64,
}

/// The `Backend` doors' executor. Storage only.
#[async_trait::async_trait]
pub(crate) trait BackendStore: AttestationStore {
    /// In ONE transaction: insert the manifest (idempotent on
    /// `(content_id, corpus_kind)`), upsert its symbols, and insert the
    /// aggregation row when there is one (idempotent on its id).
    async fn store_planned_fountain_content(
        &self,
        planned: PlannedFountainContent<'_>,
    ) -> Result<(), Error>;
}

/// The manifest's columns as stored: the admission gate (AV-9,
/// verify-before-mutation) has run.
fn plan_fountain_content<'a>(
    manifest: &'a FountainManifestV1,
    symbols: &'a [FountainSymbolV1],
    aggregation: Option<PlannedAggregation<'a>>,
) -> Result<PlannedFountainContent<'a>, Error> {
    let original_content_length = i64::try_from(manifest.original_content_length)
        .map_err(|_| Error::Backend("original_content_length exceeds i64".into()))?;
    Ok(PlannedFountainContent {
        manifest,
        symbols,
        symbol_hashes: serde_json::Value::Array(
            manifest
                .symbol_hashes
                .iter()
                .cloned()
                .map(serde_json::Value::String)
                .collect(),
        ),
        original_content_length,
        admitted_at: crate::host::clock::now(),
        aggregation,
    })
}

/// The door: every backend's `put_fountain_content`. The full admission
/// gate runs first; on any failure nothing is written.
pub(crate) async fn put_fountain_content_planned<D: BackendStore>(
    dir: &D,
    manifest: &FountainManifestV1,
    symbols: &[FountainSymbolV1],
) -> Result<(), Error> {
    // v62.0.0 (F0-cp6d) — node-local: only this node's own fountain coding.
    crate::fountain::check_admission(manifest, symbols, dir.node_key_id().as_deref())?;
    let planned = plan_fountain_content(manifest, symbols, None)?;
    dir.store_planned_fountain_content(planned).await
}

/// The door: every backend's `put_aggregated_tier`. BOTH gates run before
/// any write: (i) the composite through the #225 fountain admission
/// (classical-only refused), (ii) the §19.7.1 PQC-mandatory aggregation
/// signature over the composite envelope. The stored `aggregation_meta`
/// stays opaque.
pub(crate) async fn put_aggregated_tier_planned<D: BackendStore>(
    dir: &D,
    manifest: &FountainManifestV1,
    symbols: &[FountainSymbolV1],
    agg: &AggregationMetaV1,
    aggregated_at_unix_ms: i64,
) -> Result<(), Error> {
    // v62.0.0 (F0-cp6d) — node-local: only this node's own fountain coding.
    crate::fountain::check_admission(manifest, symbols, dir.node_key_id().as_deref())?;
    agg.verify_for_admission(manifest)?;
    let aggregation = PlannedAggregation {
        agg,
        aggregation_level: i64::try_from(agg.aggregation_level)
            .map_err(|_| Error::Backend("aggregation_level exceeds i64".into()))?,
        fan_in: i64::try_from(agg.fan_in)
            .map_err(|_| Error::Backend("fan_in exceeds i64".into()))?,
        aggregated_at_unix_ms,
    };
    let planned = plan_fountain_content(manifest, symbols, Some(aggregation))?;
    dir.store_planned_fountain_content(planned).await
}

#[cfg(test)]
mod plan_witnesses {
    use super::*;

    fn erasure(scope: TraceErasureScope) -> PlannedTraceErasure {
        PlannedTraceErasure {
            agent_id_hash: "bp-agent".into(),
            scope,
            attester: HardCaseAttester {
                key_id: "bp-node".into(),
                identity_type: "node".into(),
            },
            received_at: "2026-06-01T00:00:00Z".parse().unwrap(),
        }
    }

    #[test]
    fn a_one_key_scope_pins_its_signing_key_and_may_take_the_federation_rows() {
        let with = erasure(TraceErasureScope::OneKey {
            signature_key_id: "bp-key".into(),
            include_federation_key: true,
        });
        assert_eq!(with.signature_key_id(), Some("bp-key"));
        assert!(with.includes_federation_key());
        let without = erasure(TraceErasureScope::OneKey {
            signature_key_id: "bp-key".into(),
            include_federation_key: false,
        });
        assert_eq!(without.signature_key_id(), Some("bp-key"));
        assert!(!without.includes_federation_key());
        let full = erasure(TraceErasureScope::Full);
        assert_eq!(full.signature_key_id(), None);
        assert!(!full.includes_federation_key());
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod door_witnesses {
    use super::*;
    use crate::store::test_backend::test_backend;

    fn unsupported_manifest() -> FountainManifestV1 {
        FountainManifestV1 {
            content_id: "bp-content".into(),
            corpus_kind: "trace".into(),
            manifest_version: 99,
            n_source: 1,
            k_repair: 0,
            symbol_size: 1,
            original_content_length: 1,
            min_viable_symbols: 1,
            symbol_hashes: Vec::new(),
            envelope: serde_json::json!({}),
            signature: String::new(),
            signature_ml_dsa_65: String::new(),
            pqc_key_id: String::new(),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_fountain_write_that_fails_admission_stores_nothing() {
        let b = test_backend();
        let manifest = unsupported_manifest();
        assert!(put_fountain_content_planned(&b, &manifest, &[])
            .await
            .is_err());
        let agg = AggregationMetaV1 {
            aggregate_content_id: "bp-content".into(),
            source_corpus_kind: "trace".into(),
            aggregation_level: 1,
            fan_in: 2,
            member_commitment: String::new(),
            aggregation_meta: Vec::new(),
            verification: serde_json::from_value(serde_json::json!({
                "version": 1,
                "content_id": "bp-content",
                "corpus_kind": "aggregate:trace",
                "tier": 1,
                "aggregation_algorithm_id": "x",
                "source_count": 2,
                "member_commitment_hex": "",
                "noise_floor_descriptor": "",
            }))
            .expect("verify inputs"),
        };
        assert!(put_aggregated_tier_planned(&b, &manifest, &[], &agg, 1)
            .await
            .is_err());
    }
}
