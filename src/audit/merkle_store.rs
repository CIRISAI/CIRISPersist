//! `TransparencyStore<AuditLeaf>` adapters for Postgres + SQLite
//! (v1.5.0 Phase B, FSD §4.4 + FEDERATION_TRUST_INTERFACE.md §4.4).
//!
//! Phase B exposes two concrete stores —
//! [`PgMerkleStore`] / [`SqliteMerkleStore`] — that implement
//! `ciris_verify_core::transparency::TransparencyStore<AuditLeaf>`
//! against the `merkle_leaves` + `merkle_sth_log` tables landed in
//! V021. Each store instance is scoped to **one tenant_id**; per the
//! Verify trait contract ("one store == one tree"), the per-tenant
//! audit chains map 1-to-1 to per-tenant Merkle trees.
//!
//! # Hashing parity with Verify
//!
//! Verify v2.3.0's `hash_leaf` is `pub(crate)` (not exported). To
//! avoid divergence, we replicate the RFC 6962 §2.1 leaf prefix
//! (`sha256(0x00 || canonical)`) byte-for-byte in [`hash_leaf`].
//! Tests in this module verify byte-equality against
//! `InMemoryTransparencyStore<AuditLeaf>` so any future drift is
//! caught at CI time.
//!
//! # No sync-over-async (v62.0.0, slice A, P8)
//!
//! Up to v61 both stores captured a `tokio::runtime::Handle` and wrapped
//! every SQL call in `runtime.block_on`, so a caller had to hop to a
//! blocking-pool thread first or panic ("Cannot start a runtime from within
//! a runtime"). A single-thread host (FSD WASM_NODE §5.1) has neither the
//! hop nor a second thread, and node code rewrites `block_on` as `.await`
//! rather than wrapping it. Now:
//!
//! - [`SqliteMerkleStore`] is the synchronous `TransparencyStore` its body
//!   always was (rusqlite is synchronous): no runtime handle. Async callers
//!   reach it through [`crate::host::rt::dispatch_blocking`], which runs it
//!   inline on a single-thread host.
//! - [`PgMerkleStore`] is async end to end: inherent `async fn`s over
//!   tokio-postgres. The proof and root computations Verify's trait
//!   provides run over a read-only snapshot of the tenant's leaf hashes
//!   (`LeafHashSnapshot`), so they are Verify's own code, byte for byte.
//!
//! # What this module is NOT
//!
//! - **No audit-service ingest hook** (Phase D).
//! - **No emit/read/proof APIs** beyond what `TransparencyLog<L>`
//!   already exposes (Phase D-E).
//! - **No Engine wiring** for per-tenant log management (Phase C).
//! - **No V021 backfill** (Phase F).
#![allow(clippy::redundant_closure_call)]
// v3.14.0 (CIRISPersist#158) — inline-sync rewrite of all
// tokio::task::spawn_blocking sites uses (closure)() to invoke
// the closure inline. Clippy's redundant_closure_call lint flags
// this; we allow it because the mechanical transformation kept
// each closure's typed return signature load-bearing for error
// propagation and any other refactor would be a much larger diff.
#![allow(missing_docs)]

use chrono::{DateTime, Utc};
use ciris_verify_core::transparency::{
    SignedTreeHead, TransparencyError, TransparencyStore, WitnessSignature,
};
// #470 arc — `hash_leaf` now delegates to verify's `transparency::hash_leaf`;
// the RFC-6962-spec-anchor unit test imports sha2 inside its own module.

use super::merkle_leaf::AuditLeaf;

// ────────────────────────────────────────────────────────────────────
// RFC 6962 §2.1 hashing parity helper
// ────────────────────────────────────────────────────────────────────

/// RFC 6962 §2.1 leaf hash: `sha256(0x00 || canonical)`.
///
/// v17.7.0 (CIRISPersist#470 arc, crypto-DRY closure) — **DELEGATES to
/// CIRISVerify's canonical `transparency::hash_leaf`**, now `pub` as of
/// CIRISVerify v10.4.0. This was a hand-maintained byte-parity *copy* (kept
/// only because verify's was `pub(crate)`), which the crypto-DRY assessment
/// flagged: two implementations of the same RFC 6962 leaf construction that had
/// to be updated "in lockstep." Now single-sourced on the authority. The two
/// tests below remain as the authority-equivalence guards: one cross-checks the
/// exposed fn against verify's own `TransparencyStore::leaf_hash`, the other
/// anchors it to the RFC 6962 spec construction directly.
pub(crate) fn hash_leaf(canonical: &[u8]) -> [u8; 32] {
    ciris_verify_core::transparency::hash_leaf(canonical)
}

// ────────────────────────────────────────────────────────────────────
// SignedTreeHead <-> row helpers (dialect-independent)
// ────────────────────────────────────────────────────────────────────

/// Tenant-scoped log_id derivation. Each tenant maps to a single
/// transparency log; the log_id baked into the STH is `tenant:<id>`
/// so cross-tenant STHs cannot be mistaken for each other.
pub(crate) fn log_id_for_tenant(tenant_id: &str) -> String {
    format!("tenant:{tenant_id}")
}

/// v61.1.0 (CIRISPersist#1233, CC 5.3.1) — the stable token leading every
/// refusal of an audit signed tree head that is not hybrid-signed.
pub const AUDIT_STH_NOT_HYBRID: &str = "audit_sth_not_hybrid";

/// v61.1.0 (CIRISPersist#1233) — the stable token leading a refusal of an
/// audit signed tree head whose hybrid signature does not verify against the
/// pinned signer.
pub const AUDIT_STH_SIGNATURE_INVALID: &str = "audit_sth_signature_invalid";

/// v62.0.5 — the local token for a head whose signed instant is finer than
/// the substrate keeps (sub-microsecond digits): Postgres would serve it back
/// at another instant and its signature could never verify again.
pub const AUDIT_STH_INSTANT_FINER_THAN_SUBSTRATE: &str = "audit_sth_instant_finer_than_substrate";

/// v62.0.5 — refuse a head whose signed instant has sub-microsecond digits,
/// before anything is written (the same floor as the stream head's refusal).
///
/// # Errors
///
/// [`TransparencyError::Storage`] led by
/// [`AUDIT_STH_INSTANT_FINER_THAN_SUBSTRATE`].
fn require_substrate_instant(sth: &SignedTreeHead) -> Result<(), TransparencyError> {
    use chrono::Timelike as _;
    let fine = crate::verify::utc::from_verify(sth.timestamp)
        .map(|t| {
            t.nanosecond()
                % 1_000_000_000
                % crate::federation::admission::CONSENT_INSTANT_RESOLUTION_NANOS
                != 0
        })
        .unwrap_or(true);
    if fine {
        return Err(TransparencyError::Storage(format!(
            "{AUDIT_STH_INSTANT_FINER_THAN_SUBSTRATE}: the head's signed instant carries \
             sub-microsecond digits"
        )));
    }
    Ok(())
}

/// v62.0.5 — **the one producer of an audit head**, shared by the sqlite and
/// postgres Merkle hooks: stamp the instant, sign the composite over
/// [`SignedTreeHead::signing_bytes`], return the head unstored.
///
/// # Errors
///
/// [`TransparencyError::Signing`] when the instant is out of range or the
/// signer fails.
pub(crate) async fn sign_audit_head(
    signer: &crate::signing::LocalSigner,
    log_id: String,
    tree_size: u64,
    root_hash: [u8; 32],
) -> Result<SignedTreeHead, TransparencyError> {
    // v62.0.0 (PIN-fix2) — the head's instant crosses into Verify here.
    // v62.0.5 — cut to the substrate's resolution BEFORE signing: a head
    // signed at nanoseconds is served back (both backends keep less) with
    // other signing bytes, and its signature stops verifying.
    let timestamp = crate::verify::utc::to_verify(
        crate::federation::admission::truncate_to_substrate_resolution(crate::host::clock::now()),
    )
    .map_err(|e| TransparencyError::Signing(format!("sth timestamp: {e}")))?;
    let signing_bytes = SignedTreeHead::signing_bytes(&log_id, tree_size, &root_hash, timestamp);
    // The composite (v62.0.0, CC 2.6.1.7), the only form a v62 node writes.
    let signature = crate::federation::sth_form::sign_sth(signer, &signing_bytes)
        .await
        .map_err(|e| TransparencyError::Signing(format!("sign_sth: {e}")))?;
    Ok(SignedTreeHead {
        log_id,
        tree_size,
        root_hash,
        timestamp,
        signature,
        witness_signatures: Vec::new(),
    })
}

/// v61.1.0 (CIRISPersist#1233, CC 5.3.1 / CC 5.3.2.4.3.1) — **the audit
/// gate is the hybrid-signed head.**
///
/// An [`AuditEntry`](crate::audit::types::AuditEntry) is a leaf: its Ed25519
/// signature is an inner signature, and what carries the log's accountability
/// across a node boundary is the signed tree head plus an inclusion proof
/// under it. So the head must carry its ML-DSA-65 half: a NEW head without
/// one is refused where it would be stored (`store_sth`, both backends), and
/// [`verify_audit_sth`] refuses one wherever a verifier checks it.
///
/// v62.0.0 (slice D, CC rc20 "nothing carries"): the head's signature is the
/// CC 2.6.1.7 composite, and a stored head in the EARLIER (bound-hybrid) form
/// (a pre-v62 row) is refused by name where it would be served
/// (`deserialize_signature`, `sth_signature_earlier_form`), never served.
/// `TODO(archive-ruling)`: the pre-v62 store is to be kept as an archive.
///
/// This is the shape check (a 3373-byte composite, nothing else); it is shape
/// only, not crypto: [`verify_audit_sth`] is the crypto check against a
/// pinned signer.
///
/// # Errors
///
/// [`TransparencyError::Storage`] led by [`AUDIT_STH_NOT_HYBRID`].
pub fn require_hybrid_sth(sth: &SignedTreeHead) -> Result<(), TransparencyError> {
    // v62.0.0 (slice D, CC rc20 "nothing carries") — the composite only. A
    // composite (CC 2.6.1.7) carries its ML-DSA-65 half by construction
    // (3373 bytes, `mldsaSig || ed25519Sig`). The earlier bound-hybrid form
    // is a pre-edition-2 head: refused by name (`sth_signature_earlier_form`),
    // as are bytes in no form.
    crate::federation::sth_form::classify(&sth.signature)
        .map(|_| ())
        .map_err(|e| {
            TransparencyError::Storage(format!(
                "{AUDIT_STH_NOT_HYBRID}: the signed tree head of {} at tree_size {} is not a \
                 CC 2.6.1.7 composite ({e}); the audit gate is the composite-signed head \
                 (CC 5.3.1; CIRISPersist#1233)",
                sth.log_id, sth.tree_size
            ))
        })
}

/// v61.1.0 (CIRISPersist#1233, CC 5.3.1) — **verify an audit signed tree
/// head** against the signer a verifier has pinned, hybrid-Strict.
///
/// The head must first pass [`require_hybrid_sth`]; then both halves verify
/// over [`SignedTreeHead::signing_bytes_of`] through persist's one hybrid
/// policy layer (`verify_hybrid` (deleted v62.0.0),
/// `Strict`), against the PINNED pubkeys passed in. The pubkeys embedded in
/// the signature are never trusted (a forged head carrying its own keypair
/// would otherwise self-certify): the gate asks about the signer the
/// verifier pinned, not the one the head names.
///
/// # Errors
///
/// [`TransparencyError::Storage`] led by [`AUDIT_STH_NOT_HYBRID`] for a head
/// without its ML-DSA-65 half; [`TransparencyError::Signing`] led by
/// [`AUDIT_STH_SIGNATURE_INVALID`] when either half fails against the pinned
/// signer.
pub fn verify_audit_sth(
    sth: &SignedTreeHead,
    signer_ed25519_pubkey_b64: &str,
    signer_ml_dsa_65_pubkey_b64: &str,
) -> Result<(), TransparencyError> {
    require_hybrid_sth(sth)?;
    // v62.0.0 (slice D) — the composite under the PINNED composite key
    // (`mldsaPK || ed25519PK`), never keys the head names.
    let pinned = crate::federation::sth_form::PinnedKeys {
        ed25519_base64: signer_ed25519_pubkey_b64.to_owned(),
        ml_dsa_65_base64: Some(signer_ml_dsa_65_pubkey_b64.to_owned()),
    };
    crate::federation::sth_form::verify_sth_signature(sth, &sth.signature, &pinned).map_err(|e| {
        TransparencyError::Signing(format!(
            "{AUDIT_STH_SIGNATURE_INVALID}: {e} for the signed tree head of {} at \
                 tree_size {}",
            sth.log_id, sth.tree_size
        ))
    })
}

/// The head's signature bytes for the `signature_blob` column (v62.0.0): the
/// 3373-byte composite. PG and SQLite share the encoding.
fn serialize_signature(sig: &[u8]) -> Result<Vec<u8>, TransparencyError> {
    crate::federation::sth_form::classify(sig)
        .map_err(|e| TransparencyError::Storage(format!("sth signature serialize: {e}")))?;
    Ok(sig.to_vec())
}

/// Inverse of [`serialize_signature`]. A pre-v62 row (the earlier,
/// bound-hybrid form) is refused by name (`sth_signature_earlier_form`),
/// never served. `TODO(archive-ruling)`: the pre-v62 store is to be kept as
/// an archive and never read (operator ruling open).
fn deserialize_signature(bytes: &[u8]) -> Result<Vec<u8>, TransparencyError> {
    crate::federation::sth_form::classify(bytes)
        .map_err(|e| TransparencyError::Storage(format!("sth signature deserialize: {e}")))?;
    Ok(bytes.to_vec())
}

/// JSON-serialize witness signatures (PG JSONB / SQLite TEXT column).
///
/// v31.0.0 (CIRISPersist#657) — **REFUSES a non-empty witness set.** This is
/// the "stop storing them" half of the same finding the stream-STH plane
/// closes by verifying: a co-signature the substrate keeps and serves back
/// (`latest_sth`) without ever checking is worse than one it never kept,
/// because it LOOKS like the split-view evidence
/// [`SignedTreeHead::witness_quorum_met`](ciris_verify_core::transparency::SignedTreeHead::witness_quorum_met)
/// exists to provide. The #556 rule: the preserve set must equal the verified
/// set.
///
/// The stream plane can verify instead of refusing because
/// `put_stream_sth` runs inside a [`FederationDirectory`](crate::federation::FederationDirectory)
/// and can resolve a `witness_id` to a PINNED key. This one cannot: a
/// [`TransparencyStore`] is a bare storage trait with no directory in scope and
/// no witness roster anywhere in the audit plane — the audit log's own tests
/// have always asserted the field is empty, calling it "a Phase B reserved
/// field … until the witness protocol lands". Reserved and empty is honest.
/// Reserved and silently full of unchecked signatures is not, so an attempt to
/// store one is refused rather than tolerated (fail closed on absence — the
/// standing v31 decision).
///
/// **What lands with the witness protocol:** the audit plane needs a
/// trusted-witness roster reachable from `store_sth` — either by giving the
/// store a directory handle (so `witness_id` resolves in `federation_keys`, the
/// spelling the stream plane already uses) or by a pinned
/// [`TrustedWitness`](ciris_verify_core::transparency::TrustedWitness) set
/// configured per tenant. Until one of those exists there is nothing here to
/// verify AGAINST, and that is the precise gap, not a deferral of work that
/// could have been done in this cut.
fn serialize_witness_signatures(
    witnesses: &[WitnessSignature],
) -> Result<String, TransparencyError> {
    if !witnesses.is_empty() {
        return Err(TransparencyError::Storage(format!(
            "merkle_sth_log refuses {n} witness cosignature(s): the audit plane has no \
             trusted-witness roster to verify them against, and storing an unverified \
             cosignature makes it look like evidence when it is only a claim \
             (CIRISPersist#657)",
            n = witnesses.len()
        )));
    }
    serde_json::to_string(witnesses)
        .map_err(|e| TransparencyError::Storage(format!("witness sigs serialize: {e}")))
}

// v31.3.0 (CIRISPersist#678) — both call sites are `#[cfg(feature = "sqlite")]`,
// so a postgres-only build compiled this and used it nowhere. Invisible to
// every leg, because every leg carries both backends.
#[cfg(feature = "sqlite")]
fn deserialize_witness_signatures(raw: &str) -> Result<Vec<WitnessSignature>, TransparencyError> {
    crate::federation::sth_form::witnesses_from_json(raw)
        .map_err(|e| TransparencyError::Storage(format!("witness sigs deserialize: {e}")))
}

fn root_hash_from_bytes(raw: &[u8]) -> Result<[u8; 32], TransparencyError> {
    raw.try_into().map_err(|_| {
        TransparencyError::Storage(format!(
            "root_hash column expected 32 bytes, got {}",
            raw.len()
        ))
    })
}

fn leaf_hash_from_bytes(raw: &[u8]) -> Result<[u8; 32], TransparencyError> {
    raw.try_into().map_err(|_| {
        TransparencyError::Storage(format!(
            "leaf_hash column expected 32 bytes, got {}",
            raw.len()
        ))
    })
}

// ────────────────────────────────────────────────────────────────────
// Postgres backend
// ────────────────────────────────────────────────────────────────────

#[cfg(feature = "postgres")]
pub use pg_impl::PgMerkleStore;

#[cfg(feature = "postgres")]
mod pg_impl {
    use super::{
        deserialize_signature, hash_leaf, leaf_hash_from_bytes, log_id_for_tenant,
        require_hybrid_sth, root_hash_from_bytes, serialize_signature,
        serialize_witness_signatures, AuditLeaf, DateTime, SignedTreeHead, TransparencyError,
        TransparencyStore, Utc,
    };
    use crate::store::postgres::PostgresBackend;
    use ciris_verify_core::transparency::TransparencyLeaf;
    use ciris_verify_core::transparency::{ConsistencyProof, MerkleProof};
    use deadpool_postgres::Pool;
    use std::sync::Arc;

    /// PG-backed `TransparencyStore<AuditLeaf>`.
    ///
    /// One instance per tenant. All SQL filters by the captured
    /// `tenant_id`; cross-tenant operations are not possible through
    /// this surface.
    ///
    /// # Phase C refactor
    ///
    /// `PgMerkleStore` now holds a deadpool `Pool` directly (not
    /// `Arc<PostgresBackend>`). This lets the audit-service ingest
    /// hook (Phase C) build a tenant-scoped store from `&self`
    /// (clone the pool) without needing an `Arc<Self>` of the
    /// backend. The backward-compatible [`Self::new`] constructor
    /// (which takes `Arc<PostgresBackend>`) is retained so Phase B
    /// tests don't need to change shape.
    pub struct PgMerkleStore {
        pool: Pool,
        /// v61 (CIRISPersist#1166) — how long a checkout waits before the
        /// pool is exhausted (the backend's, when built from one).
        checkout_wait: std::time::Duration,
        tenant_id: String,
    }

    impl PgMerkleStore {
        /// Construct a tenant-scoped Postgres Merkle store from a
        /// backend Arc. Backward-compatible Phase B shape — clones the
        /// backend's pool internally.
        pub fn new(backend: Arc<PostgresBackend>, tenant_id: impl Into<String>) -> Self {
            Self::from_backend(&backend, tenant_id)
        }

        /// Construct a tenant-scoped Postgres Merkle store from the
        /// pool directly (Phase C ingest path). Used by
        /// `AuditService::record_entry` on `PostgresBackend` so the
        /// store can be built from `&self` without an `Arc<Self>`.
        pub fn from_pool(pool: Pool, tenant_id: impl Into<String>) -> Self {
            Self {
                pool,
                checkout_wait: crate::store::postgres::POOL_WAIT_TIMEOUT,
                tenant_id: tenant_id.into(),
            }
        }

        /// v61 (CIRISPersist#1166) — a tenant-scoped store over `backend`'s
        /// pool that waits for a connection as long as `backend` does.
        pub(crate) fn from_backend(
            backend: &PostgresBackend,
            tenant_id: impl Into<String>,
        ) -> Self {
            Self {
                pool: backend.pool().clone(),
                checkout_wait: backend.checkout_wait(),
                tenant_id: tenant_id.into(),
            }
        }

        /// Tenant scoping of this store (read-only).
        #[must_use]
        pub fn tenant_id(&self) -> &str {
            &self.tenant_id
        }
    }

    fn pg_storage_err(op: &str, e: impl std::fmt::Debug) -> TransparencyError {
        // v3.5.2 (CIRISPersist#128) — Debug format on the raw error
        // surfaces the SQLSTATE, table name, etc. that tokio_postgres'
        // Display dumbs down to just "db error". Surfacing the
        // detail is what let us track down `av26_concurrent_boot_
        // advisory_lock` (qa_harness) DROPping cirislens.* during
        // unrelated PG tests.
        TransparencyError::Storage(format!("pg merkle store {op}: {e:?}"))
    }

    /// v62.0.0 (P8) — a read-only snapshot of one tenant's leaf hashes, so the
    /// root and proof computations run as Verify's own `TransparencyStore`
    /// defaults (which read only `all_leaf_hashes`) without a sync store over
    /// async SQL. Byte-identical to v61, where `PgMerkleStore` overrode none
    /// of those defaults.
    struct LeafHashSnapshot(Vec<[u8; 32]>);

    fn snapshot_is_read_only() -> TransparencyError {
        TransparencyError::Storage("pg merkle leaf-hash snapshot is read-only".into())
    }

    impl TransparencyStore<AuditLeaf> for LeafHashSnapshot {
        fn append(&self, _entry: AuditLeaf) -> Result<u64, TransparencyError> {
            Err(snapshot_is_read_only())
        }
        fn get(&self, _index: u64) -> Result<Option<AuditLeaf>, TransparencyError> {
            Err(snapshot_is_read_only())
        }
        fn leaf_hash(&self, index: u64) -> Result<Option<[u8; 32]>, TransparencyError> {
            Ok(usize::try_from(index)
                .ok()
                .and_then(|i| self.0.get(i).copied()))
        }
        fn tree_size(&self) -> Result<u64, TransparencyError> {
            Ok(u64::try_from(self.0.len()).unwrap_or(u64::MAX))
        }
        fn latest_sth(&self) -> Result<Option<SignedTreeHead>, TransparencyError> {
            Err(snapshot_is_read_only())
        }
        fn store_sth(&self, _sth: &SignedTreeHead) -> Result<(), TransparencyError> {
            Err(snapshot_is_read_only())
        }
        fn all_leaf_hashes(&self) -> Result<Vec<[u8; 32]>, TransparencyError> {
            Ok(self.0.clone())
        }
    }

    /// v62.0.0 (P8) — the tenant's log, async end to end. The same seven
    /// operations Verify's `TransparencyStore` names, plus the root and the
    /// two proofs, each one `.await` on tokio-postgres: no `block_on`, no
    /// runtime handle, and so callable from any task on any runtime flavour.
    impl PgMerkleStore {
        /// Current Merkle root (RFC 6962 MTH; `[0; 32]` for an empty tree).
        pub async fn root(&self) -> Result<[u8; 32], TransparencyError> {
            LeafHashSnapshot(self.all_leaf_hashes().await?).root()
        }

        /// Inclusion proof for the leaf at `index`.
        pub async fn inclusion_proof(&self, index: u64) -> Result<MerkleProof, TransparencyError> {
            LeafHashSnapshot(self.all_leaf_hashes().await?).inclusion_proof(index)
        }

        /// RFC 6962 §2.1.2 consistency proof between two tree sizes.
        pub async fn consistency_proof(
            &self,
            from_size: u64,
            to_size: u64,
        ) -> Result<ConsistencyProof, TransparencyError> {
            LeafHashSnapshot(self.all_leaf_hashes().await?).consistency_proof(from_size, to_size)
        }

        /// Append a leaf; returns its index (the pre-append tree size).
        pub async fn append(&self, entry: AuditLeaf) -> Result<u64, TransparencyError> {
            let canonical = entry.canonical_bytes()?;
            let leaf_h = hash_leaf(&canonical);
            let leaf_serialized =
                serde_json::to_vec(&entry).map_err(|e| pg_storage_err("leaf serialize", e))?;
            let chain_event_id = entry.chain_event_id;
            let tenant = self.tenant_id.clone();
            let pool = self.pool.clone();
            let wait = self.checkout_wait;

            async move {
                let mut client = crate::store::postgres::checkout_bounded(&pool, wait, None)
                    .await
                    .map_err(|e| pg_storage_err("pool get", e))?;
                let tx = client
                    .transaction()
                    .await
                    .map_err(|e| pg_storage_err("begin tx", e))?;

                // SERIALIZABLE-flavored append: read current tree_size
                // under FOR KEY SHARE (acquire row-level coordination
                // by locking the existing tail leaf). PRIMARY KEY
                // (tenant_id, leaf_index) catches any race that slips
                // through with a UNIQUE_VIOLATION → TransparencyError.
                let row = tx
                    .query_one(
                        "SELECT COUNT(*)::BIGINT AS n \
                         FROM cirislens.merkle_leaves \
                         WHERE tenant_id = $1",
                        &[&tenant],
                    )
                    .await
                    .map_err(|e| pg_storage_err("count leaves", e))?;
                let n: i64 = row
                    .try_get("n")
                    .map_err(|e| pg_storage_err("decode count", e))?;
                let leaf_index = n;

                tx.execute(
                    "INSERT INTO cirislens.merkle_leaves \
                     (tenant_id, leaf_index, chain_event_id, leaf_hash, \
                      canonical_bytes, leaf_serialized) \
                     VALUES ($1, $2, $3, $4, $5, $6)",
                    &[
                        &tenant,
                        &leaf_index,
                        &chain_event_id,
                        &leaf_h.to_vec(),
                        &canonical,
                        &leaf_serialized,
                    ],
                )
                .await
                .map_err(|e| pg_storage_err("insert leaf", e))?;

                tx.commit().await.map_err(|e| pg_storage_err("commit", e))?;
                Ok::<u64, TransparencyError>(u64::try_from(leaf_index).unwrap_or(u64::MAX))
            }
            .await
        }

        pub async fn get(&self, index: u64) -> Result<Option<AuditLeaf>, TransparencyError> {
            let tenant = self.tenant_id.clone();
            let pool = self.pool.clone();
            let wait = self.checkout_wait;
            let leaf_idx = i64::try_from(index)
                .map_err(|_| TransparencyError::Storage("index exceeds i64 range".into()))?;
            async move {
                let client = crate::store::postgres::checkout_bounded(&pool, wait, None)
                    .await
                    .map_err(|e| pg_storage_err("pool get", e))?;
                let row_opt = client
                    .query_opt(
                        "SELECT leaf_serialized \
                         FROM cirislens.merkle_leaves \
                         WHERE tenant_id = $1 AND leaf_index = $2",
                        &[&tenant, &leaf_idx],
                    )
                    .await
                    .map_err(|e| pg_storage_err("select leaf", e))?;
                let Some(row) = row_opt else {
                    return Ok(None);
                };
                let blob: Vec<u8> = row
                    .try_get("leaf_serialized")
                    .map_err(|e| pg_storage_err("decode leaf_serialized", e))?;
                let leaf: AuditLeaf = serde_json::from_slice(&blob)
                    .map_err(|e| pg_storage_err("deserialize leaf", e))?;
                Ok(Some(leaf))
            }
            .await
        }

        pub async fn leaf_hash(&self, index: u64) -> Result<Option<[u8; 32]>, TransparencyError> {
            let tenant = self.tenant_id.clone();
            let pool = self.pool.clone();
            let wait = self.checkout_wait;
            let leaf_idx = i64::try_from(index)
                .map_err(|_| TransparencyError::Storage("index exceeds i64 range".into()))?;
            async move {
                let client = crate::store::postgres::checkout_bounded(&pool, wait, None)
                    .await
                    .map_err(|e| pg_storage_err("pool get", e))?;
                let row_opt = client
                    .query_opt(
                        "SELECT leaf_hash \
                         FROM cirislens.merkle_leaves \
                         WHERE tenant_id = $1 AND leaf_index = $2",
                        &[&tenant, &leaf_idx],
                    )
                    .await
                    .map_err(|e| pg_storage_err("select leaf_hash", e))?;
                let Some(row) = row_opt else {
                    return Ok(None);
                };
                let raw: Vec<u8> = row
                    .try_get("leaf_hash")
                    .map_err(|e| pg_storage_err("decode leaf_hash", e))?;
                Ok(Some(leaf_hash_from_bytes(&raw)?))
            }
            .await
        }

        pub async fn tree_size(&self) -> Result<u64, TransparencyError> {
            let tenant = self.tenant_id.clone();
            let pool = self.pool.clone();
            let wait = self.checkout_wait;
            async move {
                let client = crate::store::postgres::checkout_bounded(&pool, wait, None)
                    .await
                    .map_err(|e| pg_storage_err("pool get", e))?;
                let row = client
                    .query_one(
                        "SELECT COUNT(*)::BIGINT AS n \
                         FROM cirislens.merkle_leaves \
                         WHERE tenant_id = $1",
                        &[&tenant],
                    )
                    .await
                    .map_err(|e| pg_storage_err("tree_size", e))?;
                let n: i64 = row
                    .try_get("n")
                    .map_err(|e| pg_storage_err("decode tree_size", e))?;
                Ok(u64::try_from(n).unwrap_or(u64::MAX))
            }
            .await
        }

        pub async fn latest_sth(&self) -> Result<Option<SignedTreeHead>, TransparencyError> {
            let tenant = self.tenant_id.clone();
            let pool = self.pool.clone();
            let wait = self.checkout_wait;
            async move {
                let client = crate::store::postgres::checkout_bounded(&pool, wait, None)
                    .await
                    .map_err(|e| pg_storage_err("pool get", e))?;
                let row_opt = client
                    .query_opt(
                        "SELECT tree_size, root_hash, signed_at, \
                                signature_blob, witness_signatures \
                         FROM cirislens.merkle_sth_log \
                         WHERE tenant_id = $1 \
                         ORDER BY tree_size DESC \
                         LIMIT 1",
                        &[&tenant],
                    )
                    .await
                    .map_err(|e| pg_storage_err("latest_sth select", e))?;
                let Some(row) = row_opt else {
                    return Ok(None);
                };
                let tree_size_i: i64 = row
                    .try_get("tree_size")
                    .map_err(|e| pg_storage_err("decode tree_size", e))?;
                let root_bytes: Vec<u8> = row
                    .try_get("root_hash")
                    .map_err(|e| pg_storage_err("decode root_hash", e))?;
                let timestamp: DateTime<Utc> = row
                    .try_get("signed_at")
                    .map_err(|e| pg_storage_err("decode signed_at", e))?;
                let sig_blob: Vec<u8> = row
                    .try_get("signature_blob")
                    .map_err(|e| pg_storage_err("decode signature_blob", e))?;
                let witnesses_json: serde_json::Value = row
                    .try_get("witness_signatures")
                    .map_err(|e| pg_storage_err("decode witness_signatures", e))?;
                let signature = deserialize_signature(&sig_blob)?;
                let witness_signatures = serde_json::from_value(witnesses_json)
                    .map_err(|e| pg_storage_err("decode witness vec", e))?;
                let sth = SignedTreeHead {
                    log_id: log_id_for_tenant(&tenant),
                    tree_size: u64::try_from(tree_size_i).unwrap_or(u64::MAX),
                    root_hash: root_hash_from_bytes(&root_bytes)?,
                    // v62.0.0 (PIN-fix2) — the stored instant, into Verify's.
                    timestamp: crate::verify::utc::to_verify(timestamp)
                        .map_err(|e| TransparencyError::Storage(e.to_string()))?,
                    signature,
                    witness_signatures,
                };
                // v62.0.0 — a stored head reaches here only as a composite:
                // `deserialize_signature` refused an earlier-form row by name.
                // `verify_audit_sth` is the check a verifier asks.
                Ok(Some(sth))
            }
            .await
        }

        pub async fn store_sth(&self, sth: &SignedTreeHead) -> Result<(), TransparencyError> {
            // v61.1.0 (CIRISPersist#1233) — a head without its ML-DSA-65 half
            // is refused before anything is written.
            require_hybrid_sth(sth)?;
            super::require_substrate_instant(sth)?;
            let tenant = self.tenant_id.clone();
            let pool = self.pool.clone();
            let wait = self.checkout_wait;
            let tree_size = i64::try_from(sth.tree_size)
                .map_err(|_| TransparencyError::Storage("tree_size exceeds i64 range".into()))?;
            let root_hash = sth.root_hash.to_vec();
            // v62.0.0 (PIN-fix2) — Verify's instant, back as the column's.
            let timestamp = crate::verify::utc::from_verify(sth.timestamp)
                .map_err(|e| TransparencyError::Storage(e.to_string()))?;
            let signature_blob = serialize_signature(&sth.signature)?;
            let witnesses_str = serialize_witness_signatures(&sth.witness_signatures)?;
            let signer_key_id = crate::federation::sth_form::signer_column(&sth.signature);
            async move {
                let client = crate::store::postgres::checkout_bounded(&pool, wait, None)
                    .await
                    .map_err(|e| pg_storage_err("pool get", e))?;
                let witnesses_value: serde_json::Value = serde_json::from_str(&witnesses_str)
                    .map_err(|e| pg_storage_err("witness json roundtrip", e))?;
                client
                    .execute(
                        "INSERT INTO cirislens.merkle_sth_log \
                         (tenant_id, tree_size, root_hash, signed_at, \
                          signer_key_id, signature_blob, witness_signatures) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7) \
                         ON CONFLICT (tenant_id, tree_size) DO NOTHING",
                        &[
                            &tenant,
                            &tree_size,
                            &root_hash,
                            &timestamp,
                            &signer_key_id,
                            &signature_blob,
                            &witnesses_value,
                        ],
                    )
                    .await
                    .map_err(|e| pg_storage_err("insert sth", e))?;
                Ok(())
            }
            .await
        }

        pub async fn all_leaf_hashes(&self) -> Result<Vec<[u8; 32]>, TransparencyError> {
            let tenant = self.tenant_id.clone();
            let pool = self.pool.clone();
            let wait = self.checkout_wait;
            async move {
                let client = crate::store::postgres::checkout_bounded(&pool, wait, None)
                    .await
                    .map_err(|e| pg_storage_err("pool get", e))?;
                let rows = client
                    .query(
                        "SELECT leaf_hash \
                         FROM cirislens.merkle_leaves \
                         WHERE tenant_id = $1 \
                         ORDER BY leaf_index ASC",
                        &[&tenant],
                    )
                    .await
                    .map_err(|e| pg_storage_err("all_leaf_hashes", e))?;
                let mut out = Vec::with_capacity(rows.len());
                for row in &rows {
                    let raw: Vec<u8> = row
                        .try_get("leaf_hash")
                        .map_err(|e| pg_storage_err("decode leaf_hash", e))?;
                    out.push(leaf_hash_from_bytes(&raw)?);
                }
                Ok(out)
            }
            .await
        }
    }
}

// ────────────────────────────────────────────────────────────────────
// SQLite backend
// ────────────────────────────────────────────────────────────────────

#[cfg(feature = "sqlite")]
pub use sqlite_impl::SqliteMerkleStore;

#[cfg(feature = "sqlite")]
mod sqlite_impl {
    use super::{
        deserialize_signature, deserialize_witness_signatures, hash_leaf, leaf_hash_from_bytes,
        log_id_for_tenant, require_hybrid_sth, root_hash_from_bytes, serialize_signature,
        serialize_witness_signatures, AuditLeaf, DateTime, SignedTreeHead, TransparencyError,
        TransparencyStore, Utc,
    };
    use ciris_verify_core::transparency::TransparencyLeaf;
    use parking_lot::Mutex;
    use rusqlite::{params, Connection, OptionalExtension};
    use std::sync::Arc;

    /// SQLite-backed `TransparencyStore<AuditLeaf>`.
    ///
    /// One instance per tenant. Shares the underlying connection
    /// handle with the rest of the SQLite-backed audit + cirisgraph
    /// surfaces so writes coordinate via SQLite's WAL + the
    /// PRAGMA busy_timeout shared across the process.
    ///
    /// v62.0.0 (P8) — synchronous, with no runtime handle: every method is the
    /// rusqlite body it always ran, called directly. An async caller reaches
    /// it through [`crate::host::rt::dispatch_blocking`] (inline on a
    /// single-thread host).
    pub struct SqliteMerkleStore {
        conn: Arc<Mutex<Connection>>,
        tenant_id: String,
    }

    impl SqliteMerkleStore {
        pub fn new(conn: Arc<Mutex<Connection>>, tenant_id: impl Into<String>) -> Self {
            Self {
                conn,
                tenant_id: tenant_id.into(),
            }
        }

        #[must_use]
        pub fn tenant_id(&self) -> &str {
            &self.tenant_id
        }
    }

    fn sq_storage_err(op: &str, e: impl std::fmt::Display) -> TransparencyError {
        TransparencyError::Storage(format!("sqlite merkle store {op}: {e}"))
    }

    /// Parse `signed_at` from one of SQLite's two TIMESTAMP shapes
    /// (RFC 3339 with `T`+`Z`, or `YYYY-MM-DD HH:MM:SS` from
    /// `CURRENT_TIMESTAMP` default). Mirrors `audit::sqlite`'s
    /// parser.
    fn parse_signed_at(s: &str) -> Result<DateTime<Utc>, TransparencyError> {
        let normalized = if s.contains('T') {
            s.to_owned()
        } else {
            format!("{}+00:00", s.replacen(' ', "T", 1))
        };
        chrono::DateTime::parse_from_rfc3339(&normalized)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|e| sq_storage_err("parse signed_at", format!("{e} (raw={s})")))
    }

    fn fmt_signed_at(dt: DateTime<Utc>) -> String {
        dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    }

    impl TransparencyStore<AuditLeaf> for SqliteMerkleStore {
        fn append(&self, entry: AuditLeaf) -> Result<u64, TransparencyError> {
            let canonical = entry.canonical_bytes()?;
            let leaf_h = hash_leaf(&canonical);
            let leaf_serialized =
                serde_json::to_vec(&entry).map_err(|e| sq_storage_err("leaf serialize", e))?;
            let chain_event_id = entry.chain_event_id;
            let tenant = self.tenant_id.clone();
            let conn_arc = self.conn.clone();

            (move || -> Result<u64, TransparencyError> {
                let mut guard = conn_arc.lock();
                // BEGIN IMMEDIATE serializes writers (RESERVED lock)
                // — same pattern as `audit::sqlite`'s record_entry.
                let tx = guard
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(|e| sq_storage_err("begin tx", e))?;
                let n: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM merkle_leaves WHERE tenant_id = ?1",
                        params![tenant],
                        |row| row.get(0),
                    )
                    .map_err(|e| sq_storage_err("count leaves", e))?;
                let leaf_index = n;
                tx.execute(
                    "INSERT INTO merkle_leaves \
                         (tenant_id, leaf_index, chain_event_id, leaf_hash, \
                          canonical_bytes, leaf_serialized) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        tenant,
                        leaf_index,
                        chain_event_id,
                        leaf_h.to_vec(),
                        canonical,
                        leaf_serialized,
                    ],
                )
                .map_err(|e| sq_storage_err("insert leaf", e))?;
                tx.commit().map_err(|e| sq_storage_err("commit", e))?;
                Ok(u64::try_from(leaf_index).unwrap_or(u64::MAX))
            })()
        }

        fn get(&self, index: u64) -> Result<Option<AuditLeaf>, TransparencyError> {
            let tenant = self.tenant_id.clone();
            let conn_arc = self.conn.clone();
            let leaf_idx = i64::try_from(index)
                .map_err(|_| TransparencyError::Storage("index exceeds i64 range".into()))?;
            (move || -> Result<Option<AuditLeaf>, TransparencyError> {
                let conn = conn_arc.lock();
                let blob: Option<Vec<u8>> = conn
                    .query_row(
                        "SELECT leaf_serialized \
                                 FROM merkle_leaves \
                                 WHERE tenant_id = ?1 AND leaf_index = ?2",
                        params![tenant, leaf_idx],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|e| sq_storage_err("select leaf", e))?;
                let Some(blob) = blob else { return Ok(None) };
                let leaf: AuditLeaf = serde_json::from_slice(&blob)
                    .map_err(|e| sq_storage_err("deserialize leaf", e))?;
                Ok(Some(leaf))
            })()
        }

        fn leaf_hash(&self, index: u64) -> Result<Option<[u8; 32]>, TransparencyError> {
            let tenant = self.tenant_id.clone();
            let conn_arc = self.conn.clone();
            let leaf_idx = i64::try_from(index)
                .map_err(|_| TransparencyError::Storage("index exceeds i64 range".into()))?;
            (move || -> Result<Option<[u8; 32]>, TransparencyError> {
                let conn = conn_arc.lock();
                let raw: Option<Vec<u8>> = conn
                    .query_row(
                        "SELECT leaf_hash \
                                 FROM merkle_leaves \
                                 WHERE tenant_id = ?1 AND leaf_index = ?2",
                        params![tenant, leaf_idx],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|e| sq_storage_err("select leaf_hash", e))?;
                match raw {
                    Some(b) => Ok(Some(leaf_hash_from_bytes(&b)?)),
                    None => Ok(None),
                }
            })()
        }

        fn tree_size(&self) -> Result<u64, TransparencyError> {
            let tenant = self.tenant_id.clone();
            let conn_arc = self.conn.clone();
            (move || -> Result<u64, TransparencyError> {
                let conn = conn_arc.lock();
                let n: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM merkle_leaves WHERE tenant_id = ?1",
                        params![tenant],
                        |row| row.get(0),
                    )
                    .map_err(|e| sq_storage_err("tree_size", e))?;
                Ok(u64::try_from(n).unwrap_or(u64::MAX))
            })()
        }

        fn latest_sth(&self) -> Result<Option<SignedTreeHead>, TransparencyError> {
            let tenant = self.tenant_id.clone();
            let conn_arc = self.conn.clone();
            (move || -> Result<Option<SignedTreeHead>, TransparencyError> {
                let conn = conn_arc.lock();
                let row_opt = conn
                    .query_row(
                        "SELECT tree_size, root_hash, signed_at, \
                                        signature_blob, witness_signatures \
                                 FROM merkle_sth_log \
                                 WHERE tenant_id = ?1 \
                                 ORDER BY tree_size DESC \
                                 LIMIT 1",
                        params![tenant],
                        |row| {
                            Ok((
                                row.get::<_, i64>(0)?,
                                row.get::<_, Vec<u8>>(1)?,
                                row.get::<_, String>(2)?,
                                row.get::<_, Vec<u8>>(3)?,
                                row.get::<_, String>(4)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|e| sq_storage_err("latest_sth select", e))?;
                let Some((tree_size_i, root_bytes, signed_at_str, sig_blob, witness_str)) = row_opt
                else {
                    return Ok(None);
                };
                let timestamp = parse_signed_at(&signed_at_str)?;
                let signature = deserialize_signature(&sig_blob)?;
                let witness_signatures = deserialize_witness_signatures(&witness_str)?;
                let sth = SignedTreeHead {
                    log_id: log_id_for_tenant(&tenant),
                    tree_size: u64::try_from(tree_size_i).unwrap_or(u64::MAX),
                    root_hash: root_hash_from_bytes(&root_bytes)?,
                    // v62.0.0 (PIN-fix2) — the stored instant, into Verify's.
                    timestamp: crate::verify::utc::to_verify(timestamp)
                        .map_err(|e| TransparencyError::Storage(e.to_string()))?,
                    signature,
                    witness_signatures,
                };
                // v62.0.0 — a stored head reaches here only as a composite:
                // `deserialize_signature` refused an earlier-form row by
                // name. `verify_audit_sth` is the check a verifier asks.
                Ok(Some(sth))
            })()
        }

        fn store_sth(&self, sth: &SignedTreeHead) -> Result<(), TransparencyError> {
            // v61.1.0 (CIRISPersist#1233) — a head without its ML-DSA-65 half
            // is refused before anything is written.
            require_hybrid_sth(sth)?;
            super::require_substrate_instant(sth)?;
            let tenant = self.tenant_id.clone();
            let conn_arc = self.conn.clone();
            let tree_size = i64::try_from(sth.tree_size)
                .map_err(|_| TransparencyError::Storage("tree_size exceeds i64 range".into()))?;
            let root_hash = sth.root_hash.to_vec();
            // v62.0.0 (PIN-fix2) — Verify's instant, back as the column's.
            let signed_at = fmt_signed_at(
                crate::verify::utc::from_verify(sth.timestamp)
                    .map_err(|e| TransparencyError::Storage(e.to_string()))?,
            );
            let signature_blob = serialize_signature(&sth.signature)?;
            let witnesses_str = serialize_witness_signatures(&sth.witness_signatures)?;
            let signer_key_id = crate::federation::sth_form::signer_column(&sth.signature);
            (move || -> Result<(), TransparencyError> {
                let conn = conn_arc.lock();
                conn.execute(
                    "INSERT INTO merkle_sth_log \
                         (tenant_id, tree_size, root_hash, signed_at, \
                          signer_key_id, signature_blob, witness_signatures) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                         ON CONFLICT (tenant_id, tree_size) DO NOTHING",
                    params![
                        tenant,
                        tree_size,
                        root_hash,
                        signed_at,
                        signer_key_id,
                        signature_blob,
                        witnesses_str,
                    ],
                )
                .map_err(|e| sq_storage_err("insert sth", e))?;
                Ok(())
            })()
        }

        fn all_leaf_hashes(&self) -> Result<Vec<[u8; 32]>, TransparencyError> {
            let tenant = self.tenant_id.clone();
            let conn_arc = self.conn.clone();
            (move || -> Result<Vec<[u8; 32]>, TransparencyError> {
                let conn = conn_arc.lock();
                let mut stmt = conn
                    .prepare(
                        "SELECT leaf_hash \
                                 FROM merkle_leaves \
                                 WHERE tenant_id = ?1 \
                                 ORDER BY leaf_index ASC",
                    )
                    .map_err(|e| sq_storage_err("prepare all_leaf_hashes", e))?;
                let rows = stmt
                    .query_map(params![tenant], |row| row.get::<_, Vec<u8>>(0))
                    .map_err(|e| sq_storage_err("query all_leaf_hashes", e))?;
                let mut out = Vec::new();
                for row in rows {
                    let raw = row.map_err(|e| sq_storage_err("row all_leaf_hashes", e))?;
                    out.push(leaf_hash_from_bytes(&raw)?);
                }
                Ok(out)
            })()
        }
    }
}

// ────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6962 §2.1 leaf-prefix parity: our `hash_leaf` MUST be
    // byte-equal to Verify v2.3.0's `pub(crate) hash_leaf`. We can't
    // call Verify's directly (private), but we can append the same
    // canonical bytes to an `InMemoryTransparencyStore<AuditLeaf>`
    // and assert the resulting `leaf_hash(0)` matches our local
    // `hash_leaf` output.
    #[test]
    fn hash_leaf_matches_verify_inmemory() {
        use ciris_verify_core::transparency::InMemoryTransparencyStore;

        let leaf = make_test_leaf("hp-parity-1", 1, 100);
        let canonical =
            <AuditLeaf as ciris_verify_core::transparency::TransparencyLeaf>::canonical_bytes(
                &leaf,
            )
            .unwrap();
        let local_h = hash_leaf(&canonical);

        let store: InMemoryTransparencyStore<AuditLeaf> = InMemoryTransparencyStore::new(None);
        let idx = store.append(leaf).unwrap();
        let verify_h = store.leaf_hash(idx).unwrap().expect("hash present");

        assert_eq!(
            local_h, verify_h,
            "Phase B's hash_leaf must be byte-equal to Verify's. \
             If this fails, Verify's hash_leaf algorithm changed and \
             merkle_store needs an update in lockstep."
        );
    }

    #[test]
    fn hash_leaf_uses_rfc6962_prefix() {
        // sha256(0x00 || empty) sanity check.
        let mut expected = Sha256::new();
        expected.update([0x00u8]);
        let want: [u8; 32] = expected.finalize().into();
        assert_eq!(hash_leaf(b""), want);
    }

    #[test]
    fn log_id_format_locked() {
        // FSD §4.4 — log_id is `tenant:<id>` so cross-tenant STHs
        // don't collide. Locked here so a downstream rename triggers
        // a test failure.
        assert_eq!(log_id_for_tenant("alpha"), "tenant:alpha");
        assert_eq!(log_id_for_tenant(""), "tenant:");
    }

    // ───────── shared test helpers ──────────────────────────────────

    use crate::audit::types::AuditEntry;
    use crate::audit::GENESIS_PREV_HASH;
    use chrono::Utc;
    use sha2::{Digest, Sha256};

    fn make_test_leaf(entry_id: &str, sequence_number: i64, chain_event_id: i64) -> AuditLeaf {
        let entry = AuditEntry {
            entry_id: entry_id.into(),
            sequence_number,
            tenant_id: "test-tenant".into(),
            actor_id: "B64ACTOR".into(),
            action_type: "test_action".into(),
            subject_kind: "task".into(),
            subject_id: format!("subj-{sequence_number}"),
            payload: serde_json::json!({"seq": sequence_number}),
            prev_hash: GENESIS_PREV_HASH.to_vec(),
            entry_hash: vec![0; 32],
            recorded_at: Utc::now(),
            signature: "B64SIG".into(),
        };
        AuditLeaf::with_chain_event_id(entry, chain_event_id)
    }

    // ───────── SQLite tests (always run; :memory: backend) ─────────

    #[cfg(feature = "sqlite")]
    mod sqlite_tests {
        use super::*;
        use crate::audit::merkle_store::SqliteMerkleStore;
        use crate::store::backend::Backend;
        use crate::store::sqlite::SqliteBackend;
        use ciris_verify_core::transparency::{
            TransparencyLeaf, TransparencyLog, WitnessSignature,
        };
        use std::sync::Arc;

        /// Sign the store's current head the way Verify's
        /// `TransparencyLog::sign_head` does, but with persist's producer
        /// rule (v62.0.5): the instant is cut to the substrate's resolution
        /// BEFORE signing, so `store_sth` accepts it. Stores and returns it.
        fn sign_head_sync(
            store: &Arc<dyn TransparencyStore<AuditLeaf>>,
            log_id: &str,
            signer: &ciris_crypto::composite::CompositeSigningKey,
        ) -> SignedTreeHead {
            let tree_size = store.tree_size().unwrap();
            let root_hash = store.root().unwrap();
            let timestamp = crate::verify::utc::to_verify(
                crate::federation::admission::truncate_to_substrate_resolution(Utc::now()),
            )
            .unwrap();
            let signing_bytes =
                SignedTreeHead::signing_bytes(log_id, tree_size, &root_hash, timestamp);
            let sth = SignedTreeHead {
                log_id: log_id.to_owned(),
                tree_size,
                root_hash,
                timestamp,
                signature: signer.sign(&signing_bytes).unwrap(),
                witness_signatures: Vec::new(),
            };
            store.store_sth(&sth).unwrap();
            sth
        }

        /// Build the in-memory backend + store on a runtime, then hand the
        /// store to `f` from plain synchronous code: v62 (P8) — the store is
        /// synchronous and holds no runtime, so no blocking-thread hop.
        fn run_with_store<F, R>(tenant: &str, f: F) -> R
        where
            F: FnOnce(Arc<dyn TransparencyStore<AuditLeaf>>) -> R + Send + 'static,
            R: Send + 'static,
        {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let tenant_owned = tenant.to_owned();
            rt.block_on(async move {
                let backend = SqliteBackend::open_in_memory().await.unwrap();
                backend.run_migrations().await.unwrap();
                let store = SqliteMerkleStore::new(backend.conn_handle(), tenant_owned);
                let store_arc: Arc<dyn TransparencyStore<AuditLeaf>> = Arc::new(store);
                // Keep `backend` alive for the closure's duration —
                // the SqliteMerkleStore only holds the conn_handle()
                // Arc clone, not the SqliteBackend itself.
                let _backend_keepalive = backend;
                f(store_arc)
            })
        }

        #[test]
        fn empty_store_tree_size_zero() {
            run_with_store("t-empty", |store| {
                assert_eq!(store.tree_size().unwrap(), 0);
                assert!(store.get(0).unwrap().is_none());
                assert!(store.leaf_hash(0).unwrap().is_none());
                assert!(store.all_leaf_hashes().unwrap().is_empty());
                assert!(store.latest_sth().unwrap().is_none());
            });
        }

        #[test]
        fn append_assigns_monotonic_indices() {
            run_with_store("t-mono", |store| {
                assert_eq!(store.append(make_test_leaf("e-1", 1, 100)).unwrap(), 0);
                assert_eq!(store.append(make_test_leaf("e-2", 2, 101)).unwrap(), 1);
                assert_eq!(store.append(make_test_leaf("e-3", 3, 102)).unwrap(), 2);
                assert_eq!(store.tree_size().unwrap(), 3);
            });
        }

        #[test]
        fn get_round_trip() {
            run_with_store("t-rt", |store| {
                let leaf = make_test_leaf("e-rt-1", 1, 1234);
                store.append(leaf.clone()).unwrap();
                let got = store.get(0).unwrap().expect("leaf present");
                assert_eq!(got.entry.entry_id, leaf.entry.entry_id);
                assert_eq!(got.chain_event_id, leaf.chain_event_id);
                assert_eq!(got.entry.payload, leaf.entry.payload);
            });
        }

        #[test]
        fn leaf_hash_stable_and_matches_canonical() {
            run_with_store("t-hash", |store| {
                let leaf = make_test_leaf("e-h-1", 1, 1);
                store.append(leaf.clone()).unwrap();
                let stored = store.leaf_hash(0).unwrap().unwrap();
                let canonical = <AuditLeaf as TransparencyLeaf>::canonical_bytes(&leaf).unwrap();
                assert_eq!(stored, hash_leaf(&canonical));
            });
        }

        #[test]
        fn tenants_do_not_cross_contaminate() {
            // Cross-tenant isolation needs two stores sharing one
            // backend; run_with_store only builds one, so we open the
            // backend directly.
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let backend = rt.block_on(async {
                let b = SqliteBackend::open_in_memory().await.unwrap();
                b.run_migrations().await.unwrap();
                b
            });
            let a: Arc<dyn TransparencyStore<AuditLeaf>> =
                Arc::new(SqliteMerkleStore::new(backend.conn_handle(), "tenant-A"));
            let b: Arc<dyn TransparencyStore<AuditLeaf>> =
                Arc::new(SqliteMerkleStore::new(backend.conn_handle(), "tenant-B"));
            // v62 (P8) — synchronous calls straight from the test thread.
            a.append(make_test_leaf("a-1", 1, 1)).unwrap();
            a.append(make_test_leaf("a-2", 2, 2)).unwrap();
            b.append(make_test_leaf("b-1", 1, 1)).unwrap();
            assert_eq!(a.tree_size().unwrap(), 2);
            assert_eq!(b.tree_size().unwrap(), 1);
            assert_eq!(b.get(0).unwrap().unwrap().entry.entry_id, "b-1");
            assert!(b.get(1).unwrap().is_none());
            drop(backend);
        }

        /// A composite (CC 2.6.1.7) test key from fixed seeds.
        fn composite_test_signer() -> ciris_crypto::composite::CompositeSigningKey {
            ciris_crypto::composite::CompositeSigningKey::from_seeds(&[0x51; 32], &[0x52; 32])
        }

        #[test]
        fn store_and_load_sth_round_trip() {
            run_with_store("t-sth", |store| {
                for i in 1..=3i64 {
                    store
                        .append(make_test_leaf(&format!("e-{i}"), i, i))
                        .unwrap();
                }
                // v62.0.0: Verify's own log signs the composite (CC 2.6.1.7);
                // the store keeps it as given.
                let signer = composite_test_signer();
                let sth = sign_head_sync(&store, "tenant:t-sth", &signer);
                assert_eq!(sth.tree_size, 3);
                assert!(sth.witness_signatures.is_empty());

                let stored = store
                    .latest_sth()
                    .unwrap()
                    .expect("STH persisted on store_sth");
                assert_eq!(stored.log_id, "tenant:t-sth");
                assert_eq!(stored.tree_size, sth.tree_size);
                assert_eq!(stored.root_hash, sth.root_hash);
                assert_eq!(
                    stored.signature, sth.signature,
                    "the composite signature bytes round-trip unchanged"
                );
            });
        }

        #[test]
        fn inclusion_proof_verifies_after_append() {
            use ciris_verify_core::transparency::verify_inclusion;
            run_with_store("t-incl", |store| {
                for i in 1..=5i64 {
                    store
                        .append(make_test_leaf(&format!("inc-{i}"), i, i))
                        .unwrap();
                }
                let log = TransparencyLog::<AuditLeaf>::for_log("tenant:t-incl", store.clone());
                for i in 0..5u64 {
                    let proof = log.inclusion_proof(i).unwrap();
                    assert!(
                        verify_inclusion(&proof),
                        "inclusion proof for leaf {i} must verify against the SQLite-stored leaf hash"
                    );
                }
            });
        }

        #[test]
        fn store_sth_idempotent_per_tree_size() {
            run_with_store("t-idem", |store| {
                store.append(make_test_leaf("e1", 1, 1)).unwrap();
                let signer = composite_test_signer();
                let first = sign_head_sync(&store, "tenant:t-idem", &signer);
                // Second sign_head at the same tree_size: ON CONFLICT
                // DO NOTHING swallows the duplicate.
                let _second = sign_head_sync(&store, "tenant:t-idem", &signer);
                let stored = store.latest_sth().unwrap().unwrap();
                assert_eq!(stored.tree_size, first.tree_size);
            });
        }

        #[test]
        fn empty_witness_vec_persists() {
            // Phase B reserved field — witness_signatures is always
            // empty until the witness protocol lands. Confirm the
            // JSON-array encoding round-trips an empty vec.
            run_with_store("t-witness", |store| {
                store.append(make_test_leaf("e1", 1, 1)).unwrap();
                let signer = composite_test_signer();
                let _ = sign_head_sync(&store, "tenant:t-witness", &signer);
                let stored = store.latest_sth().unwrap().unwrap();
                let empty: Vec<WitnessSignature> = Vec::new();
                assert_eq!(stored.witness_signatures.len(), empty.len());
            });
        }
    }

    // ───────── Postgres tests (gated by CIRIS_PERSIST_TEST_PG_URL) ──

    #[cfg(feature = "postgres")]
    mod postgres_tests {
        use super::*;
        use crate::audit::merkle_store::PgMerkleStore;
        use crate::store::backend::Backend;
        use crate::store::postgres::PostgresBackend;
        use ciris_verify_core::transparency::TransparencyLeaf;
        use std::sync::Arc;

        fn pg_dsn() -> Option<String> {
            crate::test_pg::dsn()
        }

        async fn clean_tenant(backend: &PostgresBackend, tenant: &str) {
            let client = backend.checkout().await.unwrap();
            client
                .execute(
                    "DELETE FROM cirislens.merkle_sth_log WHERE tenant_id = $1",
                    &[&tenant],
                )
                .await
                .unwrap();
            client
                .execute(
                    "DELETE FROM cirislens.merkle_leaves WHERE tenant_id = $1",
                    &[&tenant],
                )
                .await
                .unwrap();
        }

        /// Connect, migrate, clean the tenant. v62 (P8) — the store is async,
        /// so the tests `.await` it directly on their own runtime.
        async fn pg_backend(dsn: &str, tenants: &[&str]) -> Arc<PostgresBackend> {
            let backend = Arc::new(PostgresBackend::connect(dsn).await.unwrap());
            backend.run_migrations().await.unwrap();
            for t in tenants {
                clean_tenant(&backend, t).await;
            }
            backend
        }

        #[tokio::test(flavor = "multi_thread")]
        #[serial_test::serial(postgres)]
        async fn pg_empty_and_append_and_get() {
            let Some(dsn) = pg_dsn() else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let tenant = format!("merkle-empty-{}", uuid::Uuid::new_v4().simple());
            let backend = pg_backend(&dsn, &[&tenant]).await;
            let store = PgMerkleStore::new(backend.clone(), tenant.clone());
            assert_eq!(store.tree_size().await.unwrap(), 0);
            assert_eq!(
                store.append(make_test_leaf("pg-1", 1, 100)).await.unwrap(),
                0
            );
            assert_eq!(
                store.append(make_test_leaf("pg-2", 2, 101)).await.unwrap(),
                1
            );
            assert_eq!(store.tree_size().await.unwrap(), 2);
            let got = store.get(1).await.unwrap().unwrap();
            assert_eq!(got.entry.entry_id, "pg-2");
            assert_eq!(got.chain_event_id, 101);
            clean_tenant(&backend, &tenant).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        #[serial_test::serial(postgres)]
        async fn pg_leaf_hash_matches_local() {
            let Some(dsn) = pg_dsn() else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let tenant = format!("merkle-hash-{}", uuid::Uuid::new_v4().simple());
            let backend = pg_backend(&dsn, &[&tenant]).await;
            let store = PgMerkleStore::new(backend.clone(), tenant.clone());
            let leaf = make_test_leaf("pg-h-1", 1, 1);
            store.append(leaf.clone()).await.unwrap();
            let stored = store.leaf_hash(0).await.unwrap().unwrap();
            let canonical = <AuditLeaf as TransparencyLeaf>::canonical_bytes(&leaf).unwrap();
            assert_eq!(stored, hash_leaf(&canonical));
            clean_tenant(&backend, &tenant).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        #[serial_test::serial(postgres)]
        async fn pg_tenants_isolated() {
            let Some(dsn) = pg_dsn() else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let tenant_a = format!("merkle-iso-A-{}", uuid::Uuid::new_v4().simple());
            let tenant_b = format!("merkle-iso-B-{}", uuid::Uuid::new_v4().simple());
            let backend = pg_backend(&dsn, &[&tenant_a, &tenant_b]).await;
            let a = PgMerkleStore::new(backend.clone(), tenant_a.clone());
            let b = PgMerkleStore::new(backend.clone(), tenant_b.clone());
            a.append(make_test_leaf("a-1", 1, 1)).await.unwrap();
            a.append(make_test_leaf("a-2", 2, 2)).await.unwrap();
            b.append(make_test_leaf("b-1", 1, 1)).await.unwrap();
            assert_eq!(a.tree_size().await.unwrap(), 2);
            assert_eq!(b.tree_size().await.unwrap(), 1);
            assert_eq!(b.get(0).await.unwrap().unwrap().entry.entry_id, "b-1");
            clean_tenant(&backend, &tenant_a).await;
            clean_tenant(&backend, &tenant_b).await;
        }

        /// Sign the store's current head the way Verify's
        /// `TransparencyLog::sign_head` does (tree size, root, now, sign,
        /// store) — over the async store, with a composite test key (v62.0.0:
        /// the only form a head takes).
        async fn sign_head(store: &PgMerkleStore, log_id: &str) -> SignedTreeHead {
            let tree_size = store.tree_size().await.unwrap();
            let root_hash = store.root().await.unwrap();
            let timestamp = crate::verify::utc::to_verify(
                crate::federation::admission::truncate_to_substrate_resolution(Utc::now()),
            )
            .unwrap();
            let signing_bytes =
                SignedTreeHead::signing_bytes(log_id, tree_size, &root_hash, timestamp);
            let signer =
                ciris_crypto::composite::CompositeSigningKey::from_seeds(&[0x51; 32], &[0x52; 32]);
            let sth = SignedTreeHead {
                log_id: log_id.to_owned(),
                tree_size,
                root_hash,
                timestamp,
                signature: signer.sign(&signing_bytes).unwrap(),
                witness_signatures: Vec::new(),
            };
            store.store_sth(&sth).await.unwrap();
            sth
        }

        // Mock signers (same as SQLite tests).

        #[tokio::test(flavor = "multi_thread")]
        #[serial_test::serial(postgres)]
        async fn pg_sth_round_trip_with_transparency_log() {
            use ciris_verify_core::transparency::verify_inclusion;
            let Some(dsn) = pg_dsn() else {
                eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            let tenant = format!("merkle-sth-{}", uuid::Uuid::new_v4().simple());
            let backend = pg_backend(&dsn, &[&tenant]).await;
            let store = PgMerkleStore::new(backend.clone(), tenant.clone());
            for i in 1..=3i64 {
                store
                    .append(make_test_leaf(&format!("pg-s-{i}"), i, i))
                    .await
                    .unwrap();
            }
            let log_id = format!("tenant:{tenant}");
            let sth = sign_head(&store, &log_id).await;
            assert_eq!(sth.tree_size, 3);
            let stored = store.latest_sth().await.unwrap().unwrap();
            assert_eq!(stored.log_id, log_id);
            assert_eq!(stored.tree_size, sth.tree_size);
            assert_eq!(stored.root_hash, sth.root_hash);

            let proof = store.inclusion_proof(1).await.unwrap();
            assert!(verify_inclusion(&proof));
            assert_eq!(proof.root, sth.root_hash);
            clean_tenant(&backend, &tenant).await;
        }
    }
}
