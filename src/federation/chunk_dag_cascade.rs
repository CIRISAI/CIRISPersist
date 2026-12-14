//! `FSD/BLOB_ENCRYPTION_AT_REST.md` §12 — **chunked content under the
//! envelope** (CIRISPersist#832).
//!
//! §10 sealed a whole body under one envelope; `V4_1_STREAMING_SUBSTRATE.md`
//! made a body many rows. This module is the crossing:
//!
//! - **a chunk is a whole blob** — its own `AtRestEnvelope`, content-addressed
//!   by its CIPHERTEXT, its row recording the tier the door resolved;
//! - **the manifest is sealed under the same DEK** (`ChunkManifest` v2:
//!   ciphertext shas, PLAINTEXT sizes), so the `chunk_dag` row carries
//!   `crypto_tier` like any other row and the door / reader dispatch on the
//!   column, never on bytes (I2);
//! - **the seal door checks the chunk ROWS** — a DAG whose chunks are not all
//!   at its tier is refused (I32);
//! - **reads authorize first, then open per chunk** — the decrypting range
//!   read maps a plaintext range to a chunk set and seeks in O(segment) (I34);
//! - **the transfer path never decrypts** (I36, a from-disk gate).
//!
//! The doors are free functions in [`orchestrate`] shared by the Engine and
//! the PyO3 surface. The storage floor they reach
//! (`put_blob_chunk_with_scope`, `seal_stream_with_scope`) takes a
//! `StorageFloor` token, unconstructible outside the crate (I22); I14 lists
//! this file as the floor's only permitted caller.
//!
//! v62.0.3 (CIRISPersist#1283) — the v61 doors are gone; what stays here is
//! the chunk AAD, the STREAM-nonce seal and open, and the types hosts read.
//! A large file's chunks are kept, read, gated and cut by
//! [`crate::ask::chunks`]. The decisions the v61 cascade made (the roster a
//! stream epoch's DEK was wrapped to, when an epoch rolls, the per-epoch
//! structure and STH checks at the seal) were deleted here: the Kernel's
//! blob gates and the caller's stream-epoch key answer them now.

use crate::federation::blobs::{BlobBody, BlobError, BlobStorage, RosterPartition};
use crate::federation::types::cohort_scope::CryptoTier;

/// §12.4 — the largest content the WHOLE-read door (`read_any_for_viewer`)
/// will materialize for a DAG: 64 MiB, i.e. 64 chunks at the 1 MiB inline
/// cap. Above it the door refuses with `InvalidArgument` naming this cap and
/// the range door — a video is read by range, never assembled whole inside a
/// request handler. A judgement, recorded in §12.4.
pub const DAG_WHOLE_READ_CAP_BYTES: u64 = 64 * 1024 * 1024;

/// #838 (§12.10) — the domain-separation label of a chunk's AAD.
pub const CHUNK_AAD_DOMAIN: &[u8] = b"ciris-persist:chunk:v1";

/// #838 (§12.10) — **a chunk's associated data is its position.** The bytes
/// every sealed chunk is bound to at write and every reader rebuilds:
///
/// ```text
/// "ciris-persist:chunk:v1"
///   ‖ u64_be(len(caller_aad)) ‖ caller_aad      (absent ⇒ length 0)
///   ‖ u64_be(len(stream_id))  ‖ stream_id       (UTF-8)
///   ‖ u64_be(seq)
/// ```
///
/// Domain-separated (a chunk's AAD can never collide with a caller's own
/// bytes on a whole blob or a manifest) and length-prefixed (no boundary
/// ambiguity between the caller's data and the stream id). Pure, no backend
/// `cfg`; its bytes are pinned by `tests::chunk_aad_bytes_are_pinned`. The
/// manifest's own AAD stays the caller's — it has no position.
#[must_use]
pub fn chunk_aad(caller_aad: Option<&[u8]>, stream_id: &str, seq: u64) -> Vec<u8> {
    let caller = caller_aad.unwrap_or(&[]);
    let mut out =
        Vec::with_capacity(CHUNK_AAD_DOMAIN.len() + 8 + caller.len() + 8 + stream_id.len() + 8);
    out.extend_from_slice(CHUNK_AAD_DOMAIN);
    out.extend_from_slice(&(caller.len() as u64).to_be_bytes());
    out.extend_from_slice(caller);
    out.extend_from_slice(&(stream_id.len() as u64).to_be_bytes());
    out.extend_from_slice(stream_id.as_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out
}

/// v52.0.0 (CIRISPersist#954) — what `Engine::abandon_stream` did.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize)]
pub struct AbandonReport {
    /// The stream was already abandoned; nothing was done (idempotent).
    pub already: bool,
    /// Index rows deleted.
    pub chunks_dropped: u64,
    /// Stored bytes of the sealed chunk rows evicted.
    pub bytes_evicted: u64,
}

/// What `put_blob_chunk_scoped` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutChunkScopedResult {
    /// The chunk row's content address — of the CIPHERTEXT at a sealed tier.
    pub chunk_sha256: [u8; 32],
    /// The tier the door resolved from the directory.
    pub tier: CryptoTier,
    /// The community DEK epoch the chunk was sealed under (community tiers).
    pub epoch: Option<u64>,
    /// Occurrences granted a wrap of the DEK.
    pub granted: Vec<String>,
    /// Occurrences fail-secure excluded (no valid `encryption_pubkeys`).
    pub excluded: Vec<String>,
    /// #843 (§12.11, I54) — the same fan-out by roster MEMBER. Empty at
    /// the plaintext tier.
    pub roster: RosterPartition,
    /// #848 (§14) — the `KeyGrant` set the door emits after this append, if
    /// the fan-out changed (see `PutBlobScopedResult::key_grant_emission`).
    pub key_grant_emission: Option<crate::federation::key_grant::KeyGrantAxis>,
}

impl PutChunkScopedResult {
    /// #843 — can NOBODY read this chunk? `false` at the plaintext tier;
    /// otherwise a roster fact.
    #[must_use]
    pub fn readable_by_nobody(&self) -> bool {
        self.tier != CryptoTier::Plaintext && self.roster.readable_by_nobody()
    }
}

/// What `seal_stream_scoped` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealStreamScopedResult {
    /// The DAG's content address — of the sealed manifest bytes at a sealed
    /// tier, of the JCS manifest at `Plaintext`.
    pub manifest_sha256: [u8; 32],
    /// The tier the door resolved.
    pub tier: CryptoTier,
    /// The community DEK epoch the manifest was sealed under.
    pub epoch: Option<u64>,
    /// How many chunks the manifest lists.
    pub chunk_count: u64,
    /// The DAG's PLAINTEXT total.
    pub total_size: u64,
    /// Occurrences granted a wrap of the manifest's DEK.
    pub granted: Vec<String>,
    /// Occurrences fail-secure excluded.
    pub excluded: Vec<String>,
    /// #843 (§12.11, I54) — the same fan-out by roster MEMBER. Empty at
    /// the plaintext tier.
    pub roster: RosterPartition,
    /// #848 (§14) — the `KeyGrant` set the door emits after this seal, if
    /// the fan-out changed (see `PutBlobScopedResult::key_grant_emission`).
    pub key_grant_emission: Option<crate::federation::key_grant::KeyGrantAxis>,
    /// v51.0.0 (#923 amendment 2, D9) — the chunk rows the seal granted to
    /// the stream's one access set that lacked it (a self/family stream
    /// written across an occurrence change). Each is a content-axis key-grant
    /// set the caller emits, as it emits [`Self::key_grant_emission`].
    pub chunk_key_grant_emissions: Vec<crate::federation::key_grant::KeyGrantAxis>,
    /// v53.0.0 (CIRISPersist#969) — the stream epochs the seal wrapped to a
    /// recipient that lacked them: one stream-axis set per such epoch, which
    /// the caller emits beside [`Self::key_grant_emission`]. A stream-keyed
    /// DAG's [`Self::chunk_key_grant_emissions`] is empty.
    pub stream_key_grant_emissions: Vec<crate::federation::key_grant::KeyGrantAxis>,
}

impl SealStreamScopedResult {
    /// #843 — can NOBODY read this DAG's manifest? `false` at the plaintext
    /// tier; otherwise a roster fact.
    #[must_use]
    pub fn readable_by_nobody(&self) -> bool {
        self.tier != CryptoTier::Plaintext && self.roster.readable_by_nobody()
    }
}

/// The doors and the reads. Free functions over any backend that is both a
/// `FederationDirectory` and a `BlobStorage`, so the Engine and PyO3 share
/// one body.
pub mod orchestrate {
    use super::*;

    use crate::federation::at_rest_cascade::{
        seal, unwrap_dek_for_persist, AtRestEnvelope, AtRestError,
    };
    use crate::federation::blobs::{
        ChunkManifest, ChunkRef, ManifestChildRef, ManifestChildRow, NestedManifest,
        StreamChunkRef, CHUNK_MANIFEST_VERSION, CHUNK_MANIFEST_VERSION_SEALED,
    };
    use crate::federation::FederationDirectory;
    use sha2::{Digest, Sha256};

    fn map_at_rest_err(e: AtRestError) -> BlobError {
        BlobError::Backend(e.to_string())
    }

    // ── the stream-epoch DEK (v53.0.0, CIRISPersist#969) ────────────────

    // ── the seal door ────────────────────────────────────────────────────

    // ── the sealed-DAG adopt (v51.3.0, CIRISPersist#947) ─────────────────

    // ── the reads ────────────────────────────────────────────────────────

    /// v53.0.0 (CIRISPersist#969) — which keys sealed a chunk, as the reader
    /// knows it: from the manifest (`PerChunk` for v2, `StreamEpoch` for v4,
    /// with the epoch the manifest names), or — for a live chunk read by
    /// position, before any manifest exists — `Live` with the index row's
    /// epoch: a per-chunk grant if the viewer holds one (a pre-#969 stream),
    /// else the stream grant of that epoch.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum ChunkKeys {
        /// A legacy chunk: its own DEK and grants.
        PerChunk,
        /// A stream-keyed chunk at this epoch (a v4 manifest says so).
        StreamEpoch(u64),
        /// A live chunk at this index-row epoch: per-chunk if granted, else
        /// stream-keyed.
        Live(u64),
    }

    /// Where a chunk sits and how the read reached it.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct ChunkPos<'a> {
        /// The stream the chunk was sealed in.
        pub stream_id: &'a str,
        /// Its position.
        pub seq: u64,
        /// v54.0.0 (#992) — the caller's associated data. The chunk's
        /// position-bound AAD is `chunk_aad(caller_aad, stream_id, seq)`,
        /// built from this position in ONE place, never passed beside it.
        pub caller_aad: Option<&'a [u8]>,
        /// Which keys sealed it.
        pub keys: ChunkKeys,
        /// The viewer was authorized on the DAG's manifest: a missing chunk
        /// key is then the typed, RETRYABLE refusal naming the key (sets may
        /// still be arriving), never the stranger's `NotGranted`.
        pub dag_authorized: bool,
    }
}

/// v53.0.0 (CIRISPersist#969) — **test-only: write a legacy (manifest v2,
/// per-chunk-keyed) sealed DAG the way v52 wrote it**, so a consumer crate can
/// test the pull of an old-format file END TO END. v53 seals every new
/// self/family stream under one key per (stream, epoch) (manifest v4); v52's
/// files stay readable forever, but after v53 no public door writes one. This
/// is the one v2 writer: persist's own witnesses (I315, I314c) call it too.
///
/// Compiled only under `test` or the `test-anchor` feature (never in a
/// published wheel; Edge's dev-dependency enables `ciris-persist/test-anchor`).
#[cfg(all(
    any(test, feature = "test-anchor"),
    any(feature = "postgres", feature = "sqlite")
))]
pub mod test_support {
    use crate::federation::blobs::{BlobBody, BlobError, BlobStorage};
    use crate::federation::types::cohort_scope::CryptoTier;
    use crate::federation::{FederationDirectory, StorageFloor, StreamClaim};
}

/// §12.7 — the falsifiable invariants, one `exercise_*` body per row,
/// registered in BOTH `store::sqlite` and `store::postgres` tests.
#[cfg(any(test, feature = "test-anchor"))]
#[allow(dead_code)]
pub mod invariants {

    use crate::federation::at_rest_cascade::{AtRestEnvelope, AT_REST_ENVELOPE_OVERHEAD};
    use crate::federation::blobs::BlobBody;
    use crate::federation::types::cohort_scope::{CryptoTier, COMMUNITY, SELF};
    use crate::federation::{BlobError, BlobRange, BlobStorage, FederationDirectory};

    fn sha(bytes: &[u8]) -> [u8; 32] {
        use sha2::Digest as _;
        sha2::Sha256::digest(bytes).into()
    }

    /// Deterministic, non-trivial segment bytes so a boundary error shows
    /// as a content mismatch rather than a length one.
    fn segment(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| {
                (i as u32)
                    .wrapping_mul(2654435761)
                    .wrapping_add(seed as u32) as u8
            })
            .collect()
    }

    fn sign_stream_sth(
        signer: &ciris_crypto::composite::CompositeSigningKey,
        stream_id: &str,
        chunk_hashes: &[[u8; 32]],
        tree_size: u64,
    ) -> ciris_verify_core::transparency::SignedTreeHead {
        use crate::federation::stream_sth::StreamChunkLeaf;
        use ciris_verify_core::transparency::{InMemoryTransparencyStore, TransparencyStore};
        let store: InMemoryTransparencyStore<StreamChunkLeaf> =
            InMemoryTransparencyStore::new(None);
        for sha in &chunk_hashes[..tree_size as usize] {
            store.append(StreamChunkLeaf::new(*sha)).unwrap();
        }
        let root_hash = store.root().unwrap();
        let log_id = crate::federation::stream_sth::log_id_for_stream(stream_id);
        let timestamp = crate::verify::utc::to_verify(crate::host::clock::now()).unwrap();
        let signing_bytes = ciris_verify_core::transparency::SignedTreeHead::signing_bytes(
            &log_id, tree_size, &root_hash, timestamp,
        );
        // v62.0.0: the earlier (bound-hybrid) form, as the stored bytes.
        let signature = signer.sign(&signing_bytes).unwrap();
        ciris_verify_core::transparency::SignedTreeHead {
            log_id,
            tree_size,
            root_hash,
            timestamp,
            signature,
            witness_signatures: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    /// **I2750** (v62.0.0, E6-fix4, CC 2.6.1.1) — **one writer, one id.**
    /// A composite LocalSigner is the same writer whether a door holds it
    /// directly (the seal door) or through its `HardwareSigner` adapter (the
    /// append and DEK doors): `signing::Writer::key_id` names it by its
    /// identity-ref at both, so its own seal is never "another writer".
    /// Backend-free; the sqlite and postgres runs of I32–I42 carry it
    /// through the doors.
    #[test]
    fn i2750_a_writer_has_one_id_at_every_door() {
        // The ML-DSA-65 half overflows the 2 MB test-thread stack in debug
        // builds: the body runs on a 32 MiB thread with its own runtime (the
        // `pg_run_big_stack` pattern, store/postgres.rs).
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(i2750_body());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    async fn i2750_body() {
        use crate::signing::{LocalSignerHardwareAdapter, Writer};
        let local = crate::federation::tier_ingest::test_support::local_signer("i2750-writer");
        let adapter = LocalSignerHardwareAdapter::new(local.clone());
        let kid = local.federation_id().await;
        assert!(
            kid.starts_with("urn:ietf:params:oauth:ckt:sha-256:"),
            "I2750: a composite signer is named by its identity-ref: {kid}"
        );
        assert_eq!(Writer::from(&*local).key_id().await.unwrap(), kid);
        assert_eq!(Writer::from(&adapter).key_id().await.unwrap(), kid);
        assert_eq!(
            Writer::of(Some(&*local), &adapter).key_id().await.unwrap(),
            kid,
            "I2750: an engine with a LocalSigner writes as it"
        );
        // A bare hardware writer (no LocalSigner behind it) keeps the
        // derived id: it can append, but never seal (§20.5 hybrid-only).
        let bare: &dyn ciris_keyring::HardwareSigner = &adapter;
        assert_eq!(
            Writer::from(bare).key_id().await.unwrap(),
            local.derived_key_id()
        );
    }

    /// #838 (§12.10) — **the chunk AAD's bytes are pinned.** Domain label,
    /// u64-BE length-prefixed caller data (absent ⇒ 0), u64-BE
    /// length-prefixed stream id, u64-BE seq. A change here changes what
    /// every sealed chunk opens under; the FSD's layout is this test.
    #[test]
    fn chunk_aad_bytes_are_pinned() {
        use super::chunk_aad;
        let mut want = b"ciris-persist:chunk:v1".to_vec();
        want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 3]);
        want.extend_from_slice(b"row");
        want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 4]);
        want.extend_from_slice(b"s-01");
        want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 2]);
        assert_eq!(chunk_aad(Some(b"row"), "s-01", 258), want);
        // No caller data: a zero length, then the position.
        let mut want = b"ciris-persist:chunk:v1".to_vec();
        want.extend_from_slice(&[0; 8]);
        want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        want.extend_from_slice(b"x");
        want.extend_from_slice(&[0; 8]);
        assert_eq!(chunk_aad(None, "x", 0), want);
        assert_eq!(chunk_aad(None, "x", 0), chunk_aad(Some(b""), "x", 0));
        // Length prefixes keep the boundary: (caller "ab", stream "c") and
        // (caller "a", stream "bc") are different bytes.
        assert_ne!(
            chunk_aad(Some(b"ab"), "c", 0),
            chunk_aad(Some(b"a"), "bc", 0)
        );
        assert_ne!(chunk_aad(None, "s", 0), chunk_aad(None, "s", 1));
        assert_ne!(chunk_aad(None, "s", 0), chunk_aad(None, "t", 0));
    }
}
