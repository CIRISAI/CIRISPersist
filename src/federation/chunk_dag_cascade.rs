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

/// v52.0.0 (CIRISPersist#954) — the domain-separation label of a nested
/// manifest CHILD's AAD. Distinct from [`CHUNK_AAD_DOMAIN`], so a child never
/// opens as a chunk and a chunk never opens as a child.
pub const MANIFEST_CHILD_AAD_DOMAIN: &[u8] = b"ciris-persist:manifest-child:v1";

/// v52.0.0 (#954) — **a v3 child's associated data is its index in its
/// stream's root**: the construction of [`chunk_aad`] under
/// [`MANIFEST_CHILD_AAD_DOMAIN`], with the child's index where a chunk has
/// its `seq`. A child moved to another index, lifted into another stream's
/// DAG, or presented as a chunk fails to open.
#[must_use]
pub fn manifest_child_aad(caller_aad: Option<&[u8]>, stream_id: &str, index: u64) -> Vec<u8> {
    let caller = caller_aad.unwrap_or(&[]);
    let mut out = Vec::with_capacity(
        MANIFEST_CHILD_AAD_DOMAIN.len() + 8 + caller.len() + 8 + stream_id.len() + 8,
    );
    out.extend_from_slice(MANIFEST_CHILD_AAD_DOMAIN);
    out.extend_from_slice(&(caller.len() as u64).to_be_bytes());
    out.extend_from_slice(caller);
    out.extend_from_slice(&(stream_id.len() as u64).to_be_bytes());
    out.extend_from_slice(stream_id.as_bytes());
    out.extend_from_slice(&index.to_be_bytes());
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

/// v55.0.0 (CIRISPersist#981) — what `register_stream_epoch_dek` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredStreamEpoch {
    /// The stream.
    pub stream_id: String,
    /// The epoch whose DEK the caller supplied.
    pub epoch: u64,
    /// The tier the stream's chunks are recorded at.
    pub tier: CryptoTier,
    /// Occurrences granted a wrap of the DEK.
    pub granted: Vec<String>,
    /// Occurrences fail-secure excluded (no valid `encryption_pubkeys`).
    pub excluded: Vec<String>,
    /// The same fan-out by roster MEMBER.
    pub roster: RosterPartition,
    /// The stream-axis rows the caller emits (`None` when no new wrap was
    /// written).
    pub key_grant_emission: Option<crate::federation::key_grant::KeyGrantAxis>,
    /// v60.1.0 (CIRISPersist#1069) — `true` when `(stream_id, epoch)`
    /// already held THIS DEK: an idempotent re-supply. Nothing was written
    /// (no terminator, no DEK row, no wrap), `granted` / `excluded` /
    /// `roster` are empty and `key_grant_emission` is `None`.
    pub already_registered: bool,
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

/// v55.0.0 — an epoch terminator's storage seq, for adopters that seal or
/// open a terminator themselves (`stream_seal::seal_stream_chunk` /
/// `open_stream_chunk`).
pub use orchestrate::{terminator_seq, TERMINATOR_SEQ_BASE};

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

    /// v54.0.0 (#992) — the append door's seal: the PUBLIC
    /// [`seal_stream_chunk`](crate::federation::stream_seal::seal_stream_chunk),
    /// so a stored chunk and a producer-sealed one are one construction (the
    /// STREAM nonce at `slot`, the AAD `chunk_aad(caller_aad, stream_id,
    /// storage_seq)` built inside it).
    fn seal_stored_stream_chunk(
        dek: &[u8; 32],
        stream_id: &str,
        epoch: u64,
        slot: crate::federation::StreamKeySlot,
        caller_aad: Option<&[u8]>,
        storage_seq: u64,
        plaintext: &[u8],
    ) -> Result<AtRestEnvelope, BlobError> {
        crate::federation::stream_seal::seal_stream_chunk(
            dek,
            stream_id,
            epoch,
            slot.counter,
            slot.last,
            caller_aad,
            storage_seq,
            plaintext,
        )
        .map_err(|e| BlobError::Backend(e.to_string()))
    }

    /// v53.0.0 (#969, CC 5.3.3.1), v54.0.0 (#992) — the read door's open of a
    /// stream-keyed chunk: the PUBLIC
    /// [`open_stream_chunk`](crate::federation::stream_seal::open_stream_chunk)
    /// (the stored nonce must BE the stream epoch's STREAM nonce — a prefix
    /// that does not belong to this DEK, stream and epoch fails closed before
    /// the open — then the open under the position-bound AAD), with its
    /// refusals named by the chunk. Returns the plaintext and the slot, for
    /// the caller's per-epoch structure check.
    pub(crate) fn open_stream_keyed_chunk(
        dek: &[u8; 32],
        stream_id: &str,
        epoch: u64,
        chunk_sha: &[u8; 32],
        envelope: &AtRestEnvelope,
        caller_aad: Option<&[u8]>,
        storage_seq: u64,
    ) -> Result<(Vec<u8>, crate::federation::StreamKeySlot), BlobError> {
        use crate::federation::stream_seal::StreamSealError;
        let refuse = |why: &str| {
            BlobError::Backend(format!(
                "stream chunk {} {why} (CC 5.3.3.1; CIRISPersist#969)",
                hex::encode(chunk_sha)
            ))
        };
        crate::federation::stream_seal::open_stream_chunk(
            dek,
            stream_id,
            epoch,
            caller_aad,
            storage_seq,
            envelope,
        )
        .map_err(|e| match e {
            StreamSealError::NotAStreamNonce => {
                refuse("carries a nonce whose flag byte is not a STREAM flag")
            }
            StreamSealError::NotThisStreamsNonce => {
                refuse("carries a nonce that is not the STREAM nonce of its stream, epoch and DEK")
            }
            // #842 — the authorized viewer's open failing under the data
            // presented is the typed crypto-class refusal, as on every other
            // sealed row.
            StreamSealError::DidNotOpen(e) => {
                crate::federation::at_rest_cascade::open_err(chunk_sha, |e| {
                    BlobError::Backend(format!("stream chunk did not open ({e})"))
                })(e)
            }
            StreamSealError::Seal(e) => BlobError::Backend(e.to_string()),
        })
    }

    /// v53.0.0 (#969) — the first `seq` persist reserves for epoch
    /// terminators. A terminator's position is persist's own act — the roll
    /// is — so it is allocated by persist, not taken from the producer:
    /// epoch E's terminator sits at `TERMINATOR_SEQ_BASE + E`. It sorts after
    /// every data chunk (a producer's seq is refused at or above the base),
    /// so in seq order each epoch's terminator is its final chunk, and a
    /// manifest's positions stay strictly increasing. `2^62` keeps every
    /// position inside the index's signed 64-bit column.
    ///
    /// v55.0.0 (public for adopters) — use [`terminator_seq`] for an epoch's
    /// terminator position; do not hand-copy 2^62.
    pub const TERMINATOR_SEQ_BASE: u64 = 1 << 62;

    /// The storage seq of epoch `epoch`'s terminator: the `storage_seq`
    /// argument to [`seal_stream_chunk`](crate::federation::stream_seal::seal_stream_chunk)
    /// / [`open_stream_chunk`](crate::federation::stream_seal::open_stream_chunk)
    /// for a terminator. Do not hand-copy 2^62.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for an epoch past the terminator range.
    pub fn terminator_seq(epoch: u64) -> Result<u64, BlobError> {
        TERMINATOR_SEQ_BASE
            .checked_add(epoch)
            .filter(|s| i64::try_from(*s).is_ok())
            .ok_or_else(|| {
                BlobError::InvalidArgument(format!(
                    "stream epoch {epoch} is past the terminator range (CIRISPersist#969)"
                ))
            })
    }

    // ── the seal door ────────────────────────────────────────────────────

    // ── the sealed-DAG adopt (v51.3.0, CIRISPersist#947) ─────────────────

    /// One chunk of an opened sealed manifest, as the puller needs it: the
    /// CIPHERTEXT address to fetch by, the plaintext size, the position to
    /// adopt it at.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    pub struct SealedManifestChunk {
        /// The chunk's content address (over its CIPHERTEXT): fetch by this.
        pub sha256_hex: String,
        /// The chunk's PLAINTEXT size — `plaintext_size` at the adopt.
        pub size: u32,
        /// The chunk's position in the stream — adopt it at `(stream_id, seq)`.
        pub seq: u64,
        /// v53.0.0 (#969) — the epoch to adopt it at: `Some` for a v4
        /// (stream-keyed) manifest, whose reader opens the chunk under the
        /// stream grant of this epoch; `None` for a v2 one.
        pub epoch: Option<u64>,
    }

    /// `Engine::open_sealed_manifest_as` — a sealed DAG's manifest, opened for
    /// an authorized viewer: the chunk list to fetch and adopt, the stream to
    /// adopt it under, and the three bounds the puller checks BEFORE it
    /// fetches (per-chunk inline cap, whole-read cap, chunk-count cap).
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    pub struct SealedManifestView {
        /// The manifest's address (the DAG's address).
        pub sha256_hex: String,
        /// `inline` for a manifest adopted and not yet promoted; `chunk_dag`
        /// once promoted, or at the origin.
        pub storage_kind: String,
        /// The row's recorded crypto tier (`invisible_encrypted` / `community_dek`).
        pub tier: String,
        /// The stream the chunks belong to — the `stream_id` to adopt them under.
        pub stream_id: String,
        /// The file's plaintext size (the sum of the chunks' sizes).
        pub total_size: u64,
        /// The manifest's schema version: `2` (every chunk listed here) or
        /// `3` (a nested root: `chunks` is EMPTY and the chunks are in
        /// `children`, each opened with `open_sealed_manifest_page_as`).
        pub version: u32,
        /// The chunks, in stream order (v2). Empty for a v3 root.
        pub chunks: Vec<SealedManifestChunk>,
        /// v52.0.0 (#954) — a v3 root's children, in order. Empty for v2.
        pub children: Vec<SealedManifestChildRef>,
        /// This node's inline cap: a chunk envelope above it is refused at the adopt.
        pub inline_bytes_cap: u64,
        /// The whole-read cap: a file above it is read by range only.
        pub whole_read_cap_bytes: u64,
        /// The chunk-count cap.
        pub max_chunks: u64,
    }

    /// v52.0.0 (#954) — one child of a v3 root, as the puller needs it: the
    /// child row's address to fetch by and adopt with
    /// `adopt_sealed_manifest_child`, and the run of chunks it lists.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    pub struct SealedManifestChildRef {
        /// The child's index in the root.
        pub index: u64,
        /// The child row's content address (over its sealed envelope).
        pub sha256_hex: String,
        /// The first chunk's `seq`.
        pub first_seq: u64,
        /// The last chunk's `seq`.
        pub last_seq: u64,
        /// How many chunks the child lists.
        pub chunk_count: u64,
        /// The child's plaintext total.
        pub size: u64,
    }

    /// `Engine::promote_adopted_manifest_to_dag`'s answer.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    pub struct DagPromotion {
        /// The manifest's address (the DAG's address).
        pub sha256_hex: String,
        /// `false` when the row was already a `chunk_dag` (idempotent).
        pub promoted: bool,
        /// The chunks the manifest names, all held.
        pub chunk_count: u64,
        /// The file's plaintext size.
        pub total_size: u64,
        /// v55.0.0 (CIRISPersist#951) — `true` when THIS call emitted the
        /// DAG's holding claim (`AdoptDisposition::Announce`, every chunk
        /// held). Always `false` under `LocalOnly`.
        pub announced: bool,
    }

    /// v54.0.0 (CIRISPersist#994) — what one
    /// [`backfill_dag_chunk_links`] pass did. Counts are manifests.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub struct DagLinkBackfillReport {
        /// `chunk_dag` manifests with no V176 relation that the pass examined.
        pub scanned: u64,
        /// Manifests that gained exactly their chunks.
        pub linked: u64,
        /// Manifests this node cannot open: not granted to it, or sealed under
        /// associated data only a viewer holds (an edge file pointer's
        /// `content_aad`). They stay link-less (Edge keeps its fallback) until
        /// a viewer promotes them again.
        pub skipped_no_key: u64,
        /// Manifests whose stream no longer holds exactly their chunks (an
        /// evicted or re-used stream), or that are not a positioned manifest:
        /// never mis-linked.
        pub skipped_stream_mismatch: u64,
        /// The pass stopped at its manifest cap with more to scan.
        pub truncated: bool,
    }

    /// v53.0.0 (CIRISPersist#969) — one key a viewer lacks, as
    /// [`sealed_dag_readiness_for_viewer`] names it.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    #[serde(tag = "axis", rename_all = "snake_case")]
    pub enum MissingChunkKey {
        /// A legacy chunk's own content grant.
        Content {
            /// The chunk's position.
            seq: u64,
            /// The chunk's content address, hex.
            chunk_sha256: String,
        },
        /// A stream epoch's grant, covering the chunks `seq_from ..= seq_to`
        /// of the DAG at that epoch.
        Stream {
            /// The stream.
            stream_id: String,
            /// The epoch.
            epoch: u64,
            /// The first chunk of the DAG at this epoch.
            seq_from: u64,
            /// The last chunk of the DAG at this epoch.
            seq_to: u64,
        },
        /// A v3 root's child manifest the viewer holds no grant on.
        Child {
            /// The child's index in the root.
            index: u64,
            /// The child row's content address, hex.
            child_sha256: String,
        },
    }

    /// v53.0.0 (CIRISPersist#969) — **can `viewer` read this sealed DAG on
    /// this node now, and if not, what is missing** — answered from the
    /// index and grant rows, without opening any chunk.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    pub struct SealedDagReadiness {
        /// The DAG's address.
        pub sha256_hex: String,
        /// `stream_epoch` (v4) or `content` (per-chunk keys, legacy).
        pub chunk_keys: &'static str,
        /// Every chunk (and v3 child) the manifest names is held here.
        pub held: bool,
        /// `held` and nothing `missing`: a whole read would open every chunk.
        pub readable: bool,
        /// The keys the viewer lacks: per EPOCH for a stream-keyed DAG
        /// (O(epochs)), per chunk for a legacy one.
        pub missing: Vec<MissingChunkKey>,
        /// The chunks (`seq`) not held here, so a host knows what to fetch.
        pub not_held: Vec<u64>,
    }

    /// v53.0.0 (CIRISPersist#963 / #942, CC 3.1.3.3) — what a held row is,
    /// as a custody `here` must know it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DagHolding {
        /// The row is a whole blob (or no row is held): its row is the copy.
        NotADag,
        /// A chunk DAG whose every chunk (and v3 child) is held here.
        Complete,
        /// A chunk DAG this node holds only part of: `not_held` names the
        /// chunks (`seq`) missing here.
        Incomplete {
            /// The chunks not held here.
            not_held: Vec<u64>,
        },
        /// A row recorded `chunk_dag` whose manifest `holder_key_id` cannot
        /// open, so whether every chunk is held cannot be asked.
        Unverifiable,
    }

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

    /// What one sealed read remembers across its chunks: the community epochs
    /// already authorized (I38), the stream-epoch DEKs already recovered
    /// (#969 — one recovery per epoch, not per chunk), and the STREAM slots
    /// opened, in order, for the whole read's structure check.
    #[derive(Default)]
    pub(crate) struct ChunkReadMemo {
        community_epochs: std::collections::HashSet<(String, String, u64)>,
        stream_deks: std::collections::HashMap<(String, u64), [u8; 32]>,
        stream_slots: Vec<(u64, u64, crate::federation::StreamKeySlot)>,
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

    /// What [`write_legacy_v2_dag`] wrote: the identifiers a consumer pulls by.
    #[derive(Debug, Clone)]
    pub struct LegacyV2Dag {
        /// The DAG's content address: the sealed v2 manifest's sha256.
        pub manifest_sha256: [u8; 32],
        /// Each chunk's content address (of its ciphertext), in `seq` order.
        pub chunk_sha256: Vec<[u8; 32]>,
        /// The file's plaintext: the chunks concatenated.
        pub plaintext: Vec<u8>,
    }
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
