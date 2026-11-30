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
    use crate::federation::at_rest_cascade::orchestrate::{
        authorize_viewer_by_tier, read_for_viewer_sealed,
    };
    use crate::federation::at_rest_cascade::{
        fresh_dek, seal, sealed_plaintext_len, unwrap_dek_for_persist, AtRestEnvelope, AtRestError,
        PERSIST_SELF_RECIPIENT,
    };
    use crate::federation::blobs::{
        BlobHead, ChunkManifest, ChunkRef, EpochBinding, ManifestChildRef, ManifestChildRow,
        ManifestRowSpec, NestedManifest, ParsedManifest, StreamChunkRef, StreamClaim,
        CHUNK_MANIFEST_VERSION, CHUNK_MANIFEST_VERSION_SEALED,
    };
    use crate::federation::community_dek::orchestrate::{
        open_community_row_for_viewer, read_for_community_viewer_sealed,
    };
    use crate::federation::{FederationDirectory, StorageFloor};
    use sha2::{Digest, Sha256};

    fn map_at_rest_err(e: AtRestError) -> BlobError {
        BlobError::Backend(e.to_string())
    }

    /// How many times a community write re-seals under a fresher epoch
    /// when a rotation lands between reading the pointer and binding
    /// (§11.4 / I17). The same bound the whole-blob cascade uses.
    const EPOCH_RACE_ATTEMPTS: usize = 3;

    // ── the chunk door ───────────────────────────────────────────────────

    #[cfg(test)]
    tokio::task_local! {
        /// TEST SEAM (v55.0.0, #977): run a room stream down the pre-v55
        /// per-chunk-bound path, the one a stream already holding such chunks
        /// keeps to its seal — what every node upgraded from v54 holds.
        pub(crate) static LEGACY_ROOM_STREAMS: bool;
    }

    /// Is the calling task's room stream a pre-v55 one (tests only; `false`
    /// in every build that is not a test)?
    fn legacy_room_stream_for_test() -> bool {
        #[cfg(test)]
        if let Ok(v) = LEGACY_ROOM_STREAMS.try_with(|v| *v) {
            return v;
        }
        false
    }

    // ── the stream-epoch DEK (v53.0.0, CIRISPersist#969) ────────────────

    /// How many times a stream-keyed append re-reads the stream's key state
    /// and re-seals: a lost counter race, a roll (cap or removal) between
    /// the read and the floor. Each pass either stores or moves the state
    /// forward, so the bound is never reached by a single writer.
    const STREAM_SEAL_ATTEMPTS: usize = 8;

    /// The fixed facts of one stream-keyed append (or terminator).
    #[derive(Clone, Copy)]
    struct StreamWrite<'a> {
        cohort_scope: &'a str,
        group_key_id: &'a str,
        writer_key_id: &'a str,
        community_key_id: Option<&'a str>,
        stream_id: &'a str,
        epoch: u64,
        /// v55.0.0 (#977) — the tier the chunk rows are recorded at:
        /// `InvisibleEncrypted` for a self/family stream, `CommunityDek` for a
        /// room's. The key is the stream epoch's DEK either way.
        tier: CryptoTier,
    }

    /// v53.0.0 (#969) — the epoch a stream-keyed append seals under, given
    /// the stream's newest DEK row: the producer's epoch label, never below
    /// the stream's current epoch, and past it once that epoch is closed (a
    /// forced roll at the nonce cap, a removal roll, or a terminator). Pure.
    pub(crate) fn stream_target_epoch(
        latest: Option<&crate::federation::StreamDekRecord>,
        producer_epoch: u64,
    ) -> u64 {
        match latest {
            None => producer_epoch,
            Some(l) if l.closed || l.terminated => producer_epoch.max(l.epoch.saturating_add(1)),
            Some(l) => producer_epoch.max(l.epoch),
        }
    }

    /// v55.0.0 (#977) — a ROOM stream epoch's place in the room's retention:
    /// the writer's current community epoch (the epoch the community DEK
    /// cascade seals the room's whole blobs and manifests under), so the
    /// community retention sweep evicts the stream epoch's chunks under the
    /// same `retain_past_epochs` policy. `None` for self / family.
    async fn room_epoch_of<B>(backend: &B, w: StreamWrite<'_>) -> Result<Option<u64>, BlobError>
    where
        B: BlobStorage + Sync,
    {
        if w.tier != CryptoTier::CommunityDek {
            return Ok(None);
        }
        backend
            .community_dek_current_epoch(w.group_key_id, w.writer_key_id)
            .await
            .map(Some)
    }

    /// v53.0.0 (#969) — recover a stream epoch's DEK from its row's
    /// self-retention wrap (this node sealed it).
    async fn stream_epoch_dek<B>(
        backend: &B,
        rec: &crate::federation::StreamDekRecord,
    ) -> Result<[u8; 32], BlobError>
    where
        B: BlobStorage + Sync,
    {
        let content_master = backend.load_or_init_content_master().await?;
        unwrap_dek_for_persist(&content_master, &rec.self_retention_wrap).map_err(map_at_rest_err)
    }

    /// v53.0.0 (#969) — wrap the epoch's DEK to every target lacking a wrap
    /// under the stream's owner. Returns the recipients written.
    async fn grant_stream_epoch<B>(
        backend: &B,
        rec: &crate::federation::StreamDekRecord,
        dek: &[u8; 32],
        targets: &[(String, crate::federation::types::EncryptionPubkeys)],
        held: &std::collections::HashSet<String>,
    ) -> Result<usize, BlobError>
    where
        B: BlobStorage + Sync,
    {
        let mut wraps = Vec::new();
        for (occ, k) in targets {
            if held.contains(occ) {
                continue;
            }
            wraps.push(crate::federation::GrantWrap {
                recipient_key_id: occ.clone(),
                wrap_algorithm: crate::federation::at_rest_cascade::WRAP_ALGORITHM_V2.to_owned(),
                wrapped_dek: crate::federation::at_rest_cascade::wrap_dek_v2(
                    &k.x25519_base64,
                    &k.ml_kem_768_base64,
                    dek,
                )
                .map_err(map_at_rest_err)?,
            });
        }
        if wraps.is_empty() {
            return Ok(0);
        }
        backend
            .stream_dek_put_grants(
                &rec.stream_id,
                rec.epoch,
                &rec.owner_key_id,
                &rec.cohort_scope,
                &wraps,
            )
            .await?;
        Ok(wraps.len())
    }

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

    /// v60.1.0 (CIRISPersist#1069) — does the stored epoch row `held` carry
    /// `dek`? Its self-retention wrap is opened under this node's content
    /// master and compared in constant time. A wrap that does not open is a
    /// backend fault, never a match.
    async fn holds_this_dek<B>(
        backend: &B,
        held: &crate::federation::StreamDekRecord,
        dek: &[u8; 32],
    ) -> Result<bool, BlobError>
    where
        B: BlobStorage + Sync,
    {
        let content_master = backend.load_or_init_content_master().await?;
        let stored = crate::federation::at_rest_cascade::unwrap_dek_for_persist(
            &content_master,
            &held.self_retention_wrap,
        )
        .map_err(map_at_rest_err)?;
        Ok(dek_eq_constant_time(&stored, dek))
    }

    /// Byte equality that reads every byte whatever the first difference.
    pub(crate) fn dek_eq_constant_time(a: &[u8; 32], b: &[u8; 32]) -> bool {
        let diff = a
            .iter()
            .zip(b.iter())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y));
        std::hint::black_box(diff) == 0
    }

    /// The answer to an idempotent re-supply: nothing written, nothing to
    /// emit.
    fn already_registered(stream_id: &str, epoch: u64, tier: CryptoTier) -> RegisteredStreamEpoch {
        RegisteredStreamEpoch {
            stream_id: stream_id.to_owned(),
            epoch,
            tier,
            granted: Vec::new(),
            excluded: Vec::new(),
            roster: RosterPartition::default(),
            key_grant_emission: None,
            already_registered: true,
        }
    }

    /// v55.0.0 (#981) — what an append does at its epoch.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum EpochVerdict {
        /// Seal at the epoch.
        Seal,
        /// Persist rolls the epoch (terminator, then a fresh DEK).
        Roll,
    }

    /// v53.0.0 (#969), v55.0.0 (#981) — **the roll rule of a stream-keyed
    /// append, pure.** An epoch rolls when only the terminator's slot of its
    /// STREAM counter is left (`cap`) or when `removed` (a recipient it was
    /// granted to) has left the audience. Persist rolls an epoch it minted; a
    /// caller-SUPPLIED epoch is the caller's to roll, so the append is refused,
    /// retryably, with `stream_epoch_rotation_required` naming why (and, for a
    /// removal, whom: the caller commits the matching MLS removal). There is no
    /// timer: CC 5.1's time / bytes hygiene is the caller's schedule.
    pub(crate) fn stream_epoch_verdict(
        rec: &crate::federation::StreamDekRecord,
        cap: u64,
        removed: Option<&str>,
    ) -> Result<EpochVerdict, BlobError> {
        use crate::federation::blobs::StreamRotationReason;
        let reason = if rec.chunk_count.saturating_add(1) >= cap {
            StreamRotationReason::Cap
        } else if removed.is_some() {
            StreamRotationReason::Removal
        } else {
            return Ok(EpochVerdict::Seal);
        };
        if !rec.supplied {
            return Ok(EpochVerdict::Roll);
        }
        Err(BlobError::StreamEpochRotationRequired {
            stream_id: rec.stream_id.clone(),
            epoch: rec.epoch,
            reason,
            removed_key_id: (reason == StreamRotationReason::Removal)
                .then(|| removed.map(str::to_owned))
                .flatten(),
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

    /// v53.0.0 (#969, CC 5.3.3.1) — **the per-epoch structure of a
    /// stream-keyed DAG**: `entries` are `(seq, epoch, slot)` in seq order.
    /// Within each epoch the counters run 0, 1, 2, … in seq order (strictly
    /// increasing and gap-free — a dropped or reordered chunk breaks it), and
    /// exactly ONE chunk carries `last`, the epoch's final one. A DAG whose
    /// terminator was dropped — truncated — is refused. Pure.
    pub(crate) fn check_stream_epoch_structure(
        dag_sha: &[u8; 32],
        entries: &[(u64, u64, crate::federation::StreamKeySlot)],
    ) -> Result<(), BlobError> {
        let mut per_epoch: std::collections::BTreeMap<u64, (u32, bool)> =
            std::collections::BTreeMap::new();
        for (seq, epoch, slot) in entries {
            let refuse = |why: String| {
                BlobError::Backend(format!(
                    "chunk_dag {} chunk seq {seq} (epoch {epoch}): {why} (CC 5.3.3.1; \
                     CIRISPersist#969)",
                    hex::encode(dag_sha)
                ))
            };
            let (next, closed) = per_epoch.entry(*epoch).or_insert((0, false));
            if *closed {
                return Err(refuse(
                    "follows its epoch's last chunk — nothing may be appended after it".into(),
                ));
            }
            if slot.counter != *next {
                return Err(refuse(format!(
                    "carries counter {} where its epoch's next is {next} — a chunk was dropped, \
                     duplicated or moved",
                    slot.counter
                )));
            }
            *next = next.saturating_add(1);
            *closed = slot.last;
        }
        if let Some((epoch, _)) = per_epoch.iter().find(|(_, (_, closed))| !*closed) {
            return Err(BlobError::Backend(format!(
                "chunk_dag {} epoch {epoch} carries no last chunk: the DAG is truncated (CC \
                 5.3.3.1; CIRISPersist#969)",
                hex::encode(dag_sha)
            )));
        }
        Ok(())
    }

    // ── the seal door ────────────────────────────────────────────────────

    /// v53.0.0 (#969), v55.0.0 (#977) — at the seal, wrap each stream epoch's
    /// DEK to every target of the stream's ONE access set that lacks it.
    /// Returns the stream-axis emissions (one per epoch that gained a
    /// recipient), which the caller emits as rows. An epoch the caller
    /// supplied without keeping (#981) is wrapped to nobody.
    async fn grant_stream_epochs_at_seal<B>(
        backend: &B,
        stream_epochs: &[crate::federation::StreamDekRecord],
        targets: &[(String, crate::federation::types::EncryptionPubkeys)],
        group_key_id: &str,
    ) -> Result<Vec<crate::federation::key_grant::KeyGrantAxis>, BlobError>
    where
        B: BlobStorage + Sync,
    {
        let mut out = Vec::new();
        for rec in stream_epochs {
            let held: std::collections::HashSet<String> = backend
                .stream_dek_grants(&rec.stream_id, rec.epoch, &rec.owner_key_id)
                .await?
                .into_iter()
                .map(|g| g.recipient_key_id)
                .collect();
            if targets.iter().all(|(k, _)| held.contains(k)) {
                continue;
            }
            let epoch_dek = stream_epoch_dek(backend, rec).await?;
            if grant_stream_epoch(backend, rec, &epoch_dek, targets, &held).await? > 0 {
                out.push(crate::federation::key_grant::KeyGrantAxis::Stream {
                    stream_id: rec.stream_id.clone(),
                    epoch: rec.epoch,
                    cohort_scope: rec.cohort_scope.clone(),
                    owner_key_id: group_key_id.to_owned(),
                });
            }
        }
        Ok(out)
    }

    /// I32 — every chunk row must be at the DAG's tier and cohort, and for a
    /// community, bound to the community being sealed. v55.0.0 (#977) — a
    /// stream-keyed room DAG's chunks carry no community binding (their key
    /// is the stream epoch's); the stream's own row names its community
    /// (`check_stream_head_matches`).
    async fn check_chunk_rows_match_dag<B>(
        backend: &B,
        chunks: &[StreamChunkRef],
        tier: CryptoTier,
        cohort_scope: &str,
        community_key_id: Option<&str>,
        stream_keyed: bool,
    ) -> Result<(), BlobError>
    where
        B: BlobStorage + crate::federation::FederationDirectory + Sync,
    {
        for c in chunks {
            if c.crypto_tier != tier {
                return Err(BlobError::InvalidArgument(format!(
                    "seal_stream_scoped: chunk seq {} ({}) is recorded at tier {:?}, but this DAG \
                     resolves to {tier:?}; a DAG whose chunks are not all at its tier is refused \
                     (BLOB_ENCRYPTION_AT_REST.md §12.3, I32)",
                    c.seq,
                    hex::encode(c.chunk_sha),
                    c.crypto_tier
                )));
            }
            if c.cohort_scope != cohort_scope {
                return Err(BlobError::InvalidArgument(format!(
                    "seal_stream_scoped: chunk seq {} is recorded under cohort {:?}, but this DAG \
                     is being sealed under {cohort_scope:?} (BLOB_ENCRYPTION_AT_REST.md §12.3, I32)",
                    c.seq, c.cohort_scope
                )));
            }
            if tier == CryptoTier::CommunityDek && !stream_keyed {
                let comm = community_key_id.unwrap_or_default();
                match backend.community_dek_blob_epoch(&c.chunk_sha).await? {
                    Some((bound, _, _)) if bound == comm => {}
                    Some((bound, _, _)) => {
                        return Err(BlobError::InvalidArgument(format!(
                            "seal_stream_scoped: chunk seq {} is bound to community {bound:?}, not \
                             {comm:?} (BLOB_ENCRYPTION_AT_REST.md §12.3, I32)",
                            c.seq
                        )))
                    }
                    None => {
                        return Err(BlobError::Backend(format!(
                            "seal_stream_scoped: chunk seq {} is recorded at community_dek but \
                             carries no epoch binding — corruption",
                            c.seq
                        )))
                    }
                }
            }
        }
        Ok(())
    }

    /// #837 (§12.9 / I41) — **the stream's row is the first guard at the
    /// seal.** `None` (a stream with chunks but no row) cannot arise after
    /// V143 — the floor writes the row in the first chunk's transaction and
    /// the backfill covers every older stream — so it is corruption, not a
    /// pass. An owner that is not the signer is refused WITHOUT naming the
    /// owner; a `NULL` owner (unclaimed) admits any signer.
    fn check_stream_head_matches(
        head: Option<&crate::federation::StreamHead>,
        stream_id: &str,
        cohort_scope: &str,
        community_key_id: Option<&str>,
        signer_key_id: &str,
        door: &str,
    ) -> Result<(), BlobError> {
        let Some(head) = head else {
            return Err(BlobError::Backend(format!(
                "{door}: stream {stream_id} has chunk rows but no federation_streams row — \
                 corruption (V143 writes it with the first chunk and backfills the rest)"
            )));
        };
        if head.cohort_scope != cohort_scope || head.community_key_id.as_deref() != community_key_id
        {
            return Err(BlobError::InvalidArgument(format!(
                "{door}: stream {stream_id} belongs to cohort {:?}, community {:?}; this call \
                 names cohort {cohort_scope:?}, community {community_key_id:?} \
                 (BLOB_ENCRYPTION_AT_REST.md §12.9, I41)",
                head.cohort_scope, head.community_key_id
            )));
        }
        if let Some(owner) = head.owner_key_id.as_deref() {
            if owner != signer_key_id {
                return Err(BlobError::InvalidArgument(format!(
                    "{door}: stream {stream_id} belongs to another writer (cohort {:?}, \
                     community {:?}); a seal by a different key is refused \
                     (BLOB_ENCRYPTION_AT_REST.md §12.9, I41)",
                    head.cohort_scope, head.community_key_id
                )));
            }
        }
        Ok(())
    }

    /// The manifest over a listing: v2 with `chunk_tier`, `stream_id` and
    /// each chunk's `seq` for a sealed tier (#838), v1 for plaintext; sizes
    /// are PLAINTEXT sizes either way.
    fn build_manifest(
        stream_id: &str,
        chunks: &[StreamChunkRef],
        tier: CryptoTier,
        stream_keyed: bool,
    ) -> Result<ChunkManifest, BlobError> {
        let mut total_size: u64 = 0;
        let mut refs = Vec::with_capacity(chunks.len());
        let positioned = tier != CryptoTier::Plaintext;
        for c in chunks {
            let size = u32::try_from(c.plaintext_size).map_err(|_| {
                BlobError::InvalidArgument(format!(
                    "seal_stream_scoped: chunk seq {} plaintext size {} does not fit u32",
                    c.seq, c.plaintext_size
                ))
            })?;
            total_size = total_size.checked_add(u64::from(size)).ok_or_else(|| {
                BlobError::InvalidArgument("seal_stream_scoped: total_size overflow".into())
            })?;
            refs.push(ChunkRef {
                sha: c.chunk_sha,
                size,
                seq: positioned.then_some(c.seq),
                // #969 — the epoch whose DEK sealed it, authoritative inside
                // the sealed v4 manifest.
                epoch: stream_keyed.then_some(c.epoch),
            });
        }
        let (v, chunk_tier, stream_id) = match tier {
            CryptoTier::Plaintext => (CHUNK_MANIFEST_VERSION, None, None),
            sealed => (
                if stream_keyed {
                    crate::federation::blobs::CHUNK_MANIFEST_VERSION_STREAM
                } else {
                    CHUNK_MANIFEST_VERSION_SEALED
                },
                Some(sealed),
                Some(stream_id.to_owned()),
            ),
        };
        Ok(ChunkManifest {
            v,
            total_size,
            chunks: refs,
            chunk_tier,
            stream_id,
        })
    }

    /// v52.0.0 (#954) — **does this sealed manifest need children, and which?**
    /// `None` when the v2 manifest's sealed envelope fits `cap` (it stays v2,
    /// byte-identical, same address). Otherwise the chunks partitioned
    /// greedily, in order, into v2 children whose envelopes each fit `cap`.
    /// Deterministic given the cap. A plaintext (v1) manifest is never
    /// partitioned: its row is parsed by the storage layer, and above the
    /// cap the floor refuses it by name (`InlineSizeExceeded`).
    pub(crate) fn plan_children(
        manifest: &ChunkManifest,
        cap: usize,
    ) -> Result<Option<Vec<ChunkManifest>>, BlobError> {
        if manifest.chunk_tier.is_none() {
            return Ok(None);
        }
        let budget =
            cap.saturating_sub(crate::federation::at_rest_cascade::AT_REST_ENVELOPE_OVERHEAD);
        let entry_len = |c: &ChunkRef| {
            // #969 — a v4 entry carries `"epoch":E,` ahead of its seq.
            c.epoch.map_or(0, |e| format!("\"epoch\":{e},").len())
                + format!(
                    "{{\"seq\":{},\"sha\":\"{}\",\"size\":{}}}",
                    c.seq.unwrap_or_default(),
                    hex::encode(c.sha),
                    c.size
                )
                .len()
        };
        // The wrapper with a 20-digit total: an upper bound for any child.
        let wrapper = ChunkManifest {
            v: manifest.v,
            total_size: u64::MAX,
            chunks: Vec::new(),
            chunk_tier: manifest.chunk_tier,
            stream_id: manifest.stream_id.clone(),
        }
        .to_jcs_bytes()
        .len();
        let flat_len = wrapper
            + manifest.chunks.iter().map(entry_len).sum::<usize>()
            + manifest.chunks.len().saturating_sub(1);
        if flat_len <= budget {
            return Ok(None);
        }
        let mut children: Vec<ChunkManifest> = Vec::new();
        let mut run: Vec<ChunkRef> = Vec::new();
        let mut run_len = wrapper;
        let close = |run: Vec<ChunkRef>| ChunkManifest {
            v: manifest.v,
            total_size: run.iter().map(|c| u64::from(c.size)).sum(),
            chunks: run,
            chunk_tier: manifest.chunk_tier,
            stream_id: manifest.stream_id.clone(),
        };
        for c in &manifest.chunks {
            let add = entry_len(c) + usize::from(!run.is_empty());
            if !run.is_empty() && run_len + add > budget {
                children.push(close(std::mem::take(&mut run)));
                run_len = wrapper;
            }
            run_len += entry_len(c) + usize::from(!run.is_empty());
            if run_len > budget {
                return Err(BlobError::InvalidArgument(format!(
                    "seal_stream_scoped: the inline cap ({cap} bytes) cannot hold a manifest \
                     child of even one chunk (CIRISPersist#954)"
                )));
            }
            run.push(c.clone());
        }
        if !run.is_empty() {
            children.push(close(run));
        }
        Ok(Some(children))
    }

    /// v52.0.0 (#954) — seal each planned child under `dek_for(index)` with
    /// its position-bound AAD, and build the v3 root over them. Returns the
    /// root's JCS, the child rows for the floor, and each child's
    /// `(sha, dek)` for the grant cascade.
    #[allow(clippy::type_complexity)]
    pub(crate) fn seal_children(
        children: &[ChunkManifest],
        stream_id: &str,
        tier: CryptoTier,
        caller_aad: Option<&[u8]>,
        mut dek_for: impl FnMut(u64) -> Result<[u8; 32], BlobError>,
    ) -> Result<(Vec<u8>, Vec<ManifestChildRow>, Vec<([u8; 32], [u8; 32])>), BlobError> {
        let mut rows = Vec::with_capacity(children.len());
        let mut entries = Vec::with_capacity(children.len());
        let mut items = Vec::with_capacity(children.len());
        for (i, child) in children.iter().enumerate() {
            let index = i as u64;
            let dek = dek_for(index)?;
            let aad = manifest_child_aad(caller_aad, stream_id, index);
            let body = seal(&dek, &child.to_jcs_bytes(), Some(&aad))
                .map_err(map_at_rest_err)?
                .to_bytes();
            let sha: [u8; 32] = Sha256::digest(&body).into();
            let (Some(first), Some(last)) = (
                child.chunks.first().and_then(|c| c.seq),
                child.chunks.last().and_then(|c| c.seq),
            ) else {
                return Err(BlobError::Backend(
                    "seal_stream_scoped: a planned child lists no positioned chunk".into(),
                ));
            };
            entries.push(ManifestChildRef {
                chunk_count: child.chunks.len() as u64,
                first_seq: first,
                last_seq: last,
                sha,
                size: child.total_size,
            });
            rows.push(ManifestChildRow {
                index,
                sha256: sha,
                body,
            });
            items.push((sha, dek));
        }
        let root = NestedManifest {
            total_size: entries.iter().map(|e| e.size).sum(),
            chunk_tier: tier,
            stream_id: stream_id.to_owned(),
            children: entries,
        };
        root.validate()?;
        Ok((root.to_jcs_bytes(), rows, items))
    }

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

    /// v52.0.0 (#954) — **open child `index` of a v3 root for a viewer.** The
    /// child row must be held (else `NotHeld` naming the CHILD — fetch it and
    /// adopt it with `adopt_sealed_manifest_child`), recorded at the root's
    /// tier as an inline envelope; the viewer is authorized on the child row
    /// itself; it opens under `manifest_child_aad(caller_aad, stream_id,
    /// index)` and must be exactly the v2 manifest the root's entry names.
    pub(crate) async fn open_manifest_child<B>(
        backend: &B,
        root: &NestedManifest,
        index: usize,
        viewer_key_id: &str,
        caller_aad: Option<&[u8]>,
    ) -> Result<ChunkManifest, BlobError>
    where
        B: BlobStorage + crate::federation::FederationDirectory + Sync,
    {
        let Some(entry) = root.children.get(index) else {
            return Err(BlobError::InvalidArgument(format!(
                "child index {index} is outside the root's {} children",
                root.children.len()
            )));
        };
        let Some(head) = backend.blob_head(&entry.sha).await? else {
            return Err(BlobError::NotHeld {
                sha256_hex: hex::encode(entry.sha),
            });
        };
        if head.crypto_tier != root.chunk_tier || head.storage_kind != "inline" {
            return Err(BlobError::Backend(format!(
                "manifest child {index} ({}) is a {:?} row at {:?}, not an inline envelope at \
                 the root's {:?}",
                hex::encode(entry.sha),
                head.storage_kind,
                head.crypto_tier,
                root.chunk_tier
            )));
        }
        authorize_viewer_by_tier(backend, &entry.sha, head.crypto_tier, viewer_key_id).await?;
        let aad = manifest_child_aad(caller_aad, &root.stream_id, index as u64);
        let jcs = read_sealed_inline_authorized(
            backend,
            &entry.sha,
            head.crypto_tier,
            viewer_key_id,
            Some(&aad),
        )
        .await?;
        let child = ChunkManifest::from_manifest_bytes(&jcs)?;
        root.check_child(index, &child)?;
        Ok(child)
    }

    fn chunk_views(m: &ChunkManifest) -> Vec<SealedManifestChunk> {
        m.chunks
            .iter()
            .map(|c| SealedManifestChunk {
                sha256_hex: hex::encode(c.sha),
                size: c.size,
                seq: c.seq.unwrap_or_default(),
                epoch: c.epoch,
            })
            .collect()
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

    /// What [`backfill_dag_chunk_links`] could read of one manifest.
    enum ManifestChunks {
        NoKey,
        NotPositioned,
        Chunks {
            stream_id: String,
            chunks: Vec<(u64, [u8; 32])>,
        },
    }

    /// Is `e` "this node cannot open it" (a skip), rather than a failure?
    fn is_no_key(e: &BlobError) -> bool {
        matches!(
            e,
            BlobError::NotGranted { .. }
                | BlobError::SealDidNotOpen { .. }
                | BlobError::ChunkKeyNotYetGranted { .. }
                | BlobError::NotPartyTo { .. }
                | BlobError::Withdrawn { .. }
                | BlobError::Purged { .. }
                | BlobError::Evicted { .. }
                | BlobError::NotHeld { .. }
        )
    }

    /// The promote's checks over a held manifest: every chunk it names held
    /// at its `seq` with the named sha, size and tier, every v3 child held and
    /// recorded, and a stream-keyed DAG's epochs whole.
    async fn promote_checks<B>(
        backend: &B,
        sha256: &[u8; 32],
        m: &ParsedManifest,
        stream_id: &str,
        tier: CryptoTier,
        viewer_key_id: &str,
        caller_aad: Option<&[u8]>,
    ) -> Result<(), BlobError>
    where
        B: BlobStorage + crate::federation::FederationDirectory + Sync,
    {
        let stream_id = stream_id.to_owned();
        let listing = backend.stream_chunks(&stream_id).await?;
        let by_seq: std::collections::HashMap<u64, &StreamChunkRef> =
            listing.chunks.iter().map(|r| (r.seq, r)).collect();
        // v53.0.0 (#969) — a stream-keyed DAG's chunks, for the structure
        // check below (read from the stored nonces: I45, nothing is opened).
        let mut keyed_chunks: Vec<ChunkRef> = Vec::new();
        match m {
            ParsedManifest::Flat(f) => {
                check_chunks_held(&by_seq, &f.chunks, sha256, &stream_id, tier)?;
                if f.is_stream_keyed() {
                    keyed_chunks.extend(f.chunks.iter().cloned());
                }
            }
            ParsedManifest::Nested(root) => {
                // #954 — every child held AND recorded (so eviction finds it
                // without opening the root), then every chunk it lists.
                let recorded = backend.manifest_children(sha256).await?;
                for (i, entry) in root.children.iter().enumerate() {
                    if !recorded.contains(&(i as u64, entry.sha)) {
                        return Err(BlobError::InvalidArgument(format!(
                            "child {i} ({}) of manifest {} is not held: fetch it by that sha and \
                             adopt it with adopt_sealed_manifest_child before promoting",
                            hex::encode(entry.sha),
                            hex::encode(sha256)
                        )));
                    }
                }
                for i in 0..root.children.len() {
                    let child =
                        open_manifest_child(backend, root, i, viewer_key_id, caller_aad).await?;
                    check_chunks_held(&by_seq, &child.chunks, sha256, &stream_id, tier)?;
                    if child.is_stream_keyed() {
                        keyed_chunks.extend(child.chunks.iter().cloned());
                    }
                }
            }
        }
        if !keyed_chunks.is_empty() {
            check_held_stream_structure(backend, sha256, &keyed_chunks).await?;
            refuse_community_bound_stream_keyed_chunks(backend, &stream_id, &keyed_chunks).await?;
        }
        Ok(())
    }

    /// v55.0.0 (CIRISPersist#977; CIRISEdge's v55 adopt) — **the promote's
    /// backstop for a stream-keyed chunk adopted under a community epoch.**
    /// The chunk door refuses that provenance only where this node already
    /// knows the stream epoch is stream-keyed; a chunk that arrived before the
    /// stream's key rows landed bound. The opened manifest is the author's
    /// word on how each chunk was keyed, so a chunk it names stream-keyed that
    /// a community epoch binds is refused here, naming the chunk, before the
    /// row becomes a `chunk_dag` and before any holding claim: no DAG is
    /// promoted or announced over a binding that did not seal its chunk.
    async fn refuse_community_bound_stream_keyed_chunks<B>(
        backend: &B,
        stream_id: &str,
        chunks: &[ChunkRef],
    ) -> Result<(), BlobError>
    where
        B: BlobStorage + Sync,
    {
        for c in chunks {
            if let Some((_, _, community_epoch)) = backend.community_dek_blob_epoch(&c.sha).await? {
                return Err(BlobError::StreamKeyedChunkCommunityEpoch {
                    stream_id: stream_id.to_owned(),
                    epoch: c.epoch.unwrap_or_default(),
                    community_epoch,
                    chunk_sha256_hex: Some(hex::encode(c.sha)),
                });
            }
        }
        Ok(())
    }

    /// v53.0.0 (#969, CC 5.3.3.1) — **the promote's truncation check, without
    /// a key**: each held chunk's STREAM `(counter, last)` is read from the
    /// nonce stored in its envelope — the clear half of the envelope, so
    /// nothing is opened (I45) — and the epochs must be whole
    /// ([`check_stream_epoch_structure`]). A DAG whose terminator was dropped
    /// is refused here, before it becomes a `chunk_dag`. The nonce's prefix
    /// is bound to the DEK, which the reader checks when it opens.
    async fn check_held_stream_structure<B>(
        backend: &B,
        sha256: &[u8; 32],
        chunks: &[ChunkRef],
    ) -> Result<(), BlobError>
    where
        B: BlobStorage + Sync,
    {
        let mut slots = Vec::with_capacity(chunks.len());
        for c in chunks {
            let (Some(seq), Some(epoch)) = (c.seq, c.epoch) else {
                return Err(BlobError::InvalidArgument(format!(
                    "manifest {} is stream-keyed but chunk {} carries no seq or epoch",
                    hex::encode(sha256),
                    hex::encode(c.sha)
                )));
            };
            let Some(BlobBody::Inline(bytes)) = backend.get_blob(&c.sha).await? else {
                return Err(BlobError::NotHeld {
                    sha256_hex: hex::encode(c.sha),
                });
            };
            let envelope = AtRestEnvelope::from_bytes(&bytes).map_err(|e| {
                BlobError::Backend(format!(
                    "chunk {} is not an at-rest envelope ({e})",
                    hex::encode(c.sha)
                ))
            })?;
            let (counter, last) = crate::federation::stream_seal::parse_nonce(&envelope.nonce)
                .ok_or_else(|| {
                    BlobError::InvalidArgument(format!(
                        "chunk {} of stream-keyed manifest {} carries no STREAM nonce",
                        hex::encode(c.sha),
                        hex::encode(sha256)
                    ))
                })?;
            slots.push((
                seq,
                epoch,
                crate::federation::StreamKeySlot { counter, last },
            ));
        }
        slots.sort_by_key(|(seq, _, _)| *seq);
        check_stream_epoch_structure(sha256, &slots)
            .map_err(|e| BlobError::InvalidArgument(e.to_string()))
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

    /// The per-chunk promotion checks (#947): each chunk the manifest names
    /// is held at its `(stream_id, seq)` with the named sha, plaintext size
    /// and the manifest's tier.
    fn check_chunks_held(
        by_seq: &std::collections::HashMap<u64, &StreamChunkRef>,
        chunks: &[ChunkRef],
        sha256: &[u8; 32],
        stream_id: &str,
        tier: CryptoTier,
    ) -> Result<(), BlobError> {
        for (i, c) in chunks.iter().enumerate() {
            let Some(seq) = c.seq else {
                return Err(BlobError::InvalidArgument(format!(
                    "manifest chunk [{i}] of {} carries no seq: not a positioned sealed manifest",
                    hex::encode(sha256)
                )));
            };
            let Some(row) = by_seq.get(&seq) else {
                return Err(BlobError::InvalidArgument(format!(
                    "chunk seq {seq} ({}) of stream {stream_id} is not held: fetch it by that sha \
                     and adopt it at (stream_id, seq) with plaintext_size {} before promoting \
                     (adopt_sealed_chunk)",
                    hex::encode(c.sha),
                    c.size
                )));
            };
            if row.chunk_sha != c.sha {
                return Err(BlobError::InvalidArgument(format!(
                    "chunk seq {seq} of stream {stream_id} is held as {} but the manifest names {}",
                    hex::encode(row.chunk_sha),
                    hex::encode(c.sha)
                )));
            }
            if row.plaintext_size != u64::from(c.size) {
                return Err(BlobError::InvalidArgument(format!(
                    "chunk seq {seq} of stream {stream_id} was adopted with plaintext_size {} but \
                     the manifest says {}",
                    row.plaintext_size, c.size
                )));
            }
            if row.crypto_tier != tier {
                return Err(BlobError::InvalidArgument(format!(
                    "chunk seq {seq} of stream {stream_id} is recorded at tier {:?} but the \
                     manifest is at {:?}",
                    row.crypto_tier, tier
                )));
            }
            // #969 — a v4 manifest names the epoch whose DEK sealed the chunk;
            // the adopt must have recorded it there (the reader opens by it).
            if let Some(epoch) = c.epoch {
                if row.epoch != epoch {
                    return Err(BlobError::InvalidArgument(format!(
                        "chunk seq {seq} of stream {stream_id} was adopted at epoch {} but the \
                         manifest says {epoch}: adopt it at the manifest's epoch",
                        row.epoch
                    )));
                }
            }
        }
        Ok(())
    }

    // ── the reads ────────────────────────────────────────────────────────

    /// RFC 9110 §14.4: `start ≥ size` is not satisfiable; the end is clamped.
    fn clamp_range(start: u64, end_inclusive: u64, size: u64) -> Result<u64, BlobError> {
        if start >= size {
            return Err(BlobError::RangeNotSatisfiable {
                range_start: start,
                size,
            });
        }
        Ok(end_inclusive.min(size - 1))
    }

    /// Open a sealed INLINE row for a viewer the caller has already
    /// authorized at the row (the door's step 2). Community rows open under
    /// their own binding's epoch via `read_for_community_viewer_sealed`
    /// (which re-checks the grant — defense in depth); self/family rows via
    /// the self-retention grant.
    async fn read_sealed_inline_authorized<B>(
        backend: &B,
        sha256: &[u8; 32],
        tier: CryptoTier,
        viewer_key_id: &str,
        aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, BlobError>
    where
        B: BlobStorage + crate::federation::FederationDirectory + Sync,
    {
        let Some(BlobBody::Inline(bytes)) = backend.get_blob(sha256).await? else {
            return Err(BlobError::NotHeld {
                sha256_hex: hex::encode(sha256),
            });
        };
        let envelope = AtRestEnvelope::from_bytes(&bytes).map_err(|e| {
            BlobError::Backend(format!(
                "blob {} is recorded at tier {tier:?} but its body is not an at-rest envelope \
                 ({e}) — corruption, not plaintext",
                hex::encode(sha256)
            ))
        })?;
        match tier {
            CryptoTier::Plaintext => Ok(bytes),
            CryptoTier::InvisibleEncrypted => {
                read_for_viewer_sealed(backend, sha256, viewer_key_id, &envelope, aad).await
            }
            CryptoTier::CommunityDek => {
                read_for_community_viewer_sealed(backend, sha256, viewer_key_id, &envelope, aad)
                    .await
            }
        }
    }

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

    /// v53.0.0 (#969) — the viewer's wrap of `(stream_id, epoch)`, taken only
    /// from a sealer that speaks for the stream's owner as THIS node records
    /// it (a set for another owner's stream id grants nothing), and the DEK
    /// it carries: through the epoch's self-retention when this node sealed
    /// the stream, else by opening the viewer's wrap with this node's
    /// content-KEM identity. `None` when the viewer holds no such wrap.
    pub(crate) async fn stream_dek_for_viewer<B>(
        backend: &B,
        stream_id: &str,
        epoch: u64,
        viewer_key_id: &str,
    ) -> Result<Option<[u8; 32]>, BlobError>
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        // v55.0.0 (#981) — the stream's own writer reads its epoch through the
        // self-retention on the epoch's DEK row, a wrap or not: an UNKEPT
        // supplied epoch is wrapped to nobody, its writer included.
        if let Some(rec) = writers_own_epoch(backend, stream_id, epoch, viewer_key_id).await? {
            return stream_epoch_dek(backend, &rec).await.map(Some);
        }
        let Some(sealer) = stream_grant_sealer(backend, stream_id, epoch, viewer_key_id).await?
        else {
            return Ok(None);
        };
        let (sealer, wrap) = sealer;
        if let Some(rec) = backend
            .stream_dek_list(stream_id)
            .await?
            .into_iter()
            .find(|r| r.epoch == epoch && r.owner_key_id == sealer)
        {
            return stream_epoch_dek(backend, &rec).await.map(Some);
        }
        let private = backend.load_content_kem_private_halves().await?;
        crate::federation::at_rest_cascade::unwrap_dek_v2_json(&private, &wrap.wrapped_dek)
            .map(Some)
            .map_err(|e| {
                BlobError::Backend(format!(
                    "stream {stream_id} epoch {epoch}: the wrap addressed to {viewer_key_id:?} \
                     does not open with this node's content-KEM identity — that occurrence's \
                     private half lives on another device ({e})"
                ))
            })
    }

    /// v55.0.0 (#981) — the epoch's DEK row when `viewer_key_id` is the
    /// stream epoch's own writer on this node (it sealed under that DEK).
    pub(crate) async fn writers_own_epoch<B>(
        backend: &B,
        stream_id: &str,
        epoch: u64,
        viewer_key_id: &str,
    ) -> Result<Option<crate::federation::StreamDekRecord>, BlobError>
    where
        B: BlobStorage + Sync,
    {
        Ok(backend
            .stream_dek_list(stream_id)
            .await?
            .into_iter()
            .find(|r| r.epoch == epoch && r.owner_key_id == viewer_key_id))
    }

    /// v53.0.0 (#969) — the viewer's admissible wrap of `(stream_id, epoch)`
    /// with its sealer, WITHOUT opening it: what authorization and the
    /// readiness door ask.
    pub(crate) async fn stream_grant_sealer<B>(
        backend: &B,
        stream_id: &str,
        epoch: u64,
        viewer_key_id: &str,
    ) -> Result<Option<(String, crate::federation::GrantWrap)>, BlobError>
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        let Some(owner) = backend.stream_key_state(stream_id).await?.owner_key_id else {
            return Ok(None);
        };
        for (sealer, wrap) in backend
            .stream_dek_grants_for_recipient(stream_id, epoch, viewer_key_id)
            .await?
        {
            if sealer == owner {
                return Ok(Some((sealer, wrap)));
            }
            // v54.0.0 (#1033) — the admission predicate, so a row admitted
            // under the `grant`-delegate arm is not then refused here.
            // v60.0.0 (CIRISPersist#1049) — judged at the stored grant row's
            // signed instant, the instant admission judged it at
            // (`admission::grant_chain_instant`): a delegate whose chain was
            // withdrawn after it sealed keeps the wrap it lawfully issued.
            let instants = crate::federation::key_grant::stream_grant_row_instants(
                backend,
                &sealer,
                stream_id,
                epoch,
                viewer_key_id,
            )
            .await
            .map_err(|e| BlobError::Backend(format!("stream grant sealer: {e}")))?;
            for at in instants {
                if crate::federation::key_grant::may_issue_grant_for(backend, &sealer, &owner, at)
                    .await
                    .map_err(|e| BlobError::Backend(format!("stream grant sealer: {e}")))?
                {
                    return Ok(Some((sealer, wrap)));
                }
            }
        }
        Ok(None)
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

    /// Write `chunks` to `stream_id` as a v52 node did, then seal it, on the
    /// node `engine` runs over `backend` (the same backend, as a consumer holds
    /// it next to its `Engine`).
    ///
    /// - chunk 0 goes through the v52 chunk door's steps verbatim: a fresh DEK,
    ///   the position AAD, the floor with no stream slot, the per-chunk content
    ///   grants to `group_key_id`'s cohort (the owner for `self`, the family key
    ///   for `family`);
    /// - every later chunk goes through the public chunk door, which keeps a
    ///   stream that already holds a per-chunk-keyed chunk per-chunk;
    /// - the public seal door then seals a **v2** manifest (no `chunk_keys`, no
    ///   epochs, no terminators) and grants it.
    ///
    /// `aad` is the caller AAD a v52 writer passed to BOTH doors (CIRISEdge's
    /// `content_aad(author, asserted_at, field)` at a sealed tier, `None` at
    /// plaintext): persist frames it with `(stream_id, seq)` for each chunk and
    /// binds the manifest to it, so a reader must pass the same bytes to
    /// `read_blob_as` / `sealed_dag_readiness` (as `caller_aad_b64`) / the adopt
    /// and promote doors.
    ///
    /// The content key-grant sets are left pending, as any write leaves them:
    /// `engine.emit_pending_key_grants()` emits them for delivery. No clock is
    /// read here beyond what the public doors read themselves.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for no chunks; otherwise whatever the doors refuse.
    pub async fn write_legacy_v2_dag<B>(
        engine: &crate::Engine,
        backend: &B,
        cohort_scope: &str,
        group_key_id: &str,
        stream_id: &str,
        chunks: &[Vec<u8>],
        aad: Option<&[u8]>,
    ) -> Result<LegacyV2Dag, BlobError>
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        let Some((first, rest)) = chunks.split_first() else {
            return Err(BlobError::InvalidArgument(
                "write_legacy_v2_dag: a DAG has at least one chunk".into(),
            ));
        };
        let node_key = engine
            .local_derived_key_id()
            .await
            .map_err(|e| BlobError::Backend(format!("write_legacy_v2_dag: node key: {e}")))?;
        // The v52 chunk door, verbatim.
        let dek = crate::federation::at_rest_cascade::fresh_dek()
            .map_err(|e| BlobError::Backend(format!("write_legacy_v2_dag: dek: {e}")))?;
        let env = crate::federation::at_rest_cascade::seal(
            &dek,
            first,
            Some(&super::chunk_aad(aad, stream_id, 0)),
        )
        .map_err(|e| BlobError::Backend(format!("write_legacy_v2_dag: seal chunk 0: {e}")))?;
        let sha0 = backend
            .put_blob_chunk_with_scope(
                stream_id,
                0,
                BlobBody::Inline(env.to_bytes()),
                0,
                first.len() as u64,
                cohort_scope,
                StorageFloor::resolved(CryptoTier::InvisibleEncrypted),
                None,
                StreamClaim {
                    community_key_id: Some(group_key_id.to_owned()),
                    owner_key_id: Some(node_key),
                    stream_key: None,
                },
            )
            .await?;
        crate::federation::at_rest_cascade::orchestrate::grant_dek_to_cohort(
            backend,
            &sha0,
            cohort_scope,
            group_key_id,
            &dek,
        )
        .await?;
        let mut chunk_sha256 = vec![sha0];
        let mut plaintext = first.clone();
        // The stream continues on the per-chunk path through the door.
        for (i, seg) in rest.iter().enumerate() {
            let put = engine
                .put_blob_chunk_scoped(
                    cohort_scope,
                    Some(group_key_id),
                    stream_id,
                    i as u64 + 1,
                    seg,
                    0,
                    aad,
                )
                .await?;
            chunk_sha256.push(put.chunk_sha256);
            plaintext.extend_from_slice(seg);
        }
        let sealed = engine
            .seal_stream_scoped(cohort_scope, Some(group_key_id), stream_id, None, aad)
            .await?;
        Ok(LegacyV2Dag {
            manifest_sha256: sealed.manifest_sha256,
            chunk_sha256,
            plaintext,
        })
    }
}

/// §12.7 — the falsifiable invariants, one `exercise_*` body per row,
/// registered in BOTH `store::sqlite` and `store::postgres` tests.
#[cfg(any(test, feature = "test-anchor"))]
#[allow(dead_code)]
pub mod invariants {

    /// Run `f` as a pre-v55 room stream (the per-chunk-bound path every
    /// upgraded node still holds; #977). The seam is test-only: a
    /// `test-anchor` build runs no witness.
    pub async fn legacy_room_streams<F: std::future::Future>(f: F) -> F::Output {
        // Boxed: the witness bodies are large futures.
        let f = Box::pin(f);
        #[cfg(test)]
        return super::orchestrate::LEGACY_ROOM_STREAMS.scope(true, f).await;
        #[cfg(not(test))]
        f.await
    }
    use super::orchestrate::{
        put_blob_chunk_scoped, read_any_range_for_viewer, seal_stream_scoped,
    };
    use crate::federation::at_rest_cascade::orchestrate::read_any_for_viewer;
    use crate::federation::at_rest_cascade::{AtRestEnvelope, AT_REST_ENVELOPE_OVERHEAD};
    use crate::federation::blobs::BlobBody;
    use crate::federation::community_dek::lifecycle_support::{
        revoke_member, seed_community, seed_member,
    };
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

    /// A community with one keyed member, the signer that announces, and a
    /// stream of `segments` sealed at `community`. Returns
    /// `(manifest_sha, chunk_shas, plaintext)`.
    async fn sealed_community_stream<B>(
        backend: &B,
        tag: &str,
        run: &str,
        comm: &str,
        stream: &str,
        segments: &[Vec<u8>],
        owner_seed: &str,
    ) -> ([u8; 32], Vec<[u8; 32]>, Vec<u8>)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        // v62.0.0 (KR-fix31d; CC 5.2) — the writer is `owner_seed`'s (a room
        // member's) owned, keyed device, so every chunk and the manifest are
        // writes their author can open.
        let node = format!("{tag}-node-{run}");
        let (signer, _) = crate::federation::community_dek::lifecycle_support::seat_minter(
            backend, owner_seed, &node,
        )
        .await;
        sealed_community_stream_as(backend, &signer, tag, comm, stream, segments).await
    }

    /// [`sealed_community_stream`] with the WRITER given: every chunk and
    /// the seal are signed by `adapter`, so the stream belongs to it (#837).
    async fn sealed_community_stream_as<B>(
        backend: &B,
        local: &std::sync::Arc<crate::signing::LocalSigner>,
        tag: &str,
        comm: &str,
        stream: &str,
        segments: &[Vec<u8>],
    ) -> ([u8; 32], Vec<[u8; 32]>, Vec<u8>)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        let mut shas = Vec::new();
        let mut plain = Vec::new();
        for (i, seg) in segments.iter().enumerate() {
            let chunk_writer = crate::signing::LocalSignerHardwareAdapter::new(local.clone());
            let r = put_blob_chunk_scoped(
                backend,
                &chunk_writer,
                COMMUNITY,
                Some(comm),
                stream,
                i as u64,
                seg,
                0,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("{tag}: community chunk {i} must be writable: {e}"));
            assert_eq!(r.tier, CryptoTier::CommunityDek, "{tag}: resolved tier");
            shas.push(r.chunk_sha256);
            plain.extend_from_slice(seg);
        }
        let sealed = seal_stream_scoped(backend, local, COMMUNITY, Some(comm), stream, None, None)
            .await
            .unwrap_or_else(|e| panic!("{tag}: a community stream must seal: {e}"));
        assert_eq!(sealed.chunk_count, segments.len() as u64);
        assert_eq!(sealed.total_size, plain.len() as u64);
        (sealed.manifest_sha256, shas, plain)
    }

    // ── I32 (commons half) ───────────────────────────────────────────────
    /// **A seal door checks the chunk ROWS: a DAG whose chunks are not all
    /// at the DAG's tier is refused.** The commons `seal_stream` is a seal
    /// door too — it writes a `chunk_dag` row at `plaintext` — so a stream
    /// carrying a community-sealed chunk row must be refused by it.
    ///
    /// Staged through doors that existed before #832: the community cascade
    /// stores a sealed row; `put_blob_chunk` of the same bytes indexes that
    /// EXISTING row into a stream (the blob insert is `ON CONFLICT DO
    /// NOTHING`, so the row keeps its `community_dek` tier). Before #832 the
    /// commons seal happily wrote a public manifest over it. RED on 170cc89.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn exercise_i32_commons_seal_refuses_a_sealed_chunk_row<B>(backend: &B, tag: &str)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        use crate::federation::community_dek::orchestrate::encrypt_and_cascade_community;
        let run = uuid::Uuid::new_v4().simple().to_string();
        let comm = format!("{tag}-comm-{run}");
        let alice = format!("{tag}-alice-{run}");
        let alice_occ = format!("{tag}-alice-occ-{run}");
        seed_community(backend, &comm, &[(&alice, &alice_occ)]).await;
        // v62.0.0 (KR-fix31b; CC 5.2) — the minter (the write's author) is
        // alice's owned, keyed device, so it holds a wrap target.
        let (_minter_signer, minter) =
            crate::federation::community_dek::lifecycle_support::seat_minter(
                backend,
                &alice,
                &format!("{tag}-minter-{run}"),
            )
            .await;
        let comm = crate::federation::community_dek::lifecycle_support::id_of(&comm);
        let sealed =
            encrypt_and_cascade_community(backend, &comm, b"segment 0", None, Some(&minter))
                .await
                .unwrap();
        let Some(BlobBody::Inline(sealed_bytes)) =
            backend.get_blob(&sealed.at_rest_sha256).await.unwrap()
        else {
            panic!("{tag} I32: precondition — the sealed row is inline");
        };
        let stream = format!("{tag}-stream-{run}");
        let chunk_sha = backend
            .put_blob_chunk(&stream, 0, BlobBody::Inline(sealed_bytes), 0)
            .await
            .unwrap();
        assert_eq!(chunk_sha, sealed.at_rest_sha256, "{tag} I32: precondition");
        assert_eq!(
            backend.blob_crypto_tier(&chunk_sha).await.unwrap(),
            Some(CryptoTier::CommunityDek),
            "{tag} I32: precondition — the chunk row is still at community_dek"
        );

        let res = backend.seal_stream(&stream).await;
        match res {
            Err(BlobError::InvalidArgument(_)) => {}
            Err(other) => panic!("{tag} I32: expected InvalidArgument, got {other:?}"),
            Ok(manifest_sha) => panic!(
                "{tag} I32: the commons seal wrote a PLAINTEXT manifest {} over a chunk row \
                 sealed at community_dek — the seal door took the stream's word instead of \
                 checking the chunk rows' tier",
                hex::encode(manifest_sha)
            ),
        }
    }

    // ── I32 (scoped half) ────────────────────────────────────────────────
    /// **The scoped seal checks the chunk ROWS too**, in both directions: a
    /// community stream with one commons chunk is refused at `community`;
    /// a commons stream is refused at `community`. And the honest case
    /// seals, with the manifest row recording the DAG's tier.
    pub async fn exercise_i32_scoped_seal_checks_chunk_rows<B>(backend: &B, tag: &str)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        // v55.0.0 (#977): a LEGACY room stream — the pre-v55 per-chunk-bound
        // DAG every upgraded node still holds; its assertions are unchanged.
        legacy_room_streams(async move {
        let run = uuid::Uuid::new_v4().simple().to_string();
        let comm = format!("{tag}-comm-{run}");
        let alice = format!("{tag}-alice-{run}");
        let alice_occ = format!("{tag}-alice-occ-{run}");
        seed_community(backend, &comm, &[(&alice, &alice_occ)]).await;
        let comm = crate::federation::community_dek::lifecycle_support::id_of(&comm);
        let node = format!("{tag}-node-{run}");
        let signer =
            crate::federation::community_dek::lifecycle_support::seat_minter(backend, &alice, &node).await.0;
        let adapter = crate::signing::LocalSignerHardwareAdapter::new(signer.clone());
        let minter = signer.federation_id().await;

        let owner = signer.federation_id().await;
        // (Before #837 this witness also staged a mixed stream through the
        // commons door; the chunk floor now refuses that append — I41.)

        // A community stream carrying a chunk row at the SAME cohort but at
        // `plaintext` (placed through the floor as an infra-community write
        // would leave it): only the TIER check can refuse this — the cohort
        // matches — and the refusal must be the door's InvalidArgument, not
        // a corruption report from a later step.
        {
            use crate::federation::{StorageFloor, StreamClaim};
            let same_cohort = format!("{tag}-same-cohort-{run}");
            put_blob_chunk_scoped(
                backend,
                &adapter,
                COMMUNITY,
                Some(&comm),
                &same_cohort,
                0,
                b"sealed",
                0,
                None,
            )
            .await
            .unwrap();
            backend
                .put_blob_chunk_with_scope(
                    &same_cohort,
                    1,
                    BlobBody::Inline(b"clear, same cohort".to_vec()),
                    0,
                    18,
                    COMMUNITY,
                    StorageFloor::resolved(CryptoTier::Plaintext),
                    None,
                    StreamClaim {
                        community_key_id: Some(comm.clone()),
                        owner_key_id: Some(owner.clone()),
                        stream_key: None,
                    },
                )
                .await
                .unwrap();
            let res = seal_stream_scoped(
                backend,
                &signer,
                COMMUNITY,
                Some(&comm),
                &same_cohort,
                None,
                None,
            )
            .await;
            match res {
                Err(BlobError::InvalidArgument(msg)) => assert!(
                    msg.contains("tier"),
                    "{tag} I32: the refusal names the TIER mismatch: {msg}"
                ),
                other => panic!(
                    "{tag} I32: a community DAG over a same-cohort PLAINTEXT chunk row was not \
                     refused by the tier check: {other:?}"
                ),
            }
        }

        // A commons stream sealed at community: every chunk row is plaintext.
        let commons = format!("{tag}-commons-{run}");
        backend
            .put_blob_chunk(&commons, 0, BlobBody::Inline(b"public".to_vec()), 0)
            .await
            .unwrap();
        let res = seal_stream_scoped(
            backend,
            &signer,
            COMMUNITY,
            Some(&comm),
            &commons,
            None,
            None,
        )
        .await;
        assert!(
            matches!(res, Err(BlobError::InvalidArgument(_))),
            "{tag} I32: a commons stream was sealed as a community DAG: {res:?}"
        );

        // The FLOOR refuses a self-contradicting row (I25): a sealed-tier
        // token over a body that is not an envelope, and a plaintext token
        // whose declared size is not the body's.
        {
            use crate::federation::{EpochBinding, StorageFloor, StreamClaim};
            let floor_stream = format!("{tag}-floor-{run}");
            let res = backend
                .put_blob_chunk_with_scope(
                    &floor_stream,
                    0,
                    BlobBody::Inline(b"not an envelope".to_vec()),
                    0,
                    15,
                    COMMUNITY,
                    StorageFloor::resolved(CryptoTier::CommunityDek),
                    Some(EpochBinding {
                        community_key_id: comm.clone(),
                        minter_key_id: minter.clone(),
                        epoch: 0,
                    }),
                    StreamClaim::default(),
                )
                .await;
            assert!(
                matches!(res, Err(BlobError::InvalidArgument(_))),
                "{tag} I32: the chunk floor recorded a sealed tier over PLAINTEXT bytes: {res:?}"
            );
            assert!(
                !backend.has_blob(&sha(b"not an envelope")).await.unwrap(),
                "{tag} I32: refused bytes are not on disk"
            );
            let res = backend
                .put_blob_chunk_with_scope(
                    &floor_stream,
                    0,
                    BlobBody::Inline(b"plain".to_vec()),
                    0,
                    4, // lies about the size
                    COMMUNITY,
                    StorageFloor::resolved(CryptoTier::Plaintext),
                    None,
                    StreamClaim::default(),
                )
                .await;
            assert!(
                matches!(res, Err(BlobError::InvalidArgument(_))),
                "{tag} I32: the chunk floor accepted a plaintext_size that is not the body's: {res:?}"
            );
        }

        // The honest case (its own node key: the helper registers one).
        let good = format!("{tag}-good-{run}");
        let (manifest, _, _) = sealed_community_stream(
            backend,
            tag,
            &format!("{run}-good"),
            &comm,
            &good,
            &[b"one".to_vec(), b"two".to_vec()], &alice,
        )
        .await;
        let head = backend
            .blob_head(&manifest)
            .await
            .unwrap()
            .expect("manifest row");
        assert_eq!(
            head.storage_kind, "chunk_dag",
            "{tag} I32: the row is a DAG"
        );
        assert_eq!(
            head.crypto_tier,
            CryptoTier::CommunityDek,
            "{tag} I32: the manifest row records the DAG's tier"
        );
        assert_eq!(head.cohort_scope, COMMUNITY);
        assert!(
            backend
                .community_dek_blob_epoch(&manifest)
                .await
                .unwrap()
                .is_some(),
            "{tag} I32: the manifest row is bound to the epoch it was sealed under"
        );
            })
        .await
    }

    // ── I33 ──────────────────────────────────────────────────────────────
    /// **A sealed manifest is opaque at the storage layer and refused to a
    /// stranger at the read door.** `get_blob` hands out the envelope bytes
    /// (never a parsed manifest, never a parse error); `get_blob_range`
    /// serves a substring of them; the row's `size_bytes` is the envelope
    /// length; the manifest is content-addressed by those bytes; and
    /// neither the manifest nor a chunk opens for a non-member.
    pub async fn exercise_i33_sealed_manifest_is_opaque_and_stranger_refused<B>(
        backend: &B,
        tag: &str,
    ) where
        B: BlobStorage + FederationDirectory + Sync,
    {
        // v55.0.0 (#977): a LEGACY room stream — the pre-v55 per-chunk-bound
        // DAG every upgraded node still holds; its assertions are unchanged.
        legacy_room_streams(async move {
            let run = uuid::Uuid::new_v4().simple().to_string();
            let comm = format!("{tag}-comm-{run}");
            let alice = format!("{tag}-alice-{run}");
            let alice_occ = format!("{tag}-alice-occ-{run}");
            seed_community(backend, &comm, &[(&alice, &alice_occ)]).await;
            let comm = crate::federation::community_dek::lifecycle_support::id_of(&comm);
            let stream = format!("{tag}-stream-{run}");
            let (manifest, chunks, _) = sealed_community_stream(
                backend,
                tag,
                &run,
                &comm,
                &stream,
                &[segment(1, 100), segment(2, 50)],
                &alice,
            )
            .await;

            let Some(BlobBody::Inline(envelope)) = backend.get_blob(&manifest).await.unwrap()
            else {
                panic!(
                "{tag} I33: get_blob on a SEALED chunk_dag row must return the opaque envelope \
                 bytes for a relay, not a parsed manifest (or a parse error)"
            );
            };
            assert!(
                AtRestEnvelope::has_magic(&envelope),
                "{tag} I33: the stored manifest is an envelope"
            );
            assert_eq!(
                sha(&envelope),
                manifest,
                "{tag} I33: addressed by its ciphertext"
            );
            let head = backend.blob_head(&manifest).await.unwrap().unwrap();
            assert_eq!(
                head.size_bytes,
                envelope.len() as u64,
                "{tag} I33: size_bytes is the STORED length (what get_blob_range bounds on)"
            );
            match backend.get_blob_range(&manifest, 0, 7).await.unwrap() {
                Some(BlobRange::Inline(b)) => assert_eq!(
                    b,
                    envelope[..8].to_vec(),
                    "{tag} I33: get_blob_range serves the stored bytes verbatim"
                ),
                other => panic!("{tag} I33: get_blob_range over a sealed manifest: {other:?}"),
            }

            // Every chunk row is sealed and addressed by its ciphertext.
            for c in &chunks {
                let Some(BlobBody::Inline(bytes)) = backend.get_blob(c).await.unwrap() else {
                    panic!("{tag} I33: chunk row is inline");
                };
                assert!(
                    AtRestEnvelope::has_magic(&bytes),
                    "{tag} I33: chunk is sealed"
                );
                assert_eq!(sha(&bytes), *c, "{tag} I33: chunk addressed by ciphertext");
                assert_eq!(
                    backend.blob_crypto_tier(c).await.unwrap(),
                    Some(CryptoTier::CommunityDek),
                    "{tag} I33: the chunk row records its tier"
                );
            }

            // The read door: a stranger is refused BEFORE any body — at the
            // manifest and at a chunk, whole or ranged.
            let stranger = format!("{tag}-stranger-{run}");
            for (what, sha_) in [("manifest", manifest), ("chunk", chunks[0])] {
                let whole = read_any_for_viewer(backend, &sha_, &stranger, None).await;
                assert!(
                    matches!(whole, Err(BlobError::NotGranted { .. })),
                    "{tag} I33: a stranger read the {what} whole: {whole:?}"
                );
                let ranged = read_any_range_for_viewer(backend, &sha_, &stranger, 0, 0, None).await;
                assert!(
                    matches!(ranged, Err(BlobError::NotGranted { .. })),
                    "{tag} I33: a stranger read the {what} by range: {ranged:?}"
                );
            }
        })
        .await
    }

    // ── I34 ──────────────────────────────────────────────────────────────
    /// **The decrypting range read returns exactly the plaintext range**,
    /// at every boundary shape, with RFC 9110 bounds against the PLAINTEXT
    /// total — and `get_blob_range` over the same address is still
    /// ciphertext, so the two doors are distinct.
    pub async fn exercise_i34_range_read_maps_plaintext_to_chunks<B>(backend: &B, tag: &str)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        // v55.0.0 (#977): a LEGACY room stream — the pre-v55 per-chunk-bound
        // DAG every upgraded node still holds; its assertions are unchanged.
        legacy_room_streams(async move {
            let run = uuid::Uuid::new_v4().simple().to_string();
            let comm = format!("{tag}-comm-{run}");
            let alice = format!("{tag}-alice-{run}");
            let alice_occ = format!("{tag}-alice-occ-{run}");
            seed_community(backend, &comm, &[(&alice, &alice_occ)]).await;
            let (comm, alice_occ) = (
                crate::federation::community_dek::lifecycle_support::id_of(&comm),
                crate::federation::community_dek::lifecycle_support::id_of(&alice_occ),
            );
            let stream = format!("{tag}-stream-{run}");
            let segs = [segment(7, 5000), segment(8, 3000), segment(9, 7000)];
            let (manifest, _, plain) =
                sealed_community_stream(backend, tag, &run, &comm, &stream, &segs, &alice).await;
            let total = plain.len() as u64;
            assert_eq!(total, 15000);

            let cases: [(u64, u64); 9] = [
                (0, 4999),      // exactly chunk 0
                (4999, 5000),   // straddles chunk 0 → 1
                (5000, 7999),   // exactly chunk 1
                (4000, 9000),   // spans all three
                (0, 14999),     // everything
                (14999, 14999), // last byte
                (7999, 8000),   // straddles chunk 1 → 2
                (12345, 99999), // end past total — clamped
                (3, 3),         // one byte
            ];
            for (s, e) in cases {
                let got = read_any_range_for_viewer(backend, &manifest, &alice_occ, s, e, None)
                    .await
                    .unwrap_or_else(|err| panic!("{tag} I34: range {s}..={e}: {err}"));
                let e_clamped = e.min(total - 1);
                assert_eq!(
                    got,
                    plain[s as usize..=e_clamped as usize].to_vec(),
                    "{tag} I34: range {s}..={e} returned the wrong bytes"
                );
            }
            // Bounds against the PLAINTEXT total.
            match read_any_range_for_viewer(backend, &manifest, &alice_occ, total, total, None)
                .await
            {
                Err(BlobError::RangeNotSatisfiable { range_start, size }) => {
                    assert_eq!(
                        (range_start, size),
                        (total, total),
                        "{tag} I34: names the plaintext size"
                    );
                }
                other => {
                    panic!("{tag} I34: start == total must be RangeNotSatisfiable: {other:?}")
                }
            }
            assert!(
                matches!(
                    read_any_range_for_viewer(backend, &manifest, &alice_occ, 5, 4, None).await,
                    Err(BlobError::InvalidArgument(_))
                ),
                "{tag} I34: start > end is InvalidArgument"
            );
            // The storage-layer read over the same address is NOT plaintext.
            match backend.get_blob_range(&manifest, 0, 7).await.unwrap() {
                Some(BlobRange::Inline(b)) => assert_ne!(
                    b,
                    plain[..8].to_vec(),
                    "{tag} I34: get_blob_range must keep serving stored (cipher) bytes"
                ),
                other => panic!("{tag} I34: {other:?}"),
            }
        })
        .await
    }

    // ── I34b — self/family ───────────────────────────────────────────────
    /// **A `self` DAG is stream-keyed** (v53.0.0, #969): the manifest carries
    /// persist's self-retention grant and the owner's occurrence grant; the
    /// chunk rows carry NONE — the stream epoch's DEK is wrapped once to the
    /// occurrence; the occurrence reads whole and by range; a stranger is
    /// refused; nothing is announced.
    pub async fn exercise_i34b_self_dag_reads_by_grant<B>(backend: &B, tag: &str)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        use crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT;
        let run = uuid::Uuid::new_v4().simple().to_string();
        let owner = format!("{tag}-owner-{run}");
        let occ = format!("{tag}-owner-occ-{run}");
        seed_member(backend, &owner, &occ).await;
        let owner_seed = owner.clone();
        let (owner, occ) = (
            crate::federation::community_dek::lifecycle_support::id_of(&owner),
            crate::federation::community_dek::lifecycle_support::id_of(&occ),
        );
        let node = format!("{tag}-node-{run}");
        let signer = crate::federation::community_dek::lifecycle_support::seat_minter(
            backend,
            &owner_seed,
            &node,
        )
        .await
        .0;
        let adapter = crate::signing::LocalSignerHardwareAdapter::new(signer.clone());
        let stream = format!("{tag}-stream-{run}");
        let segs = [segment(3, 2000), segment(4, 1000)];
        let mut plain = Vec::new();
        let mut chunk_shas = Vec::new();
        for (i, seg) in segs.iter().enumerate() {
            let r = put_blob_chunk_scoped(
                backend,
                &adapter,
                SELF,
                Some(&owner),
                &stream,
                i as u64,
                seg,
                0,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("{tag} I34b: self chunk {i}: {e}"));
            assert_eq!(r.tier, CryptoTier::InvisibleEncrypted);
            assert!(
                r.granted.contains(&occ),
                "{tag} I34b: the owner's occurrence is granted on chunk {i}: {:?}",
                r.granted
            );
            chunk_shas.push(r.chunk_sha256);
            plain.extend_from_slice(seg);
        }
        let sealed = seal_stream_scoped(backend, &signer, SELF, Some(&owner), &stream, None, None)
            .await
            .unwrap_or_else(|e| panic!("{tag} I34b: seal: {e}"));
        let manifest = sealed.manifest_sha256;
        assert!(
            backend
                .get_at_rest_grant(&manifest, PERSIST_SELF_RECIPIENT)
                .await
                .unwrap()
                .is_some(),
            "{tag} I34b: persist self-retention on the manifest"
        );
        assert!(
            backend
                .get_at_rest_grant(&manifest, &occ)
                .await
                .unwrap()
                .is_some(),
            "{tag} I34b: the occurrence's grant on the manifest"
        );
        for s in &chunk_shas {
            assert!(
                backend.list_at_rest_grants(s).await.unwrap().is_empty()
                    && backend
                        .get_at_rest_grant(s, PERSIST_SELF_RECIPIENT)
                        .await
                        .unwrap()
                        .is_none(),
                "{tag} I34b: a stream-keyed chunk row carries no per-chunk grant (#969)"
            );
        }
        let writer = signer.federation_id().await;
        assert!(
            backend
                .stream_dek_grants(&stream, 0, &writer)
                .await
                .unwrap()
                .iter()
                .any(|w| w.recipient_key_id == occ),
            "{tag} I34b: the occurrence holds the stream epoch's wrap"
        );
        // v55.0.0 (CIRISPersist#989, CC 3.1.3.3 rules 1–2) — a self DAG is
        // claimed at `self`, and only by a device in its cohort: this writer
        // is a server node, no one's device, so it claims nothing
        // (`HoldingClaimOutcome::NotInCohort`) and nothing reaches the
        // directory.
        assert!(
            backend.list_holders(&manifest).await.unwrap().is_empty(),
            "{tag} I34b: a node outside the self cohort claims nothing"
        );
        assert_eq!(
            read_any_for_viewer(backend, &manifest, &occ, None)
                .await
                .unwrap(),
            plain,
            "{tag} I34b: whole read"
        );
        assert_eq!(
            read_any_range_for_viewer(backend, &manifest, &occ, 1990, 2010, None)
                .await
                .unwrap(),
            plain[1990..=2010].to_vec(),
            "{tag} I34b: range across the chunk boundary"
        );
        let stranger = format!("{tag}-stranger-{run}");
        assert!(matches!(
            read_any_range_for_viewer(backend, &manifest, &stranger, 0, 10, None).await,
            Err(BlobError::NotGranted { .. })
        ));

        // A sealed self WHOLE blob: the range read's own authorization is the
        // only gate in front of persist's self-retention (no per-chunk check
        // behind it), so a stranger must be refused HERE (I4 / I34).
        {
            use crate::federation::at_rest_cascade::orchestrate::encrypt_and_cascade;
            let whole = segment(9, 4000);
            let r = encrypt_and_cascade(backend, SELF, &owner, &whole, None, None, Some(&occ))
                .await
                .unwrap();
            assert_eq!(
                read_any_range_for_viewer(backend, &r.at_rest_sha256, &occ, 1000, 1999, None)
                    .await
                    .unwrap(),
                whole[1000..=1999].to_vec(),
                "{tag} I34b: a sealed whole blob is sliced after one open"
            );
            assert!(
                matches!(
                    read_any_range_for_viewer(backend, &r.at_rest_sha256, &stranger, 0, 10, None)
                        .await,
                    Err(BlobError::NotGranted { .. })
                ),
                "{tag} I34b: the range read handed a stranger a sealed whole blob"
            );
        }

        // v51.0.0 (#923 amendment 2, D9) — a second occurrence of the owner
        // that arrived AFTER the chunk was written and BEFORE the seal: the
        // seal wraps the manifest and EVERY chunk to one recipient set, so it
        // reads the whole stream (one access set per stream; the descriptor
        // under the manifest's DEK and the bytes are one fact). The reader
        // still checks the CHUNK ROW's grant (I38 for self): a viewer granted
        // on the manifest alone is refused.
        {
            let stream2 = format!("{tag}-stream2-{run}");
            let seg = segment(13, 700);
            let c = put_blob_chunk_scoped(
                backend,
                &adapter,
                SELF,
                Some(&owner),
                &stream2,
                0,
                &seg,
                0,
                None,
            )
            .await
            .unwrap();
            let later_occ = format!("{tag}-owner-later-occ-{run}");
            seed_occurrence(backend, &owner, &later_occ).await;
            let later_occ = crate::federation::community_dek::lifecycle_support::id_of(&later_occ);
            let sealed2 =
                seal_stream_scoped(backend, &signer, SELF, Some(&owner), &stream2, None, None)
                    .await
                    .unwrap();
            assert!(
                sealed2.granted.contains(&later_occ),
                "{tag} I34b: the later occurrence is granted on the manifest"
            );
            assert!(
                backend
                    .stream_dek_grants(&stream2, 0, &signer.federation_id().await)
                    .await
                    .unwrap()
                    .iter()
                    .any(|w| w.recipient_key_id == later_occ),
                "{tag} D9: the seal widened the stream epoch to the stream's access set"
            );
            assert!(
                backend
                    .list_at_rest_grants(&c.chunk_sha256)
                    .await
                    .unwrap()
                    .is_empty(),
                "{tag} D9: and not the chunk row (#969)"
            );
            assert!(sealed2.chunk_key_grant_emissions.is_empty());
            assert_eq!(
                sealed2.stream_key_grant_emissions.len(),
                1,
                "{tag} D9: the widened epoch's key-grant set is emitted, once"
            );
            assert_eq!(
                read_any_for_viewer(backend, &sealed2.manifest_sha256, &later_occ, None)
                    .await
                    .unwrap(),
                seg,
                "{tag} D9: the occurrence that joined mid-write reads the whole stream"
            );
            // I38 still holds: a grant on the manifest alone opens no chunk
            let ghost = format!("{tag}-owner-ghost-occ-{run}");
            let (algo, wrapped) = backend
                .get_at_rest_grant(&sealed2.manifest_sha256, &later_occ)
                .await
                .unwrap()
                .unwrap();
            backend
                .put_at_rest_grant(&sealed2.manifest_sha256, &ghost, &algo, &wrapped, SELF)
                .await
                .unwrap();
            assert!(
                matches!(
                    read_any_range_for_viewer(
                        backend,
                        &sealed2.manifest_sha256,
                        &ghost,
                        0,
                        9,
                        None
                    )
                    .await,
                    Err(BlobError::ChunkKeyNotYetGranted {
                        key: crate::federation::ChunkKeyRef::Stream { .. },
                        ..
                    })
                ),
                "{tag} I34b: a viewer granted on the manifest but not on the chunk's epoch read \
                 the chunk — the reader trusted the manifest's grant for every chunk (#969: \
                 the refusal names the stream key, retryably)"
            );
        }
    }

    // ── I35 (commons half) ───────────────────────────────────────────────
    /// **The read door returns a DAG's CONTENT, not its manifest.** A commons
    /// DAG read through `read_any_for_viewer` is the concatenated bytes, so a
    /// consumer never has to know whether a sha names a whole blob or a DAG.
    /// Before #832 the door refused every `chunk_dag` row. RED on 170cc89.
    pub async fn exercise_i35_whole_read_of_a_dag_is_its_content<B>(backend: &B, tag: &str)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        let run = uuid::Uuid::new_v4().simple().to_string();
        let stream = format!("{tag}-stream-{run}");
        let a = format!("{tag}-first-{run}").into_bytes();
        let b = format!("{tag}-second-{run}").into_bytes();
        backend
            .put_blob_chunk(&stream, 0, BlobBody::Inline(a.clone()), 0)
            .await
            .unwrap();
        backend
            .put_blob_chunk(&stream, 1, BlobBody::Inline(b.clone()), 0)
            .await
            .unwrap();
        let manifest_sha = backend.seal_stream(&stream).await.unwrap();
        let mut want = a;
        want.extend_from_slice(&b);
        let got = read_any_for_viewer(backend, &manifest_sha, &format!("{tag}-anyone-{run}"), None)
            .await
            .unwrap_or_else(|e| {
                panic!("{tag} I35: the read door refused a commons DAG instead of returning its content: {e}")
            });
        assert_eq!(got, want, "{tag} I35: the DAG's content, in chunk order");
        // And the commons range read agrees with the plaintext assembler.
        assert_eq!(
            read_any_range_for_viewer(
                backend,
                &manifest_sha,
                "anyone",
                2,
                want.len() as u64 - 2,
                None
            )
            .await
            .unwrap(),
            want[2..want.len() - 1].to_vec()
        );
    }

    // ── I35 (the cap) ────────────────────────────────────────────────────
    /// **The whole read refuses above the cap, naming it, and the range door
    /// still works.** Driven through the capped internal with a cap one
    /// byte under the DAG's total (materializing 64 MiB per backend per run
    /// would make the suite pay for a constant); a from-disk test pins that
    /// the production door passes `DAG_WHOLE_READ_CAP_BYTES`.
    pub async fn exercise_i35_whole_read_refuses_above_the_cap<B>(backend: &B, tag: &str)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        // v55.0.0 (#977): a LEGACY room stream — the pre-v55 per-chunk-bound
        // DAG every upgraded node still holds; its assertions are unchanged.
        legacy_room_streams(async move {
            use super::orchestrate::read_dag_for_viewer_authorized_capped;
            let run = uuid::Uuid::new_v4().simple().to_string();
            let comm = format!("{tag}-comm-{run}");
            let alice = format!("{tag}-alice-{run}");
            let alice_occ = format!("{tag}-alice-occ-{run}");
            seed_community(backend, &comm, &[(&alice, &alice_occ)]).await;
            let (comm, alice_occ) = (
                crate::federation::community_dek::lifecycle_support::id_of(&comm),
                crate::federation::community_dek::lifecycle_support::id_of(&alice_occ),
            );
            let stream = format!("{tag}-stream-{run}");
            let (manifest, _, plain) = sealed_community_stream(
                backend,
                tag,
                &run,
                &comm,
                &stream,
                &[segment(5, 300), segment(6, 300)],
                &alice,
            )
            .await;
            let head = backend.blob_head(&manifest).await.unwrap().unwrap();
            let total = plain.len() as u64;
            let over = read_dag_for_viewer_authorized_capped(
                backend,
                &manifest,
                &head,
                &alice_occ,
                None,
                None,
                total - 1,
            )
            .await;
            match over {
                Err(BlobError::InvalidArgument(msg)) => assert!(
                    msg.contains(&(total - 1).to_string()) && msg.contains("range"),
                    "{tag} I35: the refusal names the cap and the range door: {msg}"
                ),
                other => panic!("{tag} I35: a DAG above the cap was read whole: {other:?}"),
            }
            assert_eq!(
                read_dag_for_viewer_authorized_capped(
                    backend, &manifest, &head, &alice_occ, None, None, total,
                )
                .await
                .unwrap(),
                plain,
                "{tag} I35: at the cap it reads"
            );
            assert_eq!(
                read_any_range_for_viewer(backend, &manifest, &alice_occ, 299, 300, None)
                    .await
                    .unwrap(),
                plain[299..=300].to_vec(),
                "{tag} I35: the range door is unaffected by the whole-read cap"
            );
        })
        .await
    }

    // ── I37 ──────────────────────────────────────────────────────────────
    /// **`stream_chunks` is the live handle**: before any seal it lists the
    /// chunks in `seq` order with their recorded tier and PLAINTEXT size,
    /// and reports the latest STH's `tree_size` once one is stored.
    pub async fn exercise_i37_stream_chunks_is_the_live_handle<B>(backend: &B, tag: &str)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        let run = uuid::Uuid::new_v4().simple().to_string();
        let comm = format!("{tag}-comm-{run}");
        let alice = format!("{tag}-alice-{run}");
        let alice_occ = format!("{tag}-alice-occ-{run}");
        seed_community(backend, &comm, &[(&alice, &alice_occ)]).await;
        let (comm, alice_occ) = (
            crate::federation::community_dek::lifecycle_support::id_of(&comm),
            crate::federation::community_dek::lifecycle_support::id_of(&alice_occ),
        );
        let writer_local = crate::federation::community_dek::lifecycle_support::seat_minter(
            backend,
            &alice,
            &format!("{tag}-writer-{run}"),
        )
        .await
        .0;
        let writer = crate::signing::LocalSignerHardwareAdapter::new(writer_local.clone());
        let stream = format!("{tag}-stream-{run}");
        assert_eq!(
            backend.stream_chunks(&stream).await.unwrap(),
            crate::federation::StreamChunks::default(),
            "{tag} I37: an unknown stream is an empty listing, not an error"
        );
        let segs = [segment(11, 700), segment(12, 40)];
        let mut shas = Vec::new();
        for (i, seg) in segs.iter().enumerate() {
            let r = put_blob_chunk_scoped(
                backend,
                &writer,
                COMMUNITY,
                Some(&comm),
                &stream,
                i as u64,
                seg,
                4,
                None,
            )
            .await
            .unwrap();
            shas.push(r.chunk_sha256);
        }
        let listing = backend.stream_chunks(&stream).await.unwrap();
        assert_eq!(listing.sth_tree_size, None, "{tag} I37: no STH yet");
        assert_eq!(listing.chunks.len(), 2);
        // #837 — the listing carries the stream's row: cohort, community,
        // owner (the writer's DERIVED key id).
        assert_eq!(
            listing.stream,
            Some(crate::federation::StreamHead {
                cohort_scope: COMMUNITY.into(),
                community_key_id: Some(comm.clone()),
                owner_key_id: Some(
                    crate::signing::Writer::from(&writer)
                        .key_id()
                        .await
                        .unwrap()
                ),
            }),
            "{tag} I37: the listing reports who owns the stream and at what cohort"
        );
        for (i, c) in listing.chunks.iter().enumerate() {
            assert_eq!(c.seq, i as u64, "{tag} I37: seq order");
            assert_eq!(c.chunk_sha, shas[i]);
            assert_eq!(c.epoch, 4, "{tag} I37: the producer's label as recorded");
            assert_eq!(
                c.plaintext_size,
                segs[i].len() as u64,
                "{tag} I37: plaintext size"
            );
            assert_eq!(
                c.size_bytes,
                segs[i].len() as u64 + AT_REST_ENVELOPE_OVERHEAD as u64,
                "{tag} I37: stored size is the envelope"
            );
            assert_eq!(c.crypto_tier, CryptoTier::CommunityDek);
            assert_eq!(c.cohort_scope, COMMUNITY);
        }
        // A producer-signed STH over the first chunk: the listing reports it.
        let (hybrid, producer) = register_hybrid_producer(backend).await;
        let sth = sign_stream_sth(&hybrid, &stream, &shas, 1);
        backend
            .put_stream_sth(sth, &producer)
            .await
            .unwrap_or_else(|e| panic!("{tag} I37: STH over sealed chunk shas: {e}"));
        let listing = backend.stream_chunks(&stream).await.unwrap();
        assert_eq!(
            listing.sth_tree_size,
            Some(1),
            "{tag} I37: the latest STH's tree_size rides with the listing"
        );
        assert_eq!(
            listing.chunks.len(),
            2,
            "{tag} I37: the tail past the STH is still listed"
        );
        // The chunk is readable by its POSITION, before any seal (DVR) —
        // #838: a sealed chunk is bound to where it was written.
        assert_eq!(
            super::orchestrate::read_stream_chunk_as(backend, &stream, 0, &alice_occ, None)
                .await
                .unwrap(),
            segs[0],
            "{tag} I37: an unsealed stream's chunk opens by its position"
        );
    }

    // ── I38 ──────────────────────────────────────────────────────────────
    /// **A chunk keeps the epoch it was sealed under.** A stream that crosses
    /// a rotation has chunks bound to N and N+1 and a manifest at N+1: a
    /// member of both epochs reads it whole (each chunk opened under its own
    /// binding); the member removed at the rotation is refused at the
    /// manifest, still opens the pre-rotation chunk by its own sha (AV-70
    /// forward-only), and is refused the post-rotation chunk.
    pub async fn exercise_i38_a_chunk_keeps_its_epoch<B>(backend: &B, tag: &str)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        // v55.0.0 (#977): a LEGACY room stream — the pre-v55 per-chunk-bound
        // DAG every upgraded node still holds; its assertions are unchanged.
        legacy_room_streams(async move {
        let run = uuid::Uuid::new_v4().simple().to_string();
        let comm = format!("{tag}-comm-{run}");
        let alice = format!("{tag}-alice-{run}");
        let alice_occ = format!("{tag}-alice-occ-{run}");
        let bob = format!("{tag}-bob-{run}");
        let bob_occ = format!("{tag}-bob-occ-{run}");
        seed_community(backend, &comm, &[(&alice, &alice_occ), (&bob, &bob_occ)]).await;
        let (comm, alice_occ, bob, bob_occ) = (crate::federation::community_dek::lifecycle_support::id_of(&comm), crate::federation::community_dek::lifecycle_support::id_of(&alice_occ), crate::federation::community_dek::lifecycle_support::id_of(&bob), crate::federation::community_dek::lifecycle_support::id_of(&bob_occ));
        let node = format!("{tag}-node-{run}");
        let signer =
            crate::federation::community_dek::lifecycle_support::seat_minter(backend, &alice, &node).await.0;
        let adapter = crate::signing::LocalSignerHardwareAdapter::new(signer.clone());
        let minter = signer.federation_id().await;
        let stream = format!("{tag}-stream-{run}");
        let seg0 = segment(21, 900);
        let seg1 = segment(22, 600);

        let owner = signer.federation_id().await;
        let c0 = put_blob_chunk_scoped(
            backend,
            &adapter,
            COMMUNITY,
            Some(&comm),
            &stream,
            0,
            &seg0,
            0,
            None,
        )
        .await
        .unwrap();
        let e0 = c0.epoch.unwrap();
        assert!(
            c0.granted.contains(&bob_occ),
            "{tag} I38: bob is granted at e0"
        );
        // The rotation: bob is removed and the epoch bumps transactionally.
        revoke_member(backend, &comm, &bob).await;
        let c1 = put_blob_chunk_scoped(
            backend,
            &adapter,
            COMMUNITY,
            Some(&comm),
            &stream,
            1,
            &seg1,
            0,
            None,
        )
        .await
        .unwrap();
        let e1 = c1.epoch.unwrap();
        assert!(e1 > e0, "{tag} I38: precondition — rotated");
        assert!(
            !c1.granted.contains(&bob_occ),
            "{tag} I38: bob is not granted at e1"
        );
        // I17 at the chunk floor: an append that binds at the rotated-past
        // epoch is refused as a UNIT: no blob row, no index row, nothing to
        // orphan. #848 (§15, I63): the seal at e1 above DISABLED e0 — a
        // removal was admitted after e0 was minted, and "rotated past" now
        // means it at the next seal, not at the next sweep. The floor's
        // refusal below is therefore doubly grounded (pointer AND state);
        // what it measures is that the append lands as a unit or not at all.
        {
            use crate::federation::at_rest_cascade::{fresh_dek, seal};
            use crate::federation::{EpochBinding, StorageFloor, StreamClaim};
            assert_eq!(
                backend.community_dek_key_state(&comm, &minter, e0).await.unwrap(),
                Some(crate::federation::DekKeyState::Disabled),
                "{tag} I38: precondition — e0 was disabled by the seal that rotated past it (#848 §15)"
            );
            let stale = seal(&fresh_dek().unwrap(), b"stale", None)
                .unwrap()
                .to_bytes();
            let stale_sha = sha(&stale);
            let res = backend
                .put_blob_chunk_with_scope(
                    &stream,
                    2,
                    BlobBody::Inline(stale),
                    0,
                    5,
                    COMMUNITY,
                    StorageFloor::resolved(CryptoTier::CommunityDek),
                    Some(EpochBinding {
                        community_key_id: comm.clone(),
                        minter_key_id: minter.clone(),
                        epoch: e0,
                    }),
                    StreamClaim {
                        community_key_id: Some(comm.clone()),
                        owner_key_id: Some(owner.clone()),
                        stream_key: None,
                    },
                )
                .await;
            assert!(
                matches!(res, Err(BlobError::EpochNotCurrent { .. })),
                "{tag} I38: the chunk floor bound a chunk to a rotated-past epoch: {res:?}"
            );
            assert!(
                !backend.has_blob(&stale_sha).await.unwrap(),
                "{tag} I38: a refused append left its blob row behind"
            );
            assert_eq!(
                backend.stream_chunks(&stream).await.unwrap().chunks.len(),
                2,
                "{tag} I38: a refused append left its index row behind"
            );
        }
        let sealed = seal_stream_scoped(
            backend,
            &signer,
            COMMUNITY,
            Some(&comm),
            &stream,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            sealed.epoch,
            Some(e1),
            "{tag} I38: the manifest seals at the current epoch"
        );
        let manifest = sealed.manifest_sha256;

        // Each row keeps its own binding.
        assert_eq!(
            backend
                .community_dek_blob_epoch(&c0.chunk_sha256)
                .await
                .unwrap(),
            Some((comm.clone(), minter.clone(), e0)),
            "{tag} I38: chunk 0 stays bound to e0"
        );
        assert_eq!(
            backend
                .community_dek_blob_epoch(&c1.chunk_sha256)
                .await
                .unwrap(),
            Some((comm.clone(), minter.clone(), e1))
        );
        assert_eq!(
            backend.community_dek_blob_epoch(&manifest).await.unwrap(),
            Some((comm.clone(), minter.clone(), e1))
        );

        // Alice (both epochs) reads the whole DAG — chunk 0 opens under e0's
        // DEK, recovered from ITS binding, not the manifest's.
        let mut plain = seg0.clone();
        plain.extend_from_slice(&seg1);
        assert_eq!(
            read_any_for_viewer(backend, &manifest, &alice_occ, None)
                .await
                .unwrap(),
            plain,
            "{tag} I38: a pre-rotation chunk opens under the epoch it was sealed at"
        );
        assert_eq!(
            read_any_range_for_viewer(backend, &manifest, &alice_occ, 895, 905, None)
                .await
                .unwrap(),
            plain[895..=905].to_vec(),
            "{tag} I38: a range across the rotation boundary"
        );

        // Bob (removed at the rotation): refused at the manifest; still holds
        // what he could already read; refused what came after.
        assert!(
            matches!(
                read_any_for_viewer(backend, &manifest, &bob_occ, None).await,
                Err(BlobError::NotGranted { .. })
            ),
            "{tag} I38: the removed member is refused the post-rotation manifest"
        );
        assert_eq!(
            super::orchestrate::read_stream_chunk_as(backend, &stream, 0, &bob_occ, None)
                .await
                .unwrap(),
            seg0,
            "{tag} I38: AV-70 forward-only — bob keeps the pre-rotation chunk (by position)"
        );
        assert!(
            matches!(
                super::orchestrate::read_stream_chunk_as(backend, &stream, 1, &bob_occ, None).await,
                Err(BlobError::NotGranted { .. })
            ),
            "{tag} I38: bob is refused the post-rotation chunk"
        );
            })
        .await
    }

    // ── I41 ──────────────────────────────────────────────────────────────
    /// **A stream belongs to its first append** (§12.9, #837). The first
    /// chunk of a `stream_id` fixes its cohort, community and WRITER; a later
    /// append that does not match all three is refused AT THAT CHUNK, storing
    /// nothing, with a refusal that names the stream's cohort and community
    /// and never the owner's key; the owner keeps appending; a seal by a
    /// different signer is refused; the seal over a mixed stream stays
    /// refused by I32; an unclaimed (commons-started) stream is adopted by
    /// its first attributed append and is then owned; `stream_chunks`
    /// reports the row.
    ///
    /// Written first in a PROBE form against the v44.0.0 surface (the door
    /// had no writer parameter, so the foreign append was a second
    /// community, a second cohort and the commons door on one id) and RED
    /// on 8d5e860 on both backends: the second community's append returned
    /// `Ok` and interleaved. This is the final form, with two writers.
    pub async fn exercise_i41_a_stream_belongs_to_its_first_append<B>(backend: &B, tag: &str)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        // v55.0.0 (#977): a LEGACY room stream — the pre-v55 per-chunk-bound
        // DAG every upgraded node still holds; its assertions are unchanged.
        legacy_room_streams(async move {
            use crate::federation::types::cohort_scope::FEDERATION;
            use crate::federation::{StorageFloor, StreamClaim, StreamHead};
            let run = uuid::Uuid::new_v4().simple().to_string();
            let comm = format!("{tag}-comm-{run}");
            let alice = format!("{tag}-alice-{run}");
            let alice_occ = format!("{tag}-alice-occ-{run}");
            seed_community(backend, &comm, &[(&alice, &alice_occ)]).await;
            // v62.0.0 (KR-fix31d; CC 5.2) — both writers are alice's owned,
            // keyed devices (each append's author holds a wrap target), and
            // alice is a member of `other` too, so the I41 refusals below stay
            // the stream's own (cohort, community, owner), not the new rule's.
            let alice_seed = alice.clone();
            let alice_occ_other = format!("{tag}-alice-occ-other-{run}");
            let (comm, alice) = (
                crate::federation::community_dek::lifecycle_support::id_of(&comm),
                crate::federation::community_dek::lifecycle_support::id_of(&alice),
            );
            let other = format!("{tag}-other-{run}");
            let bob = format!("{tag}-bob-{run}");
            let bob_occ = format!("{tag}-bob-occ-{run}");
            seed_community(
                backend,
                &other,
                &[(&bob, &bob_occ), (&alice_seed, &alice_occ_other)],
            )
            .await;
            let other = crate::federation::community_dek::lifecycle_support::id_of(&other);
            // Two writers, each a registered node key.
            let writer_a_local = crate::federation::community_dek::lifecycle_support::seat_minter(
                backend,
                &alice_seed,
                &format!("{tag}-writer-a-{run}"),
            )
            .await
            .0;
            let writer_a = crate::signing::LocalSignerHardwareAdapter::new(writer_a_local.clone());
            let writer_b_local = crate::federation::community_dek::lifecycle_support::seat_minter(
                backend,
                &alice_seed,
                &format!("{tag}-writer-b-{run}"),
            )
            .await
            .0;
            let writer_b = crate::signing::LocalSignerHardwareAdapter::new(writer_b_local.clone());
            let key_a = crate::signing::Writer::from(&writer_a)
                .key_id()
                .await
                .unwrap();
            let key_b = crate::signing::Writer::from(&writer_b)
                .key_id()
                .await
                .unwrap();
            assert_ne!(key_a, key_b);
            let stream = format!("{tag}-stream-{run}");

            put_blob_chunk_scoped(
                backend,
                &writer_a,
                COMMUNITY,
                Some(&comm),
                &stream,
                0,
                b"first",
                0,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("{tag} I41: the first append: {e}"));
            assert_eq!(
                backend.stream_chunks(&stream).await.unwrap().stream,
                Some(StreamHead {
                    cohort_scope: COMMUNITY.into(),
                    community_key_id: Some(comm.clone()),
                    owner_key_id: Some(key_a.clone()),
                }),
                "{tag} I41: the first append wrote the stream's row"
            );

            // A SECOND WRITER, same community, at a seq the first never used:
            // refused at its first chunk, nothing stored, the owner not named.
            let res = put_blob_chunk_scoped(
                backend,
                &writer_b,
                COMMUNITY,
                Some(&comm),
                &stream,
                1,
                b"interloper",
                0,
                None,
            )
            .await;
            match res {
                Err(BlobError::InvalidArgument(msg)) => {
                    assert!(
                        msg.contains(&comm) && msg.contains(COMMUNITY),
                        "{tag} I41: the refusal names the stream's cohort and community: {msg}"
                    );
                    assert!(
                    !msg.contains(&key_a),
                    "{tag} I41: the refusal must not name the owner's key to a non-owner: {msg}"
                );
                }
                other => panic!(
                    "{tag} I41: a second writer appended to a stream the first writer started — \
                 the id was shared until the seal: {other:?}"
                ),
            }
            assert_eq!(
                backend.stream_chunks(&stream).await.unwrap().chunks.len(),
                1,
                "{tag} I41: a refused append stores nothing"
            );
            assert!(
                !backend.has_blob(&sha(b"interloper")).await.unwrap(),
                "{tag} I41: no plaintext of a refused append is on disk"
            );

            // The same writer, another community on the same id.
            let res = put_blob_chunk_scoped(
                backend,
                &writer_a,
                COMMUNITY,
                Some(&other),
                &stream,
                1,
                b"elsewhere",
                0,
                None,
            )
            .await;
            match res {
                Err(BlobError::InvalidArgument(msg)) => assert!(
                    msg.contains(&comm),
                    "{tag} I41: the refusal names the stream's community: {msg}"
                ),
                other => {
                    panic!("{tag} I41: another community appended to the stream: {other:?}")
                }
            }
            // The same writer, another cohort on the same id.
            let res = put_blob_chunk_scoped(
                backend,
                &writer_a,
                SELF,
                Some(&alice),
                &stream,
                2,
                b"mine",
                0,
                None,
            )
            .await;
            match res {
                Err(BlobError::InvalidArgument(msg)) => assert!(
                    msg.contains(COMMUNITY),
                    "{tag} I41: the refusal names the stream's cohort: {msg}"
                ),
                other => {
                    panic!("{tag} I41: another cohort appended to a community stream: {other:?}")
                }
            }
            // The commons door (no writer at all) on the same id.
            let res = backend
                .put_blob_chunk(&stream, 3, BlobBody::Inline(b"public".to_vec()), 0)
                .await;
            assert!(
                matches!(res, Err(BlobError::InvalidArgument(_))),
                "{tag} I41: the commons door appended to a community stream: {res:?}"
            );

            // The owner keeps appending.
            put_blob_chunk_scoped(
                backend,
                &writer_a,
                COMMUNITY,
                Some(&comm),
                &stream,
                1,
                b"second",
                0,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("{tag} I41: the owner's second append: {e}"));
            assert_eq!(
                backend.stream_chunks(&stream).await.unwrap().chunks.len(),
                2
            );

            // A FOREIGN SEAL is refused, without naming the owner; the owner's
            // seal is not.
            let res = seal_stream_scoped(
                backend,
                &writer_b_local,
                COMMUNITY,
                Some(&comm),
                &stream,
                None,
                None,
            )
            .await;
            match res {
                Err(BlobError::InvalidArgument(msg)) => assert!(
                    !msg.contains(&key_a),
                    "{tag} I41: the seal refusal must not name the owner's key: {msg}"
                ),
                other => panic!("{tag} I41: a non-owner sealed the stream: {other:?}"),
            }
            // The seal at another community / cohort is refused too, naming
            // the stream's.
            let res = seal_stream_scoped(
                backend,
                &writer_a_local,
                COMMUNITY,
                Some(&other),
                &stream,
                None,
                None,
            )
            .await;
            match res {
                Err(BlobError::InvalidArgument(msg)) => assert!(
                    msg.contains(&comm) && msg.contains("belongs to"),
                    "{tag} I41: the seal refusal is the STREAM ROW's (\"belongs to\"), naming the \
                 stream's community, and fires before I32's chunk-row check: {msg}"
                ),
                other => {
                    panic!("{tag} I41: the stream sealed under another community: {other:?}")
                }
            }
            let sealed = seal_stream_scoped(
                backend,
                &writer_a_local,
                COMMUNITY,
                Some(&comm),
                &stream,
                None,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("{tag} I41: the owner's seal: {e}"));
            assert_eq!(sealed.chunk_count, 2);

            // The seal over a MIXED stream stays refused by I32 (the second
            // guard): a plaintext row placed through the floor with the owner's
            // own claim — the infra-community shape — under the owner's seal.
            let mixed = format!("{tag}-mixed-{run}");
            put_blob_chunk_scoped(
                backend,
                &writer_a,
                COMMUNITY,
                Some(&comm),
                &mixed,
                0,
                b"sealed",
                0,
                None,
            )
            .await
            .unwrap();
            backend
                .put_blob_chunk_with_scope(
                    &mixed,
                    1,
                    BlobBody::Inline(b"in the clear".to_vec()),
                    0,
                    12,
                    COMMUNITY,
                    StorageFloor::resolved(CryptoTier::Plaintext),
                    None,
                    StreamClaim {
                        community_key_id: Some(comm.clone()),
                        owner_key_id: Some(key_a.clone()),
                        stream_key: None,
                    },
                )
                .await
                .unwrap_or_else(|e| panic!("{tag} I41: the owner's claim passes the floor: {e}"));
            match seal_stream_scoped(
                backend,
                &writer_a_local,
                COMMUNITY,
                Some(&comm),
                &mixed,
                None,
                None,
            )
            .await
            {
                Err(BlobError::InvalidArgument(msg)) => assert!(
                    msg.contains("tier"),
                    "{tag} I41: the mixed stream is refused by I32's tier check: {msg}"
                ),
                other => panic!("{tag} I41: a mixed stream sealed: {other:?}"),
            }

            // The COMMONS seal refuses a stream whose row is not at `federation`,
            // on the one stream I32 cannot refuse: an infra-shaped community
            // stream whose chunk rows are all plaintext. Without the row check
            // the commons seal writes a public manifest over community rows.
            let infra = format!("{tag}-infra-{run}");
            backend
                .put_blob_chunk_with_scope(
                    &infra,
                    0,
                    BlobBody::Inline(b"infra plaintext".to_vec()),
                    0,
                    15,
                    COMMUNITY,
                    StorageFloor::resolved(CryptoTier::Plaintext),
                    None,
                    StreamClaim {
                        community_key_id: Some(comm.clone()),
                        owner_key_id: Some(key_a.clone()),
                        stream_key: None,
                    },
                )
                .await
                .unwrap();
            match backend.seal_stream(&infra).await {
                Err(BlobError::InvalidArgument(msg)) => assert!(
                    msg.contains("belongs to cohort"),
                    "{tag} I41: the commons seal's refusal is the stream row's: {msg}"
                ),
                other => panic!(
                "{tag} I41: the commons seal wrote a federation manifest over a community-cohort \
                 stream (all-plaintext, so I32 could not refuse it): {other:?}"
            ),
            }

            // An UNCLAIMED stream (commons-started: no writer) is adopted by its
            // first attributed append, and is then owned.
            let unclaimed = format!("{tag}-unclaimed-{run}");
            backend
                .put_blob_chunk(&unclaimed, 0, BlobBody::Inline(b"public 0".to_vec()), 0)
                .await
                .unwrap();
            assert_eq!(
                backend.stream_chunks(&unclaimed).await.unwrap().stream,
                Some(StreamHead {
                    cohort_scope: FEDERATION.into(),
                    community_key_id: None,
                    owner_key_id: None,
                }),
                "{tag} I41: the commons door starts an unclaimed stream"
            );
            put_blob_chunk_scoped(
                backend,
                &writer_b,
                FEDERATION,
                None,
                &unclaimed,
                1,
                b"public 1",
                0,
                None,
            )
            .await
            .unwrap_or_else(|e| {
                panic!("{tag} I41: an attributed append adopts an unclaimed stream: {e}")
            });
            assert_eq!(
                backend
                    .stream_chunks(&unclaimed)
                    .await
                    .unwrap()
                    .stream
                    .and_then(|h| h.owner_key_id),
                Some(key_b.clone()),
                "{tag} I41: adopted"
            );
            let res = put_blob_chunk_scoped(
                backend,
                &writer_a,
                FEDERATION,
                None,
                &unclaimed,
                2,
                b"public 2",
                0,
                None,
            )
            .await;
            assert!(
                matches!(res, Err(BlobError::InvalidArgument(_))),
                "{tag} I41: an adopted stream is owned: {res:?}"
            );
            let res = backend
                .put_blob_chunk(&unclaimed, 2, BlobBody::Inline(b"public 2".to_vec()), 0)
                .await;
            assert!(
                matches!(res, Err(BlobError::InvalidArgument(_))),
                "{tag} I41: the commons door cannot append to an owned stream: {res:?}"
            );
        })
        .await
    }

    // ── I42 ──────────────────────────────────────────────────────────────
    /// **A chunk is bound to its position** (§12.10, #838). A manifest over
    /// the same rows with two chunks swapped — carrying the swapped
    /// positions, sealed under the community's own DEK, stored through the
    /// floor — does not open: the range read across the boundary and the
    /// whole read fail as a crypto-class error AFTER authorization (a
    /// stranger is still `NotGranted`). A chunk row lifted into a second
    /// stream's DAG does not open there. A stream chunk reads by POSITION
    /// (`read_stream_chunk_as`), at its own position only; by its sha alone
    /// it no longer opens. The honest DAG still opens.
    ///
    /// Written first in a PROBE form (a swapped manifest without positions,
    /// against v44.0.0's reader) and RED on 8d5e860 on both backends: "a
    /// chunk moved to another index OPENED (100 bytes)". This is the final
    /// form.
    pub async fn exercise_i42_a_chunk_is_bound_to_its_position<B>(backend: &B, tag: &str)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        // v55.0.0 (#977): a LEGACY room stream — the pre-v55 per-chunk-bound
        // DAG every upgraded node still holds; its assertions are unchanged.
        legacy_room_streams(async move {
            use super::orchestrate::read_stream_chunk_as;
            use crate::federation::at_rest_cascade::seal;
            use crate::federation::blobs::{
                ChunkManifest, ChunkRef, EpochBinding, ManifestRowSpec,
                CHUNK_MANIFEST_VERSION_SEALED,
            };
            use crate::federation::community_dek::orchestrate::ensure_epoch_dek;
            use crate::federation::{StorageFloor, StreamClaim};
            let run = uuid::Uuid::new_v4().simple().to_string();
            let comm = format!("{tag}-comm-{run}");
            let alice = format!("{tag}-alice-{run}");
            let alice_occ = format!("{tag}-alice-occ-{run}");
            seed_community(backend, &comm, &[(&alice, &alice_occ)]).await;
            let (comm, alice_occ) = (
                crate::federation::community_dek::lifecycle_support::id_of(&comm),
                crate::federation::community_dek::lifecycle_support::id_of(&alice_occ),
            );
            let stranger = format!("{tag}-stranger-{run}");
            let writer_local = crate::federation::community_dek::lifecycle_support::seat_minter(
                backend,
                &alice,
                &format!("{tag}-writer-{run}"),
            )
            .await
            .0;
            let writer = crate::signing::LocalSignerHardwareAdapter::new(writer_local.clone());
            let owner = crate::signing::Writer::from(&writer)
                .key_id()
                .await
                .unwrap();
            // #848 — the writer IS the minter (I23): the floor is driven below
            // under the epoch the door minted for this key.
            let minter = owner.clone();
            let stream = format!("{tag}-stream-{run}");
            let segs = [segment(31, 100), segment(32, 200)];
            let (manifest, shas, plain) =
                sealed_community_stream_as(backend, &writer_local, tag, &comm, &stream, &segs)
                    .await;

            // The honest read, across the boundary and whole.
            assert_eq!(
                read_any_range_for_viewer(backend, &manifest, &alice_occ, 90, 110, None)
                    .await
                    .unwrap(),
                plain[90..=110].to_vec(),
                "{tag} I42: the honest range read opens"
            );
            assert_eq!(
                read_any_for_viewer(backend, &manifest, &alice_occ, None)
                    .await
                    .unwrap(),
                plain,
                "{tag} I42: the honest whole read opens"
            );

            // A manifest over the SAME rows with the two chunks SWAPPED — each
            // now claiming the other's position — sealed under the community's
            // DEK (reached the way the door reaches it) and stored through the
            // floor as a second DAG over the stream.
            let epoch = backend
                .community_dek_current_epoch(&comm, &minter)
                .await
                .unwrap();
            let dek = ensure_epoch_dek(backend, &comm, &minter, epoch)
                .await
                .unwrap()
                .dek;
            let swapped = ChunkManifest {
                v: CHUNK_MANIFEST_VERSION_SEALED,
                total_size: 300,
                chunks: vec![
                    ChunkRef {
                        sha: shas[1],
                        size: 200,
                        seq: Some(0),
                        epoch: None,
                    },
                    ChunkRef {
                        sha: shas[0],
                        size: 100,
                        seq: Some(1),
                        epoch: None,
                    },
                ],
                chunk_tier: Some(CryptoTier::CommunityDek),
                stream_id: Some(stream.clone()),
            };
            let body = seal(&dek, &swapped.to_jcs_bytes(), None)
                .unwrap()
                .to_bytes();
            let swapped_sha = sha(&body);
            backend
                .seal_stream_with_scope(
                    &stream,
                    ManifestRowSpec {
                        sha256: swapped_sha,
                        size_bytes: body.len() as u64,
                        body,
                        expected_chunk_count: 2,
                        children: Vec::new(),
                        group_key_id: Some(comm.clone()),
                    },
                    None,
                    COMMUNITY,
                    StorageFloor::resolved(CryptoTier::CommunityDek),
                    Some(EpochBinding {
                        community_key_id: comm.clone(),
                        minter_key_id: minter.clone(),
                        epoch,
                    }),
                )
                .await
                .unwrap_or_else(|e| panic!("{tag} I42: the floor stores a second DAG: {e}"));

            // A stranger is refused before any chunk is touched.
            assert!(
                matches!(
                    read_any_range_for_viewer(backend, &swapped_sha, &stranger, 0, 10, None).await,
                    Err(BlobError::NotGranted { .. })
                ),
                "{tag} I42: the stranger is refused at the manifest"
            );
            // The member: a chunk at another index does not open — a
            // crypto-class error, never bytes, never NotGranted.
            match read_any_range_for_viewer(backend, &swapped_sha, &alice_occ, 0, 99, None).await {
                Err(BlobError::SealDidNotOpen { .. }) => {} // v47.1.0 #842: typed, not prose
                Err(other) => {
                    panic!("{tag} I42: wrong refusal class for a moved chunk: {other:?}")
                }
                Ok(bytes) => panic!(
                    "{tag} I42: a chunk moved to another index OPENED ({} bytes) — the chunk's \
                 AAD does not carry its position",
                    bytes.len()
                ),
            }
            match read_any_for_viewer(backend, &swapped_sha, &alice_occ, None).await {
                Err(BlobError::SealDidNotOpen { .. }) => {} // v47.1.0 #842: typed, not prose
                other => panic!("{tag} I42: the whole read of a swapped DAG: {other:?}"),
            }

            // Lifted into a second stream's DAG, by the SAME writer (so #837
            // admits it): the row exists (content-addressed); the index row is
            // what a lift is. Sealed through the door, it must not open there.
            let stream2 = format!("{tag}-stream2-{run}");
            let Some(BlobBody::Inline(bytes0)) = backend.get_blob(&shas[0]).await.unwrap() else {
                panic!("{tag} I42: chunk 0 is inline");
            };
            backend
                .put_blob_chunk_with_scope(
                    &stream2,
                    0,
                    BlobBody::Inline(bytes0),
                    0,
                    100,
                    COMMUNITY,
                    StorageFloor::resolved(CryptoTier::CommunityDek),
                    Some(EpochBinding {
                        community_key_id: comm.clone(),
                        minter_key_id: minter.clone(),
                        epoch,
                    }),
                    StreamClaim {
                        community_key_id: Some(comm.clone()),
                        owner_key_id: Some(owner.clone()),
                        stream_key: None,
                    },
                )
                .await
                .unwrap_or_else(|e| panic!("{tag} I42: lift through the floor: {e}"));
            let sealed2 = seal_stream_scoped(
                backend,
                &writer_local,
                COMMUNITY,
                Some(&comm),
                &stream2,
                None,
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("{tag} I42: the second stream seals: {e}"));
            match read_any_for_viewer(backend, &sealed2.manifest_sha256, &alice_occ, None).await {
                Err(BlobError::SealDidNotOpen { .. }) => {} // v47.1.0 #842: typed, not prose
                Err(other) => {
                    panic!("{tag} I42: wrong refusal class for a lifted chunk: {other:?}")
                }
                Ok(_) => panic!(
                    "{tag} I42: a chunk lifted into a second stream's DAG OPENED there — the \
                 chunk's AAD does not carry its stream"
                ),
            }

            // By POSITION: the chunk opens at its own position, for a member,
            // whole; not at the lifted position; not for a stranger; and not by
            // its sha alone through the whole-blob doors (the sha carries no
            // position), as a crypto-class error after authorization.
            assert_eq!(
                read_stream_chunk_as(backend, &stream, 0, &alice_occ, None)
                    .await
                    .unwrap(),
                segs[0],
                "{tag} I42: the by-position read opens the chunk at its own position"
            );
            assert_eq!(
                read_stream_chunk_as(backend, &stream, 1, &alice_occ, None)
                    .await
                    .unwrap(),
                segs[1]
            );
            match read_stream_chunk_as(backend, &stream2, 0, &alice_occ, None).await {
                Err(BlobError::SealDidNotOpen { .. }) => {} // v47.1.0 #842: typed, not prose
                other => panic!("{tag} I42: the lifted position opened the chunk: {other:?}"),
            }
            assert!(
                matches!(
                    read_stream_chunk_as(backend, &stream, 0, &stranger, None).await,
                    Err(BlobError::NotGranted { .. })
                ),
                "{tag} I42: the by-position read authorizes first"
            );
            assert!(
                matches!(
                    read_stream_chunk_as(backend, &stream, 7, &alice_occ, None).await,
                    Err(BlobError::InvalidArgument(_))
                ),
                "{tag} I42: an unknown position is InvalidArgument"
            );
            // A plaintext (commons) stream reads by position the same way, and
            // refuses associated data it cannot bind (I40 at this door too).
            let commons = format!("{tag}-commons-{run}");
            backend
                .put_blob_chunk(&commons, 3, BlobBody::Inline(b"public bytes".to_vec()), 0)
                .await
                .unwrap();
            assert_eq!(
                read_stream_chunk_as(backend, &commons, 3, &stranger, None)
                    .await
                    .unwrap(),
                b"public bytes".to_vec(),
                "{tag} I42: a commons chunk reads by position, by anyone"
            );
            assert!(
                matches!(
                    read_stream_chunk_as(backend, &commons, 3, &stranger, Some(b"x")).await,
                    Err(BlobError::InvalidArgument(_))
                ),
                "{tag} I42: associated data at a plaintext position is refused, not dropped"
            );
            match read_any_range_for_viewer(backend, &shas[0], &alice_occ, 0, 9, None).await {
                Err(BlobError::SealDidNotOpen { .. }) => {} // v47.1.0 #842: typed, not prose
                other => panic!(
                    "{tag} I42: a sealed stream chunk opened by its sha alone — the position \
                 binding is not enforced: {other:?}"
                ),
            }
            // The honest DAG is untouched by any of it.
            assert_eq!(
                read_any_for_viewer(backend, &manifest, &alice_occ, None)
                    .await
                    .unwrap(),
                plain
            );

            // `seq` is the manifest's WORD, not the list index: a stream whose
            // producer skipped numbers (5, 7) seals and reads honestly, whole,
            // by range across the boundary, and by position. A reader that
            // rebuilt the AAD from the index would fail here and nowhere else.
            let sparse = format!("{tag}-sparse-{run}");
            let sparse_segs = [segment(41, 64), segment(42, 32)];
            for (seq, seg) in [(5u64, &sparse_segs[0]), (7u64, &sparse_segs[1])] {
                put_blob_chunk_scoped(
                    backend,
                    &writer,
                    COMMUNITY,
                    Some(&comm),
                    &sparse,
                    seq,
                    seg,
                    0,
                    None,
                )
                .await
                .unwrap();
            }
            let sealed_sparse = seal_stream_scoped(
                backend,
                &writer_local,
                COMMUNITY,
                Some(&comm),
                &sparse,
                None,
                None,
            )
            .await
            .unwrap();
            let mut sparse_plain = sparse_segs[0].clone();
            sparse_plain.extend_from_slice(&sparse_segs[1]);
            assert_eq!(
                read_any_for_viewer(backend, &sealed_sparse.manifest_sha256, &alice_occ, None)
                    .await
                    .unwrap(),
                sparse_plain,
                "{tag} I42: a sparse-seq stream opens whole — the AAD uses the manifest's seq"
            );
            assert_eq!(
                read_any_range_for_viewer(
                    backend,
                    &sealed_sparse.manifest_sha256,
                    &alice_occ,
                    60,
                    70,
                    None
                )
                .await
                .unwrap(),
                sparse_plain[60..=70].to_vec()
            );
            assert_eq!(
                read_stream_chunk_as(backend, &sparse, 7, &alice_occ, None)
                    .await
                    .unwrap(),
                sparse_segs[1]
            );
        })
        .await
    }

    /// A SECOND occurrence of an already-registered identity: registers the
    /// occurrence key and publishes a keyed occurrence, without touching
    /// the identity's own key row (`seed_member` re-registers it).
    async fn seed_occurrence<B>(backend: &B, identity_key_id: &str, occurrence_key_id: &str)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        use crate::federation::tier_ingest::test_support as ts;
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        ts::register_hybrid_key_as(
            backend,
            occurrence_key_id,
            occurrence_key_id,
            crate::federation::types::identity_type::USER,
        )
        .await;
        let (_xp, x_pub, _mp, ml_pub) =
            crate::federation::identity_aggregate::mint_content_kem_keypair().expect("mint kem");
        crate::federation::edition2::fixture_occurrence::put_occurrence_signed(
            backend,
            crate::federation::types::IdentityOccurrence {
                identity_key_id: crate::federation::community_dek::lifecycle_support::id_of(
                    identity_key_id,
                ),
                occurrence_key_id: crate::federation::community_dek::lifecycle_support::id_of(
                    occurrence_key_id,
                ),
                device_class: crate::federation::types::device_class::LAPTOP.into(),
                hardware_attestation: None,
                asserted_at: crate::host::clock::now(),
                valid_until: None,
                encryption_pubkeys: Some(crate::federation::EncryptionPubkeys {
                    x25519_base64: B64.encode(x_pub),
                    ml_kem_768_base64: B64.encode(&ml_pub),
                }),
                transport_binding: None,
                persist_row_hash: String::new(),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("seed occurrence {occurrence_key_id}: {e}"));
    }

    // ── fixtures for the STH leg of I37 ─────────────────────────────────
    /// A registered hybrid producer key (the same composite as the sqlite
    /// STH tests' `register_hybrid_producer`, generic over the backend):
    /// v62.0.0, its self-signed edition-2 `key:record` (E0
    /// `put_key_for_composite`; the composite is no E0 seed, so it is a
    /// "foreign" key). Returns the key and its kid, the producer's id. BOXED
    /// and built before the await: the multi-KiB ML-DSA-65 signer must not
    /// live across an await on a 2 MiB test-thread stack.
    async fn register_hybrid_producer<B>(
        backend: &B,
    ) -> (Box<ciris_crypto::composite::CompositeSigningKey>, String)
    where
        B: FederationDirectory + Sync,
    {
        let signer = Box::new(crate::federation::sth_form::test_support::composite(
            [0x52; 32], [0x51; 32],
        ));
        let kid = crate::federation::edition2::fixture_switch::put_key_for_composite(
            backend,
            &signer,
            &[crate::federation::types::identity_type::PRIMITIVE],
        )
        .await;
        (signer, kid)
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

    /// I35 — the production whole-read door passes the documented cap, so
    /// the capped internal the witness drives is the code a consumer hits.
    #[test]
    fn the_whole_read_door_passes_the_cap_constant() {
        let src = std::fs::read_to_string(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("src/federation/chunk_dag_cascade.rs"),
        )
        .unwrap();
        let at = src
            .find("pub(crate) async fn read_dag_for_viewer_authorized<")
            .expect("the uncapped wrapper");
        let body = &src[at..at + src[at..].find("\n    }\n").expect("body end")];
        assert!(
            body.contains("DAG_WHOLE_READ_CAP_BYTES"),
            "I35: the whole-read wrapper no longer passes DAG_WHOLE_READ_CAP_BYTES"
        );
    }
}
