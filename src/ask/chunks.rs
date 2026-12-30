//! v62.0.3 (CIRISPersist#1283; CC 3.1.3.4, 5.3.3.1, 5.3.3.8) — **the bytes
//! of a large file**: a `file:v1` row that names a `stream_id` (`file-` and
//! 64 hex) instead of a `digest`. Restored from the v61 chunk DAG
//! (`chunk_dag_cascade`, `blob_admit::put_blob_chunk_planned`,
//! `adopt_sealed_chunks_planned`, `put_blob_chunks_planned`) onto v62's
//! statement layer; the store floor (`federation_stream_chunks`,
//! `federation_dag_chunks`, `federation_blobs`) is the one v61 wrote.
//!
//! THE SHAPE. A chunked file is a manifest, its chunks and the head that
//! seals its stream.
//!
//! - **The manifest** is persist's `ChunkManifest` in its JCS form: v1 for a
//!   file at a clear scope, v4 for a private room's file (adding each chunk's
//!   `seq` and stream `epoch`, the `chunk_tier` and the `stream_id`: "the
//!   sealed manifest carries it", CC 5.3.3.8). Every `size` in it is a STORED
//!   length (CC C45: the bytes as forwarded, sealed in a private room), so a
//!   keyless node checks it; `total_size` is their sum and is the file row's
//!   `size`. Its address is the SHA-256 of its JCS bytes. It is kept related
//!   to the stream (`federation_dag_chunks`), one manifest per stream.
//! - **The head** is the stream's Signed Tree Head (`log_id`
//!   `stream:<stream_id>`), signed by the file row's signer. A manifest binds
//!   to it by content (CC C47): its chunk digests in `seq` order, hashed as
//!   RFC 6962 leaves, recompute to the head's `root_hash`, and its chunk count
//!   is the head's `tree_size` ([`binds_to_head`], persist's
//!   `stream_sth::recompute_and_assert_root`, Verify's tree). A manifest that
//!   does not is refused ([`MANIFEST_NOT_BOUND`], a local token until CC names
//!   it), and a held manifest is presented only while it binds to the held
//!   head (Kernel K43): an unverified chunk list is never presented.
//! - **A chunk** is a blob at its own SHA-256, kept at its position
//!   (`federation_stream_chunks`) only when it is the chunk the stream's
//!   verified manifest names at that position, at its stored length.
//! - **Sealing** (CC 5.1, 5.3.3.1, 3.3.2): a private room's chunks are sealed
//!   under ONE DEK per `(stream_id, epoch)`, the stream-epoch DEK, with the
//!   STREAM nonce and the position-bound AAD
//!   ([`crate::federation::stream_seal`], unchanged). The nonce's counter is
//!   the chunk's index in its epoch; its `last` flag is on the chunk at the
//!   head's final position (`tree_size - 1`) and nowhere else (CC C48). A
//!   holder derives `last` from the head and requires the stored nonce to be
//!   that slot's before it opens: nothing reads `last` off a chunk.
//!   [`plan_file`] seals; [`open_chunk`] and [`read_file`] open. The DEK is
//!   the CALLER's ([`StreamKey`]): persist mints none, stores none and wraps
//!   none (the host wraps it as `key_grant:stream:v1` rows through
//!   [`crate::ask::produce::key_grant`]).
//!
//! WHAT PERSIST DOES NOT DECIDE. Whether a blob of the file moves between
//! nodes is the Kernel's `blob::may_offer` / `blob::may_receive`
//! ([`crate::ask::blobs`]'s presentation: a chunked file row's digest is its
//! manifest's, and it names a blob when [`NamedDigests::names_digest`] does,
//! Kernel K41; the stream address is never presented); a blob moves on a
//! receipt for THAT blob's digest (K42, CC C46: per stored object, one per
//! chunk and one for the manifest); whether bytes cross a link is
//! the Kernel's `planes::plane_bytes` of the file's declared `size`, inside
//! those gates; whether a withdrawal retracts the file row is the Kernel's
//! (`withdraws::admits` through [`crate::ask::withdrawals`]). The v61
//! decisions are not restored: the tier resolver (`resolve_write_tier`), the
//! roster wraps (`stream_targets`, `grant_stream_epoch`), the persist-minted
//! epoch DEKs and their rolls (`ensure_stream_epoch`, `write_terminator`),
//! and the viewer authorization of the reads (`*_for_viewer`).
//!
//! The verbs Edge already calls for an inline file (`ask::blobs::{file_row_of,
//! has, may_serve, get, cut_if_withdrawn}`, `Engine::put_file_bytes`,
//! `Engine::park_file_bytes`) are unchanged: a chunked file stays
//! `ChunkedNotServed` / `Undecided` there. Chunked files are served through
//! the verbs here.

use crate::ask::blobs::{file_row_of, withdrawn, BlobPlaneError, FileAddress, FileRow};
#[cfg(any(feature = "postgres", feature = "sqlite"))]
use crate::ask::blobs::{lets_go, Cutting};
use crate::federation::at_rest_cascade::{sealed_plaintext_len, AtRestEnvelope};
use crate::federation::blobs::{
    ChunkManifest, ChunkRef, CHUNK_MANIFEST_VERSION, CHUNK_MANIFEST_VERSION_STREAM,
    MAX_CHUNKS_PER_EPOCH,
};
use crate::federation::edition2::names::RowId;
use crate::federation::types::cohort_scope::CryptoTier;
use crate::federation::{BlobBody, BlobError, BlobStorage, FederationDirectory};
use ciris_verify_core::transparency::SignedTreeHead;
use sha2::{Digest, Sha256};

/// The refusal of a manifest that does not bind to the head sealing its
/// stream (CC C47: its chunk digests in `seq` order, as RFC 6962 leaves, do
/// not recompute to the head's `root_hash`, or their count is not its
/// `tree_size`). A LOCAL token: CC's name is pending.
pub const MANIFEST_NOT_BOUND: &str = "file_manifest_not_bound_to_head";

/// The refusal of a head that is not the file row signer's head of the
/// row's stream (another log, a signature that does not verify under the
/// signer's live key, another head already sealing the stream). A LOCAL
/// token.
pub const HEAD_NOT_THE_PRODUCERS: &str = "file_head_not_the_producers";

/// The refusal of a head whose signed instant is finer than the substrate
/// keeps (v62.0.5; sub-microsecond digits). Postgres would serve the head
/// back with different signing bytes. A LOCAL token.
pub const INSTANT_FINER_THAN_SUBSTRATE: &str = "stream_sth_instant_finer_than_substrate";

/// The refusal of a head one of whose witness cosignatures does not verify
/// at store time (v62.0.5): the witness's key is not held, its consistency
/// proof does not chain to the head, or its composite does not verify under
/// the witness's PINNED key. A LOCAL token. A cosignature persist stored
/// unchecked would look like evidence and be none.
pub const WITNESS_COSIGNATURE_REFUSED: &str = "stream_sth_witness_cosignature_refused";

/// The chunk size [`plan_file`] is usually asked for: 512 KiB of plaintext,
/// so a sealed chunk stays well inside the default inline cap (1 MiB).
pub const DEFAULT_CHUNK_BYTES: usize = 512 * 1024;

/// Errors of the chunk plane.
#[derive(Debug, thiserror::Error)]
pub enum ChunkError {
    /// A read or gate of the blob plane failed.
    #[error("chunks: {0}")]
    Plane(Box<BlobPlaneError>),
    /// The byte store failed.
    #[error("chunks: store: {0}")]
    Store(#[from] BlobError),
    /// The caller's input is not a chunked file's (a stream id not of the
    /// `file-` form, a file small enough to ride in its row, a chunk size of
    /// nothing).
    #[error("chunks: {0}")]
    Invalid(String),
    /// A sealed chunk did not open under the key given, or opened out of its
    /// place (its STREAM nonce is not its position's).
    #[error("chunks: chunk {seq} did not open: {why}")]
    DidNotOpen {
        /// The chunk's position.
        seq: u64,
        /// Why.
        why: String,
    },
}

impl From<BlobPlaneError> for ChunkError {
    fn from(e: BlobPlaneError) -> Self {
        Self::Plane(Box::new(e))
    }
}

impl From<crate::ask::rows::Error> for ChunkError {
    fn from(e: crate::ask::rows::Error) -> Self {
        BlobPlaneError::Rows(e).into()
    }
}

/// A stream epoch's DEK (CC 5.1: one DEK per `(stream_id, epoch)`), the
/// caller's. Persist seals and opens under it and keeps nothing of it.
#[derive(Clone)]
pub struct StreamKey {
    /// The 32-byte DEK.
    pub dek: [u8; 32],
    /// The stream epoch it is the DEK of.
    pub epoch: u64,
}

impl std::fmt::Debug for StreamKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamKey")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// A file cut into the chunks it is stored and forwarded as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedFile {
    /// The manifest, JCS: what [`put_manifest`] keeps.
    pub manifest: Vec<u8>,
    /// Its SHA-256: the file's one identity (Kernel K41).
    pub manifest_sha256: [u8; 32],
    /// The chunks as stored and forwarded (sealed in a private room), in
    /// position order: chunk `i` is position `i`.
    pub chunks: Vec<Vec<u8>>,
    /// The file row's `size` (CC C45): the STORED size, the sum of the
    /// stored chunk lengths (sealed, in a private room).
    pub size: u64,
}

impl PlannedFile {
    /// The chunk digests in `seq` order: the leaves of the head that seals
    /// the stream (`Engine::sign_stream_sth(stream_id, &leaves, n)`).
    #[must_use]
    pub fn leaves(&self) -> Vec<[u8; 32]> {
        self.chunks
            .iter()
            .map(|c| Sha256::digest(c).into())
            .collect()
    }
}

/// A held manifest that binds to the held head of its stream: the only
/// manifest whose chunk list is presented.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileManifest {
    /// Its SHA-256 (its address, the file's identity).
    pub sha256: [u8; 32],
    /// The JCS bytes.
    pub bytes: Vec<u8>,
    /// The parsed form.
    pub manifest: ChunkManifest,
    /// Whose head seals the stream: the only signer whose rows it is the manifest
    /// of (CC 5.3.3.8: "nobody else writes a stream's head").
    pub producer: crate::present::Key,
    /// The head it binds to: its `tree_size` (the chunk count; the final
    /// chunk is `tree_size - 1`).
    pub head_tree_size: u64,
    /// The head's RFC 6962 root.
    pub head_root: [u8; 32],
}

impl FileManifest {
    /// Each chunk's position (`seq`) and its entry, in order.
    #[must_use]
    pub fn positions(&self) -> Vec<(u64, &ChunkRef)> {
        positions(&self.manifest)
    }

    /// The digests the file names (Kernel K41), for the row naming `stream_id`.
    #[must_use]
    pub fn named(&self, stream_id: &str) -> NamedDigests {
        NamedDigests {
            stream_id: stream_id.to_owned(),
            producer: self.producer.clone(),
            manifest: self.sha256,
            chunks: self.manifest.chunks.iter().map(|c| c.sha).collect(),
        }
    }
}

/// What a chunked file row names, read off its VERIFIED manifest (Kernel
/// K41): the manifest digest (the row's `digest()`, its one identity) and
/// each chunk digest the manifest lists. The stream address is not a digest
/// and is never presented as one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedDigests {
    /// The stream the file row names (how the row finds its manifest: the
    /// row carries `stream_id` and no `digest`).
    pub stream_id: String,
    /// The stream's producer. A row of anybody else's that names the stream
    /// names none of these: the id it states is text its author typed.
    pub producer: crate::present::Key,
    /// The manifest's digest.
    pub manifest: [u8; 32],
    /// The chunk digests, in `seq` order.
    pub chunks: Vec<[u8; 32]>,
}

impl NamedDigests {
    /// **Kernel K41's `names_digest(d)`** for a chunked file row: true for
    /// the manifest digest and for each chunk digest the verified manifest
    /// lists. Kernel 0.6.10 reads it off the row; until persist pins that,
    /// [`crate::ask::blobs`] presents a row it is true for with `d` as its
    /// digest (`present_names_digest_pre_0_6_10`).
    #[must_use]
    pub fn names_digest(&self, d: &[u8; 32]) -> bool {
        self.manifest == *d || self.chunks.contains(d)
    }
}

/// What [`put_manifest`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestOutcome {
    /// Kept at this address.
    Stored([u8; 32]),
    /// Already held at this address.
    AlreadyHeld([u8; 32]),
    /// `row` is not a held file row.
    NoFileRow,
    /// The row names a digest, not a stream: its bytes are one blob
    /// (`Engine::put_file_bytes`) or ride in its row.
    NotChunked,
    /// A held withdrawal retracts the row (the Kernel's answer): nothing kept.
    Withdrawn,
    /// Another manifest is held for the stream: refused (one stream, one
    /// chunk history, CC 5.3.3.8).
    Conflict([u8; 32]),
    /// Not this file's manifest: refused, with why ([`MANIFEST_NOT_BOUND`]
    /// leads a manifest that does not bind to the head).
    NotTheManifest(String),
    /// The head is not the file row signer's head of the row's stream, or
    /// another head already seals the stream: refused, with why
    /// ([`HEAD_NOT_THE_PRODUCERS`] leads).
    NotTheHead(String),
    /// The head's signature cannot be checked yet (the signer's key rows are
    /// not all held): a wait, not a refusal. Offer it again.
    HeadSignerWaiting(String),
}

/// What [`put_chunk`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkOutcome {
    /// Kept at this address and position.
    Stored([u8; 32]),
    /// Already held at this address and position.
    AlreadyHeld([u8; 32]),
    /// `row` is not a held file row.
    NoFileRow,
    /// The row names a digest, not a stream.
    NotChunked,
    /// A held withdrawal retracts the row: nothing kept.
    Withdrawn,
    /// No manifest bound to its head is held for the stream yet: a wait, not
    /// a refusal. Keep the manifest and its head ([`put_manifest`]) and offer
    /// the chunk again.
    NoManifest,
    /// The held manifest has no chunk at this position: refused.
    NotInManifest,
    /// The bytes are not the chunk the manifest names at this position (their
    /// SHA-256, or their stored length): refused.
    NotTheChunk,
}

/// What this node holds of a chunked file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holdings {
    /// The stream.
    pub stream_id: String,
    /// The held manifest's address, if one bound to its head is held.
    pub manifest: Option<[u8; 32]>,
    /// Each chunk the manifest names: `(seq, sha256, held here)`. Empty
    /// without a manifest.
    pub chunks: Vec<(u64, [u8; 32], bool)>,
}

impl Holdings {
    /// The chunks the manifest names that are not held here: what a puller
    /// still owes this node.
    #[must_use]
    pub fn missing(&self) -> Vec<(u64, [u8; 32])> {
        self.chunks
            .iter()
            .filter(|(_, _, held)| !held)
            .map(|(s, c, _)| (*s, *c))
            .collect()
    }

    /// Whether the manifest and every chunk it names are held.
    #[must_use]
    pub fn whole(&self) -> bool {
        self.manifest.is_some() && self.chunks.iter().all(|(_, _, h)| *h)
    }
}

/// `file-` and 64 lowercase hex (CC 5.3.3.8): the only form of a chunked
/// file's stream id.
fn is_file_stream_id(s: &str) -> bool {
    s.strip_prefix("file-").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Each chunk's position and entry: its `seq` in a sealed manifest, its index
/// in a clear one.
fn positions(m: &ChunkManifest) -> Vec<(u64, &ChunkRef)> {
    m.chunks
        .iter()
        .enumerate()
        .map(|(i, c)| (c.seq.unwrap_or(i as u64), c))
        .collect()
}

/// The STREAM-nonce slot (CC 5.3.3.1) of the chunk at index `i`: its counter
/// is its index among the chunks of its epoch; `last` is DERIVED from the
/// head that seals the stream (CC C48): the chunk at `tree_size - 1`, and
/// no other.
fn slot(m: &ChunkManifest, i: usize, tree_size: u64) -> (u32, bool) {
    let epoch = m.chunks[i].epoch;
    let before = m.chunks[..i].iter().filter(|c| c.epoch == epoch).count();
    (
        u32::try_from(before).unwrap_or(u32::MAX),
        (i as u64) + 1 == tree_size,
    )
}

/// The manifest's chunk digests in `seq` order, when its positions are
/// exactly `0..n` in order (the head's leaves are positions `0..tree_size`).
fn leaves(m: &ChunkManifest) -> Result<Vec<[u8; 32]>, String> {
    let mut out = Vec::with_capacity(m.chunks.len());
    for (i, (seq, c)) in positions(m).into_iter().enumerate() {
        if seq != i as u64 {
            return Err(format!(
                "the manifest's chunk {i} is at seq {seq}: positions run 0..{} in order",
                m.chunks.len()
            ));
        }
        out.push(c.sha);
    }
    Ok(out)
}

/// **Does manifest `m` bind to `head`, the head of stream `stream_id`?**
/// (CC C47, Kernel K43.) The head is of the stream's log
/// (`stream:<stream_id>`), its `tree_size` is the manifest's chunk count, and
/// the chunk digests in `seq` order, hashed as RFC 6962 leaves, recompute to
/// its `root_hash` (persist's `stream_sth::recompute_and_assert_root`, over
/// Verify's tree). Pure; no signature work (the head's signer is checked
/// where the head is admitted, [`put_manifest`]).
///
/// # Errors
/// Why not, led by [`MANIFEST_NOT_BOUND`] (or [`HEAD_NOT_THE_PRODUCERS`] for
/// a head of another log).
pub fn binds_to_head(
    m: &ChunkManifest,
    head: &SignedTreeHead,
    stream_id: &str,
) -> Result<(), String> {
    if head.log_id != crate::federation::stream_sth::log_id_for_stream(stream_id) {
        return Err(format!(
            "{HEAD_NOT_THE_PRODUCERS}: the head is of log {:?}, not of stream {stream_id:?}",
            head.log_id
        ));
    }
    let leaves = leaves(m).map_err(|e| format!("{MANIFEST_NOT_BOUND}: {e}"))?;
    if head.tree_size != leaves.len() as u64 {
        return Err(format!(
            "{MANIFEST_NOT_BOUND}: the manifest lists {} chunks, the head's tree_size is {}",
            leaves.len(),
            head.tree_size
        ));
    }
    crate::federation::stream_sth::recompute_and_assert_root(head, &leaves)
        .map_err(|e| format!("{MANIFEST_NOT_BOUND}: {e}"))
}

/// **Cut `bytes` into the chunks of the stream `stream_id`**, and the
/// manifest naming them. Pure. With `key` (a private room's file) each
/// chunk is sealed under the stream-epoch DEK with the STREAM nonce and its
/// position-bound AAD (`last` on the final chunk only, CC C48), and the
/// manifest is v4 (the stored chunks' digests and lengths, positions, the
/// stream id); without, the chunks are the bytes and the manifest is v1.
/// The file row's `size` is [`PlannedFile::size`], the STORED size (CC C45).
/// The head that seals the stream is the producer's, over
/// [`PlannedFile::leaves`] (`Engine::sign_stream_sth`).
///
/// # Errors
/// [`ChunkError::Invalid`] for a stream id not of the `file-` form, a file of
/// at most 16,384 bytes (it carries its bytes in its row, CC 3.1.3.4), a
/// chunk size of 0 or above `u32::MAX`, or more chunks than one epoch holds.
pub fn plan_file(
    stream_id: &str,
    bytes: &[u8],
    chunk_bytes: usize,
    key: Option<&StreamKey>,
) -> Result<PlannedFile, ChunkError> {
    if !is_file_stream_id(stream_id) {
        return Err(ChunkError::Invalid(format!(
            "stream id {stream_id:?} is not `file-` and 64 lowercase hex (CC 5.3.3.8)"
        )));
    }
    if bytes.len() as u64 <= crate::ask::produce::FILE_BYTES_IN_ROW_MAX {
        return Err(ChunkError::Invalid(format!(
            "a file of {} bytes (at most {}) carries its bytes in its row (CC 3.1.3.4)",
            bytes.len(),
            crate::ask::produce::FILE_BYTES_IN_ROW_MAX
        )));
    }
    if chunk_bytes == 0 || u32::try_from(chunk_bytes).is_err() {
        return Err(ChunkError::Invalid(format!(
            "a chunk of {chunk_bytes} bytes: from 1 to u32::MAX"
        )));
    }
    let pieces: Vec<&[u8]> = bytes.chunks(chunk_bytes).collect();
    if pieces.len() as u64 > MAX_CHUNKS_PER_EPOCH {
        return Err(ChunkError::Invalid(format!(
            "{} chunks: one stream epoch holds at most {MAX_CHUNKS_PER_EPOCH}",
            pieces.len()
        )));
    }
    let n = pieces.len();
    let mut chunks = Vec::with_capacity(n);
    let mut refs = Vec::with_capacity(n);
    for (i, p) in pieces.iter().enumerate() {
        let seq = i as u64;
        let stored = match key {
            None => p.to_vec(),
            Some(k) => crate::federation::stream_seal::seal_stream_chunk(
                &k.dek,
                stream_id,
                k.epoch,
                u32::try_from(i).unwrap_or(u32::MAX),
                i + 1 == n,
                None,
                seq,
                p,
            )
            .map_err(|e| ChunkError::Invalid(format!("chunk {seq} did not seal: {e}")))?
            .to_bytes(),
        };
        let size = u32::try_from(stored.len()).map_err(|_| {
            ChunkError::Invalid(format!(
                "chunk {seq} is {} bytes stored: above u32::MAX",
                stored.len()
            ))
        })?;
        refs.push(ChunkRef {
            sha: Sha256::digest(&stored).into(),
            size,
            seq: key.map(|_| seq),
            epoch: key.map(|k| k.epoch),
        });
        chunks.push(stored);
    }
    let size: u64 = chunks.iter().map(|c| c.len() as u64).sum();
    let manifest = ChunkManifest {
        v: if key.is_some() {
            CHUNK_MANIFEST_VERSION_STREAM
        } else {
            CHUNK_MANIFEST_VERSION
        },
        total_size: size,
        chunks: refs,
        chunk_tier: key.map(|_| CryptoTier::CommunityDek),
        stream_id: key.map(|_| stream_id.to_owned()),
    };
    let jcs = manifest.to_jcs_bytes();
    Ok(PlannedFile {
        manifest_sha256: Sha256::digest(&jcs).into(),
        manifest: jcs,
        chunks,
        size,
    })
}

/// **Open one sealed chunk** of the stream `stream_id` at position `seq`,
/// sealed under `key` (CC 5.3.3.1). `slot` is the STREAM-nonce slot the
/// HOLDER derives for that position (`(counter, last)`: the counter its index
/// in its epoch, `last` from the sealing head, CC C48); the stored nonce must
/// be that slot's nonce before the chunk is opened, so nothing is read off
/// the chunk. A chunk sealed at another slot (moved, truncated, appended)
/// does not open.
///
/// # Errors
/// [`ChunkError::DidNotOpen`].
pub fn open_chunk(
    stream_id: &str,
    key: &StreamKey,
    seq: u64,
    slot: (u32, bool),
    stored: &[u8],
) -> Result<Vec<u8>, ChunkError> {
    let refuse = |why: String| ChunkError::DidNotOpen { seq, why };
    let env = AtRestEnvelope::from_bytes(stored).map_err(|e| refuse(e.to_string()))?;
    let (counter, last) = slot;
    let want =
        crate::federation::stream_seal::stream_nonce(&key.dek, stream_id, key.epoch, counter, last);
    if env.nonce != want {
        return Err(refuse(format!(
            "its nonce is not the STREAM nonce of its slot ({counter}, last {last})"
        )));
    }
    let (plain, _) = crate::federation::stream_seal::open_stream_chunk(
        &key.dek, stream_id, key.epoch, None, seq, &env,
    )
    .map_err(|e| refuse(e.to_string()))?;
    Ok(plain)
}

/// The manifest held for `stream_id`, parsed, NOT verified: the cut reads
/// it (it cuts whatever the stream holds); nothing presents it.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn held_manifest_of_stream<D>(
    dir: &D,
    stream_id: &str,
) -> Result<Option<([u8; 32], ChunkManifest)>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    for sha in dir.stream_manifests(stream_id).await? {
        if let Some(m) = dir.chunk_manifest(&sha).await? {
            return Ok(Some((sha, m)));
        }
    }
    Ok(None)
}

/// **The held manifest of `stream_id` that binds to the held head of the
/// stream** ([`binds_to_head`], re-checked on every read: Kernel K43, an
/// unverified chunk list is never presented). `None` when no manifest is
/// held, no head is held, or they do not bind.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn manifest_of_stream<D>(
    dir: &D,
    stream_id: &str,
) -> Result<Option<FileManifest>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Some((sha, m)) = held_manifest_of_stream(dir, stream_id).await? else {
        return Ok(None);
    };
    let Some(head) = dir.latest_stream_sth(stream_id).await? else {
        return Ok(None);
    };
    if binds_to_head(&m, &head, stream_id).is_err() {
        return Ok(None);
    }
    let Some(producer) = dir.stream_producer(stream_id).await? else {
        return Ok(None);
    };
    Ok(Some(FileManifest {
        sha256: sha,
        bytes: m.to_jcs_bytes(),
        producer,
        manifest: m,
        head_tree_size: head.tree_size,
        head_root: head.root_hash,
    }))
}

/// v63.8.0 — **the manifest of the chunked file `row`** of stream `sid`:
/// [`manifest_of_stream`], where the row is its producer's. A row that names
/// somebody else's stream has none: it shows nobody that file, and is never
/// shown another's as its own.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn manifest_of<D>(dir: &D, row: &RowId, sid: &str) -> Result<Option<FileManifest>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Some(m) = manifest_of_stream(dir, sid).await? else {
        return Ok(None);
    };
    Ok((signer_of(dir, row).await?.as_ref() == Some(&m.producer)).then_some(m))
}

/// **What the chunked file rows naming `stream_id` name** (Kernel K41): the
/// verified manifest's digest and its chunks' digests; `None` without a
/// verified manifest (the rows name nothing yet).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn named_digests<D>(
    dir: &D,
    stream_id: &str,
) -> Result<Option<NamedDigests>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    Ok(manifest_of_stream(dir, stream_id)
        .await?
        .map(|m| m.named(stream_id)))
}

/// v63.9.0 (CC 4.5.3) — `purge_tombstoned` where the file row `row` is taken down
/// here: nothing of it is taken in, as a small file's bytes are not
/// ([`crate::ask::blobs`]).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn refuse_if_down<D>(dir: &D, row: &RowId) -> Result<(), ChunkError>
where
    D: FederationDirectory + ?Sized,
{
    crate::ask::takedown::refuse_if_down(dir, row)
        .await
        .map_err(|e| BlobPlaneError::Directory(e).into())
}

/// v63.9.0 (CC 4.5.3) — whether the file row `row` is taken down here: then the
/// host is given nothing of it either.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn is_down<D>(dir: &D, row: &RowId) -> Result<bool, ChunkError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(crate::ask::takedown::is_down(dir, row)
        .await
        .map_err(BlobPlaneError::Directory)?
        .is_some())
}

/// The held file row `row` when it names a stream, with the stream id.
async fn chunked<D>(dir: &D, row: &RowId) -> Result<Result<(FileRow, String), Not>, ChunkError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(f) = file_row_of(dir, row).await? else {
        return Ok(Err(Not::NoFileRow));
    };
    let FileAddress::Stream(sid) = f.address.clone() else {
        return Ok(Err(Not::NotChunked));
    };
    Ok(Ok((f, sid)))
}

/// Why a row is not a chunked file's.
enum Not {
    NoFileRow,
    NotChunked,
}

/// **Keep the manifest of the chunked file `row`, with the head that seals
/// its stream**: the manifest parsed, canonical, of the row's stream (a v4
/// manifest names it), its `total_size` the row's `size` (STORED bytes, CC
/// C45), sealed (v4) exactly when the row is a private room's (its body is
/// sealed), one per stream; the head of the row's stream, signed by the file
/// row's signer under its live key, and the manifest BOUND to it (CC C47:
/// [`binds_to_head`]). The head is kept with it (`federation_stream_sth`),
/// so every later read re-checks the binding. Not kept for a row a held
/// withdrawal retracts. A node that receives a stream's manifest takes its
/// `file-` id as read (CC 5.3.3.8).
///
/// # Errors
/// [`ChunkError`] for a read or store failure; `purge_tombstoned` for a file that
/// is taken down here.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn put_manifest<D>(
    dir: &D,
    row: &RowId,
    bytes: &[u8],
    head: &SignedTreeHead,
) -> Result<ManifestOutcome, ChunkError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    let (f, sid) = match chunked(dir, row).await? {
        Ok(x) => x,
        Err(Not::NoFileRow) => return Ok(ManifestOutcome::NoFileRow),
        Err(Not::NotChunked) => return Ok(ManifestOutcome::NotChunked),
    };
    if withdrawn(dir, row).await? {
        return Ok(ManifestOutcome::Withdrawn);
    }
    refuse_if_down(dir, row).await?;
    let not = |why: String| Ok(ManifestOutcome::NotTheManifest(why));
    let m = match ChunkManifest::from_manifest_bytes(bytes) {
        Ok(m) => m,
        Err(e) => return not(e.to_string()),
    };
    if m.to_jcs_bytes() != bytes {
        return not("the manifest is not in its canonical (JCS) form".into());
    }
    if let Err(e) = m.validate_total_size() {
        return not(e.to_string());
    }
    if m.chunks.is_empty() {
        return not("the manifest names no chunk".into());
    }
    if m.total_size != f.size {
        return not(format!(
            "the manifest is of {} stored bytes, the file row's `size` is {}",
            m.total_size, f.size
        ));
    }
    match (f.sealed, m.v) {
        (false, CHUNK_MANIFEST_VERSION) => {}
        (true, CHUNK_MANIFEST_VERSION_STREAM) => {
            if m.stream_id.as_deref() != Some(sid.as_str()) {
                return not(format!(
                    "the manifest names stream {:?}, the file row {sid:?}",
                    m.stream_id
                ));
            }
        }
        (true, v) => {
            return not(format!(
                "a private room's file is sealed per stream epoch (a v4 manifest), not v{v}"
            ))
        }
        (false, v) => {
            return not(format!(
                "a file at a clear scope has a clear (v1) manifest, not v{v}"
            ))
        }
    }
    if let Err(why) = binds_to_head(&m, head, &sid) {
        return Ok(if why.starts_with(HEAD_NOT_THE_PRODUCERS) {
            ManifestOutcome::NotTheHead(why)
        } else {
            ManifestOutcome::NotTheManifest(why)
        });
    }
    let sha: [u8; 32] = Sha256::digest(bytes).into();
    let held = dir.stream_manifests(&sid).await?;
    if let Some(other) = held.iter().find(|h| **h != sha) {
        return Ok(ManifestOutcome::Conflict(*other));
    }
    let Some(signer) = signer_of(dir, row).await? else {
        return Ok(ManifestOutcome::NoFileRow);
    };
    if dir
        .stream_producer(&sid)
        .await?
        .is_some_and(|p| p != signer)
    {
        return Ok(ManifestOutcome::NotTheHead(format!(
            "{HEAD_NOT_THE_PRODUCERS}: another producer's head seals stream {sid}"
        )));
    }
    if let Some(sealing) = dir.latest_stream_sth(&sid).await? {
        if sealing.tree_size != head.tree_size || sealing.root_hash != head.root_hash {
            return Ok(ManifestOutcome::NotTheHead(format!(
                "{HEAD_NOT_THE_PRODUCERS}: another head (tree_size {}) seals stream {sid}",
                sealing.tree_size
            )));
        }
    }
    match head_signed_by(dir, head, &signer).await {
        HeadSig::Signed => {}
        HeadSig::Waiting(why) => return Ok(ManifestOutcome::HeadSignerWaiting(why)),
        HeadSig::Not(why) => {
            return Ok(ManifestOutcome::NotTheHead(format!(
                "{HEAD_NOT_THE_PRODUCERS}: {why}"
            )))
        }
    }
    // v62.0.5 — a head whose signed instant is finer than the substrate keeps
    // (Postgres: microseconds) would be served back with different signing
    // bytes, so its signatures could never verify again: refuse it here.
    {
        use chrono::Timelike as _;
        let fine = crate::verify::utc::from_verify(head.timestamp)
            .map(|t| {
                t.nanosecond()
                    % 1_000_000_000
                    % crate::federation::admission::CONSENT_INSTANT_RESOLUTION_NANOS
                    != 0
            })
            // An instant chrono cannot hold is not one persist can store either.
            .unwrap_or(true);
        if fine {
            return Ok(ManifestOutcome::NotTheHead(format!(
                "{INSTANT_FINER_THAN_SUBSTRATE}: the head's signed instant carries sub-microsecond digits"
            )));
        }
    }
    if !held.is_empty() && dir.has_blob(&sha).await? {
        return Ok(ManifestOutcome::AlreadyHeld(sha));
    }
    // The head first: a manifest is never held without the head it binds to.
    let tree_size_i64 = i64::try_from(head.tree_size)
        .map_err(|_| ChunkError::Invalid("the head's tree_size exceeds i64".into()))?;
    // v62.0.5 — every witness cosignature is checked BEFORE it is kept, with
    // the same composite-under-pinned-key check a reader makes
    // (`sth_form::count_valid_witnesses`): a head is stored with no
    // cosignature it did not verify.
    if let Some(why) = witness_refusal(dir, head).await {
        return Ok(ManifestOutcome::NotTheHead(format!(
            "{WITNESS_COSIGNATURE_REFUSED}: {why}"
        )));
    }
    let planned = crate::federation::blob_admit::PlannedSth {
        stream_id: &sid,
        tree_size_i64,
        sth: head,
        producer_key_id: &signer,
        signature_blob: crate::federation::stream_sth::serialize_signature(&head.signature)?,
        witness_json: crate::federation::stream_sth::serialize_witness_signatures(
            &head.witness_signatures,
        )?,
    };
    if let Some(root) = dir.store_stream_sth(planned).await? {
        if root.as_slice() != head.root_hash.as_slice() {
            return Ok(ManifestOutcome::NotTheHead(format!(
                "{HEAD_NOT_THE_PRODUCERS}: another root is held at tree_size {} of stream {sid}",
                head.tree_size
            )));
        }
    }
    crate::federation::blob_admit::put_file_manifest_planned(dir, &m, &sid).await?;
    Ok(ManifestOutcome::Stored(sha))
}

/// Why a witness cosignature of `head` cannot be kept, or `None` when every
/// one verifies. **The READ path's check, exactly**
/// (`sth_form::count_valid_witnesses`): the witness's PINNED keys are the
/// halves of the `federation_keys` row held for `witness_id`
/// ([`PinnedKeys::of`](crate::federation::sth_form::PinnedKeys::of)); its
/// consistency proof must chain to `(tree_size, root_hash)`; and its composite
/// must verify over the head's signing bytes under that pinned key
/// ([`verify_sth_signature`](crate::federation::sth_form::verify_sth_signature)).
/// Store and read therefore give one verdict on one cosignature. Each
/// cosignature is checked, a repeat of a witness included (the read ignores a
/// repeat; a bad one is still refused here, a good one passes). A witness whose
/// key this node does not hold is a refusal (the read would not count it), not
/// a wait: a cosignature is never stored unchecked while its key arrives.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn witness_refusal<D>(dir: &D, head: &SignedTreeHead) -> Option<String>
where
    D: FederationDirectory + ?Sized,
{
    use crate::federation::sth_form::{verify_sth_signature, PinnedKeys};
    for ws in &head.witness_signatures {
        let id = ws.witness_id.as_str();
        let rec = match dir.lookup_public_key(id).await {
            Ok(Some(rec)) => rec,
            Ok(None) => return Some(format!("witness {id}: no key held for it")),
            Err(e) => return Some(format!("witness {id}: key read: {e}")),
        };
        if let Err(e) = ws.consistency_proof.verify(head.tree_size, &head.root_hash) {
            return Some(format!("witness {id}: consistency proof: {e}"));
        }
        if let Err(e) = verify_sth_signature(head, &ws.signature, &PinnedKeys::of(&rec)) {
            return Some(format!("witness {id}: {e}"));
        }
    }
    None
}

/// The signer of the held row `row`.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn signer_of<D>(dir: &D, row: &RowId) -> Result<Option<crate::present::Key>, ChunkError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match crate::ask::rows::load_row(dir, row).await? {
        crate::ask::rows::Loaded::Row(p) => Some(p.signer.clone()),
        _ => None,
    })
}

/// Whether a head is signed by the file row's signer.
enum HeadSig {
    Signed,
    Waiting(String),
    Not(String),
}

/// Is `head` signed (the CC 2.6.1.7 composite over its signing bytes) by
/// `signer`, under the key `signer` held live at the head's own instant?
/// Verify's check, through [`verify_composite_via_directory`](crate::federation::edition2::composite_verify::verify_composite_via_directory).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn head_signed_by<D>(dir: &D, head: &SignedTreeHead, signer: &str) -> HeadSig
where
    D: FederationDirectory + ?Sized,
{
    use crate::federation::edition2::composite_verify::{
        verify_composite_via_directory, CompositeVerifyError,
    };
    let sig = match crate::federation::sth_form::classify(&head.signature) {
        Ok(s) => s,
        Err(e) => return HeadSig::Not(e.to_string()),
    };
    let at_ms = match crate::verify::utc::from_verify(head.timestamp) {
        Ok(t) => u64::try_from(t.timestamp_millis()).unwrap_or(0),
        Err(e) => return HeadSig::Not(format!("the head's instant: {e}")),
    };
    match verify_composite_via_directory(dir, &head.signing_bytes_of(), signer, sig, at_ms).await {
        Ok(_) => HeadSig::Signed,
        Err(e @ CompositeVerifyError::Waiting { .. }) => HeadSig::Waiting(e.to_string()),
        Err(e) => HeadSig::Not(e.to_string()),
    }
}

/// **Keep chunk `seq` of the chunked file `row`**: hashed here, kept only
/// when it is the chunk the stream's verified manifest names at that position
/// (its SHA-256 and its stored length, CC C45), at the row's scope,
/// sealed exactly when the row is a private room's. A chunk may arrive in any
/// order; the same chunk again is `AlreadyHeld`. Not kept for a row a held
/// withdrawal retracts.
///
/// # Errors
/// [`ChunkError`] for a read or store failure (a stream another file row
/// placed elsewhere is the store's refusal); `purge_tombstoned` for a file that is
/// taken down here.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn put_chunk<D>(
    dir: &D,
    row: &RowId,
    seq: u64,
    bytes: &[u8],
) -> Result<ChunkOutcome, ChunkError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    let (f, sid) = match chunked(dir, row).await? {
        Ok(x) => x,
        Err(Not::NoFileRow) => return Ok(ChunkOutcome::NoFileRow),
        Err(Not::NotChunked) => return Ok(ChunkOutcome::NotChunked),
    };
    if withdrawn(dir, row).await? {
        return Ok(ChunkOutcome::Withdrawn);
    }
    refuse_if_down(dir, row).await?;
    let Some(m) = manifest_of(dir, row, &sid).await? else {
        return Ok(ChunkOutcome::NoManifest);
    };
    let Some((_, entry)) = m.positions().into_iter().find(|(s, _)| *s == seq) else {
        return Ok(ChunkOutcome::NotInManifest);
    };
    let entry = entry.clone();
    let got: [u8; 32] = Sha256::digest(bytes).into();
    if got != entry.sha {
        return Ok(ChunkOutcome::NotTheChunk);
    }
    if bytes.len() as u64 != u64::from(entry.size) {
        return Ok(ChunkOutcome::NotTheChunk);
    }
    // The floor's `plaintext_size` column: the stored length, less the
    // at-rest envelope's overhead for a sealed chunk (its form, not a member
    // read off the chunk).
    let Some(plaintext_size) = plain_of(f.sealed, bytes.len() as u64) else {
        return Ok(ChunkOutcome::NotTheChunk);
    };
    if dir.has_blob(&got).await?
        && dir
            .stream_chunk_at(&sid, seq)
            .await?
            .is_some_and(|c| c.chunk_sha == got)
    {
        return Ok(ChunkOutcome::AlreadyHeld(got));
    }
    let tier = if f.sealed {
        CryptoTier::CommunityDek
    } else {
        CryptoTier::Plaintext
    };
    crate::federation::blob_admit::put_file_chunk_planned(
        dir,
        &sid,
        seq,
        bytes.to_vec(),
        entry.epoch.unwrap_or(0),
        plaintext_size,
        &f.scope,
        tier,
    )
    .await?;
    Ok(ChunkOutcome::Stored(got))
}

/// **The manifest of the chunked file `row`**, when one bound to the held
/// head of its stream is held. `None` for a file that is taken down here.
///
/// # Errors
/// [`ChunkError`] for a read failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn manifest<D>(dir: &D, row: &RowId) -> Result<Option<FileManifest>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    match chunked(dir, row).await? {
        Ok((_, sid)) if !is_down(dir, row).await? => {
            let m = manifest_of(dir, row, &sid).await?;
            given(dir, m.as_ref()).await?;
            Ok(m)
        }
        _ => Ok(None),
    }
}

/// The manifest's bytes go to the host: that is a use, and is counted. A question that only
/// looks at them counts nothing (`BlobStorage::chunk_manifest`).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn given<D>(dir: &D, m: Option<&FileManifest>) -> Result<(), ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    if let Some(m) = m {
        dir.has_blob(&m.sha256).await?;
    }
    Ok(())
}

/// **The head that seals the chunked file `row`'s stream**, when a manifest
/// bound to it is held: what a node forwards with the manifest.
///
/// # Errors
/// [`ChunkError`] for a read failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn head<D>(dir: &D, row: &RowId) -> Result<Option<SignedTreeHead>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Ok((_, sid)) = chunked(dir, row).await? else {
        return Ok(None);
    };
    if is_down(dir, row).await? || manifest_of(dir, row, &sid).await?.is_none() {
        return Ok(None);
    }
    Ok(dir.latest_stream_sth(&sid).await?)
}

/// **Chunk `seq` of the chunked file `row`**, as stored and forwarded
/// (sealed in a private room), when held at that position.
///
/// # Errors
/// [`ChunkError`] for a read failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn chunk<D>(dir: &D, row: &RowId, seq: u64) -> Result<Option<Vec<u8>>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Ok((_, sid)) = chunked(dir, row).await? else {
        return Ok(None);
    };
    if dir.stream_producer(&sid).await? != signer_of(dir, row).await? || is_down(dir, row).await? {
        return Ok(None);
    }
    let Some(at) = dir.stream_chunk_at(&sid, seq).await? else {
        return Ok(None);
    };
    Ok(match dir.get_blob(&at.chunk_sha).await? {
        Some(BlobBody::Inline(b)) => Some(b),
        _ => None,
    })
}

/// **What this node holds of the chunked file `row`**: the manifest and, for
/// each chunk it names, whether the chunk is held at its position. `None`
/// for a row that is not a held chunked file row.
///
/// # Errors
/// [`ChunkError`] for a read failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn holdings<D>(dir: &D, row: &RowId) -> Result<Option<Holdings>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Ok((_, sid)) = chunked(dir, row).await? else {
        return Ok(None);
    };
    let Some(m) = manifest_of(dir, row, &sid).await? else {
        return Ok(Some(Holdings {
            stream_id: sid,
            manifest: None,
            chunks: Vec::new(),
        }));
    };
    let mut chunks = Vec::with_capacity(m.manifest.chunks.len());
    for (seq, c) in m.positions() {
        let held = dir.holds_blob(&c.sha).await?
            && dir
                .stream_chunk_at(&sid, seq)
                .await?
                .is_some_and(|at| at.chunk_sha == c.sha);
        chunks.push((seq, c.sha, held));
    }
    Ok(Some(Holdings {
        stream_id: sid,
        manifest: Some(m.sha256),
        chunks,
    }))
}

/// The plaintext length of a chunk stored in `stored` bytes: for a private
/// room's file (sealed) the at-rest envelope's overhead less, by its form;
/// else the stored length. `None` for a sealed length shorter than an
/// envelope.
fn plain_of(sealed: bool, stored: u64) -> Option<u64> {
    if sealed {
        sealed_plaintext_len(stored)
    } else {
        Some(stored)
    }
}

/// One chunk of a chunked file's verified manifest ([`file_chunks`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkAt {
    /// Its position.
    pub seq: u64,
    /// The address of its stored bytes.
    pub sha256: [u8; 32],
    /// The length of its stored bytes: what is sent and hashed (CC C45).
    pub stored_len: u32,
    /// The length of the plaintext it holds (`stored_len` for a clear file).
    pub plain_len: u32,
}

/// What a chunked file is, by its verified manifest ([`file_plan`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilePlan {
    /// The manifest's address: the file's one identity (Kernel K41).
    pub manifest: [u8; 32],
    /// The length of the manifest's own bytes (the stored object).
    pub manifest_len: u64,
    /// How many chunks the file has (the head's `tree_size`).
    pub chunks: u64,
    /// The stored length of the whole file: the row's `size`.
    pub stored_size: u64,
    /// The plaintext length of the whole file.
    pub plain_size: u64,
}

/// v62.2.0 (CIRISPersist#1283) — **what the chunked file `row` is**, by its
/// verified manifest: the manifest's address and length, the chunk count,
/// and the stored and the plaintext size of the whole file. The two sizes
/// differ for a private room's file (each chunk is sealed), and a transfer's
/// progress and a link's size check need the right one of them. `None` when
/// `row` is not a held chunked file row or no manifest bound to its head is
/// held.
///
/// # Errors
/// [`ChunkError::Invalid`] for a sealed chunk shorter than an envelope; a
/// read failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn file_plan<D>(dir: &D, row: &RowId) -> Result<Option<FilePlan>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Ok((f, sid)) = chunked(dir, row).await? else {
        return Ok(None);
    };
    let Some(m) = manifest_of(dir, row, &sid).await? else {
        return Ok(None);
    };
    let mut stored_size = 0u64;
    let mut plain_size = 0u64;
    for (seq, c) in m.positions() {
        let stored = u64::from(c.size);
        stored_size += stored;
        plain_size += plain_of(f.sealed, stored).ok_or_else(|| {
            ChunkError::Invalid(format!("chunk {seq}: a sealed length under an envelope's"))
        })?;
    }
    Ok(Some(FilePlan {
        manifest: m.sha256,
        manifest_len: m.bytes.len() as u64,
        chunks: m.head_tree_size,
        stored_size,
        plain_size,
    }))
}

/// v62.2.0 (CIRISPersist#1283) — **the chunk list of the chunked file
/// `row`** from position `from_seq`, at most `limit` entries, in position
/// order, each with its stored and its plaintext length. `None` as
/// [`file_plan`].
///
/// # Errors
/// As [`file_plan`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn file_chunks<D>(
    dir: &D,
    row: &RowId,
    from_seq: u64,
    limit: usize,
) -> Result<Option<Vec<ChunkAt>>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Ok((f, sid)) = chunked(dir, row).await? else {
        return Ok(None);
    };
    let Some(m) = manifest_of(dir, row, &sid).await? else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for (seq, c) in m.positions() {
        if seq < from_seq {
            continue;
        }
        if out.len() >= limit {
            break;
        }
        let plain = plain_of(f.sealed, u64::from(c.size))
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                ChunkError::Invalid(format!("chunk {seq}: a sealed length under an envelope's"))
            })?;
        out.push(ChunkAt {
            seq,
            sha256: c.sha,
            stored_len: c.size,
            plain_len: plain,
        });
    }
    Ok(Some(out))
}

/// A file this node holds the row of and not the bytes ([`owed_files`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwedFile {
    /// The file row.
    pub row: RowId,
    /// The whole file's size, as the row states it.
    pub size: u64,
    /// A chunked file (a manifest and chunks) or one inline blob.
    pub chunked: bool,
}

/// v62.2.0 (CIRISPersist#1283) — **the files this node holds the row of and
/// not the whole bytes**, after `after` in row-id order, at most `limit`: the
/// puller's work list. Left out: a file whose bytes are in its row, a file
/// held whole (the blob; or the manifest and every chunk), a file larger
/// than `max_size`, a withdrawn file, and a file whose root digest a steward
/// purge withholds here (the store would refuse the bytes again), and a file
/// this node (`me`) dropped on purpose: its own `none` in force for the
/// file's root object ([`crate::ask::blobs::own_none_in_force`]). A node
/// signs its own `none` only after it held the bytes and cut them, so
/// listing such a file would have an evicting node pull it and evict it
/// again. Its own later `here` lifts that; a host that wants the file back
/// starts the pull itself.
///
/// A work list and no permission: each pull is still asked of
/// [`crate::ask::blobs::may_receive_blob`] with the link's facts, which this
/// read does not have.
///
/// # Errors
/// [`ChunkError`] for a read failure.
// SLOW(lead): a scan of the file rows, and a withdrawal reading and a
// receipt reading per row not held; needs an index of file rows with their
// held state.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn owed_files<D>(
    dir: &D,
    me: &crate::present::Key,
    after: Option<RowId>,
    limit: usize,
    max_size: Option<u64>,
) -> Result<Vec<OwedFile>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let mut out = Vec::new();
    for id in crate::ask::rows::rows_by_family(dir, crate::ask::blobs::FILE_FAMILY).await? {
        if out.len() >= limit {
            break;
        }
        if after.is_some_and(|a| id <= a) {
            continue;
        }
        let Some(f) = file_row_of(dir, &id).await? else {
            continue;
        };
        if f.bytes.is_some() || max_size.is_some_and(|m| f.size > m) {
            continue;
        }
        let (chunked, whole, root, named) = match &f.address {
            FileAddress::Digest(d) => (false, dir.holds_blob(d).await?, Some(*d), Vec::new()),
            FileAddress::Stream(sid) => match holdings(dir, &id).await? {
                Some(h) => {
                    let named = match manifest_of(dir, &id, sid).await? {
                        Some(m) => vec![m.named(sid)],
                        None => Vec::new(),
                    };
                    (true, h.whole(), h.manifest, named)
                }
                None => continue,
            },
        };
        if whole || withdrawn(dir, &id).await? || is_down(dir, &id).await? {
            continue;
        }
        if let Some(root) = root {
            if crate::ask::takedown::kept_back(dir, &id, &root)
                .await
                .map_err(BlobPlaneError::from)?
                .is_some()
            {
                continue;
            }
            if crate::ask::blobs::own_none_in_force(dir, me, &id, &root, &named).await? {
                continue;
            }
        }
        out.push(OwedFile {
            row: id,
            size: f.size,
            chunked,
        });
    }
    Ok(out)
}

/// The most nodes [`holders_of`] answers.
pub const HOLDERS_MAX: usize = 64;

/// Who holds a file's bytes ([`holders_of`], [`received_by`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Holders {
    /// NODE keys, ascending. In a private room the receipt is signed by a
    /// room key: the nodes are those the key owns in that room. Empty: no
    /// receipt in force is held.
    ///
    /// From [`holders_of`]: a `here` in force for the file's root object (an
    /// inline file's one blob; a chunked file's manifest), this node left
    /// out, at most [`HOLDERS_MAX`]. From [`received_by`]: a `here` in force
    /// for every stored object of the file, this node included, not capped.
    Nodes(Vec<crate::present::Key>),
    /// A chunked file whose manifest (bound to its head) is not held here. A
    /// receipt names a digest and not the file row (CC 3.1.3.3), so until
    /// the manifest is held no receipt can be read as this file's. A wait.
    NoManifest,
    /// v62.2.0 (Edge's wiring) — no statement of `row` is held here (yet):
    /// a wait, not an answer about the row.
    NotHeld,
    /// `row` is held and is not a file row (or not one the blob gates
    /// present as naming its own bytes).
    NotAFile,
    /// The file's bytes ride in its row: there is nothing to pull.
    BytesInRow,
}

/// [`Holders::NotHeld`] or [`Holders::NotAFile`] for a row that is no held
/// file row.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn no_file_row<D>(dir: &D, row: &RowId) -> Result<Holders, ChunkError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match crate::ask::rows::load_row(dir, row).await? {
        crate::ask::rows::Loaded::Absent | crate::ask::rows::Loaded::Unproven { .. } => {
            Holders::NotHeld
        }
        _ => Holders::NotAFile,
    })
}

/// v62.2.0 (CIRISPersist#1283; Edge's `holders_of`) — **the nodes that hold
/// the file `row`**, by the receipts this node holds. The receipts in force
/// are the Kernel's reading ([`crate::ask::blobs::holding_keys_in_force`]);
/// persist maps a private room's holding key to the nodes it owns in that
/// room ([`crate::ask::audience::nodes_of_room_keys`]). A holder of the
/// manifest may not hold every chunk: what a peer has of the chunks is
/// learned by asking it. Whether a blob may be pulled from a holder is the
/// receive gate's answer, not this read's.
///
/// # Errors
/// [`ChunkError`] for a read failure; a wait of the blob plane (a room not
/// readable yet).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn holders_of<D>(
    dir: &D,
    me: &crate::present::Key,
    row: &RowId,
) -> Result<Holders, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    use crate::ask::verdict_log::verdict;
    let got = holders_of_unlogged(dir, me, row).await;
    match &got {
        Ok(Holders::Nodes(_)) => verdict(
            "holder",
            Some(row),
            "counts",
            "the receipts in force name holders",
            &[],
        ),
        Ok(Holders::BytesInRow) => verdict(
            "holder",
            Some(row),
            "no_effect",
            "the bytes are in the row",
            &[],
        ),
        Ok(Holders::NoManifest) => verdict(
            "holder",
            Some(row),
            "waits",
            "the stream's manifest is not held",
            &[],
        ),
        Ok(_) => verdict(
            "holder",
            Some(row),
            "left_out",
            "the row is not a held file",
            &[],
        ),
        Err(_) => {}
    }
    got
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn holders_of_unlogged<D>(
    dir: &D,
    me: &crate::present::Key,
    row: &RowId,
) -> Result<Holders, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Some(f) = file_row_of(dir, row).await? else {
        return no_file_row(dir, row).await;
    };
    if f.bytes.is_some() {
        return Ok(Holders::BytesInRow);
    }
    let (sha, named) = match &f.address {
        FileAddress::Digest(d) => (*d, Vec::new()),
        FileAddress::Stream(sid) => match manifest_of(dir, row, sid).await? {
            Some(m) => (m.sha256, vec![m.named(sid)]),
            None => return Ok(Holders::NoManifest),
        },
    };
    let Some(held) = crate::ask::blobs::holding_keys_in_force(dir, row, &sha, &named).await? else {
        return Ok(Holders::NotAFile);
    };
    let mut nodes = nodes_of_held(dir, held).await?;
    nodes.remove(me);
    Ok(Holders::Nodes(
        nodes.into_iter().take(HOLDERS_MAX).collect(),
    ))
}

/// The node keys of the keys a blob is held under: in a private room the
/// nodes the room keys own in that room, at a clear scope the keys.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn nodes_of_held<D>(
    dir: &D,
    held: crate::ask::blobs::HeldUnder,
) -> Result<std::collections::BTreeSet<crate::present::Key>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    Ok(match (held.private, &held.group) {
        (true, Some(g)) => crate::ask::audience::nodes_of_room_keys(dir, &held.keys, g)
            .await
            .map_err(BlobPlaneError::Audience)?,
        (true, None) => std::collections::BTreeSet::new(),
        (false, _) => held.keys,
    })
}

/// v62.2.0 (CIRISPersist#1283) — **the nodes that have received the whole
/// file `row`**, as node keys, this node included: each node with a `here`
/// in force for EVERY stored object of the file (the one blob; or the
/// manifest and each chunk the manifest names). A node that holds the
/// manifest and some chunks has not received the file. Not capped: the
/// answer is the "received by" mark of a file, and a room is bounded.
/// [`Holders::NoManifest`], [`Holders::NotHeld`], [`Holders::NotAFile`] and
/// [`Holders::BytesInRow`] as [`holders_of`].
///
/// # Errors
/// [`ChunkError`] for a read failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn received_by<D>(dir: &D, row: &RowId) -> Result<Holders, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Some(f) = file_row_of(dir, row).await? else {
        return no_file_row(dir, row).await;
    };
    if f.bytes.is_some() {
        return Ok(Holders::BytesInRow);
    }
    let (digests, named) = match &f.address {
        FileAddress::Digest(d) => (vec![*d], Vec::new()),
        FileAddress::Stream(sid) => match manifest_of(dir, row, sid).await? {
            Some(m) => {
                let mut all = vec![m.sha256];
                all.extend(m.positions().into_iter().map(|(_, c)| c.sha));
                (all, vec![m.named(sid)])
            }
            None => return Ok(Holders::NoManifest),
        },
    };
    let Some(held) = crate::ask::blobs::holding_keys_for_every(dir, row, &digests, &named).await?
    else {
        return Ok(Holders::NotAFile);
    };
    Ok(Holders::Nodes(
        nodes_of_held(dir, held).await?.into_iter().collect(),
    ))
}

/// v62.2.0 (Edge's wiring) — **the held file rows that name the stream
/// `stream_id`**, ascending by row id: the candidates at that address
/// (V306), each decoded and kept only where its body names the stream.
/// v63.8.0: once a head seals the stream, its producer's rows alone. The id is
/// text a row's author types, and a row of anybody else's has nothing of the
/// stream ([`manifest_of`]); listed here, one would hold the file up for a host
/// that asks whether every row of a stream has it.
///
/// # Errors
/// [`ChunkError`] for a read failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn file_rows_of_stream<D>(
    dir: &D,
    stream_id: &str,
) -> Result<Vec<RowId>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let producer = dir.stream_producer(stream_id).await?;
    let mut out = Vec::new();
    for id in
        crate::ask::rows::rows_at_address(dir, crate::ask::blobs::FILE_FAMILY, stream_id).await?
    {
        if let Some(f) = file_row_of(dir, &id).await? {
            if f.address != FileAddress::Stream(stream_id.to_owned()) {
                continue;
            }
            if producer.is_none() || signer_of(dir, &id).await? == producer {
                out.push(id);
            }
        }
    }
    Ok(out)
}

/// What a blob is to a chunked file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FileBlobKind {
    /// The file's manifest.
    Manifest,
    /// The chunk at this position (`seq`).
    Chunk(u64),
}

/// One place a blob has in a held chunked file: the file row, its stream and
/// what the blob is there.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileBlobAt {
    /// The file row.
    pub row: RowId,
    /// The stream the row names.
    pub stream_id: String,
    /// The manifest, or a chunk and its position.
    pub at: FileBlobKind,
}

/// v62.2.0 (CIRISPersist#1283; Edge's ask) — **from a blob digest to the
/// held chunked file rows that name it**, each with the blob's place: the
/// manifest, or the chunk at a position. Read from the store on every call,
/// so a node answers the same after a restart as before it: Edge kept this
/// mapping in memory, and a restarted holder refused chunks of files it held.
///
/// Only a VERIFIED manifest names anything (Kernel K43: the held manifest
/// that binds to the held head of its stream). The chunk need not be held: a
/// node that holds the row and the manifest is told where a chunk it is
/// about to pull belongs. A digest no held manifest names (an inline file's
/// blob included) is the empty list. A row a withdrawal retracts is listed:
/// whether its blob moves is the gates' answer.
///
/// # Errors
/// [`ChunkError`] for a read failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn file_blobs_of<D>(
    dir: &D,
    sha256: &[u8; 32],
) -> Result<Vec<FileBlobAt>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    // The manifests that could name it: itself, or one whose relation lists
    // it as a chunk (indexed by chunk). None: no file row is read.
    let mut candidates: std::collections::BTreeSet<[u8; 32]> = dir
        .dag_manifests_of_chunk(sha256)
        .await
        .map_err(BlobPlaneError::Directory)?
        .into_iter()
        .collect();
    // v62.2.0 (Edge's wiring) — the row head's `storage_kind`, never the
    // body: `get_blob` loaded a whole inline body (up to the inline cap) on
    // every ask for an inline blob, only to learn it was no manifest. A
    // candidate that is no verified manifest is dropped below.
    if dir
        .blob_head(sha256)
        .await?
        .is_some_and(|h| h.storage_kind == "chunk_dag")
    {
        candidates.insert(*sha256);
    }
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let mut verified: std::collections::BTreeMap<String, Option<FileManifest>> =
        std::collections::BTreeMap::new();
    let mut out = Vec::new();
    // v62.2.0 (V306) — the file rows of the streams whose manifest relation
    // names the digest, by address; never the whole family.
    for id in crate::ask::rows::file_rows_naming(dir, sha256).await? {
        let Ok((_, sid)) = chunked(dir, &id).await? else {
            continue;
        };
        if !verified.contains_key(&sid) {
            let m = manifest_of_stream(dir, &sid)
                .await?
                .filter(|m| candidates.contains(&m.sha256));
            verified.insert(sid.clone(), m);
        }
        let Some(m) = verified.get(&sid).and_then(Option::as_ref) else {
            continue;
        };
        if signer_of(dir, &id).await?.as_ref() != Some(&m.producer) {
            continue;
        }
        if m.sha256 == *sha256 {
            out.push(FileBlobAt {
                row: id,
                stream_id: sid.clone(),
                at: FileBlobKind::Manifest,
            });
        }
        for (seq, c) in m.positions() {
            if c.sha == *sha256 {
                out.push(FileBlobAt {
                    row: id,
                    stream_id: sid.clone(),
                    at: FileBlobKind::Chunk(seq),
                });
            }
        }
    }
    out.sort();
    Ok(out)
}

/// **The whole of the chunked file `row`**, when its verified manifest and
/// every chunk are held: the chunks in order, each checked against its
/// digest, and, for a private room's file, each opened under the key of its
/// epoch in `keys` at the slot its position and the head give it (a chunk
/// whose STREAM nonce is not that slot's does not open: CC 5.3.3.1's
/// truncation and reordering resistance). `None` while anything is missing, and
/// for a file that is taken down here.
///
/// # Errors
/// [`ChunkError::Invalid`] for a sealed file and no key of a chunk's epoch;
/// [`ChunkError::DidNotOpen`]; a read failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn read_file<D>(
    dir: &D,
    row: &RowId,
    keys: &[StreamKey],
) -> Result<Option<Vec<u8>>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Ok((_, sid)) = chunked(dir, row).await? else {
        return Ok(None);
    };
    if is_down(dir, row).await? {
        return Ok(None);
    }
    let Some(m) = manifest_of(dir, row, &sid).await? else {
        return Ok(None);
    };
    given(dir, Some(&m)).await?;
    let sealed = m.manifest.is_sealed();
    let mut out = Vec::with_capacity(usize::try_from(m.manifest.total_size).unwrap_or(0));
    for (i, (seq, c)) in m.positions().into_iter().enumerate() {
        let Some(BlobBody::Inline(stored)) = dir.get_blob(&c.sha).await? else {
            return Ok(None);
        };
        if <[u8; 32]>::from(Sha256::digest(&stored)) != c.sha {
            return Err(BlobError::Backend(format!(
                "chunk {seq} of stream {sid} does not hash to its address"
            ))
            .into());
        }
        if sealed {
            let epoch = c.epoch.unwrap_or(0);
            let key = keys.iter().find(|k| k.epoch == epoch).ok_or_else(|| {
                ChunkError::Invalid(format!(
                    "chunk {seq} is sealed under stream epoch {epoch}: no key given for it"
                ))
            })?;
            out.extend(open_chunk(
                &sid,
                key,
                seq,
                slot(&m.manifest, i, m.head_tree_size),
                &stored,
            )?);
        } else {
            out.extend_from_slice(&stored);
        }
    }
    Ok(Some(out))
}

/// **May this node (`me`) offer or serve the blob `sha256` (the manifest or a
/// chunk) of the stream `stream_id` to `peer`?** The Kernel's
/// `blob::may_offer`, answered unchanged ([`crate::ask::blobs::may_offer_blob`]'s
/// presentation): a held file row naming the stream is presented with its
/// manifest's digest, and as naming `sha256` when its VERIFIED manifest
/// names it ([`NamedDigests::names_digest`], Kernel K41). The receipt read is
/// one for `sha256` itself (K42, CC C46). `link` is Edge's, its `whole_size`
/// the file row's declared `size` (Kernel `planes`: "a chunk of a large file
/// is as large as the file").
///
/// # Errors
/// As [`crate::ask::blobs::may_offer_blob`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn may_offer<D>(
    dir: &D,
    me: &crate::present::Key,
    peer: &crate::present::Key,
    stream_id: &str,
    sha256: &[u8; 32],
    link: &crate::present::k5::copy::LinkFacts<crate::present::Key>,
    bytes_held: bool,
) -> Result<crate::present::k5::blob::Verdict<crate::present::Id>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let named: Vec<NamedDigests> = named_digests(dir, stream_id).await?.into_iter().collect();
    Ok(crate::ask::blobs::may_offer_named(dir, me, peer, sha256, link, bytes_held, &named).await?)
}

/// **May this node (`me`) take the blob `sha256` of the stream `stream_id`
/// offered by `from`?** The Kernel's `blob::may_receive`, answered unchanged,
/// presented as [`may_offer`]. After the bytes arrive, [`put_manifest`] /
/// [`put_chunk`] check them; the receiver's own `here` is [`own_receipt`].
///
/// # Errors
/// As [`crate::ask::blobs::may_receive_blob`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn may_receive<D>(
    dir: &D,
    me: &crate::present::Key,
    from: &crate::present::Key,
    stream_id: &str,
    sha256: &[u8; 32],
    link: &crate::present::k5::copy::LinkFacts<crate::present::Key>,
) -> Result<crate::present::k5::blob::Verdict<crate::present::Id>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let named: Vec<NamedDigests> = named_digests(dir, stream_id).await?.into_iter().collect();
    Ok(crate::ask::blobs::may_receive_named(dir, me, from, sha256, link, &named).await?)
}

/// **This node's own receipt for one blob of the chunked file `row`** (its
/// manifest or a chunk it holds): a `custody:ack:v1` draft naming that blob's
/// digest and stored size, at the file row's placement, for the host to have
/// the holding key sign ([`crate::ask::produce::chunk_custody_ack`]).
///
/// # Errors
/// [`ChunkError::Invalid`] when `sha256` is not a blob of the file this node
/// holds (a `here` is signed for held bytes; a `none` needs only the name);
/// a producer refusal; a read failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn own_receipt<D>(
    dir: &D,
    pen: &crate::ask::produce::Pen,
    row: &RowId,
    sha256: &[u8; 32],
    state: crate::federation::custody_ack::CustodyState,
    voice: crate::ask::produce::RoomVoice<'_>,
    asserted_at_ms: u64,
) -> Result<crate::federation::edition2::emit::Draft, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let held = dir
        .edition2_voices(row)
        .await
        .map_err(BlobPlaneError::from)?;
    let Some(statement) = held.first() else {
        return Err(BlobPlaneError::Waiting { lacks: vec![*row] }.into());
    };
    let size = match dir.get_blob(sha256).await? {
        Some(BlobBody::Inline(b)) => b.len() as u64,
        Some(BlobBody::ChunkDag(m)) => m.to_jcs_bytes().len() as u64,
        _ => 0,
    };
    let ours = match chunked(dir, row).await? {
        Ok((_, sid)) => {
            manifest_of(dir, row, &sid)
                .await?
                .is_some_and(|m| m.named(&sid).names_digest(sha256))
                && size > 0
        }
        Err(_) => false,
    };
    if state == crate::federation::custody_ack::CustodyState::Here && !ours {
        return Err(ChunkError::Invalid(
            "a `here` is signed for bytes this node holds of the file".into(),
        ));
    }
    Ok(crate::ask::produce::chunk_custody_ack(
        pen,
        &crate::ask::produce::Receipt {
            file_statement: statement,
            state,
            voice,
            asserted_at_ms,
        },
        sha256,
        size,
    )
    .map_err(BlobPlaneError::Directory)?)
}

/// v63.8.0 — **may the end of the file row `row` take the stream `sid`?** The
/// stream a row names is text its author typed, and every member of a room reads
/// it off the file's row. The bytes are the producer's, whose head seals the
/// stream (proven when it was admitted; a key that ended since is the producer
/// still): the end of anybody else's row that names it takes nothing. Nor does
/// the end of one row of the producer's while another that names the stream is
/// kept.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn takes_the_stream<D>(
    dir: &D,
    row: &RowId,
    sid: &str,
    by: &Cutting<'_>,
) -> Result<bool, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Some(signer) = signer_of(dir, row).await? else {
        return Ok(false);
    };
    if dir.stream_producer(sid).await?.is_some_and(|p| p != signer) {
        tracing::warn!(row = %row.hex(), "a file row that goes names a stream of another producer: nothing is cut");
        return Ok(false);
    }
    for other in file_rows_of_stream(dir, sid).await? {
        if other != *row
            && signer_of(dir, &other).await?.as_ref() == Some(&signer)
            && !lets_go(dir, &other, by).await?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// v63.9.0 — does a stream (other than `sid`) still have the blob `sha`, as its own
/// manifest or as a chunk placed in it? The same file posted twice, unsealed, is
/// two streams over the same bytes, and so are two files with a piece in common.
/// One whose file rows this node [`lets_go`] keeps nothing, whatever places are on
/// record for it; nor does one of which no row is held any more, for a piece is only ever
/// placed under a held row ([`put_chunk`]). A stream that is no file's (a call's) is not
/// judged here and has what it has. What a manifest merely lists is no place.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn another_stream_has<D>(
    dir: &D,
    sha: &[u8; 32],
    sid: Option<&str>,
    by: &Cutting<'_>,
) -> Result<bool, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let mut others: std::collections::BTreeSet<String> = dir
        .stream_positions_of_chunk(sha)
        .await?
        .into_iter()
        .map(|(s, _)| s)
        .collect();
    others.extend(dir.streams_of_manifest(sha).await?);
    others.retain(|s| Some(s.as_str()) != sid);
    for other in others {
        if !is_file_stream_id(&other) {
            return Ok(true);
        }
        for r in file_rows_of_stream(dir, &other).await? {
            if !lets_go(dir, &r, by).await? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// **Cut the chunked file `row`'s bytes once a held withdrawal retracts it**
/// (CC 3.1.3.4; the Kernel's answer, as [`crate::ask::blobs::cut_if_withdrawn`]
/// reads it): [`cut_stream`]. `false` when the row is not withdrawn or nothing was
/// held.
///
/// # Errors
/// [`ChunkError`] for a read or store failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn cut_if_withdrawn<D>(
    dir: &D,
    row: &RowId,
    node: &str,
) -> Result<bool, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    if chunked(dir, row).await?.is_err()
        || !withdrawn(dir, row).await?
        || !crate::ask::blobs::may_cut_at(dir, row, node).await?
    {
        return Ok(false);
    }
    Ok(cut_stream(dir, row, &Cutting::alone(node)).await? > 0)
}

/// v63.9.0 — every blob of the stream the held file row `row` names, held or not: its
/// lists and the chunks placed in it. Empty for a row that is no chunked file's.
///
/// # Errors
/// [`ChunkError`] for a read failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn blobs_of_stream<D>(
    dir: &D,
    row: &RowId,
) -> Result<std::collections::BTreeSet<[u8; 32]>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Ok((_, sid)) = chunked(dir, row).await? else {
        return Ok(Default::default());
    };
    let lists = dir.stream_manifests(&sid).await?;
    let chunks = dir.stream_chunks(&sid).await?.chunks;
    let chunks = chunks.iter().map(|c| c.chunk_sha);
    Ok(lists.into_iter().chain(chunks).collect())
}

/// **Delete the stream of the chunked file `row`**, whose end the caller has read
/// (its withdrawal's, or a takedown's: CC 4.5.3): its manifest and every chunk
/// placed in the stream. What another stream still has stays
/// ([`another_stream_has`]), and so do bytes that came as another row's content.
/// v63.8.0: only where the stream is the row's own ([`takes_the_stream`]), and
/// never what its manifest merely lists: that list is text its producer typed,
/// and can name anybody's bytes. How many blobs are gone; 0 for a row that is no
/// chunked file's.
///
/// # Errors
/// [`ChunkError`] for a read or store failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn cut_stream<D>(dir: &D, row: &RowId, by: &Cutting<'_>) -> Result<u64, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Ok((_, sid)) = chunked(dir, row).await? else {
        return Ok(0);
    };
    if !takes_the_stream(dir, row, &sid, by).await? {
        return Ok(0);
    }
    let manifests = dir.stream_manifests(&sid).await?;
    let shas: std::collections::BTreeSet<[u8; 32]> = dir
        .stream_chunks(&sid)
        .await?
        .chunks
        .iter()
        .map(|c| c.chunk_sha)
        .collect();
    let mut cut = 0;
    for sha in &shas {
        let elsewhere = another_stream_has(dir, sha, Some(&sid), by).await?;
        // v62.2.0 (#1302) — nor a chunk another kept row names at its
        // digest (an inline file row, a trace body); v63.8.0 — nor one that is
        // somebody's words too.
        if !elsewhere
            && dir.has_blob(sha).await?
            && !crate::ask::blobs::named_by_a_kept_row(dir, row, sha, by).await?
            && !crate::ask::blobs::kept_as_content(dir, row, sha, by).await?
        {
            cut += u64::from(dir.delete_blob(sha).await?);
        }
    }
    for m in &manifests {
        if dir.has_blob(m).await?
            && !another_stream_has(dir, m, Some(&sid), by).await?
            && !crate::ask::blobs::named_by_a_kept_row(dir, row, m, by).await?
        {
            cut += u64::from(dir.delete_blob(m).await?);
        }
    }
    Ok(cut)
}
