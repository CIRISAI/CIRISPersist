//! v62.0.3 (CIRISPersist#1283; CC 3.1.3.4, 5.3.3.1, 5.3.3.8) — **the bytes
//! of a large file**: a `file:v1` row that names a `stream_id` (`file-` and
//! 64 hex) instead of a `digest`. Restored from the v61 chunk DAG
//! (`chunk_dag_cascade`, `blob_admit::put_blob_chunk_planned`,
//! `adopt_sealed_chunks_planned`, `put_blob_chunks_planned`) onto v62's
//! statement layer; the store floor (`federation_stream_chunks`,
//! `federation_dag_chunks`, `federation_blobs`) is the one v61 wrote.
//!
//! THE SHAPE. A chunked file is a manifest and its chunks.
//!
//! - **The manifest** is persist's `ChunkManifest` in its JCS form: v1 for a
//!   file at a clear scope (each chunk's SHA-256 and size, in order); v4 for
//!   a private room's file (each chunk's SHA-256 over its SEALED bytes, its
//!   plaintext size, its `seq` and stream `epoch`, and the `stream_id`: "the
//!   sealed manifest carries it", CC 5.3.3.8). It is kept at its own SHA-256
//!   and related to the stream (`federation_dag_chunks`), one manifest per
//!   stream: a second, different manifest for a stream is refused.
//! - **A chunk** is a blob at its own SHA-256, kept at its position
//!   (`federation_stream_chunks`) only when it is the chunk the stream's held
//!   manifest names at that position. Every hash is checked here.
//! - **Sealing** (CC 5.1, 5.3.3.1, 3.3.2): a private room's chunks are sealed
//!   under ONE DEK per `(stream_id, epoch)`, the stream-epoch DEK, with the
//!   STREAM nonce (counter = the chunk's index in its epoch, `last` on the
//!   epoch's final chunk) and the position-bound AAD; that construction is
//!   [`crate::federation::stream_seal`], persist's since v54, unchanged.
//!   [`plan_file`] seals; [`open_chunk`] and [`read_file`] open. The DEK is
//!   the CALLER's ([`StreamKey`]): persist mints none, stores none and wraps
//!   none (the host wraps it as `key_grant:stream:v1` rows through
//!   [`crate::ask::produce::key_grant`]).
//!
//! WHAT PERSIST DOES NOT DECIDE. Whether a blob of the file moves between
//! nodes is the Kernel's `blob::may_offer` / `blob::may_receive`
//! ([`crate::ask::blobs`]'s presentation, with the file rows that name the
//! stream presented as naming each blob of it); whether bytes cross a link is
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
use crate::federation::at_rest_cascade::{sealed_plaintext_len, AtRestEnvelope};
use crate::federation::blobs::{
    ChunkManifest, ChunkRef, CHUNK_MANIFEST_VERSION, CHUNK_MANIFEST_VERSION_STREAM,
    MAX_CHUNKS_PER_EPOCH,
};
use crate::federation::edition2::names::RowId;
use crate::federation::types::cohort_scope::CryptoTier;
use crate::federation::{BlobBody, BlobError, BlobStorage, FederationDirectory};
use sha2::{Digest, Sha256};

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
    /// Its SHA-256.
    pub manifest_sha256: [u8; 32],
    /// The chunks as stored and forwarded (sealed in a private room), in
    /// position order: chunk `i` is position `i`.
    pub chunks: Vec<Vec<u8>>,
}

/// A held manifest, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileManifest {
    /// Its SHA-256 (its address).
    pub sha256: [u8; 32],
    /// The JCS bytes.
    pub bytes: Vec<u8>,
    /// The parsed form.
    pub manifest: ChunkManifest,
}

impl FileManifest {
    /// Each chunk's position (`seq`) and its entry, in order.
    #[must_use]
    pub fn positions(&self) -> Vec<(u64, &ChunkRef)> {
        positions(&self.manifest)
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
    /// Not this file's manifest: refused, with why.
    NotTheManifest(String),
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
    /// No manifest is held for the stream yet: a wait, not a refusal. Keep
    /// the manifest ([`put_manifest`]) and offer the chunk again.
    NoManifest,
    /// The held manifest has no chunk at this position: refused.
    NotInManifest,
    /// The bytes are not the chunk the manifest names at this position (their
    /// SHA-256, or the size they carry): refused.
    NotTheChunk,
}

/// What this node holds of a chunked file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holdings {
    /// The stream.
    pub stream_id: String,
    /// The held manifest's address, if one is held.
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
/// is its index among the chunks of its epoch, and `last` marks the epoch's
/// final chunk.
fn slot(m: &ChunkManifest, i: usize) -> (u32, bool) {
    let epoch = m.chunks[i].epoch;
    let before = m.chunks[..i].iter().filter(|c| c.epoch == epoch).count();
    let last = !m.chunks[i + 1..].iter().any(|c| c.epoch == epoch);
    (u32::try_from(before).unwrap_or(u32::MAX), last)
}

/// **Cut `bytes` into the chunks of the stream `stream_id`**, and the
/// manifest naming them. Pure. With `key` (a private room's file) each
/// chunk is sealed under the stream-epoch DEK with the STREAM nonce and its
/// position-bound AAD, and the manifest is v4 (ciphertext digests, plaintext
/// sizes, positions, the stream id); without, the chunks are the bytes and
/// the manifest is v1. The file row's `size` is `bytes.len()`.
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
        refs.push(ChunkRef {
            sha: Sha256::digest(&stored).into(),
            size: u32::try_from(p.len()).unwrap_or(u32::MAX),
            seq: key.map(|_| seq),
            epoch: key.map(|k| k.epoch),
        });
        chunks.push(stored);
    }
    let manifest = ChunkManifest {
        v: if key.is_some() {
            CHUNK_MANIFEST_VERSION_STREAM
        } else {
            CHUNK_MANIFEST_VERSION
        },
        total_size: bytes.len() as u64,
        chunks: refs,
        chunk_tier: key.map(|_| CryptoTier::CommunityDek),
        stream_id: key.map(|_| stream_id.to_owned()),
    };
    let jcs = manifest.to_jcs_bytes();
    Ok(PlannedFile {
        manifest_sha256: Sha256::digest(&jcs).into(),
        manifest: jcs,
        chunks,
    })
}

/// **Open one sealed chunk** of the stream `stream_id` at position `seq`,
/// sealed under `key` (CC 5.3.3.1). `slot` is the STREAM-nonce slot its
/// place in the manifest gives it (`(counter, last)`); a chunk whose nonce
/// is another slot's (moved, or a truncated epoch) does not open.
///
/// # Errors
/// [`ChunkError::DidNotOpen`].
pub fn open_chunk(
    stream_id: &str,
    key: &StreamKey,
    seq: u64,
    slot: Option<(u32, bool)>,
    stored: &[u8],
) -> Result<Vec<u8>, ChunkError> {
    let refuse = |why: String| ChunkError::DidNotOpen { seq, why };
    let env = AtRestEnvelope::from_bytes(stored).map_err(|e| refuse(e.to_string()))?;
    let (plain, got) = crate::federation::stream_seal::open_stream_chunk(
        &key.dek, stream_id, key.epoch, None, seq, &env,
    )
    .map_err(|e| refuse(e.to_string()))?;
    if let Some((counter, last)) = slot {
        if got.counter != counter || got.last != last {
            return Err(refuse(format!(
                "its STREAM nonce is slot ({}, last {}), its place is ({counter}, last {last})",
                got.counter, got.last
            )));
        }
    }
    Ok(plain)
}

/// The held manifest of `stream_id`, if one is held (its bytes too).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn manifest_of_stream<D>(
    dir: &D,
    stream_id: &str,
) -> Result<Option<FileManifest>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    for sha in dir.stream_manifests(stream_id).await? {
        if let Some(BlobBody::ChunkDag(m)) = dir.get_blob(&sha).await? {
            return Ok(Some(FileManifest {
                sha256: sha,
                bytes: m.to_jcs_bytes(),
                manifest: m,
            }));
        }
    }
    Ok(None)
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

/// **Keep the manifest of the chunked file `row`**: parsed, canonical, of the
/// row's stream (a v4 manifest names it), of the row's `size`, sealed (v4)
/// exactly when the row is a private room's (its body is sealed), one per
/// stream. Not kept for a row a held withdrawal retracts. A node that
/// receives a stream's manifest takes its `file-` id as read (CC 5.3.3.8).
///
/// # Errors
/// [`ChunkError`] for a read or store failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn put_manifest<D>(
    dir: &D,
    row: &RowId,
    bytes: &[u8],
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
            "the manifest is of {} bytes, the file row's `size` is {}",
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
    let sha: [u8; 32] = Sha256::digest(bytes).into();
    let held = dir.stream_manifests(&sid).await?;
    if let Some(other) = held.iter().find(|h| **h != sha) {
        return Ok(ManifestOutcome::Conflict(*other));
    }
    if !held.is_empty() && dir.has_blob(&sha).await? {
        return Ok(ManifestOutcome::AlreadyHeld(sha));
    }
    crate::federation::blob_admit::put_file_manifest_planned(dir, &m, &sid).await?;
    Ok(ManifestOutcome::Stored(sha))
}

/// **Keep chunk `seq` of the chunked file `row`**: hashed here, kept only
/// when it is the chunk the stream's held manifest names at that position
/// (its SHA-256, and the plaintext size its bytes carry), at the row's scope,
/// sealed exactly when the row is a private room's. A chunk may arrive in any
/// order; the same chunk again is `AlreadyHeld`. Not kept for a row a held
/// withdrawal retracts.
///
/// # Errors
/// [`ChunkError`] for a read or store failure (a stream another file row
/// placed elsewhere is the store's refusal).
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
    let Some(m) = manifest_of_stream(dir, &sid).await? else {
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
    let carried = if f.sealed {
        sealed_plaintext_len(bytes.len() as u64)
    } else {
        Some(bytes.len() as u64)
    };
    if carried != Some(u64::from(entry.size)) {
        return Ok(ChunkOutcome::NotTheChunk);
    }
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
        u64::from(entry.size),
        &f.scope,
        tier,
    )
    .await?;
    Ok(ChunkOutcome::Stored(got))
}

/// **The manifest of the chunked file `row`**, when one is held.
///
/// # Errors
/// [`ChunkError`] for a read failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn manifest<D>(dir: &D, row: &RowId) -> Result<Option<FileManifest>, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    match chunked(dir, row).await? {
        Ok((_, sid)) => manifest_of_stream(dir, &sid).await,
        Err(_) => Ok(None),
    }
}

/// **Chunk `seq` of the chunked file `row`**, as stored and forwarded
/// (sealed in a private room), when held at that position.
///
/// # Errors
/// [`ChunkError`] for a read failure.
pub async fn chunk<D>(dir: &D, row: &RowId, seq: u64) -> Result<Option<Vec<u8>>, ChunkError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Ok((_, sid)) = chunked(dir, row).await? else {
        return Ok(None);
    };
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
    let Some(m) = manifest_of_stream(dir, &sid).await? else {
        return Ok(Some(Holdings {
            stream_id: sid,
            manifest: None,
            chunks: Vec::new(),
        }));
    };
    let mut chunks = Vec::with_capacity(m.manifest.chunks.len());
    for (seq, c) in m.positions() {
        let held = dir.has_blob(&c.sha).await?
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

/// **The whole of the chunked file `row`**, when its manifest and every chunk
/// are held: the chunks in order, each checked against its digest, and, for a
/// private room's file, each opened under the key of its epoch in `keys` (a
/// chunk whose STREAM nonce is not its place's does not open: CC 5.3.3.1's
/// truncation and reordering resistance). `None` while anything is missing.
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
    let Some(m) = manifest_of_stream(dir, &sid).await? else {
        return Ok(None);
    };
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
                Some(slot(&m.manifest, i)),
                &stored,
            )?);
        } else {
            out.extend_from_slice(&stored);
        }
    }
    Ok(Some(out))
}

/// Whether `sha256` is a blob of the stream `stream_id` this node can name:
/// its held manifest, a chunk that manifest names, or (no manifest held yet)
/// any blob, since the first blob a receiver takes of a stream is its
/// manifest and [`put_manifest`] checks it.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn names_blob<D>(dir: &D, stream_id: &str, sha256: &[u8; 32]) -> Result<bool, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let held = dir.stream_manifests(stream_id).await?;
    if held.is_empty() || held.contains(sha256) {
        return Ok(true);
    }
    for m in &held {
        if dir
            .dag_chunks_of_manifest(m)
            .await?
            .iter()
            .any(|(_, c)| c == sha256)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// **May this node (`me`) offer or serve the blob `sha256` (the manifest or a
/// chunk) of the stream `stream_id` to `peer`?** The Kernel's
/// `blob::may_offer`, answered unchanged ([`crate::ask::blobs::may_offer_blob`]'s
/// presentation): every held file row naming the stream is presented as
/// naming this blob when the stream's held manifest names it. `link` is
/// Edge's, its `whole_size` the file row's declared `size` (Kernel
/// `planes`: "a chunk of a large file is as large as the file").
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
    let streams = if names_blob(dir, stream_id, sha256).await? {
        vec![stream_id.to_owned()]
    } else {
        Vec::new()
    };
    Ok(
        crate::ask::blobs::may_offer_named(dir, me, peer, sha256, link, bytes_held, &streams)
            .await?,
    )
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
    let streams = if names_blob(dir, stream_id, sha256).await? {
        vec![stream_id.to_owned()]
    } else {
        Vec::new()
    };
    Ok(crate::ask::blobs::may_receive_named(dir, me, from, sha256, link, &streams).await?)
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
        Ok((_, sid)) => names_blob(dir, &sid, sha256).await? && size > 0,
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

/// **Cut the chunked file `row`'s bytes once a held withdrawal retracts it**
/// (CC 3.1.3.4; the Kernel's answer, as [`crate::ask::blobs::cut_if_withdrawn`]
/// reads it): its manifest and every chunk the stream holds are deleted. A
/// chunk another stream also holds at a position stays (its bytes are that
/// stream's too). `false` when the row is not withdrawn or nothing was held.
///
/// # Errors
/// [`ChunkError`] for a read or store failure.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn cut_if_withdrawn<D>(dir: &D, row: &RowId) -> Result<bool, ChunkError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    let Ok((_, sid)) = chunked(dir, row).await? else {
        return Ok(false);
    };
    if !withdrawn(dir, row).await? {
        return Ok(false);
    }
    let manifests = dir.stream_manifests(&sid).await?;
    let mut shas: std::collections::BTreeSet<[u8; 32]> = dir
        .stream_chunks(&sid)
        .await?
        .chunks
        .iter()
        .map(|c| c.chunk_sha)
        .collect();
    for m in &manifests {
        shas.extend(
            dir.dag_chunks_of_manifest(m)
                .await?
                .into_iter()
                .map(|(_, c)| c),
        );
    }
    let mut cut = false;
    for sha in &shas {
        let elsewhere = dir
            .stream_positions_of_chunk(sha)
            .await?
            .iter()
            .any(|(s, _)| *s != sid);
        if !elsewhere && dir.has_blob(sha).await? {
            cut |= dir.delete_blob(sha).await?;
        }
    }
    for m in &manifests {
        if dir.has_blob(m).await? {
            cut |= dir.delete_blob(m).await?;
        }
    }
    Ok(cut)
}
