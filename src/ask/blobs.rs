//! The blob plane for file rows (CC 3.3.13, 5.3.3.8): bytes kept by their
//! address and served by their file row's audience.
//!
//! A `file:v1` row names its bytes in clear: `digest` (`sha256:<hex>` over
//! the bytes as stored and forwarded, ciphertext in a private room) for an
//! inline file, or `stream_id` for a chunked one. Persist keeps the bytes a
//! held file row names, checks every hash itself, and serves them to a peer
//! only where the rule crate places the ROW for that peer
//! ([`crate::ask::audience::may_receive`]) and no held row withdraws or
//! recants it. Nothing here opens a sealed body.
//!
//! In 62.0 an inline file (`digest`) is kept and served. A chunked file
//! (`stream_id`) is named but its chunks are not matched to the stream here:
//! [`crate::Engine::put_file_bytes`] answers [`PutOutcome::ChunkedNotServed`] and
//! [`may_serve`] [`MayServe::Undecided`].

use crate::ask::audience::{may_receive, AudienceError, MayReceive};
use crate::ask::rows::{self, Loaded};
use crate::federation::blobs::{BlobBody, BlobError, StorageFloor};
use crate::federation::edition2::names::RowId;
use crate::federation::types::cohort_scope::CryptoTier;
use crate::federation::{BlobStorage, FederationDirectory};
use crate::present::Key;
use ciris_verify_core::cde::Value;
use sha2::{Digest, Sha256};

/// The family a file row is of, as a row header writes it.
const FILE_FAMILY: &str = "file:.version";

/// Errors of the blob reads and writes.
#[derive(Debug, thiserror::Error)]
pub enum BlobPlaneError {
    /// A held-row read failed.
    #[error("blob plane: row read: {0}")]
    Rows(#[from] rows::Error),
    /// The audience read failed.
    #[error("blob plane: audience: {0}")]
    Audience(#[from] AudienceError),
    /// The byte store failed.
    #[error("blob plane: store: {0}")]
    Store(#[from] BlobError),
    /// A directory read failed.
    #[error("blob plane: directory: {0}")]
    Directory(#[from] crate::federation::Error),
}

/// Where a file row addresses its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileAddress {
    /// An inline file: the SHA-256 of its one blob.
    Digest([u8; 32]),
    /// A chunked file: its stream id (`file-` and 64 hex).
    Stream(String),
}

/// A held file row's address, size and placement scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRow {
    /// The address.
    pub address: FileAddress,
    /// The whole file's size, as the row states it.
    pub size: u64,
    /// The row's `cohort_scope`.
    pub scope: String,
    /// A private room's file (its body is sealed).
    pub sealed: bool,
}

/// The file row `row` is, or `None` when it is not a held file row.
///
/// # Errors
/// [`BlobPlaneError::Rows`].
pub async fn file_row_of<D>(dir: &D, row: &RowId) -> Result<Option<FileRow>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(None);
    };
    if p.family != FILE_FAMILY {
        return Ok(None);
    }
    let Some(payload) = p.payload.as_ref() else {
        return Ok(None);
    };
    let Some(body) = payload.get_text("body") else {
        return Ok(None);
    };
    let text = |k: &str| body.get_text(k).and_then(Value::as_text);
    let address = match (text("digest"), text("stream_id")) {
        (Some(d), None) => {
            let Some(hex) = d.strip_prefix("sha256:") else {
                return Ok(None);
            };
            let Ok(bytes) = hex::decode(hex) else {
                return Ok(None);
            };
            let Ok(sha) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                return Ok(None);
            };
            FileAddress::Digest(sha)
        }
        (None, Some(s)) => FileAddress::Stream(s.to_owned()),
        _ => return Ok(None),
    };
    let Some(size) = body.get_text("size").and_then(Value::as_u64) else {
        return Ok(None);
    };
    Ok(Some(FileRow {
        address,
        size,
        scope: payload
            .get_text("cohort_scope")
            .and_then(Value::as_text)
            .unwrap_or("community")
            .to_owned(),
        sealed: body.get_text("sealed").is_some(),
    }))
}

/// What [`crate::Engine::put_file_bytes`] did with the bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PutOutcome {
    /// Kept, at this address.
    Stored([u8; 32]),
    /// Already held at this address.
    AlreadyHeld([u8; 32]),
    /// The bytes do not hash to the address the row names: refused.
    NotTheAddress,
    /// `row` is not a held file row: nothing kept.
    NoFileRow,
    /// The row names a chunked file; its chunks are not kept here in 62.0.
    ChunkedNotServed,
}

/// Keep `bytes` for the file row `row`: hashed here, kept only when they are
/// the blob the row names. The row's placement decides the storage tier: a
/// sealed private-room body is kept as the room's ciphertext, a public file
/// in clear.
///
/// # Errors
/// [`BlobPlaneError`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn put_for_row<D>(
    dir: &D,
    row: &RowId,
    bytes: &[u8],
) -> Result<PutOutcome, BlobPlaneError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    let Some(f) = file_row_of(dir, row).await? else {
        return Ok(PutOutcome::NoFileRow);
    };
    let FileAddress::Digest(want) = f.address else {
        return Ok(PutOutcome::ChunkedNotServed);
    };
    let got: [u8; 32] = Sha256::digest(bytes).into();
    if got != want {
        return Ok(PutOutcome::NotTheAddress);
    }
    if dir.has_blob(&want).await? {
        return Ok(PutOutcome::AlreadyHeld(want));
    }
    let tier = if f.sealed {
        CryptoTier::CommunityDek
    } else {
        CryptoTier::Plaintext
    };
    crate::federation::blob_admit::store_blob_local_planned(
        dir,
        &want,
        BlobBody::Inline(bytes.to_vec()),
        None,
        &f.scope,
        StorageFloor::resolved(tier),
        None,
        None,
    )
    .await?;
    Ok(PutOutcome::Stored(want))
}

/// The blob at `sha256`, whole, when this node holds it inline.
///
/// # Errors
/// [`BlobPlaneError::Store`].
pub async fn get<D>(dir: &D, sha256: &[u8; 32]) -> Result<Option<Vec<u8>>, BlobPlaneError>
where
    D: BlobStorage + ?Sized,
{
    Ok(match dir.get_blob(sha256).await? {
        Some(BlobBody::Inline(b)) => Some(b),
        _ => None,
    })
}

/// Which of `shas` this node holds, in order.
///
/// # Errors
/// [`BlobPlaneError::Store`].
pub async fn has<D>(dir: &D, shas: &[[u8; 32]]) -> Result<Vec<bool>, BlobPlaneError>
where
    D: BlobStorage + ?Sized,
{
    let mut out = Vec::with_capacity(shas.len());
    for s in shas {
        out.push(dir.has_blob(s).await?);
    }
    Ok(out)
}

/// Whether a blob may be served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MayServe {
    /// Serve it.
    Yes,
    /// Do not: the blob is not the row's, the row is withdrawn or recanted,
    /// or the peer is outside the row's audience.
    No,
    /// The row is not presentable yet: it waits on these rows.
    Waiting(Vec<RowId>),
    /// Not answered here (a chunked file in 62.0; a row the crate does not
    /// place).
    Undecided(&'static str),
}

/// May `peer` (a node key) be served blob `sha256` in the context of file row
/// `row`? Yes only when the row names exactly this blob, no held row
/// withdraws or recants it, and the crate places the row for the peer. Asked
/// on every request; never cached.
///
/// # Errors
/// [`BlobPlaneError`].
pub async fn may_serve<D>(
    dir: &D,
    peer: &Key,
    row: &RowId,
    sha256: &[u8; 32],
) -> Result<MayServe, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(f) = file_row_of(dir, row).await? else {
        return Ok(MayServe::No);
    };
    match f.address {
        FileAddress::Digest(d) if d == *sha256 => {}
        FileAddress::Digest(_) => return Ok(MayServe::No),
        FileAddress::Stream(_) => {
            return Ok(MayServe::Undecided("chunked files are not served in 62.0"))
        }
    }
    if withdrawn(dir, row).await? {
        return Ok(MayServe::No);
    }
    Ok(match may_receive(dir, row, peer).await? {
        MayReceive::Yes => MayServe::Yes,
        MayReceive::No => MayServe::No,
        MayReceive::Waiting { lacks } => MayServe::Waiting(lacks),
        MayReceive::Undecided { why } => MayServe::Undecided(why),
    })
}

/// Whether the file row's AUTHOR withdrew or recanted it: a held `withdraws`
/// or `recants` naming `row` as its target, signed by the key that signed the
/// row. Anyone else's retraction is ignored (CC 2.4.1.1: only its author
/// retracts a row). Narrower than the crate's `content::answers_named` (the
/// author under another of its keys, a named party, a moderator's removal),
/// so it never cuts bytes the crate would keep.
async fn withdrawn<D>(dir: &D, row: &RowId) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(target) = rows::load_row(dir, row).await? else {
        return Ok(false);
    };
    for id in dir.edition2_rows_naming(row, "target").await? {
        if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
            if matches!(r.row_type.as_str(), "withdraws" | "recants") && r.signer == target.signer {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Cut the bytes of a withdrawn or recanted file row: the blob at its
/// address is deleted. A row not withdrawn is left alone (`false`).
///
/// # Errors
/// [`BlobPlaneError`].
pub async fn cut_if_withdrawn<D>(dir: &D, row: &RowId) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Some(f) = file_row_of(dir, row).await? else {
        return Ok(false);
    };
    let FileAddress::Digest(sha) = f.address else {
        return Ok(false);
    };
    if !withdrawn(dir, row).await? {
        return Ok(false);
    }
    dir.delete_blob(&sha).await?;
    Ok(true)
}
