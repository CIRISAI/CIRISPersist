//! The blob plane for file rows (CC 3.3.13, 5.3.3.8): bytes kept by their
//! address and served by their file row's audience.
//!
//! A `file:v1` row names its bytes in clear: `digest` (`sha256:<hex>` over
//! the bytes as stored and forwarded, ciphertext in a private room) for an
//! inline file, or `stream_id` for a chunked one. Persist keeps the bytes a
//! held file row names, checks every hash itself, and serves them to a peer
//! only where the Kernel's copy route serves the file to that peer
//! (`copy::route`, [`crate::ask::audience::may_receive`] for the row) and no held row withdraws or
//! recants it. Nothing here opens a sealed body.
//!
//! An inline file (`digest`) is kept and served here. A chunked file
//! (`stream_id`) is not matched to its stream by these verbs, whose answers
//! Edge pins: [`crate::Engine::put_file_bytes`] answers
//! [`PutOutcome::ChunkedNotServed`] and [`may_serve`] [`MayServe::Undecided`].
//! v62.0.3 (CIRISPersist#1283): a chunked file's manifest and chunks are kept,
//! read, gated and cut through [`crate::ask::chunks`].

use crate::ask::audience::{
    live_owner_of, room_keys_of, AudienceContext, AudienceError, MAX_ROOMS_PER_ROW,
};
use crate::ask::chunks::NamedDigests;
use crate::ask::rows::{self, Loaded};
use crate::ask::withdrawals::{withdrawn_held, Withdrawn};
use crate::federation::blobs::{BlobBody, BlobError, StorageFloor};
use crate::federation::edition2::names::RowId;
use crate::federation::types::cohort_scope::CryptoTier;
use crate::federation::{BlobStorage, FederationDirectory};
use crate::present::audience::{derive, AudCtx};
use crate::present::blob::PCustody;
use crate::present::k5::audience::{Joins, PersonsOf};
use crate::present::k5::blob::{self as kblob, Verdict};
use crate::present::k5::copy::{LinkFacts, Readings, Route, Sending, Want};
use crate::present::k5::Wait;
use crate::present::{Id, Key, PRow};
use ciris_verify_core::cde::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// The family a file row is of, as a row header writes it.
pub(crate) const FILE_FAMILY: &str = "file:.version";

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
    /// A directory read failed, or a producer refused.
    #[error("blob plane: directory: {0}")]
    Directory(#[from] crate::federation::Error),
    /// The rows the blob gates read are not all presentable yet (a room's
    /// rows, or the file row itself, are not held): the Kernel is not asked
    /// over an incomplete set. Ask again when one of these lands.
    #[error("blob plane: waiting on {lacks:?}")]
    Waiting {
        /// The rows waited on.
        lacks: Vec<RowId>,
    },
    /// A row names a room (group id) the seat lane does not resolve.
    #[error("blob plane: room {0:?} does not resolve")]
    RoomUnresolved(String),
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
    /// v62.0.3 — the file's bytes when it carries them in the row (a file of
    /// at most 16,384 bytes, CC 5.3): the bytes its `digest` names, checked
    /// at the door. Such a file has no blob.
    pub bytes: Option<Vec<u8>>,
}

/// v63.0.0 -- a held, valid, public file-tree manifest row read as the file
/// row of its manifest blob: the blob at `manifest_hash`, `manifest_size`
/// long, at `federation`. Only a row carrying a `tree` descriptor is asked of
/// Verify; any other non-file row is `None`.
async fn tree_as_file_row<D>(
    dir: &D,
    row: &RowId,
    p: &crate::present::PRow,
) -> Result<Option<FileRow>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(payload) = p.payload.as_ref() else {
        return Ok(None);
    };
    if payload.get_text("tree").is_none()
        || payload.get_text("cohort_scope").and_then(Value::as_text) != Some("federation")
    {
        return Ok(None);
    }
    Ok(match read_tree_row(dir, row).await? {
        TreeRead::Valid(t) => Some(FileRow {
            address: FileAddress::Digest(t.manifest_hash),
            size: t.manifest_size,
            scope: "federation".to_owned(),
            sealed: false,
            bytes: None,
        }),
        TreeRead::Waiting | TreeRead::NoRow => None,
    })
}

/// v63.0.0 -- is `row` a held file-tree manifest row (not a `file:v1` row)
/// that [`file_row_of`] presents as a file?
pub(crate) async fn is_tree_row<D>(dir: &D, row: &RowId) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(false);
    };
    Ok(p.family != FILE_FAMILY && file_row_of(dir, row).await?.is_some())
}

/// What Verify's reading of a tree row's held statements came to.
enum TreeRead {
    Valid(Box<crate::ask::file_trees::seam::TreeRow>),
    Waiting,
    NoRow,
}

async fn read_tree_row<D>(dir: &D, row: &RowId) -> Result<TreeRead, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::file_trees::seam;
    let voices = dir.edition2_voices(row).await?;
    if voices.is_empty() {
        return Ok(TreeRead::NoRow);
    }
    let all: Vec<&[u8]> = voices.iter().map(Vec::as_slice).collect();
    let keys = crate::ask::admit::key_directory_over(dir, &all).await?;
    let mut waits = false;
    for v in &voices {
        match seam::read_row(v, &keys) {
            seam::RowRead::Valid(t) => return Ok(TreeRead::Valid(t)),
            seam::RowRead::Waiting => waits = true,
            seam::RowRead::Refused => {}
        }
    }
    Ok(if waits {
        TreeRead::Waiting
    } else {
        TreeRead::NoRow
    })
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
        return tree_as_file_row(dir, row, &p).await;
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
        // A private room's file body is `{epoch, minter, sealed}`. `sealed` is
        // a member its family blinds (CC 2.6.1.10: minted as a disclosure, never
        // read here), so privacy is read from `epoch`, which stays clear.
        sealed: body.get_text("epoch").is_some(),
        bytes: match body.get_text("bytes") {
            Some(Value::Bytes(b)) => Some(b.clone()),
            _ => None,
        },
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
    // v63.0.0 -- a file-tree manifest row's blob lands through the tree
    // check (Verify reads the blob against the row), as `put_for_tree_row`.
    if is_tree_row(dir, row).await? {
        return Ok(match put_for_tree_row(dir, row, bytes).await? {
            TreePutOutcome::Stored(h) => PutOutcome::Stored(h),
            TreePutOutcome::AlreadyHeld(h) => PutOutcome::AlreadyHeld(h),
            TreePutOutcome::NoTreeRow => PutOutcome::NoFileRow,
            TreePutOutcome::Refused(_) => PutOutcome::NotTheAddress,
        });
    }
    let FileAddress::Digest(want) = f.address else {
        return Ok(PutOutcome::ChunkedNotServed);
    };
    let got: [u8; 32] = Sha256::digest(bytes).into();
    if got != want {
        return Ok(PutOutcome::NotTheAddress);
    }
    let tier = if f.sealed {
        CryptoTier::CommunityDek
    } else {
        CryptoTier::Plaintext
    };
    keep(dir, &want, bytes, &f.scope, tier).await
}

/// Keep `bytes`, already checked to be the blob at `want`, at `scope` and
/// `tier`: the one write both byte doors share.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn keep<D>(
    dir: &D,
    want: &[u8; 32],
    bytes: &[u8],
    scope: &str,
    tier: CryptoTier,
) -> Result<PutOutcome, BlobPlaneError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    // v62.0.3 (CC 4.5.3) — bytes a standing takedown tombstone names are
    // refused (`purge_tombstoned`); a takedown the rule crate reads as no
    // longer in force is passed over by the write's in-transaction look.
    if let Some(notice_id) = crate::ask::takedown::withheld(dir, want).await? {
        return Err(BlobPlaneError::Directory(
            crate::federation::Error::PurgeRefused {
                token: crate::ask::takedown::token::TOMBSTONED,
                body: serde_json::json!({
                    "record_id": format!("blob:{}", hex::encode(want)),
                    "notice_id": notice_id,
                }),
            },
        ));
    }
    let lifted = crate::ask::takedown::lifted_of(dir, want).await?;
    if dir.has_blob(want).await? {
        return Ok(PutOutcome::AlreadyHeld(*want));
    }
    crate::federation::blob_admit::store_blob_local_planned(
        dir,
        want,
        BlobBody::Inline(bytes.to_vec()),
        None,
        scope,
        StorageFloor::resolved(tier),
        None,
        None,
        lifted,
    )
    .await?;
    Ok(PutOutcome::Stored(*want))
}

/// v62.6.0 (CIRISPersist#1325; CC 3.1.2.1) — keep a build manifest blob
/// for the held build row `row`. The blob is unsigned: the row's signature
/// covers its digest. Verify reads the row (`build_standing::read_build_row`:
/// its family, dimension, closed `build` and `evidence_refs`) and checks the
/// blob against it (`check_blob`: its length is `manifest_size` before any
/// hashing, its SHA-256 is `manifest_hash`, it decodes as
/// `ciris-binary-manifest/1` within 1 MiB, and names the row's project,
/// version and target). Only then are the bytes kept, public, at
/// `manifest_hash`. Whether the row STANDS (its grant) is a separate reading
/// (`ask::builds::build_standing`): bytes are kept for a row whose grant has
/// not arrived yet.
///
/// [`PutOutcome::NoFileRow`] where `row` is not a held build row Verify
/// reads as valid; [`PutOutcome::NotTheAddress`] where the bytes are not
/// that row's blob.
///
/// # Errors
/// [`BlobPlaneError::Waiting`] naming `row` where Verify's reading of it
/// waits (a key record not held yet); otherwise as [`put_for_row`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn put_for_build_row<D>(
    dir: &D,
    row: &RowId,
    bytes: &[u8],
) -> Result<PutOutcome, BlobPlaneError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    use ciris_verify_core::edition2::build_standing as bs;
    let voices = dir.edition2_voices(row).await?;
    if voices.is_empty() {
        return Ok(PutOutcome::NoFileRow);
    }
    let all: Vec<&[u8]> = voices.iter().map(Vec::as_slice).collect();
    let keys = crate::ask::admit::key_directory_over(dir, &all).await?;
    let mut waits = false;
    let mut build = None;
    for v in &voices {
        match bs::read_build_row(v, &keys) {
            bs::Reading::Valid(b) => {
                build = Some(b);
                break;
            }
            bs::Reading::Waiting(_) => waits = true,
            bs::Reading::Refused(_) => {}
        }
    }
    let Some(b) = build else {
        if waits {
            return Err(BlobPlaneError::Waiting { lacks: vec![*row] });
        }
        return Ok(PutOutcome::NoFileRow);
    };
    if bs::check_blob(&b, bytes).is_err() {
        return Ok(PutOutcome::NotTheAddress);
    }
    keep(
        dir,
        &b.manifest_hash,
        bytes,
        "federation",
        CryptoTier::Plaintext,
    )
    .await
}

/// What [`crate::Engine::put_file_tree_bytes`] did with the bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreePutOutcome {
    /// Kept, at this address.
    Stored([u8; 32]),
    /// Already held at this address.
    AlreadyHeld([u8; 32]),
    /// `row` is not a held file-tree row Verify reads as valid: nothing kept.
    NoTreeRow,
    /// Verify's check of the bytes against the row refused them; the token is
    /// its refusal (`file_manifest_oversize` before any decode, then the
    /// others of CC rc24, 3.1.2.1's table, or a descriptor mismatch). Nothing
    /// kept.
    Refused(String),
}

/// v62.8.0 (CIRISPersist#1325; CC rc24, 3.1.2.1) -- keep a file-tree blob for
/// the held tree row `row`, as [`put_for_build_row`] keeps a build manifest's:
/// the length is checked against `file_manifest_max_bytes` before anything
/// reads the bytes, then Verify reads the row and checks the blob against it
/// (the seam, [`crate::ask::file_trees`]). Only then are the bytes kept,
/// public, at the row's `manifest_hash`. Whether the row STANDS is a separate
/// reading ([`crate::ask::file_trees::file_tree_standing`]).
///
/// # Errors
/// [`BlobPlaneError::Waiting`] naming `row` where Verify's reading of it
/// waits (a key record not held yet); otherwise as [`put_for_row`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn put_for_tree_row<D>(
    dir: &D,
    row: &RowId,
    bytes: &[u8],
) -> Result<TreePutOutcome, BlobPlaneError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    use crate::ask::file_trees::{seam, FILE_MANIFEST_MAX_BYTES, FILE_MANIFEST_OVERSIZE};
    // The bound comes first (CC rc24, 3.1.2.1: "a reader checks its length
    // before it decodes it"): no byte of an over-long blob is hashed or read.
    if bytes.len() > FILE_MANIFEST_MAX_BYTES {
        return Ok(TreePutOutcome::Refused(FILE_MANIFEST_OVERSIZE.to_owned()));
    }
    // v62.8.0 (lead ruling): the STORE's capacity is its own refusal, never the
    // CC's. Persist holds a tree blob inline, so up to the inline cap (1 MiB)
    // until chunked blobs (CIRISEdge#1070, CIRISServer#896); a blob between
    // the cap and 8 MiB is refused `InlineSizeExceeded`, not
    // `file_manifest_oversize` (which is a verdict about the blob).
    let cap = crate::federation::DEFAULT_INLINE_BYTES_CAP;
    if bytes.len() > cap {
        return Err(BlobPlaneError::Store(BlobError::InlineSizeExceeded {
            size: bytes.len(),
            cap,
        }));
    }
    let t = match read_tree_row(dir, row).await? {
        TreeRead::Valid(t) => t,
        TreeRead::Waiting => return Err(BlobPlaneError::Waiting { lacks: vec![*row] }),
        TreeRead::NoRow => return Ok(TreePutOutcome::NoTreeRow),
    };
    if let Err(token) = seam::check_blob(&t, bytes) {
        return Ok(TreePutOutcome::Refused(token));
    }
    Ok(
        match keep(
            dir,
            &t.manifest_hash,
            bytes,
            "federation",
            CryptoTier::Plaintext,
        )
        .await?
        {
            PutOutcome::AlreadyHeld(h) => TreePutOutcome::AlreadyHeld(h),
            PutOutcome::Stored(h) => TreePutOutcome::Stored(h),
            // `keep` answers only those two; the rest are the file row's.
            PutOutcome::NotTheAddress | PutOutcome::NoFileRow | PutOutcome::ChunkedNotServed => {
                TreePutOutcome::NoTreeRow
            }
        },
    )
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

/// v62.0.3 (CC 3.1.3.4) — **a file's bytes by their digest**, wherever this
/// node keeps them: the blob at `sha256`, else the `bytes` a held `file:v1`
/// row addressed by that digest carries in its row (a file of at most 16,384
/// bytes has no blob; asked AS a blob through [`may_offer_blob`] it answers
/// the Kernel's `bytes_in_row`).
///
/// # Errors
/// [`BlobPlaneError`].
pub async fn bytes_of<D>(dir: &D, sha256: &[u8; 32]) -> Result<Option<Vec<u8>>, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    if let Some(b) = get(dir, sha256).await? {
        return Ok(Some(b));
    }
    // v62.2.0 (V306) — the file rows stored at the digest's address (and
    // those of unknown address), never the whole family.
    for id in rows::rows_at_address(dir, FILE_FAMILY, &rows::digest_address(sha256)).await? {
        if let Some(FileRow {
            address: FileAddress::Digest(d),
            bytes: Some(b),
            ..
        }) = file_row_of(dir, &id).await?
        {
            if d == *sha256 {
                return Ok(Some(b));
            }
        }
    }
    Ok(None)
}

/// v62.2.0 (CIRISPersist#1292) — **the length of the stored object at
/// `sha256`**, without reading an inline body: the bytes that are sent and
/// that hash to `sha256`. For an inline blob, the stored length (a sealed
/// chunk's is its envelope's); for a chunked file's manifest, the length of
/// the manifest's own bytes, not the file's. `None` when this node does not
/// hold the object here (absent, or an external reference).
///
/// # Errors
/// [`BlobPlaneError::Store`].
pub async fn len<D>(dir: &D, sha256: &[u8; 32]) -> Result<Option<u64>, BlobPlaneError>
where
    D: BlobStorage + ?Sized,
{
    let Some(head) = dir.blob_head(sha256).await? else {
        return Ok(None);
    };
    Ok(match head.storage_kind.as_str() {
        "inline" => Some(head.size_bytes),
        // The manifest row's `size_bytes` is the file's size, so the length
        // is read off the manifest (small: one entry per chunk).
        "chunk_dag" => match dir.get_blob(sha256).await? {
            Some(BlobBody::ChunkDag(m)) => Some(m.to_jcs_bytes().len() as u64),
            _ => None,
        },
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
    /// a standing takedown withholds it, or the peer is outside the row's
    /// audience.
    No,
    /// The row is not presentable yet: it waits on these rows.
    Waiting(Vec<RowId>),
    /// Not answered here (a chunked file in 62.0; a row the crate does not
    /// place).
    Undecided(&'static str),
}

/// v63.0.0 -- for a held, public file-tree manifest row (presented as a file
/// row by [`file_row_of`]) `Yes` is the AUDIENCE answer, as for a file row: the
/// row names `sha256`, is not withdrawn, no takedown withholds it, and every
/// peer may receive it. It does not say the bytes are held; the caller reads
/// that (`Engine::file_bytes`, `held_len`), and Edge answers `blob_not_held`.
///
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
        // Not held, or not presentable yet: a wait, not a refusal. A held row
        // that is not a file row is a refusal.
        return Ok(match rows::load_row(dir, row).await? {
            Loaded::Row(_) => MayServe::No,
            Loaded::Absent | Loaded::NotPresentable { .. } | Loaded::Unproven { .. } => {
                MayServe::Waiting(vec![*row])
            }
            Loaded::Object { .. } => MayServe::No,
        });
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
    // v62.0.3 (CC 4.5.3) — bytes a standing takedown tombstone names are
    // never served (`purge_withheld`, read now).
    if crate::ask::takedown::withheld(dir, sha256).await?.is_some() {
        return Ok(MayServe::No);
    }
    // v63.0.0 -- a file-tree manifest row is public (`federation`, checked
    // where it is presented as a file) and held: any peer may be served it,
    // held and not withdrawn, as the checks above found. Whether the bytes are
    // held now is the caller's read (`held_len`), as for a file row.
    if is_tree_row(dir, row).await? {
        return Ok(MayServe::Yes);
    }
    // The Kernel's copy route for the bytes of the row, for this peer.
    let me = dir.node_key_id().unwrap_or_default();
    let ctx = AudienceContext::load(dir).await?;
    Ok(
        match route_for_peer(dir, &ctx, &me, peer, row, Want::Bytes, f.size).await? {
            Some(Routed::Row {
                route: Route::Serve,
                ..
            }) => MayServe::Yes,
            Some(Routed::Row {
                route: Route::Park(w),
                ..
            }) => MayServe::Waiting(vec![w.0]),
            Some(_) => MayServe::No,
            None => MayServe::Waiting(vec![*row]),
        },
    )
}

/// Whether a held withdrawal retracts `row`: the Kernel's answer over the
/// row and every held withdrawal naming it, with every party persist reads
/// ([`crate::ask::withdrawals`], CC 2.4.1.1 rules 0 to 5 as presented). A
/// wait is not withdrawn.
pub(crate) async fn withdrawn<D>(dir: &D, row: &RowId) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(target) = rows::load_row(dir, row).await? else {
        return Ok(false);
    };
    Ok(matches!(withdrawn_held(dir, &target).await?, Ok(Some(_))))
}

/// Whether the Kernel's erasure reading (`erasure::may_erase`, CC 2.4.1.1,
/// CC 2.4: a withdrawal does not take the signer's words from the signer)
/// lets `node` cut its copy of the withdrawn file `row`: `Erase` cuts;
/// `Keeps` (the signer's or a named party's own copy, kept at `self` and
/// served to nobody), a wait or a refusal cuts nothing. Persist decides
/// nothing.
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn may_cut_at<D>(dir: &D, row: &RowId, node: &str) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(cutting_withdrawal(dir, row, node).await?.is_some())
}

/// The withdrawal [`may_cut_at`] cuts by, and its signer: `Some` exactly
/// where the Kernel's erasure reading answers `Erase` for `node`.
async fn cutting_withdrawal<D>(
    dir: &D,
    row: &RowId,
    node: &str,
) -> Result<Option<(RowId, Key)>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let node = node.to_owned();
    let read = crate::ask::disclosures::withdrawal_reading(dir, row, Some(&node))
        .await
        .map_err(from_disclosure_error)?;
    Ok(match read {
        Some((w, signer, Some(crate::present::k5::erasure::Erase::Erase(_)))) => Some((w, signer)),
        _ => None,
    })
}

fn from_disclosure_error(e: crate::ask::disclosures::DisclosureError) -> BlobPlaneError {
    use crate::ask::disclosures::DisclosureError as De;
    match e {
        De::Rows(e) => BlobPlaneError::Rows(e),
        De::Audience(e) => BlobPlaneError::Audience(e),
        De::Store(e) => BlobPlaneError::Store(e),
        De::Directory(e) => BlobPlaneError::Directory(e),
        De::AtRest(s) => BlobPlaneError::Directory(crate::federation::Error::InvalidArgument(s)),
        De::NotSent(w) => {
            BlobPlaneError::Directory(crate::federation::Error::InvalidArgument(w.to_owned()))
        }
        De::Waiting(lacks) => BlobPlaneError::Waiting { lacks },
    }
}

/// v62.0.3 (Constitution ruling: a small file is erased by dropping its whole
/// row) — cut what a withdrawn or recanted file row left behind, once the
/// Kernel reads a held withdrawal as retracting it:
///
/// - a file whose bytes ride in its row (`file:v1` `bytes`): its disclosures
///   are cut while the row is held (its `name`), the WHOLE stored row is
///   dropped ([`FederationDirectory::drop_erased_row`]: its
///   statements, names and fold record), so its bytes go with it; the
///   withdrawal row stays as the record, and the door does not keep the row
///   offered again ([`crate::ask::admit::Admitted::Dropped`], CC 3.1.3.4: a
///   deletion duty, not a refusal), and a copy of the bytes held at their
///   digest is deleted;
/// - a file whose bytes are a blob: the blob at its address is deleted.
///
/// `false` when the row is not withdrawn or nothing was held to cut.
///
/// # Errors
/// [`BlobPlaneError`].
pub async fn cut_if_withdrawn<D>(dir: &D, row: &RowId, node: &str) -> Result<bool, BlobPlaneError>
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
    let Some((w, signer)) = cutting_withdrawal(dir, row, node).await? else {
        return Ok(false);
    };
    if f.bytes.is_some() {
        // v62.0.5 (Server's erasure witness) — the row's blind members (the
        // file's `name` disclosure) are cut FIRST, while the row is still
        // held to name them: the disclosure cut that runs after admission
        // finds no row once it is dropped, and would cut nothing. Then the
        // row, then any copy of the bytes kept at their digest.
        crate::ask::disclosures::cut_disclosures_for(
            dir,
            row,
            &crate::ask::disclosures::CutAct::Withdrawal { row: w, signer },
            node,
            crate::host::clock::now(),
        )
        .await
        .map_err(from_disclosure_error)?;
        let dropped = dir.drop_erased_row(row).await? > 0;
        let bytes = cut_blob_unless_kept(dir, row, &sha, node).await?;
        return Ok(dropped || bytes);
    }
    // `true` only when bytes were held and are now gone.
    cut_blob_unless_kept(dir, row, &sha, node).await
}

/// v62.2.0 (CIRISPersist#1302) — delete the blob at `sha` for the withdrawn
/// file row `row`, unless this node keeps something else that names it
/// ([`named_by_a_kept_row`]) or the blob is a stored object of a chunked file
/// (a chunk at a stream position, a chunk of a manifest, or a manifest:
/// those are cut by [`crate::ask::chunks`]'s own reading). `true` only when
/// bytes were held and are now gone.
///
/// The address a file row carries is text its author typed. Before this, a
/// member who posted a row naming another file's digest (or a trace body's)
/// and withdrew it had every node that read the withdrawal as an erasure
/// delete those bytes.
async fn cut_blob_unless_kept<D>(
    dir: &D,
    row: &RowId,
    sha: &[u8; 32],
    node: &str,
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    if !dir.has_blob(sha).await? {
        return Ok(false);
    }
    let chunk_plane = !dir.stream_positions_of_chunk(sha).await?.is_empty()
        || !dir.dag_manifests_of_chunk(sha).await?.is_empty()
        || dir
            .blob_head(sha)
            .await?
            .is_some_and(|h| h.storage_kind == "chunk_dag");
    if chunk_plane || named_by_a_kept_row(dir, row, sha, node).await? {
        return Ok(false);
    }
    Ok(dir.delete_blob(sha).await?)
}

/// v62.2.0 (CIRISPersist#1302) — **whether a row this node keeps, other than
/// the file row `except`, names the blob at `sha`**:
///
/// - another held file row addressed by the digest that this node does not
///   cut (not withdrawn, or withdrawn where the Kernel's erasure reading does
///   not answer `Erase` for `node`);
/// - a held `trace:complete:v1` row whose `manifest.content_hash` is the
///   digest (a trace body sits at its SHA-256 in the same blob plane).
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn named_by_a_kept_row<D>(
    dir: &D,
    except: &RowId,
    sha: &[u8; 32],
    node: &str,
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let at = rows::digest_address(sha);
    for id in rows::rows_at_address(dir, FILE_FAMILY, &at).await? {
        if id == *except {
            continue;
        }
        if let Some(FileRow {
            address: FileAddress::Digest(d),
            ..
        }) = file_row_of(dir, &id).await?
        {
            if d == *sha && cutting_withdrawal(dir, &id, node).await?.is_none() {
                return Ok(true);
            }
        }
    }
    let want = at;
    for id in rows::rows_at_address(dir, crate::ingest::TRACE_FAMILY_ID, &want).await? {
        for st in dir.edition2_voices(&id).await? {
            let names = crate::federation::edition2::liveness::statement_parts(&st)
                .and_then(|(_, p)| {
                    p.get_text("manifest")
                        .and_then(|m| m.get_text("content_hash"))
                        .and_then(Value::as_text)
                        .map(|h| h == want)
                })
                .unwrap_or(false);
            if names {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

// ── no blob without a receipt (Kernel 0.6.6 `blob`) ──────────────────

/// The file rows and custody rows held for one digest, presented, with what
/// the Kernel's blob gates read of other rows.
struct BlobRows {
    files: Vec<PRow>,
    custody: Vec<PCustody>,
    /// Each room the rows name (its founding row) and its concluded wrap set.
    rooms: BTreeMap<Id, BTreeSet<Key>>,
    /// The Kernel's withdrawal answer per file row.
    withdrawn: BTreeMap<Id, Withdrawn>,
    /// The first named row a file row lacks.
    lacks: BTreeMap<Id, Id>,
    /// The live owner of each party.
    owners: BTreeMap<Key, Option<Key>>,
    /// The person of each key read.
    voices: BTreeMap<Key, Option<Key>>,
    /// The keys of each person read.
    keys: BTreeMap<Key, BTreeSet<Key>>,
    /// The takedown notices in force against each row.
    taken: BTreeMap<Id, Vec<Id>>,
    /// The file rows the Kernel's `key_end::retained` does not keep at the
    /// instant the gates were asked.
    lapsed: BTreeSet<Id>,
}

/// The room a row names (`community_id`, else `family_id`), as text.
fn group_of(r: &PRow) -> Option<String> {
    let p = r.payload.as_ref()?;
    ["community_id", "family_id"]
        .iter()
        .find_map(|m| p.get_text(m).and_then(Value::as_text))
        .map(str::to_owned)
}

/// Every held row of `ids` (candidates, v62.2.0: read by address, V306)
/// that `keep` takes, presented through the audience view (its scope, room
/// and digest); the room of each row KEPT is read through the seat lane
/// first, and no other: what `keep` reads (the digest a file row addresses,
/// the stream its manifest names) does not depend on a room, so a row it
/// refuses never concludes the room it names.
async fn rows_for<D>(
    dir: &D,
    ids: Vec<RowId>,
    rooms: &mut BTreeMap<String, (Id, BTreeSet<Key>)>,
    keep: impl Fn(&PRow) -> bool,
) -> Result<Vec<PRow>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    rows_for_with(dir, ids, rooms, keep, false).await
}

/// [`rows_for`], reading each row as stored (`as_stored`: a relay's row whose
/// voices it cannot prove is still presented, as it is carried).
async fn rows_for_with<D>(
    dir: &D,
    ids: Vec<RowId>,
    rooms: &mut BTreeMap<String, (Id, BTreeSet<Key>)>,
    keep: impl Fn(&PRow) -> bool,
    as_stored: bool,
) -> Result<Vec<PRow>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for id in ids {
        let loaded = if as_stored {
            rows::load_row_as_stored(dir, &id).await?
        } else {
            rows::load_row(dir, &id).await?
        };
        let Loaded::Row(mut r) = loaded else {
            continue;
        };
        // The cheap look: any room stands for the row's own (the room is not
        // what `keep` reads), so an unrelated room is never concluded.
        {
            let mut probe = r.clone();
            let any_room = |_: &str| Some(RowId([0u8; 32]));
            let ctx = AudCtx {
                room_of_group: &any_room,
                placed_scope: None,
                concluded: false,
                evidence: None,
                stream: None,
            };
            derive(&mut probe, &ctx).map_err(|e| match e {
                crate::present::content::ContentError::RoomUnresolved(g) => {
                    BlobPlaneError::RoomUnresolved(g)
                }
            })?;
            if !keep(&probe) {
                continue;
            }
        }
        if let Some(g) = group_of(&r) {
            conclude_room(dir, rooms, &g).await?;
        }
        {
            let rog = |g: &str| rooms.get(g).map(|(f, _)| *f);
            let ctx = AudCtx {
                room_of_group: &rog,
                placed_scope: None,
                concluded: false,
                evidence: None,
                stream: None,
            };
            derive(&mut r, &ctx).map_err(|e| match e {
                crate::present::content::ContentError::RoomUnresolved(g) => {
                    BlobPlaneError::RoomUnresolved(g)
                }
            })?;
        }
        out.push(*r);
    }
    Ok(out)
}

/// The room `g` (a group id as text), concluded through the seat lane into
/// `rooms` where it is not there yet: its founding row and its wrap set.
async fn conclude_room<D>(
    dir: &D,
    rooms: &mut BTreeMap<String, (Id, BTreeSet<Key>)>,
    g: &str,
) -> Result<(), BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    if rooms.contains_key(g) {
        return Ok(());
    }
    let gid = crate::ask::seats::group_id32(g)
        .ok_or_else(|| BlobPlaneError::RoomUnresolved(g.to_owned()))?;
    match crate::ask::seats::concluded_room(dir, &gid).await {
        Ok(cr) => {
            rooms.insert(g.to_owned(), (cr.room(), cr.wrap_keys()));
            Ok(())
        }
        Err(crate::ask::seats::AskError::Waiting {
            mut lacks,
            not_presentable,
        }) => {
            lacks.extend(not_presentable.into_iter().map(|(i, _)| i));
            Err(BlobPlaneError::Waiting { lacks })
        }
        Err(_) => Err(BlobPlaneError::RoomUnresolved(g.to_owned())),
    }
}

/// The keys `node` holds the content of `files` under: in a private room (a
/// file row that names a voice head) the room keys that own the node in that
/// room, never its node key; anywhere else the node key.
async fn holding_keys<D>(
    dir: &D,
    node: &Key,
    files: &[PRow],
) -> Result<BTreeSet<Key>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = BTreeSet::new();
    for f in files {
        let private = f.refs.iter().any(|n| n.role == "also:voice");
        match (private, group_of(f)) {
            (true, Some(g)) => out.extend(room_keys_of(dir, node, &g).await?),
            (true, None) => {}
            (false, _) => {
                out.insert(node.clone());
            }
        }
    }
    Ok(out)
}

/// v62.1.1 (CIRISPersist#1312) — the owner the gates read for `node` over a
/// PRIVATE room's file rows: a room key that owns the node IN that room (a
/// concluded in-room owner binding, [`room_keys_of`]) and is in the room's
/// wrap set. A private room's audience is its room keys, and a room key maps
/// to its voice, never to the person (CC 3.1.3.2), so the node's person owner
/// reaches no key of it: with that owner alone no node was ever in a private
/// room's file audience. `None` where no file row is a private room's or no
/// such key owns the node: the caller reads the person owner as before.
///
/// The same stand-in as [`crate::ask::audience`]'s row read
/// (`peer_holds_one_of`), until the crate's `audience::receives` reads the
/// in-room binding itself. The crate still decides: it is handed this key as
/// the node's owner and asks whether the audience holds it.
async fn in_room_owner<D>(
    dir: &D,
    node: &Key,
    files: &[PRow],
    rooms: &BTreeMap<String, (Id, BTreeSet<Key>)>,
) -> Result<Option<Key>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    for f in files {
        if !f.refs.iter().any(|n| n.role == "also:voice") {
            continue;
        }
        let Some(g) = group_of(f) else { continue };
        let Some((_, wrap)) = rooms.get(&g) else {
            continue;
        };
        if let Some(k) = room_keys_of(dir, node, &g)
            .await?
            .into_iter()
            .find(|k| wrap.contains(k))
        {
            return Ok(Some(k));
        }
    }
    Ok(None)
}

/// The stream a chunked file row names (`body.stream_id`).
fn stream_of(r: &PRow) -> Option<&str> {
    r.payload
        .as_ref()?
        .get_text("body")?
        .get_text("stream_id")?
        .as_text()
}

/// Kernel K41 under the Kernel 0.6.9 `FileRow` shape (one `digest()`): a
/// chunked file row's digest is its manifest's, and a row whose VERIFIED
/// manifest names `d` ([`NamedDigests::names_digest`]) is presented with `d`
/// as its digest, so the gate reads it as naming the blob. With Kernel
/// 0.6.10's `names_digest` on the row this goes: the row keeps its manifest
/// digest and the Kernel asks `names_digest`.
fn present_names_digest_pre_0_6_10(r: &mut PRow, named: &NamedDigests, d: &[u8; 32]) {
    r.aud.digest = Some(named.manifest);
    if named.names_digest(d) {
        r.aud.digest = Some(*d);
    }
}

/// The verified names of the chunked file row `r`, if `r` names one of the
/// streams in `named`.
fn names_of<'a>(r: &PRow, named: &'a [NamedDigests]) -> Option<&'a NamedDigests> {
    let s = stream_of(r)?;
    named.iter().find(|n| n.stream_id == s)
}

/// Gather what the gates read for `sha`, for `parties`. v62.0.3
/// (CIRISPersist#1283) — a chunked file row is presented when its VERIFIED
/// manifest names `sha` (`named`, as [`crate::ask::chunks`] reads it; Kernel
/// K41): the manifest's digest or one of its chunks'. The stream address is
/// never presented; a row whose stream has no verified manifest names
/// nothing.
async fn gather<D>(
    dir: &D,
    sha: &[u8; 32],
    parties: &[&Key],
    named: &[NamedDigests],
) -> Result<BlobRows, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let want = Some(*sha);
    let mut rooms: BTreeMap<String, (Id, BTreeSet<Key>)> = BTreeMap::new();
    // v62.2.0 (V306) — the candidates by address: the inline file rows at the
    // digest, and the chunked file rows of each stream whose verified
    // manifest names it (`named`); never the whole family.
    let at = rows::digest_address(sha);
    let mut file_ids: BTreeSet<RowId> = rows::rows_at_address(dir, FILE_FAMILY, &at)
        .await?
        .into_iter()
        .collect();
    for n in named.iter().filter(|n| n.names_digest(sha)) {
        file_ids.extend(rows::rows_at_address(dir, FILE_FAMILY, &n.stream_id).await?);
    }
    let mut files = rows_for(dir, file_ids.into_iter().collect(), &mut rooms, |r| {
        kblob::FileRow::names_digest(r, &want)
            || names_of(r, named).is_some_and(|n| n.names_digest(sha))
    })
    .await?;
    for f in &mut files {
        if let Some(n) = names_of(f, named) {
            let n = n.clone();
            present_names_digest_pre_0_6_10(f, &n, sha);
        }
    }
    // v63.1.0 -- a file-tree manifest row is a file row at its manifest digest
    // (as `file_row_of` plans and serves it): the gates read it so, through the
    // same Kernel gate, with no path of their own. Found by the tree family
    // (a few rows per release; no address index is kept for them).
    let tree_family =
        ciris_verify_core::namespace_match::family_id(crate::ask::file_trees::FILE_MANIFEST_FAMILY);
    let mut tree_ids = Vec::new();
    for id in rows::rows_by_family(dir, &tree_family).await? {
        if let Some(FileRow {
            address: FileAddress::Digest(d),
            ..
        }) = file_row_of(dir, &id).await?
        {
            if d == *sha {
                tree_ids.push(id);
            }
        }
    }
    for mut t in rows_for(dir, tree_ids, &mut rooms, |_| true).await? {
        // The Kernel's blob gates serve the bytes of a FILE family's row; the
        // tree row is the file `file_row_of` reads it as, so it is presented
        // as one: the manifest's digest, the file family.
        t.aud.digest = Some(*sha);
        t.aud.family = "file:{version}".to_owned();
        // CC 3.1.2.1: its blob is cited by digest, never in the row, at any size.
        t.aud.blob_by_digest = true;
        files.push(t);
    }
    let mut custody = Vec::new();
    let custody_ids = rows::rows_at_address(dir, &custody_family(), &at).await?;
    for r in rows_for(dir, custody_ids, &mut rooms, |r| {
        PCustody::of(r, false).is_some_and(|c| c.digest == want)
    })
    .await?
    {
        // A receipt the Kernel reads as withdrawn (CC 3.1.3.3: the device ends
        // its own report) counts for nothing.
        let gone = matches!(withdrawn_held(dir, &r).await?, Ok(Some(_)));
        if let Some(c) = PCustody::of(&r, gone) {
            if c.digest == want {
                custody.push(c);
            }
        }
    }
    finish(dir, None, files, custody, rooms, parties).await
}

/// The readings every gate asks of `files`, over `rooms`, for `parties`:
/// the withdrawals, the rows each lacks, the takedown notices in force, and
/// the owners and persons read.
async fn finish<D>(
    dir: &D,
    ctx: Option<&AudienceContext>,
    files: Vec<PRow>,
    custody: Vec<PCustody>,
    rooms: BTreeMap<String, (Id, BTreeSet<Key>)>,
    parties: &[&Key],
) -> Result<BlobRows, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let mut withdrawn = BTreeMap::new();
    let mut lacks = BTreeMap::new();
    for f in &files {
        withdrawn.insert(f.id, withdrawn_held(dir, f).await?);
        let first = match ctx {
            Some(c) => c.first_lacked(dir, &f.id).await?,
            None => crate::ask::admit::lacks(dir, &f.id).await?.first().copied(),
        };
        if let Some(x) = first {
            lacks.insert(f.id, x);
        }
    }
    // The keys the audience is read for: the parties, their owners, and the
    // file rows' signers (`place` reads the producer's person).
    // The takedown notices in force against each row (the Kernel's
    // `seat::act_in_force`, read per notice): a notice names its content row
    // under `refs.target`.
    let mut taken: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
    for f in &files {
        let mut in_force = Vec::new();
        for n in dir.edition2_rows_naming(&f.id, "target").await? {
            match crate::ask::seats::takedown_reading(dir, &n).await {
                Ok(r) if r.in_force && r.of == Some(f.id) => in_force.push(n),
                Ok(_) => {}
                Err(crate::ask::seats::AskError::Waiting {
                    mut lacks,
                    not_presentable,
                }) => {
                    lacks.extend(not_presentable.into_iter().map(|(i, _)| i));
                    return Err(BlobPlaneError::Waiting { lacks });
                }
                // Not a takedown notice (a withdrawal also names its target),
                // or one that names no room held here: no standing notice.
                Err(_) => {}
            }
        }
        taken.insert(f.id, in_force);
    }
    let now_ms = crate::host::clock::now().timestamp_millis();
    let mut lapsed = BTreeSet::new();
    for f in &files {
        if row_lapsed(dir, f, now_ms).await? {
            lapsed.insert(f.id);
        }
    }
    let mut owners = BTreeMap::new();
    let mut read: BTreeSet<Key> = files.iter().map(|f| f.signer.clone()).collect();
    for k in parties {
        let o = match in_room_owner(dir, k, &files, &rooms).await? {
            Some(room_key) => Some(room_key),
            None => match ctx {
                Some(c) => c.owner_of(dir, k).await?,
                None => live_owner_of(dir, k).await?,
            },
        };
        read.insert((*k).clone());
        read.extend(o.clone());
        owners.insert((*k).clone(), o);
    }
    let mut voices = BTreeMap::new();
    let mut keys = BTreeMap::new();
    for k in &read {
        let v = match ctx {
            Some(c) => c.voice_of(dir, k).await?,
            None => crate::ask::seats::person_of_key(dir, k)
                .await
                .map_err(AudienceError::from)?,
        };
        if let Some(p) = &v {
            if !keys.contains_key(p) {
                let ks = match ctx {
                    Some(c) => c.keys_of(dir, p).await?,
                    None => crate::ask::seats::person_keys(dir, p)
                        .await
                        .map_err(AudienceError::from)?,
                };
                keys.insert(p.clone(), ks);
            }
        }
        voices.insert(k.clone(), v);
    }
    Ok(BlobRows {
        files,
        custody,
        rooms: rooms.into_values().collect(),
        withdrawn,
        lacks,
        owners,
        voices,
        keys,
        taken,
        lapsed,
    })
}

/// Whether the Kernel's `key_end::retained` at `now_ms` does not keep `f`: a
/// row of a key that has ended is kept only where a live row has it in its
/// past. The graph is the signer's key lane, `f` with the rows it names, and
/// the rows that name `f` (transitively) with their signers' key lanes. A row
/// the graph cannot hold (a named row not held) is not judged here: the
/// gates wait on it.
async fn row_lapsed<D>(dir: &D, f: &PRow, now_ms: i64) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::route_read::{key_lane_rows, RouteReadError};
    use crate::present::k5;
    let mut held: BTreeMap<RowId, PRow> = BTreeMap::new();
    match key_lane_rows(dir, &f.signer).await {
        Ok(rs) => {
            for r in rs {
                held.insert(r.id, r);
            }
        }
        Err(RouteReadError::Waiting { lacks }) => return Err(BlobPlaneError::Waiting { lacks }),
        Err(RouteReadError::Gather(e)) => return Err(BlobPlaneError::Rows(e)),
        // A lane the crate cannot read is no verdict of lapse.
        Err(_) => return Ok(false),
    }
    // The lane's own copy of `f` (a key row is in its signer's lane, key
    // facts derived); else `f` with its key facts derived.
    if let std::collections::btree_map::Entry::Vacant(v) = held.entry(f.id) {
        v.insert(derived(dir, f.clone()).await?);
    }
    // `f`'s past, then (only where `f` is not already kept by its own key)
    // the rows above it.
    close_names(dir, &mut held).await?;
    let verdict = |held: &BTreeMap<RowId, PRow>| -> Option<bool> {
        let all: Vec<PRow> = held.values().cloned().collect();
        let kept = k5::layers::kept(&all, |_| true);
        let c = k5::layers::conclude(kept, k5::key_end::conclude_rule_with_seat, None);
        let i = c.g.idx(&f.id)?;
        Some(!k5::key_end::retained(&c, now_ms).contains(&i))
    };
    match verdict(&held) {
        Some(true) => {}
        other => return Ok(other.unwrap_or(false)),
    }
    let mut above: BTreeSet<RowId> = BTreeSet::new();
    let mut todo = vec![f.id];
    while let Some(x) = todo.pop() {
        if above.len() > crate::ask::route_read::PAST_LIMIT {
            break;
        }
        for d in rows::rows_naming(dir, &x).await? {
            if above.insert(d) {
                todo.push(d);
            }
        }
    }
    let ids: Vec<RowId> = above.into_iter().collect();
    let set = rows::RowSet::gather(dir, &ids).await?;
    let mut signers: BTreeSet<Key> = BTreeSet::new();
    for (id, r) in set.rows {
        let r = derived(dir, r).await?;
        signers.insert(r.signer.clone());
        held.insert(id, r);
    }
    for k in signers {
        if let Ok(rs) = key_lane_rows(dir, &k).await {
            for r in rs {
                held.entry(r.id).or_insert(r);
            }
        }
    }
    close_names(dir, &mut held).await?;
    Ok(verdict(&held).unwrap_or(false))
}

/// `r` with its key facts derived. A key record that names a predecessor
/// (`refs.target`) is derived over that record's key; a predecessor not held
/// is waited on, never read as a lapse.
async fn derived<D>(dir: &D, mut r: PRow) -> Result<PRow, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let mut ctx = crate::present::keys::KeyCtx::default();
    if r.family == "key:record" {
        if let Some(t) = r.refs.iter().find(|n| n.role == "target") {
            let target = rows::RowSet::gather(dir, &[t.row]).await?;
            match target.rows.get(&t.row) {
                Some(x) if x.family == "key:record" => ctx.predecessor_key = Some(x.sub.clone()),
                _ => return Err(BlobPlaneError::Waiting { lacks: vec![t.row] }),
            }
        }
    }
    let id = r.id;
    crate::present::keys::derive(&mut r, &ctx)
        .map_err(|_| BlobPlaneError::Waiting { lacks: vec![id] })?;
    Ok(r)
}

/// Add to `held` every row the rows of `held` name, transitively, as far as
/// they are held and presentable.
async fn close_names<D>(dir: &D, held: &mut BTreeMap<RowId, PRow>) -> Result<(), BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let mut asked: BTreeSet<RowId> = held.keys().copied().collect();
    loop {
        let want: Vec<RowId> = held
            .values()
            .flat_map(|r| r.names.iter().copied())
            .filter(|n| !asked.contains(n))
            .collect();
        let want: Vec<RowId> = want
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if want.is_empty() || asked.len() > crate::ask::route_read::PAST_LIMIT {
            return Ok(());
        }
        asked.extend(want.iter().copied());
        for (id, r) in rows::RowSet::gather(dir, &want).await?.rows {
            held.insert(id, derived(dir, r).await?);
        }
    }
}

/// The row `row` alone, presented, with what the Kernel's copy route reads of
/// it ([`finish`]): no receipt, no other row of its digest. A key row and a
/// row a held bundle cites are presented with the facts their placement reads
/// (`present_key_facts`), each room they name resolved through the seat lane.
async fn gather_row<D>(
    dir: &D,
    ctx: &AudienceContext,
    row: &RowId,
    parties: &[&Key],
) -> Result<BlobRows, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let mut rooms: BTreeMap<String, (Id, BTreeSet<Key>)> = BTreeMap::new();
    let mut files = rows_for_with(dir, vec![*row], &mut rooms, |_| true, true).await?;
    let cited = ctx.cited.contains(row);
    for f in &mut files {
        loop {
            let attempt = {
                let rog = |g: &str| -> Option<Id> { rooms.get(g).map(|(x, _)| *x) };
                crate::ask::audience::present_key_facts(dir, f, cited, &rog).await
            };
            match attempt {
                Err(AudienceError::RoomUnresolved { room, .. })
                    if !rooms.contains_key(&room) && rooms.len() < MAX_ROOMS_PER_ROW =>
                {
                    conclude_room(dir, &mut rooms, &room).await?;
                }
                Err(e) => return Err(e.into()),
                Ok(()) => break,
            }
        }
    }
    finish(dir, Some(ctx), files, Vec::new(), rooms, parties).await
}

/// What the Kernel's copy route says of a held row for a peer.
pub(crate) enum Routed {
    /// The route's answer, and whether the row is placed for everyone (the
    /// Kernel's `place`, over the same readings).
    Row {
        /// `copy::route`'s answer.
        route: crate::present::k5::copy::Route<Id>,
        /// The placement is `Audience::Everyone`.
        for_everyone: bool,
    },
    /// A row of a `follows` family: it is placed by the row it follows, which
    /// `copy::route` is not given ([`crate::ask::audience::may_receive`]
    /// answers it through the crate's `audiences`).
    Following,
}

impl BlobPlaneError {
    /// This error as the audience read's.
    pub(crate) fn into_audience(self, row: RowId) -> AudienceError {
        use crate::ask::rows::Error as RowsError;
        match self {
            BlobPlaneError::Audience(e) => e,
            BlobPlaneError::Rows(e) => AudienceError::Gather(e),
            BlobPlaneError::Directory(e) => AudienceError::from(e),
            BlobPlaneError::Store(e) => AudienceError::Gather(RowsError::Directory(Box::new(
                crate::federation::Error::InvalidArgument(e.to_string()),
            ))),
            BlobPlaneError::Waiting { lacks } => AudienceError::Waiting { lacks },
            BlobPlaneError::RoomUnresolved(room) => AudienceError::RoomUnresolved { row, room },
        }
    }
}

/// **What the Kernel's copy route does with the held row `row` for `peer`**
/// (`copy::route`, `Party::Peer`, over an attributed link asking for `wants`,
/// `whole_size` the row's encoded length or the file's declared size):
/// `None` where the row is not held as a row. Persist presents the rows and
/// decides nothing.
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn route_for_peer<D>(
    dir: &D,
    ctx: &AudienceContext,
    me: &Key,
    peer: &Key,
    row: &RowId,
    wants: crate::present::k5::copy::Want,
    whole_size: u64,
) -> Result<Option<Routed>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let g = gather_row(dir, ctx, row, &[me, peer]).await?;
    let Some(f) = g.files.first() else {
        return Ok(None);
    };
    if crate::present::audience::follows_family(&f.family) {
        return Ok(Some(Routed::Following));
    }
    let link = LinkFacts {
        attributed: Some(peer.clone()),
        key_matches_row: true,
        announced: false,
        shaping: crate::present::k5::planes::LinkShaping::None,
        wants,
        whole_size,
    };
    Ok(Some(g.readings(me, |rd| {
        let route = crate::present::k5::copy::route(
            f,
            &crate::present::k5::copy::Party::Peer(peer.clone()),
            &link,
            rd,
        )
        .0;
        let for_everyone = matches!(
            crate::present::k5::audience::place(f, rd.roster, rd.person, rd.joins),
            crate::present::k5::audience::Placed::Placed(
                _,
                crate::present::k5::audience::Audience::Everyone
            )
        );
        Routed::Row {
            route,
            for_everyone,
        }
    })))
}

/// The keys a blob of one file row is held under, by the receipts in force.
pub(crate) struct HeldUnder {
    /// The file row is a private room's (it names a voice head): the keys
    /// are room keys.
    pub private: bool,
    /// The room the file row names, as text.
    pub group: Option<String>,
    /// Each key with a `here` in force for the blob at the row's scope and
    /// room.
    pub keys: BTreeSet<Key>,
}

/// v62.2.0 (CIRISPersist#1283) — **the keys that hold the blob `sha256` of
/// the file row `row`**: each signer of a held `custody:ack:v1` row for the
/// digest whose `here` is in force by the Kernel's own reading
/// (`blob::held_here`: held, not withdrawn, at the file row's scope and room,
/// no later `none` by the same key), asked once per signer. `None` when
/// `row` is not a held file row naming the digest. `named` as
/// [`may_offer_named`].
///
/// # Errors
/// As [`may_offer_blob`].
pub(crate) async fn holding_keys_in_force<D>(
    dir: &D,
    row: &RowId,
    sha256: &[u8; 32],
    named: &[NamedDigests],
) -> Result<Option<HeldUnder>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::present::k5::audience::AudienceRow;
    let g = gather(dir, sha256, &[], named).await?;
    let Some(f) = g.files.iter().find(|f| f.id == *row) else {
        return Ok(None);
    };
    let custody: Vec<&PCustody> = g.custody.iter().collect();
    let digest = Some(*sha256);
    let signers: BTreeSet<Key> = g.custody.iter().map(|c| c.holder.clone()).collect();
    let keys = signers
        .into_iter()
        .filter(|h| {
            let one: BTreeSet<Key> = std::iter::once(h.clone()).collect();
            kblob::held_here(
                &custody,
                &digest,
                &one,
                AudienceRow::scope(f),
                AudienceRow::room(f),
            )
            .is_some()
        })
        .collect();
    Ok(Some(HeldUnder {
        private: f.refs.iter().any(|n| n.role == "also:voice"),
        group: group_of(f),
        keys,
    }))
}

/// v62.2.0 (CIRISPersist#1283) — **the keys that hold EVERY one of
/// `digests` of the file row `row`**: [`holding_keys_in_force`] asked of each
/// digest and intersected, over one read of the held receipts (a chunked
/// file has a receipt per stored object: its manifest and each chunk). `None`
/// when `digests` is empty or `row` is not a held file row naming the first
/// of them.
///
/// # Errors
/// As [`may_offer_blob`].
pub(crate) async fn holding_keys_for_every<D>(
    dir: &D,
    row: &RowId,
    digests: &[[u8; 32]],
    named: &[NamedDigests],
) -> Result<Option<HeldUnder>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::present::k5::audience::AudienceRow;
    let Some(first) = digests.first() else {
        return Ok(None);
    };
    let g = gather(dir, first, &[], named).await?;
    let Some(f) = g.files.iter().find(|f| f.id == *row) else {
        return Ok(None);
    };
    let want: BTreeSet<[u8; 32]> = digests.iter().copied().collect();
    let mut rooms: BTreeMap<String, (Id, BTreeSet<Key>)> = BTreeMap::new();
    let mut by_digest: BTreeMap<[u8; 32], Vec<PCustody>> = BTreeMap::new();
    let mut custody_ids: BTreeSet<RowId> = BTreeSet::new();
    for d in &want {
        custody_ids
            .extend(rows::rows_at_address(dir, &custody_family(), &rows::digest_address(d)).await?);
    }
    for r in rows_for(dir, custody_ids.into_iter().collect(), &mut rooms, |r| {
        PCustody::of(r, false).is_some_and(|c| c.digest.is_some_and(|d| want.contains(&d)))
    })
    .await?
    {
        let gone = matches!(withdrawn_held(dir, &r).await?, Ok(Some(_)));
        if let Some(c) = PCustody::of(&r, gone) {
            if let Some(d) = c.digest {
                by_digest.entry(d).or_default().push(c);
            }
        }
    }
    let mut keys: Option<BTreeSet<Key>> = None;
    for d in &want {
        let rows = by_digest.get(d).map_or(&[][..], Vec::as_slice);
        let custody: Vec<&PCustody> = rows.iter().collect();
        let digest = Some(*d);
        let signers: BTreeSet<Key> = rows.iter().map(|c| c.holder.clone()).collect();
        let here: BTreeSet<Key> = signers
            .into_iter()
            .filter(|h| {
                let one: BTreeSet<Key> = std::iter::once(h.clone()).collect();
                kblob::held_here(
                    &custody,
                    &digest,
                    &one,
                    AudienceRow::scope(f),
                    AudienceRow::room(f),
                )
                .is_some()
            })
            .collect();
        let both = match keys {
            None => here,
            Some(k) => k.intersection(&here).cloned().collect(),
        };
        let none_left = both.is_empty();
        keys = Some(both);
        if none_left {
            break;
        }
    }
    Ok(Some(HeldUnder {
        private: f.refs.iter().any(|n| n.role == "also:voice"),
        group: group_of(f),
        keys: keys.unwrap_or_default(),
    }))
}

/// v62.2.0 (CIRISPersist#1283; Edge's ask) — **whether `node` dropped the
/// blob `sha256` of the file row `row` on purpose**: a `none` by one of the
/// node's own holding keys for the digest, at the file row's scope and room
/// and not withdrawn, and no `here` in force under those keys (the Kernel's
/// `blob::held_here`: a later `here` lifts the `none`). A node signs its own
/// `none` only when it held the bytes and cut them (a withdrawal, an
/// eviction), so the puller is not sent after such a file again. `false`
/// when `row` is not a held file row naming the digest.
///
/// # Errors
/// As [`may_offer_blob`].
pub(crate) async fn own_none_in_force<D>(
    dir: &D,
    node: &Key,
    row: &RowId,
    sha256: &[u8; 32],
    named: &[NamedDigests],
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::present::k5::audience::AudienceRow;
    use kblob::CustodyRow;
    let g = gather(dir, sha256, &[], named).await?;
    let Some(f) = g.files.iter().find(|f| f.id == *row) else {
        return Ok(false);
    };
    let mine = holding_keys(dir, node, std::slice::from_ref(f)).await?;
    let custody: Vec<&PCustody> = g.custody.iter().collect();
    let digest = Some(*sha256);
    let (scope, room) = (AudienceRow::scope(f), AudienceRow::room(f));
    if kblob::held_here(&custody, &digest, &mine, scope, room).is_some() {
        return Ok(false);
    }
    Ok(g.custody.iter().any(|c| {
        !c.here()
            && !c.withdrawn()
            && *c.digest() == digest
            && CustodyRow::scope(c) == scope
            && CustodyRow::room(c) == room
            && mine.contains(c.holder())
    }))
}

/// The rooms the gates read to answer a request for `sha256`: those of the
/// file rows the request names (and the receipts for it), never every room a
/// file row of the store names. A witness of [`gather`]'s narrowing.
///
/// # Errors
/// As [`may_offer_blob`].
#[doc(hidden)]
pub async fn rooms_read_for<D>(dir: &D, sha256: &[u8; 32]) -> Result<usize, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(gather(dir, sha256, &[], &[]).await?.rooms.len())
}

/// The family id a `custody:ack:v1` row is filed under.
fn custody_family() -> String {
    crate::federation::edition2::emit::family_of_dimension(
        crate::federation::custody_ack::CUSTODY_ACK_DIMENSION,
    )
    .unwrap_or_default()
}

impl BlobRows {
    /// Run `f` over the Kernel's `copy::Readings` of these rows for `me`.
    ///
    /// Presented: the room rosters (the seat lane's concluded wrap set, also
    /// standing for the members at a row's head, as `ask::audience` does), the
    /// persons reading, the live owner, the withdrawals (the Kernel's
    /// `withdrawn_by`), the first row a file row lacks. NOT presented at
    /// 62.0.3, for want of a v62 read: takedown notices (none in force),
    /// the trust set, the required set, the
    /// stranger set, and consent grants (`Sending::NotReplicated`).
    fn readings<T>(&self, me: &Key, f: impl FnOnce(&Readings<'_, PRow>) -> T) -> T {
        let roster = |r: &Id| self.rooms.get(r).cloned().unwrap_or_default();
        let voice = |k: &Key| self.voices.get(k).cloned().flatten();
        let keys = |p: &Key| self.keys.get(p).cloned().unwrap_or_default();
        let person = PersonsOf {
            voice: &voice,
            keys: &keys,
        };
        let history = |_: &Id| None;
        let at_head = |r: &Id, _: &Id| -> Result<BTreeSet<Key>, Wait<Id>> {
            Ok(self.rooms.get(r).cloned().unwrap_or_default())
        };
        let joins = Joins {
            history: &history,
            at_head: &at_head,
        };
        let owner_of = |k: &Key| self.owners.get(k).cloned().flatten();
        let withdrawn = |i: &Id| self.withdrawn.get(i).cloned().unwrap_or(Ok(None));
        let taken_down = |i: &Id| self.taken.get(i).cloned().unwrap_or_default();
        let settled = |_: &Id| -> Result<bool, Wait<Id>> { Ok(true) };
        let lapsed = |i: &Id| self.lapsed.contains(i);
        let lacks = |r: &PRow| self.lacks.get(&r.id).map(|x| Wait(*x));
        let trusted = |_: &Key| false;
        let named_by_trusted = |_: &Id| false;
        let required = |_: &PRow| false;
        let stranger_public = |_: &PRow| false;
        // Inside the audience `NotReplicated` is the answer: a consent grant
        // arm reads here when the Kernel carries one.
        let sending = |_: &Key, _: &PRow| Sending::NotReplicated;
        f(&Readings {
            me,
            roster: &roster,
            person: &person,
            joins: &joins,
            owner_of: &owner_of,
            withdrawn: &withdrawn,
            taken_down: &taken_down,
            takedown_settled: &settled,
            lapsed: &lapsed,
            lacks: &lacks,
            trusted: &trusted,
            named_by_trusted: &named_by_trusted,
            required: &required,
            stranger_public: &stranger_public,
            sending: &sending,
        })
    }
}

/// **May this node (`me`) offer or serve the blob `sha256` to `peer`?** The
/// Kernel's `blob::may_offer`, answered unchanged: `Verdict::word()` is its
/// token (`go`, `own_receipt_pending`, `bytes_in_row`, `bytes_not_held`,
/// `no_file_row`, a route's word, `wait_row`). Persist gathers every held file
/// row naming the digest and every held `custody:ack:v1` row for it, presents
/// them, and supplies this node's holding keys (its node key at a clear scope,
/// the room key it keeps in a private room). Edge supplies `link` (the proven
/// peer, the shaping, the declared whole size) and `bytes_held`.
///
/// # Errors
/// [`BlobPlaneError::Waiting`] when a room the rows name cannot be read yet
/// (the gate is not asked over an incomplete set); a read failure.
pub async fn may_offer_blob<D>(
    dir: &D,
    me: &Key,
    peer: &Key,
    sha256: &[u8; 32],
    link: &LinkFacts<Key>,
    bytes_held: bool,
) -> Result<Verdict<Id>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    may_offer_named(dir, me, peer, sha256, link, bytes_held, &[]).await
}

/// [`may_offer_blob`], with the chunked file rows `named` presents (v62.0.3,
/// a chunked file's blob: [`crate::ask::chunks`]).
pub(crate) async fn may_offer_named<D>(
    dir: &D,
    me: &Key,
    peer: &Key,
    sha256: &[u8; 32],
    link: &LinkFacts<Key>,
    bytes_held: bool,
    named: &[NamedDigests],
) -> Result<Verdict<Id>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let g = gather(dir, sha256, &[me, peer], named).await?;
    let holding = holding_keys(dir, me, &g.files).await?;
    let files: Vec<&PRow> = g.files.iter().collect();
    let custody: Vec<&PCustody> = g.custody.iter().collect();
    Ok(g.readings(me, |rd| {
        kblob::may_offer(
            &files,
            &custody,
            peer,
            &holding,
            &Some(*sha256),
            link,
            bytes_held,
            rd,
        )
    }))
}

/// **May this node (`me`) take the blob `sha256` offered by `from`?** Asked
/// before the pull and again when the bytes arrive. The Kernel's
/// `blob::may_receive`, answered unchanged (`go`, `sender_no_receipt`,
/// `unsolicited_blob`, `bytes_in_row`, ...). `from`'s holding keys are read as
/// this node's own are ([`may_offer_blob`]). After the bytes verify, the
/// receiver's own `here` is [`own_receipt`].
///
/// # Errors
/// As [`may_offer_blob`].
pub async fn may_receive_blob<D>(
    dir: &D,
    me: &Key,
    from: &Key,
    sha256: &[u8; 32],
    link: &LinkFacts<Key>,
) -> Result<Verdict<Id>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    may_receive_named(dir, me, from, sha256, link, &[]).await
}

/// [`may_receive_blob`], with the chunked file rows `named` presents
/// (v62.0.3, a chunked file's blob: [`crate::ask::chunks`]).
pub(crate) async fn may_receive_named<D>(
    dir: &D,
    me: &Key,
    from: &Key,
    sha256: &[u8; 32],
    link: &LinkFacts<Key>,
    named: &[NamedDigests],
) -> Result<Verdict<Id>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let g = gather(dir, sha256, &[me, from], named).await?;
    let holding = holding_keys(dir, from, &g.files).await?;
    let files: Vec<&PRow> = g.files.iter().collect();
    let custody: Vec<&PCustody> = g.custody.iter().collect();
    Ok(g.readings(me, |rd| {
        kblob::may_receive(&files, &custody, &holding, &Some(*sha256), link, rd)
    }))
}

/// **This node's own receipt for the file row `row`**: a draft the host has
/// the holding key sign (the node key at a clear scope, the room key in a
/// private room) and submits through the door. `here` once the bytes verify
/// against the digest, `none` when it holds no copy. Built from the held file
/// statement by [`crate::ask::produce::custody_ack`].
///
/// # Errors
/// [`BlobPlaneError::Waiting`] when the file row is not held;
/// [`BlobPlaneError::Directory`] for the producer's refusal (a file with no
/// blob, a privacy that is not the row's).
pub async fn own_receipt<D>(
    dir: &D,
    pen: &crate::ask::produce::Pen,
    row: &RowId,
    state: crate::federation::custody_ack::CustodyState,
    voice: crate::ask::produce::RoomVoice<'_>,
    asserted_at_ms: u64,
) -> Result<crate::federation::edition2::emit::Draft, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let held = dir.edition2_voices(row).await?;
    let Some(statement) = held.first() else {
        return Err(BlobPlaneError::Waiting { lacks: vec![*row] });
    };
    let receipt = crate::ask::produce::Receipt {
        file_statement: statement,
        state,
        voice,
        asserted_at_ms,
    };
    // v63.1.0 -- a file-tree manifest row is read as `file_row_of` reads it:
    // a file at its manifest digest and size, its bytes a blob.
    if is_tree_row(dir, row).await? {
        let Some(FileRow {
            address: FileAddress::Digest(d),
            size,
            ..
        }) = file_row_of(dir, row).await?
        else {
            return Err(BlobPlaneError::Waiting { lacks: vec![*row] });
        };
        return Ok(crate::ask::produce::tree_custody_ack(
            pen, &receipt, &d, size,
        )?);
    }
    Ok(crate::ask::produce::custody_ack(pen, &receipt)?)
}

/// The most bytes [`FilePark`] holds at once (all parked files together).
pub const PARK_MAX_BYTES: usize = 64 * 1024 * 1024;
/// How long a parked file waits for its file row.
pub const PARK_TTL: std::time::Duration = std::time::Duration::from_secs(600);

/// File bytes held in memory until a file row naming their digest is
/// admitted. Bounded by [`PARK_MAX_BYTES`]; an entry older than [`PARK_TTL`]
/// is dropped. Never written to the store: unreferenced bytes are not kept.
#[derive(Debug, Default)]
pub struct FilePark {
    items: std::collections::BTreeMap<[u8; 32], (Vec<u8>, crate::host::clock::Instant)>,
    bytes: usize,
}

/// Why [`FilePark::park`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParkRefusal {
    /// The park is full; try again once a file row lands or entries expire.
    Full,
    /// One file larger than the inline cap is not parked (chunked files are
    /// not served in 62.0).
    TooLarge,
}

impl FilePark {
    fn expire(&mut self) {
        let now = crate::host::clock::monotonic_now();
        let gone: Vec<[u8; 32]> = self
            .items
            .iter()
            .filter(|(_, (_, at))| now.duration_since(*at) > PARK_TTL)
            .map(|(k, _)| *k)
            .collect();
        for k in gone {
            if let Some((b, _)) = self.items.remove(&k) {
                self.bytes -= b.len();
            }
        }
    }

    /// Park `bytes` under their SHA-256 (computed here); the digest is
    /// returned. Parking the same bytes twice is one entry.
    ///
    /// # Errors
    /// [`ParkRefusal`].
    pub fn park(&mut self, bytes: &[u8], inline_cap: usize) -> Result<[u8; 32], ParkRefusal> {
        self.expire();
        if bytes.len() > inline_cap {
            return Err(ParkRefusal::TooLarge);
        }
        let sha: [u8; 32] = Sha256::digest(bytes).into();
        if self.items.contains_key(&sha) {
            return Ok(sha);
        }
        if self.bytes + bytes.len() > PARK_MAX_BYTES {
            return Err(ParkRefusal::Full);
        }
        self.bytes += bytes.len();
        self.items
            .insert(sha, (bytes.to_vec(), crate::host::clock::monotonic_now()));
        Ok(sha)
    }

    /// Take the parked bytes at `sha`, if any.
    pub fn take(&mut self, sha: &[u8; 32]) -> Option<Vec<u8>> {
        self.expire();
        let (b, _) = self.items.remove(sha)?;
        self.bytes -= b.len();
        Some(b)
    }
}
