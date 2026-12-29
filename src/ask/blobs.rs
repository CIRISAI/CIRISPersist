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
//! An inline file (`digest`) is kept and served here. A chunked file
//! (`stream_id`) is not matched to its stream by these verbs, whose answers
//! Edge pins: [`crate::Engine::put_file_bytes`] answers
//! [`PutOutcome::ChunkedNotServed`] and [`may_serve`] [`MayServe::Undecided`].
//! v62.0.3 (CIRISPersist#1283): a chunked file's manifest and chunks are kept,
//! read, gated and cut through [`crate::ask::chunks`].

use crate::ask::audience::{
    live_owner_of, may_receive, room_keys_holding_for, room_voices_owning, AudienceError,
    MayReceive,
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
use crate::present::k5::copy::{LinkFacts, Readings, Sending};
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

/// The two manifest families whose row names a blob by digest (CC 3.1.2.1):
/// a build manifest (`build`) and a file-tree manifest (`tree`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestRowKind {
    /// `provenance:build_manifest:{target}`.
    Build,
    /// `provenance:file_manifest:{target}`.
    Tree,
}

/// The two manifest families ([`ManifestRowKind`]), as the registry writes
/// them.
const MANIFEST_FAMILIES: [&str; 2] = [
    crate::ask::builds::BUILD_MANIFEST_FAMILY,
    crate::ask::file_trees::FILE_MANIFEST_FAMILY,
];

/// The one scope a manifest row is presented at (CC 3.1.2.1: the two
/// manifest families are placed only at the commons).
pub(crate) const MANIFEST_SCOPE: &str = "federation";

/// Which manifest family a row is in, by its family: `None` for a row of any
/// other family, and for a row of a manifest family that carries no
/// descriptor of that family (`build` in a build manifest row, `tree` in a
/// file-tree manifest row; a retraction carries neither). The family decides
/// and never a member of the payload, as the address a row is stored under
/// is chosen (`edition2::store::address_of`). Verify's row reader then
/// checks the family and the dimension themselves.
fn manifest_kind(family: &str, payload: &Value) -> Option<ManifestRowKind> {
    static FAMILIES: std::sync::OnceLock<[(String, ManifestRowKind, &str); 2]> =
        std::sync::OnceLock::new();
    let families = FAMILIES.get_or_init(|| {
        let id = ciris_verify_core::namespace_match::family_id;
        [
            (
                id(crate::ask::builds::BUILD_MANIFEST_FAMILY),
                ManifestRowKind::Build,
                "build",
            ),
            (
                id(crate::ask::file_trees::FILE_MANIFEST_FAMILY),
                ManifestRowKind::Tree,
                "tree",
            ),
        ]
    });
    let (_, kind, descriptor) = families.iter().find(|(f, _, _)| f == family)?;
    payload.get_text(descriptor).map(|_| *kind)
}

/// v63.4.0 -- **the held manifest rows that name the blob `sha`**: each
/// build manifest row and file-tree manifest row that [`file_row_of`]
/// presents as a file at that digest (read as valid, at `federation`),
/// ascending by row id within a family, build rows first. Candidates come by
/// the address a manifest row is stored under (its `manifest_hash`); a row
/// stored before 63.4.0 has no address and is a candidate of every digest, so
/// each is read. The one lookup the blob gates, the kept-blob read and the
/// audience read of a receipt share.
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn manifest_rows_naming<D>(
    dir: &D,
    sha: &[u8; 32],
) -> Result<Vec<RowId>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let at = rows::digest_address(sha);
    let mut out = Vec::new();
    for family in MANIFEST_FAMILIES {
        let family = ciris_verify_core::namespace_match::family_id(family);
        for id in rows::rows_at_address(dir, &family, &at).await? {
            if let Some(FileRow {
                address: FileAddress::Digest(d),
                ..
            }) = file_row_of(dir, &id).await?
            {
                if d == *sha {
                    out.push(id);
                }
            }
        }
    }
    Ok(out)
}

/// v63.0.0 -- a held, valid, public manifest row read as the file row of its
/// manifest blob: the blob at `manifest_hash`, `manifest_size` long, at
/// `federation`. v63.4.0 (CIRISServer#1074): a build manifest row as well as
/// a file-tree manifest row. Only a row of one of the two manifest families
/// that carries its family's descriptor ([`manifest_kind`]) is asked of
/// Verify; any other non-file row is `None`. Whether the manifest STANDS is
/// not read here: a row that reads names its blob.
async fn manifest_as_file_row<D>(
    dir: &D,
    row: &RowId,
    p: &crate::present::PRow,
) -> Result<Option<FileRow>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(presented_manifest_row(dir, row, p)
        .await?
        .map(|(_, t)| FileRow {
            address: FileAddress::Digest(t.manifest_hash),
            size: t.manifest_size,
            scope: MANIFEST_SCOPE.to_owned(),
            sealed: false,
            bytes: None,
        }))
}

/// The manifest row [`manifest_as_file_row`] presents, as Verify read it:
/// one of a manifest family carrying that family's descriptor
/// ([`manifest_kind`]), at `federation`, whose statement reads as valid.
/// `None` for any other row.
async fn presented_manifest_row<D>(
    dir: &D,
    row: &RowId,
    p: &crate::present::PRow,
) -> Result<Option<(ManifestRowKind, Box<crate::ask::file_trees::seam::TreeRow>)>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(payload) = p.payload.as_ref() else {
        return Ok(None);
    };
    let Some(kind) = manifest_kind(&p.family, payload) else {
        return Ok(None);
    };
    if payload.get_text("cohort_scope").and_then(Value::as_text) != Some(MANIFEST_SCOPE) {
        return Ok(None);
    }
    Ok(match read_manifest_row(dir, row, kind).await? {
        TreeRead::Valid(t) => Some((kind, t)),
        TreeRead::Waiting | TreeRead::NoRow => None,
    })
}

/// v63.4.0 -- the manifest family of a held row that [`file_row_of`]
/// presents as a file (not a `file:v1` row): a build manifest or a file-tree
/// manifest. `None` for a `file:v1` row, a row not held, and a manifest row
/// that is not presented (not at `federation`, or not read as valid).
pub(crate) async fn manifest_row_kind<D>(
    dir: &D,
    row: &RowId,
) -> Result<Option<ManifestRowKind>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(None);
    };
    if p.family == FILE_FAMILY {
        return Ok(None);
    }
    let Some(kind) = p.payload.as_ref().and_then(|v| manifest_kind(&p.family, v)) else {
        return Ok(None);
    };
    Ok(manifest_as_file_row(dir, row, &p).await?.map(|_| kind))
}

/// v63.0.0 -- is `row` a held file-tree manifest row (not a `file:v1` row)
/// that [`file_row_of`] presents as a file? A build manifest row is not one:
/// its blob is never listed for eviction.
pub(crate) async fn is_tree_row<D>(dir: &D, row: &RowId) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(manifest_row_kind(dir, row).await? == Some(ManifestRowKind::Tree))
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
    read_manifest_row(dir, row, ManifestRowKind::Tree).await
}

/// Verify's reading of a manifest row's held statements, by family: the
/// file-tree reader behind [`crate::ask::file_trees::seam`], or
/// `build_standing::read_build_row` for a build manifest row (the reader
/// [`put_for_build_row`] keeps a blob by). The first statement that reads
/// decides; one that waits on a key record not held yet waits.
async fn read_manifest_row<D>(
    dir: &D,
    row: &RowId,
    kind: ManifestRowKind,
) -> Result<TreeRead, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::file_trees::seam;
    use ciris_verify_core::edition2::build_standing as bs;
    let voices = dir.edition2_voices(row).await?;
    if voices.is_empty() {
        return Ok(TreeRead::NoRow);
    }
    let all: Vec<&[u8]> = voices.iter().map(Vec::as_slice).collect();
    let keys = crate::ask::admit::key_directory_over(dir, &all).await?;
    let mut waits = false;
    for v in &voices {
        let read = match kind {
            ManifestRowKind::Tree => seam::read_row(v, &keys),
            ManifestRowKind::Build => match bs::read_build_row(v, &keys) {
                bs::Reading::Valid(b) => seam::RowRead::Valid(Box::new(b)),
                bs::Reading::Waiting(_) => seam::RowRead::Waiting,
                bs::Reading::Refused(_) => seam::RowRead::Refused,
            },
        };
        match read {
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
        return manifest_as_file_row(dir, row, &p).await;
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
    match manifest_row_kind(dir, row).await? {
        // v63.0.0 -- a file-tree manifest row's blob lands through the tree
        // check (Verify reads the blob against the row), as `put_for_tree_row`.
        Some(ManifestRowKind::Tree) => {
            return Ok(match put_for_tree_row(dir, row, bytes).await? {
                TreePutOutcome::Stored(h) => PutOutcome::Stored(h),
                TreePutOutcome::AlreadyHeld(h) => PutOutcome::AlreadyHeld(h),
                TreePutOutcome::NoTreeRow => PutOutcome::NoFileRow,
                TreePutOutcome::Refused(_) => PutOutcome::NotTheAddress,
            });
        }
        // v63.4.0 (CIRISServer#1074) -- a build manifest row's blob (adopted
        // by a pull) lands through the build check, as `put_for_build_row`:
        // bytes that hash to the digest and are no manifest of the row's
        // project, version and target are not kept.
        Some(ManifestRowKind::Build) => return put_for_build_row(dir, row, bytes).await,
        None => {}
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
    keep(dir, row, &want, bytes, &f.scope, tier).await
}

/// Keep `bytes`, already checked to be the blob at `want`, at `scope` and
/// `tier`: the one write both byte doors share. v63.4.0 (CC 3.1.3.3): the row
/// the bytes came under is recorded, also where they were held already.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn keep<D>(
    dir: &D,
    row: &RowId,
    want: &[u8; 32],
    bytes: &[u8],
    scope: &str,
    tier: CryptoTier,
) -> Result<PutOutcome, BlobPlaneError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    // v62.0.3 (CC 4.5.3) — bytes of a row that is taken down are refused
    // (`purge_tombstoned`). What does not bind the row (a takedown no longer in
    // force, or one of another room) is passed over by the write's
    // in-transaction look.
    if let Some(notice_id) = crate::ask::takedown::withheld_from(dir, row, want).await? {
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
    let lifted = crate::ask::takedown::passed_over(dir, Some(row), want).await?;
    if dir.has_blob(want).await? {
        note_received_again(dir, row, want).await?;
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
    dir.note_blob_received(want, row).await?;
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
        row,
        &b.manifest_hash,
        bytes,
        MANIFEST_SCOPE,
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
    use crate::ask::file_trees::{
        seam, FILE_MANIFEST_MAX_BYTES, FILE_MANIFEST_OVERSIZE, FILE_MANIFEST_STORE_MAX_BYTES,
    };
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
    let cap = FILE_MANIFEST_STORE_MAX_BYTES;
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
            row,
            &t.manifest_hash,
            bytes,
            MANIFEST_SCOPE,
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
/// the Kernel's `bytes_in_row`). v63.9.0: `None` where every row that gives them
/// is taken down ([`crate::ask::takedown::withheld`], CC 4.5.3).
///
/// # Errors
/// [`BlobPlaneError`].
pub async fn bytes_of<D>(dir: &D, sha256: &[u8; 32]) -> Result<Option<Vec<u8>>, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    if crate::ask::takedown::withheld(dir, sha256).await?.is_some() {
        return Ok(None);
    }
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
    if let Loaded::Row(target) = rows::load_row(dir, row).await? {
        match crate::ask::withdrawals::withdrawn_held(dir, &target).await? {
            Ok(Some(_)) => return Ok(MayServe::No),
            // A withdrawal by a possible party that cannot be read yet: the
            // file is not served, and nothing is deleted.
            Err(w) => return Ok(MayServe::Waiting(vec![w.0])),
            Ok(None) => {}
        }
    }
    // v62.0.3 (CC 4.5.3) — nothing is given under a row that is taken down;
    // v63.9.0: asked of the row, so the same bytes under a row of another room
    // are given as before.
    if crate::ask::takedown::withheld_from(dir, row, sha256)
        .await?
        .is_some()
    {
        return Ok(MayServe::No);
    }
    // v63.5.0 (CC 3.1.3.3) — bytes that are here for no file are no file's.
    if held_for_no_file(dir, sha256).await? {
        return Ok(MayServe::No);
    }
    // v63.0.0 -- a file-tree manifest row is public (`federation`, checked
    // where it is presented as a file) and held: any peer may be served it,
    // held and not withdrawn, as the checks above found. Whether the bytes are
    // held now is the caller's read (`held_len`), as for a file row.
    if is_tree_row(dir, row).await? {
        return Ok(MayServe::Yes);
    }
    Ok(match may_receive(dir, row, peer).await? {
        // v63.8.0 (CC 3.1.3.3) — the digest a file row states is text its author
        // typed: bytes that came for another audience are given under no row
        // that merely names them. Of bytes that are not here nothing is given;
        // the answer is then whether the row may be served to the peer.
        MayReceive::Yes if !is_held(dir, sha256).await? => MayServe::Yes,
        MayReceive::Yes => match custody_of(dir, peer, row, sha256).await? {
            kblob::Custody::Allowed => MayServe::Yes,
            kblob::Custody::Wait(w) => MayServe::Waiting(vec![w]),
            _ => MayServe::No,
        },
        MayReceive::No => MayServe::No,
        MayReceive::Waiting { lacks } => MayServe::Waiting(lacks),
        MayReceive::Undecided { why } => MayServe::Undecided(why),
    })
}

/// The Kernel's custody answer (`blob::custody_for`, CC 3.1.3.3) for the file row
/// `row` and the bytes `sha256`: whether this node holds them under some row
/// whose audience contains this one's, or by this one's author. The gate
/// [`may_offer_blob`] asks it too.
async fn custody_of<D>(
    dir: &D,
    peer: &Key,
    row: &RowId,
    sha256: &[u8; 32],
) -> Result<kblob::Custody<Id>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    // Boxed: the gates' reading is not laid out in every caller's future. The
    // receipts for the digest are not among what this question reads.
    let mut g = Box::pin(gather_rows(dir, sha256, &[peer], &[], false)).await?;
    with_takedowns(dir, &mut g, sha256).await?;
    let received = received_under(dir, sha256).await?;
    let files: Vec<&PRow> = g.files.iter().collect();
    let entries = entries_of(&files, &received);
    let Some(f) = files.iter().find(|f| f.id == *row) else {
        return Ok(kblob::Custody::NotForAudience);
    };
    let held_under = if from_before_the_record(dir, sha256, &received).await? {
        kblob::HeldUnder::PreRecord
    } else {
        kblob::HeldUnder::Recorded(&entries)
    };
    Ok(g.readings(peer, |rd| {
        kblob::custody_for(*f, held_under, &files, &Some(*sha256), rd)
    }))
}

/// The file rows of `files` the bytes were received under. A recorded row no
/// longer presented (withdrawn, dropped) is no entry.
fn entries_of<'a>(files: &[&'a PRow], received: &[Id]) -> Vec<&'a PRow> {
    files
        .iter()
        .copied()
        .filter(|f| received.contains(&f.id))
        .collect()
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
    let read = Box::pin(crate::ask::disclosures::withdrawal_reading(
        dir,
        row,
        Some(&node),
    ))
    .await
    .map_err(|e| match e {
        // A person that cannot be read yet is a wait, as for the disclosures.
        crate::ask::disclosures::DisclosureError::Person(why) => {
            tracing::warn!(row = %row.hex(), why, "a withdrawn file's cut waits on a person");
            BlobPlaneError::Waiting { lacks: vec![*row] }
        }
        e => from_disclosure_error(e),
    })?;
    match read {
        Ok(Some((w, signer, Some(crate::present::k5::erasure::Erase::Erase(_))))) => {
            Ok(Some((w, signer)))
        }
        Ok(_) => Ok(None),
        Err(lacks) => Err(BlobPlaneError::Waiting { lacks }),
    }
}

fn from_chunk_error(e: crate::ask::chunks::ChunkError) -> BlobPlaneError {
    use crate::ask::chunks::ChunkError as Ce;
    match e {
        Ce::Plane(e) => *e,
        Ce::Store(e) => BlobPlaneError::Store(e),
        e @ (Ce::Invalid(_) | Ce::DidNotOpen { .. }) => {
            BlobPlaneError::Directory(crate::federation::Error::InvalidArgument(e.to_string()))
        }
    }
}

fn from_disclosure_error(e: crate::ask::disclosures::DisclosureError) -> BlobPlaneError {
    use crate::ask::disclosures::DisclosureError as De;
    match e {
        De::Rows(e) => BlobPlaneError::Rows(e),
        De::Audience(e) => BlobPlaneError::Audience(e),
        De::Store(e) => BlobPlaneError::Store(e),
        De::Directory(e) => BlobPlaneError::Directory(e),
        De::AtRest(s) | De::Person(s) => {
            BlobPlaneError::Directory(crate::federation::Error::InvalidArgument(s))
        }
        // A wait on work of this node, on no row: ask again.
        De::Arriving => BlobPlaneError::Waiting { lacks: Vec::new() },
    }
}

/// v62.0.3 (Constitution ruling: a small file is erased by dropping its whole
/// row) — cut what a withdrawn or recanted file row left behind, once the
/// Kernel reads a held withdrawal as retracting it:
///
/// - a file whose bytes ride in its row (`file:v1` `bytes`): its disclosures
///   are cut while the row is held (its `name`), the WHOLE stored row is
///   dropped ([`FederationDirectory::drop_erased_row`]: its
///   statements, names and fold record), so its bytes go with it, and the
///   set CC 2.7.10 names is kept in its place (its id, the rows it names, the
///   fields a rule reads, never the bytes), so a row that has it in its past
///   is still read; the withdrawal row stays as the record, and the door does not keep the row
///   offered again ([`crate::ask::admit::Admitted::Dropped`], CC 3.1.3.4: a
///   deletion duty, not a refusal), and a copy of the bytes held at their
///   digest is deleted;
/// - a file whose bytes are a blob: the blob at its address is deleted.
///
/// `false` when the row is not withdrawn or nothing was held to cut.
///
/// # Errors
/// [`BlobPlaneError`].
// The two backends are its callers' only stores, and both have the executor.
#[allow(private_bounds)]
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub async fn cut_if_withdrawn<D>(dir: &D, row: &RowId, node: &str) -> Result<bool, BlobPlaneError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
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
        let dropped = match crate::ask::takedown::kept_set(dir, row).await? {
            Some(stub) => dir.drop_erased_row(row, &w, &stub).await? > 0,
            None => false,
        };
        let bytes = cut_blob_unless_kept(dir, row, &sha, &Cutting::alone(node)).await?;
        return Ok(dropped || bytes);
    }
    // `true` only when bytes were held and are now gone.
    cut_blob_unless_kept(dir, row, &sha, &Cutting::alone(node)).await
}

/// v63.9.0 — who a cut is made for: this node's key, and the rows that go with the
/// one being cut. A takedown reaches every row of its room that commits to the
/// bytes, and none of those holds them against the others' cut.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Cutting<'a> {
    pub(crate) node: &'a str,
    pub(crate) going: &'a BTreeSet<RowId>,
}

impl<'a> Cutting<'a> {
    /// The cut of one row by itself.
    pub(crate) fn alone(node: &'a str) -> Self {
        static NONE: BTreeSet<RowId> = BTreeSet::new();
        Self { node, going: &NONE }
    }
}

/// v63.9.0 — **does this node keep nothing for the held row `row`?** It goes with
/// the cut being made, a withdrawal cuts it here, or a takedown of it was carried
/// out (CC 4.5.3: bytes go "once no row it keeps commits to them"). A withdrawal that
/// waits on a row has ended nothing yet, and stops no other row's cut: where it comes to
/// count, its own takes the bytes.
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn lets_go<D>(
    dir: &D,
    row: &RowId,
    by: &Cutting<'_>,
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    if by.going.contains(row) {
        return Ok(true);
    }
    match cutting_withdrawal(dir, row, by.node).await {
        Ok(Some(_)) => return Ok(true),
        Ok(None) | Err(BlobPlaneError::Waiting { .. }) => {}
        Err(e) => return Err(e),
    }
    Ok(crate::ask::takedown::carried_out(dir, row).await?)
}

/// v63.9.0 — **cut the bytes a taken-down file row addresses by their digest**, as
/// its withdrawal would ([`cut_if_withdrawn`]), less the row itself: the blob, or
/// a copy of in-row bytes held at their digest. `true` only when bytes were held
/// and are now gone.
///
/// # Errors
/// [`BlobPlaneError`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn cut_file<D>(
    dir: &D,
    row: &RowId,
    by: &Cutting<'_>,
) -> Result<bool, BlobPlaneError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    match file_row_of(dir, row).await? {
        Some(FileRow {
            address: FileAddress::Digest(sha),
            ..
        }) => cut_blob_unless_kept(dir, row, &sha, by).await,
        _ => Ok(false),
    }
}

/// v62.2.0 (CIRISPersist#1302) — delete the blob at `sha` for the withdrawn
/// file row `row`, unless this node keeps something else that names it
/// ([`named_by_a_kept_row`]) or the blob is a stored object of a chunked file
/// (a chunk placed in the stream of one it keeps, a chunk a manifest lists, or a
/// manifest: those are cut by [`crate::ask::chunks`]'s own reading). `true` only when
/// bytes were held and are now gone.
///
/// The address a file row carries is text its author typed. Before this, a
/// member who posted a row naming another file's digest (or a trace body's)
/// and withdrew it had every node that read the withdrawal as an erasure
/// delete those bytes.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn cut_blob_unless_kept<D>(
    dir: &D,
    row: &RowId,
    sha: &[u8; 32],
    by: &Cutting<'_>,
) -> Result<bool, BlobPlaneError>
where
    D: crate::federation::blob_admit::BlobFloorStore,
{
    if !dir.has_blob(sha).await? {
        return Ok(false);
    }
    // v63.8.0 — a manifest's list of chunks is text its producer typed: one that
    // merely lists this file's bytes does not hold them against the file's own
    // row. A chunk that was placed in a stream is that stream's too; v63.9.0: while a
    // file row of the stream is kept. The place stays on record after the file has
    // gone, and held the bytes for nobody then.
    let own = received_under(dir, sha).await?.contains(row);
    let placed = crate::ask::chunks::another_stream_has(dir, sha, None, by);
    let chunk_plane = Box::pin(placed).await.map_err(from_chunk_error)?
        || (!own && !dir.dag_manifests_of_chunk(sha).await?.is_empty())
        || dir
            .blob_head(sha)
            .await?
            .is_some_and(|h| h.storage_kind == "chunk_dag");
    if chunk_plane
        || named_by_a_kept_row(dir, row, sha, by).await?
        || kept_as_content(dir, row, sha, by).await?
    {
        return Ok(false);
    }
    Ok(dir.delete_blob(sha).await?)
}

/// v63.8.0 — **are the bytes at `sha` a hidden member's of a row other than
/// `row` that this node keeps ([`lets_go`])?** v63.5.0: what may be OFFERED and
/// what is KEPT are two questions. The words of a message are offered under no file
/// row, and the end of a file does not take them either: the row they came under
/// keeps them until it is withdrawn or taken down itself. Of words from before the record it is not known
/// here whose they are, only that they are words: those of the row they came
/// with, whose own end takes them ([`own_content`]).
pub(crate) async fn kept_as_content<D>(
    dir: &D,
    row: &RowId,
    sha: &[u8; 32],
    by: &Cutting<'_>,
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let received = received_under(dir, sha).await?;
    if received.is_empty() {
        return are_words(dir, sha).await;
    }
    for other in received {
        if other != *row
            && !came_for_a_file(dir, &other).await?
            && !dir.edition2_voices(&other).await?.is_empty()
            && !lets_go(dir, &other, by).await?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// v62.2.0 (CIRISPersist#1302) — **whether a row this node keeps, other than
/// the file row `except`, names the blob at `sha`**:
///
/// - another held file row addressed by the digest that this node does not
///   cut (not withdrawn, or withdrawn where the Kernel's erasure reading does
///   not answer `Erase` for this node; v63.9.0: nor taken down here,
///   [`lets_go`]);
/// - v63.4.0: a held build manifest row or file-tree manifest row whose
///   `manifest_hash` is the digest, presented as a file ([`file_row_of`]),
///   whose manifest the bytes held at the digest are
///   ([`bytes_are_the_manifest`]), and that this node does not cut (a
///   manifest's blob sits at its SHA-256 in the same blob plane);
/// - a held `trace:complete:v1` row whose `manifest.content_hash` is the
///   digest (a trace body sits at its SHA-256 in the same blob plane).
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn named_by_a_kept_row<D>(
    dir: &D,
    except: &RowId,
    sha: &[u8; 32],
    by: &Cutting<'_>,
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    if named_by_a_kept_file_or_trace_row(dir, Some(except), sha, by).await? {
        return Ok(true);
    }
    // Boxed: this is awaited inside every cut (a withdrawal's, a takedown's,
    // a purge's), and Verify's manifest readers must not be laid out inline
    // in each of those futures (`tests/takedown_v62.rs` runs the purge on a
    // 2 MiB thread).
    Box::pin(named_by_a_kept_manifest_row(dir, except, sha, by)).await
}

/// v63.4.0 -- the middle line of [`named_by_a_kept_row`]: **a held manifest
/// row this node does not cut, other than `except`, names the blob at `sha`
/// and the bytes held there are its manifest.**
///
/// # Errors
/// [`BlobPlaneError`].
async fn named_by_a_kept_manifest_row<D>(
    dir: &D,
    except: &RowId,
    sha: &[u8; 32],
    by: &Cutting<'_>,
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    // v63.4.0 -- a held manifest row (a build manifest's, a file-tree
    // manifest's: CC 3.1.2.1) keeps the blob at its `manifest_hash` where the
    // bytes held there ARE its manifest (they pass the check its door keeps
    // bytes by, [`bytes_are_the_manifest`]) and this node does not cut that
    // row. A manifest row keeps nothing that is not its manifest, whatever
    // digest it states; and only a row presented as a file (`file_row_of`:
    // read as valid, at `federation`) is asked.
    let mut held: Option<Vec<u8>> = None;
    for id in manifest_rows_naming(dir, sha).await? {
        if id == *except {
            continue;
        }
        if held.is_none() {
            match get(dir, sha).await? {
                Some(b) => held = Some(b),
                // Nothing held at the digest: nothing for a row to keep.
                None => break,
            }
        }
        let bytes = held.as_deref().unwrap_or_default();
        if bytes_are_the_manifest(dir, &id, bytes).await? && !lets_go(dir, &id, by).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// v63.4.0 -- the first and last lines of [`named_by_a_kept_row`]: **a held
/// file row this node does not cut, or a held trace row, names the blob at
/// `sha`** (`except` is the file row being cut, where there is one). What the
/// file-tree cache asks before it takes a blob
/// ([`crate::ask::tree_cache::evict`]): bytes that are also a member's file or
/// a trace body are not the cache's to take.
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn named_by_a_kept_file_or_trace_row<D>(
    dir: &D,
    except: Option<&RowId>,
    sha: &[u8; 32],
    by: &Cutting<'_>,
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let at = rows::digest_address(sha);
    for id in rows::rows_at_address(dir, FILE_FAMILY, &at).await? {
        if Some(&id) == except {
            continue;
        }
        // Only a row that states this digest itself, and is not a retraction,
        // can keep the bytes: a row with no address of its own (a `withdraws`,
        // a `recants`) keeps nothing.
        let mut states = false;
        let mut retraction = false;
        for st in dir.edition2_voices(&id).await? {
            if crate::federation::edition2::emit::family_of_statement(&st)
                .is_some_and(|(_, row_type)| matches!(row_type.as_str(), "withdraws" | "recants"))
            {
                retraction = true;
            }
            if crate::federation::edition2::liveness::statement_parts(&st).is_some_and(|(_, p)| {
                p.get_text("body")
                    .and_then(|b| b.get_text("digest"))
                    .and_then(Value::as_text)
                    == Some(at.as_str())
            }) {
                states = true;
            }
        }
        if retraction || !states {
            continue;
        }
        match file_row_of(dir, &id).await? {
            Some(FileRow {
                address: FileAddress::Digest(d),
                ..
            }) => {
                if d == *sha && !lets_go(dir, &id, by).await? {
                    return Ok(true);
                }
            }
            Some(_) => {}
            // v63.4.0 (CC 3.1.3.3): a row that has not concluded keeps nothing;
            // its bytes are fetched again once it reads.
            None => {}
        }
    }
    is_a_trace_body(dir, sha).await
}

// ── no blob without a receipt (Kernel 0.6.6 `blob`) ──────────────────

/// The file rows and custody rows held for one digest, presented, with what
/// the Kernel's blob gates read of other rows.
/// A room read: its founding row, its concluded wrap set, and per voice the
/// keys it speaks through.
type RoomRead = (Id, BTreeSet<Key>, BTreeMap<Key, BTreeSet<Key>>);

struct BlobRows {
    files: Vec<PRow>,
    custody: Vec<PCustody>,
    /// Each room the rows name (its founding row) and its concluded wrap set.
    rooms: BTreeMap<Id, BTreeSet<Key>>,
    /// Per room, the names of its seated voices: a voice is named by its first key,
    /// also when that key is off the voice's list.
    names: BTreeMap<Id, BTreeSet<Key>>,
    /// The Kernel's withdrawal answer per file row.
    withdrawn: BTreeMap<Id, Withdrawn>,
    /// The acts that take a file row down, each settled or not
    /// ([`with_takedowns`]).
    taken_down: BTreeMap<Id, BTreeMap<Id, bool>>,
    /// The first named row a file row lacks.
    lacks: BTreeMap<Id, Id>,
    /// The live owner of each party.
    owners: BTreeMap<Key, Option<Key>>,
    /// The person of each key read.
    voices: BTreeMap<Key, Option<Key>>,
    /// The keys of each person read.
    keys: BTreeMap<Key, BTreeSet<Key>>,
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
    rooms: &mut BTreeMap<String, RoomRead>,
    keep: impl Fn(&PRow) -> bool,
) -> Result<Vec<PRow>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    for id in ids {
        let Loaded::Row(mut r) = rows::load_row(dir, &id).await? else {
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
            if !rooms.contains_key(&g) {
                let gid = crate::ask::seats::group_id32(&g)
                    .ok_or_else(|| BlobPlaneError::RoomUnresolved(g.clone()))?;
                match crate::ask::seats::concluded_room(dir, &gid).await {
                    Ok(cr) => {
                        rooms.insert(g.clone(), (cr.room(), cr.wrap_keys(), cr.keys_of().clone()));
                    }
                    Err(crate::ask::seats::AskError::Waiting {
                        mut lacks,
                        not_presentable,
                    }) => {
                        lacks.extend(not_presentable.into_iter().map(|(i, _)| i));
                        return Err(BlobPlaneError::Waiting { lacks });
                    }
                    Err(_) => return Err(BlobPlaneError::RoomUnresolved(g)),
                }
            }
        }
        {
            let rog = |g: &str| rooms.get(g).map(|(f, _, _)| *f);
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
            (true, Some(g)) => out.extend(room_keys_holding_for(dir, node, &g).await?),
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
/// concluded in-room owner binding, [`room_voices_owning`]) and is in the room's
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
    rooms: &BTreeMap<String, RoomRead>,
) -> Result<Option<Key>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    for f in files {
        if !f.refs.iter().any(|n| n.role == "also:voice") {
            continue;
        }
        let Some(g) = group_of(f) else { continue };
        let Some((_, wrap, keys_of)) = rooms.get(&g) else {
            continue;
        };
        // The wrap set holds live room KEYS: a voice receives through any
        // live key of it that is in the set.
        for voice in room_voices_owning(dir, node, &g).await? {
            let live = keys_of
                .get(&voice)
                .into_iter()
                .flatten()
                .chain(std::iter::once(&voice))
                .find(|k| wrap.contains(*k));
            if let Some(k) = live {
                return Ok(Some(k.clone()));
            }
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
/// streams in `named` and is its producer's. v63.8.0: anybody can type the id of
/// somebody else's stream into a row of their own; such a row names nothing, so it
/// is given nothing and holds nothing up.
fn names_of<'a>(r: &PRow, named: &'a [NamedDigests]) -> Option<&'a NamedDigests> {
    let s = stream_of(r)?;
    named
        .iter()
        .find(|n| n.stream_id == s && n.producer == r.signer)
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
    gather_rows(dir, sha, parties, named, true).await
}

/// [`gather`]; with `receipts` false the custody rows for the digest, one of
/// every holder's, are left out.
async fn gather_rows<D>(
    dir: &D,
    sha: &[u8; 32],
    parties: &[&Key],
    named: &[NamedDigests],
    receipts: bool,
) -> Result<BlobRows, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let want = Some(*sha);
    let mut rooms: BTreeMap<String, RoomRead> = BTreeMap::new();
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
    // same Kernel gate, with no path of their own. v63.4.0 (CIRISServer#1074):
    // a build manifest row as well. Candidates by the address a manifest row
    // is stored under (its `manifest_hash`); a row stored before 63.4.0 has
    // no address and is a candidate of every digest, so each is read.
    // Boxed: the gates' own future does not lay the manifest readers out
    // inline.
    let manifest_ids = Box::pin(manifest_rows_naming(dir, sha)).await?;
    for mut t in rows_for(dir, manifest_ids, &mut rooms, |_| true).await? {
        // Kernel 0.8.4 (CC 2.6.1.4, CC 3.1.2.1): the bytes of a blob are
        // served under the own family and audience of the row that cites it,
        // a manifest row's as a file row's (`planes::blob_family`). So the
        // row goes to the gates under its own family, at the digest
        // `file_row_of` reads it at. (At Kernel 0.8.3 only a file family's
        // bytes were served, and the row was presented as one.)
        t.aud.digest = Some(*sha);
        // CC 3.1.2.1: its blob is cited by digest, never in the row, at any size.
        t.aud.blob_by_digest = true;
        files.push(t);
    }
    let mut custody = Vec::new();
    let custody_ids = if receipts {
        rows::rows_at_address(dir, &custody_family(), &at).await?
    } else {
        Vec::new()
    };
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
    let mut withdrawn = BTreeMap::new();
    let mut lacks = BTreeMap::new();
    for f in &files {
        withdrawn.insert(f.id, withdrawn_held(dir, f).await?);
        if let Some(x) = crate::ask::admit::lacks(dir, &f.id).await?.first() {
            lacks.insert(f.id, *x);
        }
    }
    // The keys the audience is read for: the parties, their owners, and the
    // file rows' signers (`place` reads the producer's person).
    let mut owners = BTreeMap::new();
    let mut read: BTreeSet<Key> = files.iter().map(|f| f.signer.clone()).collect();
    for k in parties {
        let o = match in_room_owner(dir, k, &files, &rooms).await? {
            Some(room_key) => Some(room_key),
            None => live_owner_of(dir, k).await?,
        };
        read.insert((*k).clone());
        read.extend(o.clone());
        owners.insert((*k).clone(), o);
    }
    let mut voices = BTreeMap::new();
    let mut keys = BTreeMap::new();
    let named: BTreeSet<Key> = owners.values().flatten().cloned().collect();
    for k in &read {
        // v63.9.0 — an owner is named by the person's first key, whether or not that
        // key is on their list still.
        let v = if named.contains(k) {
            Some(crate::ask::audience::person_of_owner(dir, k).await?)
        } else {
            crate::ask::seats::person_of_key(dir, k, crate::ask::seats::Reader::Everyone)
                .await
                .map_err(AudienceError::from)?
        };
        if let Some(p) = &v {
            if !keys.contains_key(p) {
                let ks = crate::ask::seats::person_keys(dir, p)
                    .await
                    .map_err(AudienceError::from)?;
                keys.insert(p.clone(), ks);
            }
        }
        voices.insert(k.clone(), v);
    }
    Ok(BlobRows {
        files,
        custody,
        names: rooms
            .values()
            .map(|(id, _, keys_of)| (*id, keys_of.keys().cloned().collect()))
            .collect(),
        rooms: rooms
            .into_values()
            .map(|(id, wrap, _)| (id, wrap))
            .collect(),
        withdrawn,
        taken_down: BTreeMap::new(),
        lacks,
        owners,
        voices,
        keys,
    })
}

/// v63.9.0 — the key the gates are asked for: `peer`, or `nobody` where it was taken
/// off its own list ([`crate::ask::seats::is_off_its_own_list`]).
async fn party<'a, D>(dir: &D, peer: &'a Key, nobody: &'a Key) -> Result<&'a Key, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let off = crate::ask::seats::is_off_its_own_list(dir, peer)
        .await
        .map_err(AudienceError::from)?;
    Ok(if off { nobody } else { peer })
}

/// v63.9.0 (CC 4.5.3) — put to each file row of `g` the acts that keep the bytes
/// `sha` back from it now, and whether each is settled
/// ([`crate::ask::takedown::acts_against`]): what the Kernel's gates ask of a
/// takedown. Another row that names the bytes serves them as before.
async fn with_takedowns<D>(dir: &D, g: &mut BlobRows, sha: &[u8; 32]) -> Result<(), BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    for f in &g.files {
        let acts = crate::ask::takedown::acts_against(dir, &f.id, f.payload.as_ref(), sha).await?;
        if !acts.is_empty() {
            g.taken_down.insert(f.id, acts);
        }
    }
    Ok(())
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
    let mut rooms: BTreeMap<String, RoomRead> = BTreeMap::new();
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
    /// `withdrawn_by`), the takedowns (v63.9.0; a windowed one is settled once it was
    /// carried out here), the first row a file row lacks. NOT presented at
    /// 62.0.3, for want of a v62 read: retention (nothing lapsed), the trust set, the
    /// required set, the stranger set, and consent grants (`Sending::NotReplicated`).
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
            let mut may_name = self.rooms.get(r).cloned().unwrap_or_default();
            may_name.extend(self.names.get(r).cloned().unwrap_or_default());
            Ok(may_name)
        };
        let joins = Joins {
            history: &history,
            at_head: &at_head,
        };
        let owner_of = |k: &Key| self.owners.get(k).cloned().flatten();
        let withdrawn = |i: &Id| self.withdrawn.get(i).cloned().unwrap_or(Ok(None));
        let taken_down = |i: &Id| -> Vec<Id> {
            self.taken_down
                .get(i)
                .map(|a| a.keys().copied().collect())
                .unwrap_or_default()
        };
        let settled = |n: &Id| -> Result<bool, Wait<Id>> {
            Ok(self
                .taken_down
                .values()
                .filter_map(|a| a.get(n))
                .all(|s| *s))
        };
        let lapsed = |_: &Id| false;
        let lacks = |r: &PRow| self.lacks.get(&r.id).map(|x| Wait(*x));
        let trusted = |_: &Key| false;
        let named_by_trusted = |_: &Id| false;
        let required = |_: &PRow| false;
        let stranger_public = |_: &PRow| false;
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

/// The rows the held blob `sha256` came under ([`keep`] and the other doors
/// where bytes land record them); none for a directory that keeps no record.
async fn received_under<D>(dir: &D, sha256: &[u8; 32]) -> Result<Vec<Id>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    match dir.blob_received_under(sha256).await {
        Ok(r) => Ok(r),
        Err(crate::federation::Error::Unsupported { .. }) => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// How far this node's clock may have stepped between a row and the bytes that
/// came with it ([`own_content`], for bytes kept before the record began).
const OWN_CONTENT_SLACK_MS: i64 = 600_000;

/// v63.8.0 — are the bytes at `address` somebody's words, by what they are: a
/// hidden member in the clear, or the sealed copy of one (V301)?
async fn are_words<D>(dir: &D, address: &[u8; 32]) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(!sealed_for(dir, address).await?.is_empty()
        || held_disclosure(dir, address).await? == Some(true))
}

/// The rows (hex) a sealed copy at `address` was made for; none where it is no
/// sealed copy.
async fn sealed_for<D>(dir: &D, address: &[u8; 32]) -> Result<Vec<String>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    match dir.disclosure_seal_rows_at(address).await {
        Ok(r) => Ok(r),
        Err(crate::federation::Error::Unsupported { .. }) => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// [`FederationDirectory::held_blob_is_a_disclosure`]; a directory that keeps
/// no bytes holds none.
async fn held_disclosure<D>(dir: &D, sha: &[u8; 32]) -> Result<Option<bool>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    match dir.held_blob_is_a_disclosure(sha).await {
        Ok(r) => Ok(r),
        Err(crate::federation::Error::Unsupported { .. }) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Whether this node holds bytes at `sha`; yes for a directory that cannot tell,
/// so that the custody rule is asked.
async fn is_held<D>(dir: &D, sha: &[u8; 32]) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    match dir.held_blob_is_a_disclosure(sha).await {
        Ok(r) => Ok(r.is_some()),
        Err(crate::federation::Error::Unsupported { .. }) => Ok(true),
        Err(e) => Err(e.into()),
    }
}

/// v63.8.0 — **did the bytes at `address` come to this node as the row `row`'s
/// OWN content?** The digest of a hidden member is text the row's author typed,
/// and every signed row shows its digests to whoever holds it: so another row
/// may state the same one. It gets nothing by that. A row gives a peer, and its
/// withdrawal cuts, only what came under the row itself (CC 3.1.3.3; the
/// Kernel's custody rule: a row's own content has custody for that row alone).
///
/// Read from the record of the rows held bytes came under (V316), and for a
/// sealed copy from the row its seal names (V301). A row's content was not
/// recorded before 63.5.0: such words are the row's where this node held the row
/// no later than the words, for a row's content is kept only once the row is.
/// The two instants are of two clocks (a row's never goes back). Where they
/// leave it open, the words are the row's that stated them first, and that is
/// put on record, so it is looked up once. A row that states the digest later
/// owns nothing, and nothing but words is anybody's content without a record.
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn own_content<D>(
    dir: &D,
    row: &RowId,
    address: &[u8; 32],
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let received = received_under(dir, address).await?;
    if !received.is_empty() {
        return Ok(received.contains(row));
    }
    let sealed_for = sealed_for(dir, address).await?;
    if !sealed_for.is_empty() {
        return Ok(sealed_for.contains(&row.hex()));
    }
    if held_disclosure(dir, address).await? != Some(true) {
        return Ok(false);
    }
    let held_us = match dir.edition2_first_held_us(row).await {
        Ok(h) => h,
        Err(crate::federation::Error::Unsupported { .. }) => None,
        Err(e) => return Err(e.into()),
    };
    let (Some(held_us), Some(seen_ms)) = (held_us, dir.blob_first_seen_ms(address).await?) else {
        return Ok(false);
    };
    if held_us.div_euclid(1000) <= seen_ms.saturating_add(OWN_CONTENT_SLACK_MS) {
        return Ok(true);
    }
    let first = match dir.first_row_stating(address).await {
        Ok(f) => f,
        Err(crate::federation::Error::Unsupported { .. }) => None,
        Err(e) => return Err(e.into()),
    };
    if let Some(first) = &first {
        dir.note_blob_received(address, first).await?;
    }
    Ok(first == Some(*row))
}

/// v63.8.0 — **record that bytes this node held already came under `row` too.**
/// Words from before the record stay those of the row they came with: another
/// row that brings them once more is not recorded, for the record would then name
/// that one alone. Of a file from before the record, the file rows that were
/// here with it are recorded first, for the same reason. Bytes that are new here
/// are recorded by [`FederationDirectory::note_blob_received`] itself.
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn note_received_again<D>(
    dir: &D,
    row: &RowId,
    address: &[u8; 32],
) -> Result<(), BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    if received_under(dir, address).await?.is_empty() {
        if are_words(dir, address).await? {
            if !own_content(dir, row, address).await? {
                return Ok(());
            }
        } else if let Some(seen_ms) = dir.blob_first_seen_ms(address).await? {
            let at = rows::digest_address(address);
            for other in rows::rows_at_address(dir, FILE_FAMILY, &at).await? {
                let held = dir.edition2_first_held_us(&other).await?;
                let with_it = held.is_some_and(|h| {
                    h.div_euclid(1000) <= seen_ms.saturating_add(OWN_CONTENT_SLACK_MS)
                });
                if other != *row && with_it {
                    dir.note_blob_received(address, &other).await?;
                }
            }
        }
    }
    Ok(dir.note_blob_received(address, row).await?)
}

/// v63.4.0 (CC 3.1.3.3) — whether the gates read the held bytes `sha256` as from
/// before the record began, over every held file row that names them: no row is on
/// record for them, and they are here for a file ([`held_for_no_file`]).
async fn from_before_the_record<D>(
    dir: &D,
    sha256: &[u8; 32],
    received: &[Id],
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(received.is_empty() && !held_for_no_file(dir, sha256).await?)
}

/// v63.8.0 — whether the bytes at `address` also came under a row other than
/// `row` that this node keeps (held, and not one it [`lets_go`]): the cut of `row`
/// leaves them to it.
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn also_anothers<D>(
    dir: &D,
    row: &RowId,
    address: &[u8; 32],
    by: &Cutting<'_>,
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    for other in received_under(dir, address).await? {
        if other != *row
            && !dir.edition2_voices(&other).await?.is_empty()
            && !lets_go(dir, &other, by).await?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// v63.9.0 — **the held rows that give the bytes at `sha`**: those they came under,
/// and the file rows of each stream whose manifest names them. Of bytes with no
/// record and no stream, every row that states the digest.
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn rows_at<D>(dir: &D, sha: &[u8; 32]) -> Result<Vec<PRow>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let mut ids: BTreeSet<RowId> = received_under(dir, sha).await?.into_iter().collect();
    for s in dir.dag_streams_naming(sha).await?.unwrap_or_default() {
        ids.extend(rows::rows_at_address(dir, FILE_FAMILY, &s).await?);
    }
    if ids.is_empty() {
        ids.extend(rows::rows_at_address(dir, FILE_FAMILY, &rows::digest_address(sha)).await?);
        ids.extend(manifest_rows_naming(dir, sha).await?);
        ids.extend(match dir.first_row_stating(sha).await {
            Ok(r) => r,
            Err(crate::federation::Error::Unsupported { .. }) => None,
            Err(e) => return Err(e.into()),
        });
    }
    let mut out = Vec::new();
    for id in ids {
        if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
            out.push(*r);
        }
    }
    Ok(out)
}

/// v63.9.0 (CC 4.5.3) — **the held rows for which this node goes on keeping the
/// bytes at `sha`** once the cut `by` is made: those they came under ([`rows_at`]),
/// and the file rows that address them, less the ones it [`lets_go`].
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn keepers_of<D>(
    dir: &D,
    sha: &[u8; 32],
    by: &Cutting<'_>,
) -> Result<Vec<RowId>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let mut ids: BTreeSet<RowId> = rows_at(dir, sha).await?.iter().map(|r| r.id).collect();
    for id in rows::rows_at_address(dir, FILE_FAMILY, &rows::digest_address(sha)).await? {
        let states = file_row_of(dir, &id).await?;
        if states.is_some_and(|f| f.address == FileAddress::Digest(*sha)) {
            ids.insert(id);
        }
    }
    let mut out = Vec::new();
    for id in ids {
        if !lets_go(dir, &id, by).await? {
            out.push(id);
        }
    }
    Ok(out)
}

/// v63.5.0 (CC 3.1.5, "Who erases a trace") — **drop the bodies of an agent's
/// traces**: the blob each held trace row stating `agent_id_hash` names, less one
/// that also came for a file. The signed rows stay, and name bytes this node no
/// longer has. Idempotent: it goes by the rows. The bodies dropped.
///
/// # Errors
/// Read and delete failures; what was dropped before one stays dropped.
pub(crate) async fn drop_trace_bodies_of<D>(
    dir: &D,
    agent_id_hash: &str,
) -> Result<usize, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut dropped = 0;
    for id in rows::rows_by_family(dir, crate::ingest::TRACE_FAMILY_ID).await? {
        let Loaded::Row(p) = rows::load_row_as_stored(dir, &id).await? else {
            continue;
        };
        let of_agent = p
            .payload
            .as_ref()
            .and_then(|p| p.get_text("agent_id_hash"))
            .and_then(Value::as_text)
            == Some(agent_id_hash);
        let Some(stated) = trace_body_stated(&p).filter(|_| of_agent) else {
            continue;
        };
        // The bytes are this row's body, not merely bytes it names: a stranger's
        // row with this agent's hash takes nothing.
        let received = received_under(dir, &stated).await?;
        // v63.8.0 — where the record names the row the body came with, a row that
        // states its digest and its `trace_id` too is another agent's.
        if !received.is_empty() && !received.contains(&id) {
            continue;
        }
        let Some(sha) = trace_body_of(dir, &id, &received).await? else {
            continue;
        };
        let mut for_a_file = false;
        for row in &received {
            for_a_file |= came_for_a_file(dir, row).await?;
        }
        if !for_a_file && dir.has_blob(&sha).await? && dir.delete_blob(&sha).await? {
            dropped += 1;
        }
    }
    Ok(dropped)
}

/// v63.5.0 — are the held bytes `sha256` the body of a held trace? A trace row
/// states the digest of its body, and anyone can write a row that states one, so
/// the statement alone says nothing of the bytes: they came under that row by
/// this node's record, or they ARE the trace it names (for a body held before
/// there was a record).
async fn is_a_trace_body<D>(dir: &D, sha256: &[u8; 32]) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let want = rows::digest_address(sha256);
    let named = rows::rows_at_address(dir, crate::ingest::TRACE_FAMILY_ID, &want).await?;
    if named.is_empty() {
        return Ok(false);
    }
    let received = received_under(dir, sha256).await?;
    for id in named {
        if trace_body_of(dir, &id, &received).await? == Some(*sha256) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The digest of the body of the held trace row `id`, where the bytes held
/// there are that body ([`is_a_trace_body`]); `received` is the record of the
/// digest the row states.
async fn trace_body_of<D>(
    dir: &D,
    id: &RowId,
    received: &[Id],
) -> Result<Option<[u8; 32]>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    // As stored: a body the door kept with a row that waits for its signer's
    // key is that row's all the same.
    let Loaded::Row(p) = rows::load_row_as_stored(dir, id).await? else {
        return Ok(None);
    };
    let Some(sha) = trace_body_stated(&p) else {
        return Ok(None);
    };
    if received.contains(id) {
        return Ok(Some(sha));
    }
    let stated = p
        .payload
        .as_ref()
        .and_then(|p| p.get_text("trace_id"))
        .and_then(Value::as_text);
    let held = match dir.trace_id_of_blob(&sha).await {
        Ok(t) => t,
        Err(crate::federation::Error::Unsupported { .. }) => None,
        Err(e) => return Err(e.into()),
    };
    Ok((held.is_some() && held.as_deref() == stated).then_some(sha))
}

/// The digest a trace row states for its body (`manifest.content_hash`).
pub(crate) fn trace_body_stated(row: &PRow) -> Option<[u8; 32]> {
    if row.family != crate::ingest::TRACE_FAMILY_ID {
        return None;
    }
    let hash = row
        .payload
        .as_ref()?
        .get_text("manifest")?
        .get_text("content_hash")?
        .as_text()?
        .strip_prefix("sha256:")?;
    <[u8; 32]>::try_from(hex::decode(hash).ok()?).ok()
}

/// Is `row` of a family whose bytes are a file's: a `file:v1` row or a
/// manifest? By what it is, whether or not it reads as valid now.
async fn came_for_a_file<D>(dir: &D, row: &RowId) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(p) = rows::load_row_as_stored(dir, row).await? else {
        return Ok(false);
    };
    Ok(p.family == FILE_FAMILY
        || p.payload
            .as_ref()
            .is_some_and(|v| manifest_kind(&p.family, v).is_some()))
}

/// v63.5.0 (CC 3.1.3.3: a node offers bytes under a row "only where it received
/// them under a row whose audience contains that row's audience") — are the
/// held bytes `sha256` here for no file at all? A trace's body and a message's
/// disclosures stand on the same plane, at digests other rows state in public:
/// a file row that names one gives nobody the bytes.
async fn held_for_no_file<D>(dir: &D, sha256: &[u8; 32]) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let received = received_under(dir, sha256).await?;
    if received.is_empty() {
        // v63.8.0 — words from before the record have none, and are told by what
        // they are.
        return Ok(are_words(dir, sha256).await? || is_a_trace_body(dir, sha256).await?);
    }
    for row in &received {
        if came_for_a_file(dir, row).await? {
            return Ok(false);
        }
    }
    Ok(true)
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
    let nobody = Key::new();
    let peer = party(dir, peer, &nobody).await?;
    let mut g = gather(dir, sha256, &[me, peer], named).await?;
    with_takedowns(dir, &mut g, sha256).await?;
    let holding = holding_keys(dir, me, &g.files).await?;
    let files: Vec<&PRow> = g.files.iter().collect();
    let custody: Vec<&PCustody> = g.custody.iter().collect();
    // v63.4.0 (CC 3.1.3.3): the rows these bytes were received under. A
    // blob with a record and no such row left is offered for nothing. A blob
    // with no record is read over every held row naming it.
    let received = received_under(dir, sha256).await?;
    let entries = entries_of(&files, &received);
    let held_under = if from_before_the_record(dir, sha256, &received).await? {
        kblob::HeldUnder::PreRecord
    } else {
        kblob::HeldUnder::Recorded(&entries)
    };
    // v63.7.0 (CC 3.1.9.2; CIRISPersist#1369) — what a standing quarantine keeps
    // back, for each row that names the blob: another row still serves it.
    let mut quarantined = BTreeMap::new();
    for f in &files {
        let w = crate::ask::quarantine::withheld(dir, &f.id)
            .await
            .map_err(|e| AudienceError::Seats(Box::new(e)))?;
        quarantined.insert(f.id, w);
    }
    let withheld = |id: &Id| {
        quarantined
            .get(id)
            .cloned()
            .unwrap_or(crate::present::k5::quarantine::Withheld::Free)
    };
    Ok(g.readings(me, |rd| {
        match kblob::may_offer_unwithheld(
            &files,
            &custody,
            peer,
            &holding,
            &Some(*sha256),
            link,
            bytes_held,
            rd,
            held_under,
            &withheld,
        ) {
            kblob::Offer::Gates(v) => v,
            // No row of those that name it may serve: to a peer it is a blob no
            // file row names.
            _ => Verdict::Refuse(kblob::Refusal::NoFileRow),
        }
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
    let mut g = gather(dir, sha256, &[me, from], named).await?;
    with_takedowns(dir, &mut g, sha256).await?;
    let holding = holding_keys(dir, from, &g.files).await?;
    let files: Vec<&PRow> = g.files.iter().collect();
    let custody: Vec<&PCustody> = g.custody.iter().collect();
    Ok(g.readings(me, |rd| {
        kblob::may_receive(&files, &custody, &holding, &Some(*sha256), link, rd)
    }))
}

/// One held manifest row and the blob it names, as the two listings give it
/// ([`manifest_blobs_missing`], [`manifest_blobs_held`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestBlobRow {
    /// The manifest row.
    pub row: RowId,
    /// Which manifest family the row is of.
    pub kind: ManifestRowKind,
    /// The row's family, as it is held (`provenance:build_manifest:.target`
    /// or `provenance:file_manifest:.target`).
    pub family: String,
    /// The blob the row names (`manifest_hash`).
    pub digest: [u8; 32],
    /// The length the row states for it (`manifest_size`).
    pub size: u64,
    /// The project the row states (`build.project`, or `tree.project`).
    pub project: String,
    /// The version the row states.
    pub version: String,
    /// The target the row states (its family's `{target}`).
    pub target: String,
}

/// v63.4.0 (CIRISServer#1074) -- **the held manifest rows whose blob this
/// node does not hold**: every held build manifest row and file-tree manifest
/// row that [`file_row_of`] presents (Verify reads the row as valid; it is at
/// `federation`), where no blob is held at its `manifest_hash`. Build rows
/// first, then tree rows, each by row id. An `agent_files:build` approval is
/// not listed: the tree blob it names is its tree row's.
///
/// A LISTING, and nothing more. It does not say the manifest stands, that
/// this node owes the blob, or that a pull would be allowed: a row is listed
/// whether or not it is withdrawn, superseded or under a grant in force, and
/// the blob gates ([`may_receive_blob`]) answer each pull. It is the same
/// list on every node; which of these blobs a node is to keep is not decided
/// here. A tree blob the host evicted (`Engine::evict_file_tree_cache`) is
/// listed again.
///
/// One row read per held manifest row, and one Verify reading per row whose
/// blob is not held.
///
/// # Errors
/// [`BlobPlaneError`] for a failed read.
pub async fn manifest_blobs_missing<D>(dir: &D) -> Result<Vec<ManifestBlobRow>, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    manifest_blob_rows(dir, false).await
}

/// v63.4.0 (CIRISServer#1074) -- **the held manifest rows whose blob this
/// node holds**: what [`manifest_blobs_missing`] leaves out, in the same
/// order and with the same fields. A blob is "held" where one is stored at
/// the row's `manifest_hash`.
///
/// A LISTING, and nothing more. It does not say the bytes are the row's
/// manifest (bytes kept under another row sit at the same digest), that the
/// manifest stands, or that this node has signed that it holds the blob.
/// `Engine::sign_manifest_receipt` answers the last two of those for one row,
/// and signs where a receipt is owed: a host walks this list to give the
/// blobs it kept before 63.4.0 their receipt.
///
/// One row read and one Verify reading per held manifest row whose blob is
/// held.
///
/// # Errors
/// [`BlobPlaneError`] for a failed read.
pub async fn manifest_blobs_held<D>(dir: &D) -> Result<Vec<ManifestBlobRow>, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    manifest_blob_rows(dir, true).await
}

/// The held manifest rows [`file_row_of`] presents whose blob is held
/// (`held`) or is not, build rows first, each by row id.
async fn manifest_blob_rows<D>(dir: &D, held: bool) -> Result<Vec<ManifestBlobRow>, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut out = Vec::new();
    for (family, descriptor, kind) in [
        (
            crate::ask::builds::BUILD_MANIFEST_FAMILY,
            "build",
            ManifestRowKind::Build,
        ),
        (
            crate::ask::file_trees::FILE_MANIFEST_FAMILY,
            "tree",
            ManifestRowKind::Tree,
        ),
    ] {
        let family = ciris_verify_core::namespace_match::family_id(family);
        for id in rows::rows_by_family(dir, &family).await? {
            let Loaded::Row(p) = rows::load_row(dir, &id).await? else {
                continue;
            };
            // The cheap look first: the digest the payload states. Where a
            // blob held at it settles which list the row is on, the row is
            // not read further for the other list.
            let Some(stated) = p
                .payload
                .as_ref()
                .and_then(|v| crate::ask::builds::manifest_hash_of(v, descriptor))
            else {
                continue;
            };
            let stated_held = dir.has_blob(&stated).await?;
            if stated_held && !held {
                continue;
            }
            let Some((_, read)) = presented_manifest_row(dir, &id, &p).await? else {
                continue;
            };
            // Verify's reading names the blob; where it is not the digest
            // looked up above, ask again for the one it names.
            let digest = read.manifest_hash;
            let is_held = if digest == stated {
                stated_held
            } else {
                dir.has_blob(&digest).await?
            };
            if is_held != held {
                continue;
            }
            out.push(ManifestBlobRow {
                row: id,
                kind,
                family: family.clone(),
                digest,
                size: read.manifest_size,
                project: read.project.clone(),
                version: read.version.clone(),
                target: read.target.clone(),
            });
        }
    }
    Ok(out)
}

/// v63.4.0 (CIRISServer#1074; CC 3.1.3.3) -- **what became of this node's own
/// `here` for the blob of a manifest row**
/// ([`Engine::sign_manifest_receipt`](crate::Engine::sign_manifest_receipt),
/// and the two manifest doors that call it). A peer takes a blob from a node
/// only on that node's `here`; a blob a host stores through a door has none
/// until the node signs one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestReceipt {
    /// Signed by this node's key and kept now: the receipt's row.
    Signed(RowId),
    /// A `here` of this node for the row's blob is already in force: nothing
    /// was signed.
    InForce,
    /// This node does not hold the blob the row names, or the bytes it holds
    /// at that digest are not the row's manifest: there is nothing to sign
    /// for.
    BytesNotHeld,
    /// `row` is not a held manifest row the blob gates read (not held, not
    /// read as valid, or not at `federation`).
    NoManifestRow,
    /// This engine holds no composite signing key: it signs nothing.
    NoSigner,
}

/// Where this node's own `here` for a manifest row stands, before any
/// signing ([`ManifestReceipt`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnManifestHere {
    /// Not a held manifest row the blob gates read.
    NoManifestRow,
    /// The blob at the row's digest is not held.
    BytesNotHeld,
    /// A `here` of `me` for the blob is in force.
    InForce,
    /// The blob (this digest) is held and no `here` of `me` is in force.
    Owed([u8; 32]),
}

/// v63.4.0 -- [`OwnManifestHere`] for the manifest row `row` and the node key
/// `me`. Whether a `here` is in force is the Kernel's reading
/// ([`holding_keys_in_force`]); the rest is what this node holds.
///
/// # Errors
/// [`BlobPlaneError`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn own_manifest_here<D>(
    dir: &D,
    me: &Key,
    row: &RowId,
) -> Result<OwnManifestHere, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    if manifest_row_kind(dir, row).await?.is_none() {
        return Ok(OwnManifestHere::NoManifestRow);
    }
    let Some(FileRow {
        address: FileAddress::Digest(d),
        ..
    }) = file_row_of(dir, row).await?
    else {
        return Ok(OwnManifestHere::NoManifestRow);
    };
    if !dir.has_blob(&d).await? {
        return Ok(OwnManifestHere::BytesNotHeld);
    }
    Ok(match holding_keys_in_force(dir, row, &d, &[]).await? {
        Some(h) if h.keys.contains(me) => OwnManifestHere::InForce,
        _ => OwnManifestHere::Owed(d),
    })
}

/// v63.4.0 -- **the manifest rows naming the blob at `sha` under which the
/// node key `me` has a `here` in force** ([`holding_keys_in_force`], the
/// Kernel's reading): the receipts that would say this node holds the blob
/// after it is gone. Empty where there is none.
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn own_manifest_heres<D>(
    dir: &D,
    me: &Key,
    sha: &[u8; 32],
) -> Result<Vec<RowId>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Vec::new();
    // The cheap look first: a key that has signed no `here` for the blob
    // has none in force, and the Kernel's reading is not asked.
    if !own_receipts(dir, me, sha)
        .await?
        .iter()
        .any(|(here, _)| *here)
    {
        return Ok(out);
    }
    for row in manifest_rows_naming(dir, sha).await? {
        if holding_keys_in_force(dir, &row, sha, &[])
            .await?
            .is_some_and(|h| h.keys.contains(me))
        {
            out.push(row);
        }
    }
    Ok(out)
}

/// v63.4.0 (CC 3.1.3.3) -- **the digest of the blob the manifest row `row`
/// names, where this node does not hold it.** `None` where `row` is no held
/// manifest row the blob gates read, and where the bytes at its digest are
/// held (this node's own copy, or bytes another kept row names). The look
/// that comes before a node ends its own receipt for a blob it has cut:
/// reads the row and the blob store, no receipt.
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn manifest_blob_not_held<D>(
    dir: &D,
    row: &RowId,
) -> Result<Option<[u8; 32]>, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    if manifest_row_kind(dir, row).await?.is_none() {
        return Ok(None);
    }
    let Some(FileRow {
        address: FileAddress::Digest(d),
        ..
    }) = file_row_of(dir, row).await?
    else {
        return Ok(None);
    };
    Ok((!dir.has_blob(&d).await?).then_some(d))
}

/// v63.4.0 -- **are `bytes` the manifest of the manifest row `row`?** Verify's
/// check of a blob against the row, the one both manifest doors keep bytes
/// by ([`put_for_build_row`], [`put_for_tree_row`]): its length, its SHA-256,
/// its decoding, and the project, version and target the row names. `false`
/// for bytes that came in under another row and are not this row's manifest,
/// and for a row that is no held manifest row read as valid. Reads no store
/// but the row.
///
/// # Errors
/// A read failure.
pub(crate) async fn bytes_are_the_manifest<D>(
    dir: &D,
    row: &RowId,
    bytes: &[u8],
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::ask::file_trees::{seam, FILE_MANIFEST_MAX_BYTES};
    use ciris_verify_core::edition2::build_standing as bs;
    let Some(kind) = manifest_row_kind(dir, row).await? else {
        return Ok(false);
    };
    let TreeRead::Valid(t) = read_manifest_row(dir, row, kind).await? else {
        return Ok(false);
    };
    Ok(match kind {
        ManifestRowKind::Build => bs::check_blob(&t, bytes).is_ok(),
        // The bound comes first, as at the tree door.
        ManifestRowKind::Tree => {
            bytes.len() <= FILE_MANIFEST_MAX_BYTES && seam::check_blob(&t, bytes).is_ok()
        }
    })
}

/// v63.4.0 -- [`bytes_are_the_manifest`] of the blob this node holds at
/// `digest`; `false` where it holds none.
///
/// # Errors
/// A read failure.
pub(crate) async fn held_bytes_are_the_manifest<D>(
    dir: &D,
    row: &RowId,
    digest: &[u8; 32],
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Some(bytes) = get(dir, digest).await? else {
        return Ok(false);
    };
    bytes_are_the_manifest(dir, row, &bytes).await
}

/// v63.4.0 -- **the instant this node stamps its next receipt for the blob
/// at `sha`**: `now_ms`, or one millisecond after the latest receipt the key
/// `me` has signed for that digest (either state, at any placement) where
/// that is later ([`stamp_after`]). A key's receipts for a blob are read in
/// the order of their stamps (the Kernel's `blob::held_here`: a `none`
/// stamped at or after a `here` ends it), so a node's later receipt is never
/// stamped before its earlier one, also where its clock has gone back. The
/// statement door refuses a stamp further ahead of the node's clock than its
/// tolerance (CC 2.6.7), so across a longer step back nothing is signed
/// until the clock is within the tolerance of the last receipt.
///
/// # Errors
/// [`BlobPlaneError`] for a failed read.
pub(crate) async fn own_receipt_stamp<D>(
    dir: &D,
    me: &Key,
    sha: &[u8; 32],
    now_ms: u64,
) -> Result<u64, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let last = own_receipts(dir, me, sha)
        .await?
        .into_iter()
        .map(|(_, at)| at)
        .max();
    Ok(stamp_after(now_ms, last))
}

/// **Has the node key `me` said that it does not hold the blob at `sha`?** Its last receipt
/// for the blob says so, and none of its `here` is in force.
/// An eviction that was cut between its `none` and its delete leaves this
/// ([`crate::ask::tree_cache::finish_cut`]).
///
/// # Errors
/// [`BlobPlaneError`].
pub(crate) async fn said_not_held<D>(
    dir: &D,
    me: &Key,
    sha: &[u8; 32],
) -> Result<bool, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let last = own_receipts(dir, me, sha).await?;
    let last = last.into_iter().max_by_key(|(here, at)| (*at, !*here));
    Ok(last.is_some_and(|(here, _)| !here) && own_manifest_heres(dir, me, sha).await?.is_empty())
}

/// Every held receipt the key `me` signed for the blob at `sha`, at any
/// placement and in force or not: whether it says `here`, and its stamp.
/// Read by the address a receipt is stored under (its one digest), each as
/// the gates read a receipt ([`PCustody::of`]).
async fn own_receipts<D>(
    dir: &D,
    me: &Key,
    sha: &[u8; 32],
) -> Result<Vec<(bool, crate::present::Ms)>, BlobPlaneError>
where
    D: FederationDirectory + ?Sized,
{
    let at = rows::digest_address(sha);
    let mut out = Vec::new();
    for id in rows::rows_at_address(dir, &custody_family(), &at).await? {
        let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let Some(c) = PCustody::of(&r, false) else {
            continue;
        };
        if c.holder == *me && c.digest == Some(*sha) {
            out.push((c.here, c.instant));
        }
    }
    Ok(out)
}

/// `now_ms`, or one millisecond after `last` where that is later. A `here`
/// stamped at the instant of a `none` is ended by it (the Kernel reads a tie
/// for the `none`), so the next receipt is stamped strictly after the last.
fn stamp_after(now_ms: u64, last: Option<crate::present::Ms>) -> u64 {
    let after = last
        .and_then(|l| u64::try_from(l).ok())
        .map_or(0, |l| l.saturating_add(1));
    now_ms.max(after)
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
    // a file at its manifest digest and size, its bytes a blob. v63.4.0
    // (CIRISServer#1074): a build manifest row the same.
    if manifest_row_kind(dir, row).await?.is_some() {
        let Some(FileRow {
            address: FileAddress::Digest(d),
            size,
            ..
        }) = file_row_of(dir, row).await?
        else {
            return Err(BlobPlaneError::Waiting { lacks: vec![*row] });
        };
        return Ok(crate::ask::produce::manifest_custody_ack(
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

#[cfg(test)]
mod receipt_stamp_tests {
    use super::stamp_after;

    #[test]
    fn a_first_receipt_is_stamped_now() {
        assert_eq!(stamp_after(1_000, None), 1_000);
    }

    #[test]
    fn a_receipt_is_stamped_now_where_the_last_is_earlier() {
        assert_eq!(stamp_after(1_000, Some(999)), 1_000);
        assert_eq!(stamp_after(1_000, Some(0)), 1_000);
        // an instant before the epoch is no later instant
        assert_eq!(stamp_after(1_000, Some(-5)), 1_000);
    }

    #[test]
    fn a_receipt_is_stamped_after_the_last_where_the_clock_is_not_past_it() {
        // the same millisecond: a tie would be read for the `none`
        assert_eq!(stamp_after(1_000, Some(1_000)), 1_001);
        // the clock went back
        assert_eq!(stamp_after(1_000, Some(61_000)), 61_001);
        assert_eq!(stamp_after(0, Some(i64::MAX)), 9_223_372_036_854_775_808);
    }
}

#[cfg(test)]
mod manifest_kind_tests {
    use super::{manifest_kind, ManifestRowKind};
    use ciris_verify_core::cde::Value;
    use ciris_verify_core::namespace_match::family_id;

    fn payload(members: &[&str]) -> Value {
        Value::Map(
            members
                .iter()
                .map(|m| (Value::Text((*m).to_owned()), Value::Map(Vec::new())))
                .collect(),
        )
    }

    #[test]
    fn the_family_decides_the_kind() {
        let build = family_id(crate::ask::builds::BUILD_MANIFEST_FAMILY);
        let tree = family_id(crate::ask::file_trees::FILE_MANIFEST_FAMILY);
        assert_eq!(
            manifest_kind(&build, &payload(&["build"])),
            Some(ManifestRowKind::Build)
        );
        assert_eq!(
            manifest_kind(&tree, &payload(&["tree"])),
            Some(ManifestRowKind::Tree)
        );
        // a member of the other family's name does not move the row
        assert_eq!(
            manifest_kind(&build, &payload(&["build", "tree"])),
            Some(ManifestRowKind::Build)
        );
        assert_eq!(
            manifest_kind(&tree, &payload(&["build", "tree"])),
            Some(ManifestRowKind::Tree)
        );
    }

    #[test]
    fn a_row_without_its_familys_descriptor_is_no_manifest_row() {
        let build = family_id(crate::ask::builds::BUILD_MANIFEST_FAMILY);
        let tree = family_id(crate::ask::file_trees::FILE_MANIFEST_FAMILY);
        // a retraction in the family
        assert_eq!(manifest_kind(&build, &payload(&[])), None);
        assert_eq!(manifest_kind(&build, &payload(&["tree"])), None);
        assert_eq!(manifest_kind(&tree, &payload(&["build"])), None);
        // a row of any other family, whatever it carries
        assert_eq!(
            manifest_kind(super::FILE_FAMILY, &payload(&["build", "tree"])),
            None
        );
    }
}
