//! v62.0.3 (CC 2.6.1.10) — **blind members are minted as disclosures and held
//! on the bytes plane.**
//!
//! "The statement replicates with its commitment and without its
//! disclosures. The set is held on the bytes plane and fetched on demand",
//! under the reading that governs the object's bytes, and is "presented in
//! `sd_claims` only to one who may see it". Erasure is a bytes-plane
//! tombstone and alters no signed byte; the row id never changes.
//!
//! - **Held without them.** The store keeps a statement with its commitment
//!   only (`edition2::receipts::held_bytes` takes `sd_claims` off), so what
//!   is replicated never carries a disclosure.
//! - **Kept** ([`keep`]): each disclosure a held row's statement presented,
//!   opened against the row's payload by CIRISVerify
//!   (`edition2::disclosure::open`), is kept on the bytes plane at its own
//!   address, the SHA-256 the payload carries.
//! - **Fetched** ([`fetch`]): a row's disclosures go to a peer only where the
//!   Kernel places the row for that peer ([`crate::ask::audience::may_receive`]);
//!   persist keeps no rule of its own. [`present`] puts them in `sd_claims`.
//! - **Erased** ([`erase`]): one tombstone header and a bytes-plane tombstone
//!   per disclosure, then the bytes are deleted. The statement, its row id and
//!   its verdict are unchanged (Verify reads an undisclosed digest as fine);
//!   a later offer of the same bytes is refused at the write.
//!
//! Who may erase is the caller's to have decided (a subject request or a
//! purge, the family's erasure route); persist records the route it is given.

use ciris_verify_core::cde::Value;
use sha2::{Digest, Sha256};

use crate::ask::audience::{may_receive, AudienceError, MayReceive};
use crate::ask::rows::{self, Loaded};
use crate::federation::blobs::{BlobBody, BlobError};
use crate::federation::edition2::names::RowId;
use crate::federation::erasable::{self, digest_of, DisclosureDigest, DisclosureSet};
use crate::federation::steward_purge::{self as sp, PurgeExecution, PurgePlane, PurgeTombstone};
use crate::federation::{BlobStorage, FederationDirectory};
use crate::present::Key;

/// The `legal_basis` column of a disclosure erasure's tombstone header.
pub const DISCLOSURE_ERASURE_BASIS: &str = "disclosure_erasure";
/// The `kind` member of a disclosure erasure's notice.
pub const NOTICE_KIND: &str = "disclosure_erasure";

/// Errors of the disclosure reads and writes.
#[derive(Debug, thiserror::Error)]
pub enum DisclosureError {
    /// A held-row read failed.
    #[error("disclosures: row read: {0}")]
    Rows(#[from] rows::Error),
    /// The audience read failed.
    #[error("disclosures: audience: {0}")]
    Audience(#[from] AudienceError),
    /// The byte store failed.
    #[error("disclosures: store: {0}")]
    Store(#[from] BlobError),
    /// A directory read or write failed.
    #[error("disclosures: directory: {0}")]
    Directory(#[from] crate::federation::Error),
}

/// What [`keep`] did with a statement's disclosures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeepOutcome {
    /// The statement presented none.
    NoDisclosures,
    /// The statement's row is not held here: nothing kept.
    NoRow,
    /// The disclosures do not open against the row's payload (Verify's
    /// label): nothing kept.
    NotOpened(String),
    /// The row's scope places its bytes under a sealed tier this plane does
    /// not seal here (`self`, `family`): nothing kept. The scope.
    SealedScope(String),
    /// Each disclosure, by digest: kept, already held, or refused because a
    /// tombstone erased it.
    Kept {
        /// Newly kept.
        stored: Vec<DisclosureDigest>,
        /// Already held.
        held: Vec<DisclosureDigest>,
        /// Erased earlier: a tombstone refuses them.
        erased: Vec<DisclosureDigest>,
    },
}

/// The row's cohort scope, as `ask::blobs` reads a file row's.
fn scope_of(payload: &Value) -> String {
    payload
        .get_text("cohort_scope")
        .and_then(Value::as_text)
        .unwrap_or("community")
        .to_owned()
}

/// **Keep the disclosures `statement` presents**, on the bytes plane, for
/// its held row. Called after the statement door admitted it.
///
/// # Errors
/// [`DisclosureError`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn keep<D>(dir: &D, statement: &[u8]) -> Result<KeepOutcome, DisclosureError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    use crate::federation::blobs::StorageFloor;
    use crate::federation::types::cohort_scope::CryptoTier;

    let Some((_, set)) = erasable::split(statement) else {
        return Ok(KeepOutcome::NoDisclosures);
    };
    if set.is_empty() {
        return Ok(KeepOutcome::NoDisclosures);
    }
    let Some(row) = RowId::of_statement(statement) else {
        return Ok(KeepOutcome::NoRow);
    };
    let Loaded::Row(p) = rows::load_row(dir, &row).await? else {
        return Ok(KeepOutcome::NoRow);
    };
    let Some(payload) = p.payload.as_ref() else {
        return Ok(KeepOutcome::NoRow);
    };
    let claims: Vec<Value> = set
        .disclosures
        .iter()
        .map(|d| Value::Bytes(d.clone()))
        .collect();
    if let Err(i) = ciris_verify_core::edition2::disclosure::open(payload, &claims) {
        return Ok(KeepOutcome::NotOpened(
            crate::federation::edition2::door::invalid_label(&i),
        ));
    }
    let scope = scope_of(payload);
    let floor = StorageFloor::resolved(CryptoTier::Plaintext);
    if floor.check_scope(&scope).is_err() {
        return Ok(KeepOutcome::SealedScope(scope));
    }
    let (mut stored, mut held, mut erased) = (Vec::new(), Vec::new(), Vec::new());
    for d in &set.disclosures {
        let sha = digest_of(d);
        if dir.has_blob(&sha).await? {
            held.push(sha);
            continue;
        }
        match crate::federation::blob_admit::store_blob_local_planned(
            dir,
            &sha,
            BlobBody::Inline(d.clone()),
            None,
            &scope,
            floor,
            None,
            None,
        )
        .await
        {
            Ok(()) => stored.push(sha),
            Err(BlobError::Purged { .. }) => erased.push(sha),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(KeepOutcome::Kept {
        stored,
        held,
        erased,
    })
}

/// What [`fetch`] answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fetched {
    /// The row's disclosures this node holds and has not erased (possibly
    /// none).
    Disclosed(DisclosureSet),
    /// The Kernel does not place the row for this peer.
    No,
    /// The row is not held or not presentable yet: it waits on these rows.
    Waiting(Vec<RowId>),
    /// The audience read does not answer for this row.
    Undecided(&'static str),
}

/// The disclosures held for `payload`'s digests (and those their disclosed
/// values carry), skipping any a tombstone names. Each is checked against
/// its address.
async fn held_disclosures<D>(dir: &D, payload: &Value) -> Result<DisclosureSet, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut pending = erasable::digests(payload);
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    while let Some(d) = pending.pop() {
        if !seen.insert(d) {
            continue;
        }
        if dir
            .purge_tombstoned(PurgePlane::Blob.as_str(), &hex::encode(d))
            .await?
            .is_some()
        {
            continue;
        }
        let Some(BlobBody::Inline(bytes)) = dir.get_blob(&d).await? else {
            continue;
        };
        let got: [u8; 32] = Sha256::digest(&bytes).into();
        if got != d {
            continue;
        }
        // A disclosed value may carry further blind members.
        if let Ok(Value::Array(a)) = ciris_verify_core::cde::decode(&bytes) {
            if let Some(v) = a.get(1) {
                pending.extend(erasable::digests(v));
            }
        }
        out.push(bytes);
    }
    Ok(DisclosureSet { disclosures: out })
}

/// **May `peer` (a node key) be given row `row`'s disclosures, and which?**
/// Only where the Kernel places the row for the peer
/// ([`crate::ask::audience::may_receive`]); then every disclosure this node
/// holds for it and has not erased. Asked on every request; never cached.
///
/// # Errors
/// [`DisclosureError`].
pub async fn fetch<D>(dir: &D, peer: &Key, row: &RowId) -> Result<Fetched, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    match may_receive(dir, row, peer).await? {
        MayReceive::Yes => {}
        MayReceive::No => return Ok(Fetched::No),
        MayReceive::Waiting { lacks } => return Ok(Fetched::Waiting(lacks)),
        MayReceive::Undecided { why } => return Ok(Fetched::Undecided(why)),
    }
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(Fetched::Waiting(vec![*row]));
    };
    let Some(payload) = p.payload.as_ref() else {
        return Ok(Fetched::Disclosed(DisclosureSet::default()));
    };
    Ok(Fetched::Disclosed(held_disclosures(dir, payload).await?))
}

/// **A held statement presented with `disclosures`** in `sd_claims`: what a
/// peer that may see them is given. `None` for bytes that are no statement.
#[must_use]
pub fn present(statement: &[u8], disclosures: &DisclosureSet) -> Option<Vec<u8>> {
    erasable::with_disclosures(statement, &disclosures.disclosures)
}

/// The erasure route of the family whose row is erased (CC 2.6.1.10): a
/// subject request or a purge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErasureRoute {
    /// The subject's request.
    SubjectRequest,
    /// A purge.
    Purge,
}

impl ErasureRoute {
    /// The notice's `route` member.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SubjectRequest => "subject_request",
            Self::Purge => "purge",
        }
    }
}

/// An erasure of a row's disclosures, as its caller states it.
#[derive(Clone, Debug)]
pub struct Erasure<'a> {
    /// The route that authorised it.
    pub route: ErasureRoute,
    /// The requester (an identity-ref), recorded as the header's claimant.
    pub claimant: &'a str,
    /// The node recording it (its derived federation key id).
    pub executed_by: &'a str,
    /// The instant it executes.
    pub at: chrono::DateTime<chrono::Utc>,
}

/// What [`erase`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Erased {
    /// The row is not held here.
    NoRow,
    /// The row carries no blind member.
    NothingBlind,
    /// Tombstoned under `notice_id`: every digest the row (and its held
    /// disclosures) carries; `deleted` of them had bytes held here.
    Tombstoned {
        /// The tombstone header's notice id.
        notice_id: String,
        /// The digests tombstoned.
        digests: Vec<DisclosureDigest>,
        /// How many held disclosures were deleted.
        deleted: usize,
    },
}

/// **Erase row `row`'s disclosures**: one tombstone header (basis
/// [`DISCLOSURE_ERASURE_BASIS`], finalized at once) and a bytes-plane
/// tombstone per digest, then the held bytes are deleted. No signed byte is
/// touched: the row, its statements and its id stay, and still verify.
///
/// # Errors
/// [`DisclosureError`].
pub async fn erase<D>(dir: &D, row: &RowId, e: &Erasure<'_>) -> Result<Erased, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(Erased::NoRow);
    };
    let Some(payload) = p.payload.as_ref() else {
        return Ok(Erased::NothingBlind);
    };
    // Every digest the payload carries, and those of disclosures held (a
    // disclosed value may carry further blind members).
    let mut digests: Vec<DisclosureDigest> = erasable::digests(payload);
    digests.extend(held_disclosures(dir, payload).await?.digests());
    digests.sort_unstable();
    digests.dedup();
    if digests.is_empty() {
        return Ok(Erased::NothingBlind);
    }
    let hexes: Vec<String> = digests.iter().map(hex::encode).collect();
    let notice = serde_json::json!({
        "kind": NOTICE_KIND,
        "route": e.route.as_str(),
        "row": row.hex(),
        "digests": hexes,
    });
    let notice_jcs = notice.to_string();
    let notice_id = hex::encode(Sha256::digest(notice_jcs.as_bytes()));
    let mut record_ids: Vec<String> = hexes
        .iter()
        .map(|h| format!("{}:{h}", PurgePlane::Blob.as_str()))
        .collect();
    record_ids.sort();
    let tombstones: Vec<PurgeTombstone> = hexes
        .iter()
        .map(|h| {
            let id = format!("{}:{h}", PurgePlane::Blob.as_str());
            PurgeTombstone {
                notice_id: notice_id.clone(),
                ordinal: record_ids.iter().position(|r| *r == id).unwrap_or(0) as u64,
                plane: PurgePlane::Blob,
                record_ref: h.clone(),
                derived_from: Some(row.hex()),
            }
        })
        .collect();
    let execution = PurgeExecution {
        notice_id: notice_id.clone(),
        selection_digest: sp::selection_digest(&record_ids),
        claimant_key_id: e.claimant.to_owned(),
        legal_basis: DISCLOSURE_ERASURE_BASIS.to_owned(),
        record_count: record_ids.len() as u64,
        notice_jcs,
        cosignatures_json: "[]".to_owned(),
        executed_by: e.executed_by.to_owned(),
        origin: sp::origin::LOCAL.to_owned(),
        executed_at: e.at,
        admitted_at: e.at,
        finalized_at: Some(e.at),
    };
    // The tombstone first: a re-offer of the bytes is refused from here on,
    // and a fetch skips them even before they are deleted.
    dir.put_erasure_execution(&execution, &tombstones).await?;
    let mut deleted = 0;
    for d in &digests {
        if dir.delete_blob(d).await? {
            deleted += 1;
        }
    }
    Ok(Erased::Tombstoned {
        notice_id,
        digests,
        deleted,
    })
}
