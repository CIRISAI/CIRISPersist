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
//! - **Kept** ([`keep`], [`keep_set`]): each disclosure that opens against
//!   the row's payload (CIRISVerify's `edition2::disclosure::open`) is kept,
//!   unless a tombstone stands for its digest or this node holds an admitted
//!   withdrawal of the row; the presenter must be in the row's audience. A
//!   commons or community row's disclosure is kept at its digest; a `self` /
//!   `family` row's is sealed under a fresh content DEK whose self-retention
//!   grant rides the at-rest grant table, at the envelope's own address, the
//!   relation recorded in `disclosure_seals` (V301). The digest is always
//!   over the plain bytes and is checked after opening.
//! - **Fetched** ([`fetch`]): a row's disclosures go to a peer only where the
//!   Kernel places the row for that peer ([`crate::ask::audience::may_receive`]);
//!   persist keeps no rule of its own. Until the Kernel's blob gates read a
//!   statement's blind digest as naming its bytes (`FileRow::names_digest`,
//!   Kernel 0.6.10), the audience check is the whole gate. A `self` /
//!   `family` row's disclosures are served to NO peer
//!   ([`Fetched::NotHeld`]) until the recipients' `key_grant:content:v1`
//!   grants exist: being in a row's audience as a holder is not being a
//!   reader. They are sealed at rest and opened only locally. [`present`]
//!   puts disclosures in `sd_claims`; [`statement_for_peer`] presents a set
//!   of at most [`PRESENTED_SET_MAX`] bytes beside its statement to a peer
//!   given it.
//! - **Wanted** ([`disclosures_wanted_since`]): a late reader's bounded feed
//!   of the rows held without a disclosure it may now read; an erased set
//!   never arrives, so a row a tombstone names is left out.
//! - **Cut** ([`cut_if_withdrawn`], [`cut_disclosures_for`]): an admitted
//!   takedown or steward-purge notice taking down a row's content makes this
//!   node write a bytes-plane tombstone per digest the row commits to, under
//!   a LOCAL header naming the act it executed, and delete the bytes. An
//!   admitted `withdraws` of the row (whoever's, as the Kernel's
//!   `withdraws::admits` reads it) does so as the row's family's
//!   `descends_on_withdrawal` cell reads (CC 6.1.5, [`descent_of`]):
//!   `bytes_and_words` and `row` drop the disclosures; `nothing` drops
//!   nothing, and a later presentation is kept. A `recants` cuts nothing. The statement, its row
//!   id and its verdict are unchanged (Verify reads an undisclosed digest as
//!   fine).

use std::collections::{BTreeMap, BTreeSet};

use ciris_verify_core::cde::Value;
use sha2::{Digest, Sha256};

use crate::ask::audience::{may_receive, AudienceError, MayReceive};
use crate::ask::rows::{self, Loaded};
use crate::ask::withdrawals::PAST_LIMIT;
use crate::federation::blobs::{BlobBody, BlobError};
use crate::federation::edition2::names::RowId;
use crate::federation::erasable::{self, digest_of, DisclosureDigest, DisclosureSet};
use crate::federation::namespace::family_table::WithdrawalDescent;
use crate::federation::steward_purge::{self as sp, PurgeExecution, PurgePlane, PurgeTombstone};
use crate::federation::{BlobStorage, FederationDirectory};
use crate::present::k5::{erasure, withdraws};
use crate::present::Key;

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
    /// Sealing or opening a disclosure at rest failed.
    #[error("disclosures: at rest: {0}")]
    AtRest(String),
    /// The person a node's key speaks for cannot be read: nothing is cut
    /// until it can.
    #[error("disclosures: the node's person is not readable: {0}")]
    Person(String),
    /// The row's disclosure set is being kept at this moment and was not kept
    /// in time: a wait, never "there is none". Ask again.
    #[error("disclosures: the row's set is still arriving here; ask again")]
    Arriving,
}

/// Test hook: the next `n` calls of [`cut_if_withdrawn`] fail.
#[cfg(any(test, feature = "test-anchor"))]
static FAIL_NEXT_CUTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Makes the next `n` calls of [`cut_if_withdrawn`] fail, so a test can show
/// that a withdrawal still deletes when the first cut fails.
#[cfg(any(test, feature = "test-anchor"))]
#[doc(hidden)]
pub fn fail_next_cuts(n: u32) {
    FAIL_NEXT_CUTS.store(n, std::sync::atomic::Ordering::SeqCst);
}

/// Who presents a disclosure set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presenter<'a> {
    /// This node's own host (a statement it admits through its own door).
    Local,
    /// A peer node, by its key.
    Peer(&'a Key),
    /// Not known (a replicated statement that carried `sd_claims`).
    Unknown,
}

/// What [`keep`] did with a statement's disclosures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeepOutcome {
    /// The statement presented none.
    NoDisclosures,
    /// The statement's row is not held here: nothing kept.
    NoRow,
    /// The presenter is not in the row's audience (or is not known):
    /// nothing kept.
    NotInAudience,
    /// This node holds an admitted withdrawal of the row: nothing kept.
    Withdrawn,
    /// The disclosures do not open against the row's payload (Verify's
    /// label): nothing kept.
    NotOpened(String),
    /// The row's scope admits neither tier this plane keeps a disclosure at:
    /// nothing kept. The scope.
    NoTier(String),
    /// Each disclosure, by digest.
    Kept {
        /// Newly kept.
        stored: Vec<DisclosureDigest>,
        /// Already held.
        held: Vec<DisclosureDigest>,
        /// A tombstone stands for them: not kept.
        erased: Vec<DisclosureDigest>,
        /// Kept sealed (a `self` / `family` row).
        sealed: bool,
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

fn at_rest(e: impl std::fmt::Display) -> DisclosureError {
    DisclosureError::AtRest(e.to_string())
}

/// Whether a tombstone on the bytes `sha` keeps them back from the row `row`: a
/// purge's, or the cut of this row's own withdrawal (v63.8.0: never of another's,
/// [`crate::ask::takedown::kept_back`]). What takes the row down whole is asked
/// once for the row ([`is_down`]).
async fn tombstoned<D>(dir: &D, row: &RowId, sha: &[u8; 32]) -> Result<bool, DisclosureError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(crate::ask::takedown::kept_back(dir, row, sha)
        .await?
        .is_some())
}

/// v63.9.0 (CC 4.5.3) — whether the row `row`, of the payload `payload`, is taken
/// down here ([`crate::ask::takedown::down`]): it then gives nobody any of its
/// words, and none are taken in for it.
async fn is_down<D>(dir: &D, row: &RowId, payload: &Value) -> Result<bool, DisclosureError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(crate::ask::takedown::down(dir, row, Some(payload))
        .await?
        .is_some())
}

/// A blob-plane error as this lane's.
fn plane(e: crate::ask::blobs::BlobPlaneError) -> DisclosureError {
    use crate::ask::blobs::BlobPlaneError as Be;
    match e {
        Be::Rows(e) => DisclosureError::Rows(e),
        Be::Audience(e) => DisclosureError::Audience(e),
        Be::Store(e) => DisclosureError::Store(e),
        Be::Directory(e) => DisclosureError::Directory(e),
        e @ (Be::Waiting { .. } | Be::RoomUnresolved(_)) => DisclosureError::Person(e.to_string()),
    }
}

/// **Keep the disclosures `statement` presents**, for its held row.
///
/// # Errors
/// [`DisclosureError`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn keep<D>(
    dir: &D,
    statement: &[u8],
    presenter: Presenter<'_>,
) -> Result<KeepOutcome, DisclosureError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    let Some((_, set)) = erasable::split(statement) else {
        return Ok(KeepOutcome::NoDisclosures);
    };
    if set.is_empty() {
        return Ok(KeepOutcome::NoDisclosures);
    }
    let Some(row) = RowId::of_statement(statement) else {
        return Ok(KeepOutcome::NoRow);
    };
    keep_set(dir, &row, &set, presenter).await
}

/// **Keep `set` for row `row`** (CC 2.6.1.10, C21): kept when each opens
/// against a digest the row commits to, the presenter is in the row's
/// audience, no tombstone stands for the digest and this node holds no
/// admitted withdrawal of the row.
///
/// # Errors
/// [`DisclosureError`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn keep_set<D>(
    dir: &D,
    row: &RowId,
    set: &DisclosureSet,
    presenter: Presenter<'_>,
) -> Result<KeepOutcome, DisclosureError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    use crate::federation::at_rest_cascade as arc;
    use crate::federation::blobs::StorageFloor;
    use crate::federation::types::cohort_scope::CryptoTier;

    if set.is_empty() {
        return Ok(KeepOutcome::NoDisclosures);
    }
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(KeepOutcome::NoRow);
    };
    let Some(payload) = p.payload.as_ref() else {
        return Ok(KeepOutcome::NoRow);
    };
    match presenter {
        Presenter::Local => {}
        Presenter::Peer(k) => {
            if may_receive(dir, row, k).await? != MayReceive::Yes {
                return Ok(KeepOutcome::NotInAudience);
            }
        }
        Presenter::Unknown => return Ok(KeepOutcome::NotInAudience),
    }
    if cutting_withdrawal(dir, row).await?.is_some() {
        return Ok(KeepOutcome::Withdrawn);
    }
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
    let plain = StorageFloor::resolved(CryptoTier::Plaintext);
    let sealed_floor = StorageFloor::resolved(CryptoTier::InvisibleEncrypted);
    let sealed = if plain.check_scope(&scope).is_ok() {
        false
    } else if sealed_floor.check_scope(&scope).is_ok() {
        true
    } else {
        return Ok(KeepOutcome::NoTier(scope));
    };
    let (mut stored, mut held, mut erased) = (Vec::new(), Vec::new(), Vec::new());
    let down = is_down(dir, row, payload).await?;
    for d in &set.disclosures {
        let digest = digest_of(d);
        if down || tombstoned(dir, row, &digest).await? {
            erased.push(digest);
            continue;
        }
        if !sealed {
            // v63.5.0 (CC 3.1.3.3): the row the bytes came under is recorded,
            // so a file row that names them gives nobody the bytes.
            if dir.has_blob(&digest).await? {
                crate::ask::blobs::note_received_again(dir, row, &digest)
                    .await
                    .map_err(plane)?;
                held.push(digest);
                continue;
            }
            match crate::federation::blob_admit::store_blob_local_planned(
                dir,
                &digest,
                BlobBody::Inline(d.clone()),
                None,
                &scope,
                plain,
                None,
                None,
                crate::ask::takedown::passed_over(dir, Some(row), &digest).await?,
            )
            .await
            {
                Ok(()) => {
                    dir.note_blob_received(&digest, row).await?;
                    stored.push(digest);
                }
                Err(BlobError::Purged { .. }) => erased.push(digest),
                Err(e) => return Err(e.into()),
            }
            continue;
        }
        // v63.8.0 — a digest has one sealed copy, and that is every row's the
        // words came under, not the first one's alone. Where the copy is gone the
        // words are sealed anew, and the seal follows them.
        if let Some(address) = dir.disclosure_seal_of(&digest).await? {
            if dir.has_blob(&address).await? {
                crate::ask::blobs::note_received_again(dir, row, &address)
                    .await
                    .map_err(plane)?;
                held.push(digest);
                continue;
            }
        }
        // Sealed under a fresh content DEK; the digest is the AAD, so an
        // envelope lifted onto another digest does not open there.
        let dek = arc::fresh_dek().map_err(at_rest)?;
        let envelope = arc::seal(&dek, d, Some(&digest))
            .map_err(at_rest)?
            .to_bytes();
        let address: [u8; 32] = Sha256::digest(&envelope).into();
        match crate::federation::blob_admit::store_blob_local_planned(
            dir,
            &address,
            BlobBody::Inline(envelope),
            None,
            &scope,
            sealed_floor,
            None,
            None,
            crate::ask::takedown::passed_over(dir, Some(row), &address).await?,
        )
        .await
        {
            Ok(()) => {}
            Err(BlobError::Purged { .. }) => {
                erased.push(digest);
                continue;
            }
            Err(e) => return Err(e.into()),
        }
        dir.note_blob_received(&address, row).await?;
        let master = dir.load_or_init_content_master().await?;
        let wrapped = arc::wrap_dek_for_persist(&master, &dek).map_err(at_rest)?;
        dir.put_disclosure_seal(&digest, &address, &row.hex(), &wrapped, &scope)
            .await?;
        stored.push(digest);
    }
    Ok(KeepOutcome::Kept {
        stored,
        held,
        erased,
        sealed,
    })
}

/// Which of the bytes at a row's digests are meant.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Whose {
    /// Whatever this node holds there.
    Held,
    /// Only what came to this node as the row's own content
    /// ([`crate::ask::blobs::own_content`]): what a peer is given, and a host
    /// shows.
    Own,
    /// The same, whatever keeps it back now: what an act marks and a cut deletes.
    OwnToCut,
}

/// One disclosure's plain bytes for the row `row`, as this node holds them:
/// `None` where a tombstone keeps them back from the row (but for a cut), nothing
/// is held (or nothing of the row's own, `whose`), or what is held does not open to
/// bytes of this digest.
async fn disclosure_bytes<D>(
    dir: &D,
    row: &RowId,
    digest: &DisclosureDigest,
    whose: Whose,
) -> Result<Option<Vec<u8>>, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    use crate::federation::at_rest_cascade as arc;
    let heeds = whose != Whose::OwnToCut;
    if heeds && tombstoned(dir, row, digest).await? {
        return Ok(None);
    }
    if let Some(BlobBody::Inline(b)) = dir.get_blob(digest).await? {
        if whose != Whose::Held
            && !crate::ask::blobs::own_content(dir, row, digest)
                .await
                .map_err(plane)?
        {
            return Ok(None);
        }
        return Ok((digest_of(&b) == *digest).then_some(b));
    }
    let Some(address) = dir.disclosure_seal_of(digest).await? else {
        return Ok(None);
    };
    if (heeds && tombstoned(dir, row, &address).await?)
        || (whose != Whose::Held
            && !crate::ask::blobs::own_content(dir, row, &address)
                .await
                .map_err(plane)?)
    {
        return Ok(None);
    }
    let Some(BlobBody::Inline(env)) = dir.get_blob(&address).await? else {
        return Ok(None);
    };
    let Some((_, wrapped)) = dir
        .get_at_rest_grant(&address, arc::PERSIST_SELF_RECIPIENT)
        .await?
    else {
        return Ok(None);
    };
    let master = dir.load_or_init_content_master().await?;
    let dek = arc::unwrap_dek_for_persist(&master, &wrapped).map_err(at_rest)?;
    let envelope = arc::AtRestEnvelope::from_bytes(&env).map_err(at_rest)?;
    let plain = arc::open(&dek, &envelope, Some(digest)).map_err(at_rest)?;
    // The digest is over the plain bytes, checked after opening.
    Ok((digest_of(&plain) == *digest).then_some(plain))
}

/// The disclosures held for the digests of `payload`, the row `row`'s (and
/// those their disclosed values carry), whatever row they came with, skipping any a
/// tombstone keeps back from it: for a rule that reads what the row's signature
/// covers. What a peer is given and a host shows is [`own_disclosures`].
pub(crate) async fn held_disclosures<D>(
    dir: &D,
    row: &RowId,
    payload: &Value,
) -> Result<DisclosureSet, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    disclosures_of(dir, row, payload, Whose::Held).await
}

/// v63.8.0 — [`held_disclosures`], less any that did not come to this node as
/// the row `row`'s own content: a row that states the digest of another row's
/// words gives nobody those words.
async fn own_disclosures<D>(
    dir: &D,
    row: &RowId,
    payload: &Value,
) -> Result<DisclosureSet, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    disclosures_of(dir, row, payload, Whose::Own).await
}

async fn disclosures_of<D>(
    dir: &D,
    row: &RowId,
    payload: &Value,
    whose: Whose,
) -> Result<DisclosureSet, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut pending = erasable::digests(payload);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    if pending.is_empty() || (whose != Whose::OwnToCut && is_down(dir, row, payload).await?) {
        return Ok(DisclosureSet { disclosures: out });
    }
    while let Some(d) = pending.pop() {
        if !seen.insert(d) {
            continue;
        }
        let Some(bytes) = disclosure_bytes(dir, row, &d, whose).await? else {
            continue;
        };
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

/// **Row `row`'s payload as THIS node may read it** (CC 2.6.1.10): the held
/// payload with every disclosure this node holds for it put back in place
/// ([`erasable::opened`]). The local host's read of its own store, at every
/// scope: a `self` / `family` row's disclosures are opened with this node's
/// own at-rest key. Nothing here leaves the node; what a PEER is given is
/// [`fetch`] / [`statement_for_peer`], which ask the audience. v63.9.0: of the
/// words, both go by the row's own ([`crate::ask::blobs::own_content`]), so a row
/// that merely states the digest of somebody else's is not shown with them. Nor is a
/// small file that is taken down here shown with its bytes (CC 4.5.3): they are in the
/// row, and are left out of it.
///
/// A member whose disclosure this node does not hold, or whose tombstone
/// stands, stays blind (its digest only): the caller reads it as absent.
/// `None` when the row is not held, is not presentable, or carries no
/// payload.
///
/// # Errors
/// [`DisclosureError`].
pub async fn payload_opened<D>(dir: &D, row: &RowId) -> Result<Option<Value>, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(None);
    };
    let Some(payload) = p.payload.as_ref() else {
        return Ok(None);
    };
    let in_row = payload.get_text("body").and_then(|b| b.get_text("bytes"));
    let bare;
    let payload = if in_row.is_some()
        && crate::ask::takedown::withheld_row(dir, row)
            .await?
            .is_some()
    {
        bare = crate::ask::takedown::without_bytes(payload);
        &bare
    } else {
        payload
    };
    if !erasable::is_erasable(payload) {
        return Ok(Some(payload.clone()));
    }
    let set = own_disclosures(dir, row, payload).await?;
    Ok(Some(erasable::opened(payload, &set.disclosures)))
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
    /// A `self` / `family` row's disclosures, sealed: the envelope and the
    /// peer's own wrap of each DEK, for a peer the Kernel reads as a live
    /// recipient of the row's cohort that holds a `key_grant:content:v1`
    /// ([`crate::ask::content_grants::fetch_sealed`]). Never plaintext.
    Sealed(Vec<crate::ask::content_grants::SealedDisclosure>),
    /// A `self` / `family` row, and the peer holds no live grant: nothing
    /// leaves this node (bytes at those scopes leave sealed under a DEK the
    /// recipient was granted, or not at all).
    NotHeld,
}

/// Whether a row at `scope` keeps its disclosures sealed (its scope admits
/// no plaintext tier: `self`, `family`).
fn sealed_scope(scope: &str) -> bool {
    use crate::federation::blobs::StorageFloor;
    use crate::federation::types::cohort_scope::CryptoTier;
    StorageFloor::resolved(CryptoTier::Plaintext)
        .check_scope(scope)
        .is_err()
}

/// **May `peer` (a node key) be given row `row`'s disclosures, and which?**
/// Only where the Kernel places the row for the peer
/// ([`crate::ask::audience::may_receive`]), and never for a `self` /
/// `family` row ([`Fetched::NotHeld`]); then every disclosure this node
/// holds for it and has not erased. Asked on every request; never cached.
///
/// # Errors
/// [`DisclosureError`].
pub async fn fetch<D>(dir: &D, peer: &Key, row: &RowId) -> Result<Fetched, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    // At `self` / `family` the bytes leave sealed to a live grantee, or not
    // at all; asked before the audience, and never in clear.
    if let Loaded::Row(p) = rows::load_row_as_stored(dir, row).await? {
        if let Some(payload) = p.payload.as_ref() {
            use crate::federation::blobs::StorageFloor;
            use crate::federation::types::cohort_scope::CryptoTier;
            if StorageFloor::resolved(CryptoTier::Plaintext)
                .check_scope(&scope_of(payload))
                .is_err()
            {
                return Ok(
                    match crate::ask::content_grants::fetch_sealed(dir, peer, row)
                        .await
                        .map_err(|e| DisclosureError::AtRest(e.to_string()))?
                    {
                        Some(items) => Fetched::Sealed(items),
                        None => Fetched::NotHeld,
                    },
                );
            }
        }
    }
    match may_receive(dir, row, peer).await? {
        MayReceive::Yes => {}
        MayReceive::No => return Ok(Fetched::No),
        MayReceive::Waiting { lacks } => return Ok(Fetched::Waiting(lacks)),
        MayReceive::Undecided { why } => return Ok(Fetched::Undecided(why)),
    }
    let Loaded::Row(p) = rows::load_row_as_stored(dir, row).await? else {
        return Ok(Fetched::Waiting(vec![*row]));
    };
    let Some(payload) = p.payload.as_ref() else {
        return Ok(Fetched::Disclosed(DisclosureSet::default()));
    };
    // An admitted withdrawal ends serving: where the crate keeps the copy
    // (the signer's or a named party's own, `erasure::may_erase` `Keeps`)
    // its disclosures stay at `self` and are served to no one (CC 2.4.1.1).
    if admitted_withdrawal(dir, row).await?.is_some() {
        return Ok(Fetched::Disclosed(DisclosureSet::default()));
    }
    Ok(Fetched::Disclosed(
        own_disclosures(dir, row, payload).await?,
    ))
}

/// The most bytes a disclosure set's whole encoding (the `sd_claims` array)
/// may take to travel beside its statement; a larger set moves on the bytes
/// plane (CC 2.6.1.10, as a file's bytes do: CC 5.3).
pub const PRESENTED_SET_MAX: usize = 16_384;

/// **The statement of row `row` as `peer` (a node key) is sent it** (CC
/// 2.6.1.10): its held statement with its disclosure set presented in
/// `sd_claims` where the set's whole encoding is at most
/// [`PRESENTED_SET_MAX`] bytes and [`fetch`] gives the set to the peer (the
/// Kernel places the row for it; not a `self` / `family` row, whose set goes
/// only to a peer granted its key; no admitted withdrawal of the row held;
/// no tombstone standing). Otherwise the bare statement: a holder that is
/// not a reader is sent the statement without its set, and a larger set
/// moves on the bytes plane. `None` when no statement of the row is held.
///
/// # Errors
/// [`DisclosureError`].
pub async fn statement_for_peer<D>(
    dir: &D,
    peer: &Key,
    row: &RowId,
) -> Result<Option<Vec<u8>>, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Loaded::Row(p) = rows::load_row_as_stored(dir, row).await? else {
        return Ok(None);
    };
    // CIRISPersist#1368: a minor's public owner binding goes to the person's own
    // nodes alone, also where a stranger names the row. Read for that one family.
    if crate::ask::age_guard::is_public_binding(&p) {
        let minors = crate::ask::age_guard::minors_on_record(dir).await?;
        if crate::ask::age_guard::withheld(dir, &minors, row).await?
            && !matches!(may_receive(dir, row, peer).await?, MayReceive::Yes)
        {
            return Ok(None);
        }
    }
    let Some(first) = p.voices.first() else {
        return Ok(None);
    };
    let Some(bare) = dir.edition2_statement(&first.statement_id).await? else {
        return Ok(None);
    };
    presented_to(dir, peer, row, bare).await.map(Some)
}

/// Whether `statement` commits to a disclosure set that travels beside it (a
/// blind digest, and not a `self` / `family` row's).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) fn commits_to_a_set(statement: &[u8]) -> bool {
    crate::federation::edition2::liveness::statement_parts(statement).is_some_and(|(_, payload)| {
        !erasable::digests(&payload).is_empty() && !sealed_scope(&scope_of(&payload))
    })
}

/// `bare` (one held statement of `row`) as `peer` is sent it: with the row's
/// disclosure set in `sd_claims` where the set is small enough and the peer
/// may read it, else bare ([`statement_for_peer`]).
async fn presented_to<D>(
    dir: &D,
    peer: &Key,
    row: &RowId,
    bare: Vec<u8>,
) -> Result<Vec<u8>, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    if cutting_withdrawal(dir, row).await?.is_some() {
        return Ok(bare);
    }
    let Fetched::Disclosed(set) = fetch(dir, peer, row).await? else {
        return Ok(bare);
    };
    if set.is_empty() {
        return Ok(bare);
    }
    let encoded = ciris_verify_core::cde::encode(&Value::Array(
        set.disclosures
            .iter()
            .map(|d| Value::Bytes(d.clone()))
            .collect(),
    ));
    if encoded.len() > PRESENTED_SET_MAX {
        return Ok(bare);
    }
    Ok(present(&bare, &set).unwrap_or(bare))
}

/// **The statement `statement_id` as `peer` (a node key) is sent it** (CC
/// 2.6.1.10): one statement addressed by its STATEMENT id (the digest of its
/// signed bytes; a row can hold several, one per cosigner), presented as
/// [`statement_for_peer`] presents it (its disclosure set in `sd_claims` where
/// small enough and the peer may read it). Unlike the by-row door, which
/// sends a stranger the bare statement, this one sends the statement only to
/// a peer the Kernel places the row for ([`may_receive`] answers yes): for a
/// peer it does not place, an id not held, and a row that waits or is
/// undecided, the answer is the same `None`, so the id is no existence oracle.
/// A key record is a row the Kernel places at the commons, so it goes to any
/// peer; a genesis bundle voice (a signed object, not a row) is public and
/// goes to any peer; every other non-row statement is `None`.
///
/// # Errors
/// [`DisclosureError`] (a store read that fails: never a verdict on the id).
pub async fn statement_for_peer_by_statement<D>(
    dir: &D,
    statement_id: &[u8; 32],
    peer: &Key,
) -> Result<Option<Vec<u8>>, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Some(bare) = dir.edition2_statement(statement_id).await? else {
        return Ok(None);
    };
    let Some(row) = RowId::of_statement(&bare) else {
        // Not a row statement. A genesis bundle voice is a public signed
        // object, served to anyone (the serve rule's reading,
        // `federation::edition2::serve`: "signed objects (genesis bundle
        // voices) are public and always served"); any other non-row
        // statement has no audience reading in persist, so it is none.
        let is_bundle = crate::federation::edition2::liveness::statement_parts(&bare)
            .and_then(|(p, _)| p.get_int(16).and_then(Value::as_text).map(str::to_owned))
            .is_some_and(|t| t == crate::federation::edition2::genesis::GENESIS_BUNDLE_TYP);
        return Ok(is_bundle.then_some(bare));
    };
    if !matches!(may_receive(dir, &row, peer).await?, MayReceive::Yes) {
        return Ok(None);
    }
    presented_to(dir, peer, &row, bare).await.map(Some)
}

/// **The rows whose disclosures this node wants** (CC 2.6.1.10, a late
/// reader): a bounded scan of the held statements after `cursor`, in
/// statement-id order, at most `limit` of them. A row is listed when its
/// statement commits to a blind digest this node holds no disclosure for,
/// no tombstone stands for any digest it commits to (an erased set never
/// arrives), this node holds no admitted withdrawal of it, it is not a
/// `self` / `family` row, and the Kernel places it for `me`
/// ([`crate::ask::audience::may_receive`] answers yes). Each row is listed
/// once per page. The returned cursor is the last statement id scanned (the
/// given cursor when none was): pass it back to continue.
///
/// # Errors
/// [`DisclosureError`].
pub async fn disclosures_wanted_since<D>(
    dir: &D,
    me: &Key,
    cursor: Option<&[u8; 32]>,
    limit: u32,
) -> Result<(Vec<RowId>, Option<[u8; 32]>), DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let ids = dir.edition2_statement_ids_since(cursor, limit).await?;
    let mut next = cursor.copied();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for id_hex in ids {
        let mut id = [0u8; 32];
        if hex::decode_to_slice(&id_hex, &mut id).is_err() {
            continue;
        }
        next = Some(id);
        let Some(statement) = dir.edition2_statement(&id).await? else {
            continue;
        };
        let Some(row) = RowId::of_statement(&statement) else {
            continue;
        };
        // v63.4.0 — a row that commits to no blind digest wants none: read from
        // the bytes in hand, so a stranger's records are not loaded and proven.
        let blind = crate::federation::edition2::liveness::statement_parts(&statement)
            .is_some_and(|(_, payload)| !erasable::digests(&payload).is_empty());
        if !blind || !seen.insert(row) || wanted(dir, me, &row).await? != Some(true) {
            continue;
        }
        out.push(row);
    }
    Ok((out, next))
}

/// Whether `me` wants row `row`'s disclosures ([`disclosures_wanted_since`]);
/// `None` where the row is not held.
async fn wanted<D>(dir: &D, me: &Key, row: &RowId) -> Result<Option<bool>, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(None);
    };
    let Some(payload) = p.payload.as_ref() else {
        return Ok(Some(false));
    };
    if sealed_scope(&scope_of(payload)) {
        return Ok(Some(false));
    }
    let digests = erasable::digests(payload);
    let mut missing = false;
    for d in &digests {
        if tombstoned(dir, row, d).await? {
            return Ok(Some(false));
        }
        // Words held for another row are not asked for again under this one: a
        // peer of an earlier version would give them to whoever states their
        // digest, and they would then count as having come with this row.
        if !missing && disclosure_bytes(dir, row, d, Whose::Held).await?.is_none() {
            missing = true;
        }
    }
    if !missing || cutting_withdrawal(dir, row).await?.is_some() {
        return Ok(Some(false));
    }
    Ok(Some(matches!(
        may_receive(dir, row, me).await?,
        MayReceive::Yes
    )))
}

/// **A held statement presented with `disclosures`** in `sd_claims`: what a
/// peer that may see them is given. `None` for bytes that are no statement.
#[must_use]
pub fn present(statement: &[u8], disclosures: &DisclosureSet) -> Option<Vec<u8>> {
    erasable::with_disclosures(statement, &disclosures.disclosures)
}

// ── the withdrawal, as the Kernel reads it ───────────────────────────────

/// A row as `withdraws::admits` reads it.
struct WRow {
    id: RowId,
    signer: Key,
    subjects: Vec<Key>,
    /// A withdrawal's `refs.head` (rule 5); `None` on a target.
    head: Option<RowId>,
    /// The target's signer is an agent key (rule 5).
    agent: bool,
    /// The target's family as held: presented so the crate reads the
    /// family model's descent and kept cells (`None` on a withdrawal).
    family: Option<String>,
    /// The target's selectors for the kept table's per-selector cells
    /// ([`crate::present::selectors`]); empty on a withdrawal.
    selectors: Vec<String>,
}

impl withdraws::WithdrawRow for WRow {
    type Id = RowId;
    type Key = Key;
    fn id(&self) -> &RowId {
        &self.id
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
    fn subjects(&self) -> &[Key] {
        &self.subjects
    }
    fn agent(&self) -> bool {
        self.agent
    }
    fn head(&self) -> Option<&RowId> {
        self.head.as_ref()
    }
    fn family(&self) -> Option<&str> {
        self.family.as_deref()
    }
    fn selectors(&self) -> &[String] {
        &self.selectors
    }
}

/// The one thing the rules ask of the past here: whether the withdrawal's head
/// stands in the target's (rule 5, an agent's owner). No other row is placed.
/// No delegation or proxy is presented, so rules 3 and 4 ask nothing.
struct HeadPast {
    /// The head, where the target's past has it.
    head: Option<RowId>,
    target: RowId,
}

impl crate::present::k5::conferral::Past<RowId> for HeadPast {
    fn in_past(&self, a: &RowId, b: &RowId) -> Result<bool, RowId> {
        Ok(self.head.as_ref() == Some(a) && self.target == *b)
    }
}

/// **The admitted withdrawal of `row` this node holds, if any**: a held
/// `withdraws` naming it as `refs.target` that the Kernel's
/// `withdraws::admits` admits, with its signer. A `recants` is not read.
///
/// The readings presented: rule 1 (the same key, or a key of the same
/// person), rule 2 (a key the target names in `subject_key_ids`, by person;
/// an affiliation's key barred), the family model's kept list
/// (`withdraws::kept`, over the target's family and selectors), rule 5 (an
/// agent's owner at the withdrawal's head). Rules 3 and 4 (proxies, delegates)
/// are presented as none.
///
/// # Errors
/// [`DisclosureError`].
pub async fn admitted_withdrawal<D>(
    dir: &D,
    row: &RowId,
) -> Result<Option<(RowId, Key)>, DisclosureError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(Box::pin(withdrawal_reading(dir, row, None))
        .await?
        .unwrap_or_default()
        .map(|(w, signer, _)| (w, signer)))
}

/// What [`withdrawal_reading`] answers: the withdrawal that counts with its
/// signer and the crate's erasure answer; `None` where none does; `Err` names
/// the rows it lacks to tell.
pub(crate) type WithdrawalReading =
    Result<Option<(RowId, Key, Option<erasure::Erase<RowId>>)>, Vec<RowId>>;

/// [`admitted_withdrawal`], and with `node` (this holder's key) the crate's
/// `erasure::may_erase` for that withdrawal at `node`'s copy (CC 2.4.1.1,
/// CC 6.1.5; kernel 0.6.10): the family's descent, or `Keeps` for the
/// signer's or a named party's own copy. One withdrawal that counts is the
/// answer, whatever another waits on.
pub(crate) async fn withdrawal_reading<D>(
    dir: &D,
    row: &RowId,
    node: Option<&Key>,
) -> Result<WithdrawalReading, DisclosureError>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(t) = rows::load_row(dir, row).await? else {
        return Ok(Ok(None));
    };
    // v63.8.0 — what an agent forgets, every place it runs in forgets: no copy
    // of its records is its own (CC 2.4.1.1: such a copy MAY be kept, and "gives
    // way to every duty to delete"). So it is asked for a holder who is nobody.
    let nobody = Key::new();
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    let of_an_agent = super::agent_records::is_record(&t);
    // Without a store there are no records.
    #[cfg(not(any(feature = "postgres", feature = "sqlite")))]
    let of_an_agent = false;
    let node = node.map(|n| if of_an_agent { &nobody } else { n });
    // Whose a key is, is asked in the room of the row.
    let room = crate::ask::seats::room_of_row(&t);
    let mut lacks: Vec<RowId> = Vec::new();
    let subjects: Vec<Key> = t
        .payload
        .as_ref()
        .and_then(|p| p.get_text("subject_key_ids"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_text)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut target = WRow {
        id: *row,
        signer: t.signer.clone(),
        subjects: subjects.clone(),
        head: None,
        agent: false,
        family: Some(crate::present::audience::registry_pattern(&t.family)),
        selectors: crate::present::selectors::selectors_of(&t),
    };
    // A withdrawal whose parties cannot be read yet does not stop the reading
    // of the others: one admitted withdrawal is enough, whatever else waits.
    let mut first_wait: Option<DisclosureError> = None;
    'withdrawals: for w in crate::ask::withdrawals::withdrawals_naming(dir, row).await? {
        let id = w.id;
        if w.row_type != "withdraws" {
            continue;
        }
        // One question first, the one every reading of a withdrawal asks: does
        // it count ([`crate::ask::withdrawals::withdrawn_over`])? One that does
        // not deletes nothing; one that cannot be told yet is waited on.
        let between = match Box::pin(crate::ask::withdrawals::read_over(
            dir,
            &t,
            std::slice::from_ref(&w),
        ))
        .await?
        {
            Ok(Some((_, between))) => between,
            Ok(None) => continue,
            Err(wait) => {
                if !lacks.contains(&wait.0) {
                    lacks.push(wait.0);
                }
                continue;
            }
        };
        // Rule 5: an agent's row may be withdrawn by its owner, read at the
        // withdrawal's head as `withdrawn_over` reads it.
        let target_identity = between.target.clone().unwrap_or_else(|| t.signer.clone());
        target.agent = match crate::ask::admit::identity_types_of(dir, &target_identity).await {
            Ok(types) => types.is_some_and(|ts| ts.iter().any(|x| x == "agent")),
            Err(e) => {
                first_wait.get_or_insert(DisclosureError::Person(e.to_string()));
                continue 'withdrawals;
            }
        };
        let head = w.refs.iter().find(|n| n.role == "head").map(|n| n.row);
        let mut owner_binding: Option<(Key, BTreeSet<RowId>)> = None;
        let mut past = HeadPast {
            head: None,
            target: *row,
        };
        if target.agent {
            if let Some(h) = head {
                past.head = match rows::past_of(dir, row, PAST_LIMIT).await {
                    Ok(p) => Some(h).filter(|h| p.rows.contains_key(h) || p.objects.contains(h)),
                    // As the first question reads it: no head is in it.
                    Err(rows::Error::PastLimit { .. }) => None,
                    Err(e) => return Err(e.into()),
                };
                match crate::ask::seats::live_binding_at_head(dir, &h, &t.signer).await {
                    Ok(read) => owner_binding = read,
                    Err(e) => {
                        first_wait.get_or_insert(DisclosureError::Person(e.to_string()));
                        continue 'withdrawals;
                    }
                }
            }
        }
        let wr = WRow {
            id,
            signer: w.signer.clone(),
            subjects: Vec::new(),
            head,
            agent: false,
            family: None,
            selectors: Vec::new(),
        };
        // The readings, gathered beforehand (the crate asks synchronously).
        let mut keys: BTreeSet<Key> = subjects.iter().cloned().collect();
        keys.insert(t.signer.clone());
        keys.insert(w.signer.clone());
        // The holder's own key is read too: a copy on another device of the
        // person who signed is that person's own copy.
        if let Some(n) = node.filter(|_| !of_an_agent) {
            keys.insert(n.clone());
        }
        // The target and the withdrawal are of the persons the reading above
        // found, also where a key has left that person's list since.
        let mut person: BTreeMap<Key, Key> = BTreeMap::new();
        if let Some(p) = between.by.get(&id) {
            person.insert(w.signer.clone(), p.clone());
        }
        if let Some(p) = between.target.as_ref().or(t.author.as_ref()) {
            person.insert(t.signer.clone(), p.clone());
        }
        let mut not_aff: BTreeMap<Key, bool> = BTreeMap::new();
        for k in &keys {
            let read = match person.get(k) {
                Some(p) => Ok(Some(p.clone())),
                None => crate::ask::seats::person_of_key_in(dir, k, room.as_deref()).await,
            };
            match read {
                Ok(Some(p)) => {
                    person.insert(k.clone(), p);
                }
                Ok(None) => {}
                // A key whose person cannot be read leaves the answer open:
                // nothing is cut until it can be.
                Err(e) => {
                    first_wait.get_or_insert(DisclosureError::Person(e.to_string()));
                    continue 'withdrawals;
                }
            }
            // The type of the identity the key speaks for: the person's when
            // the key is a device of one (a device added the normal way has
            // only the record its person issued), else the key's own.
            let mut types = None;
            for who in person.get(k).into_iter().chain(std::iter::once(k)) {
                types = match crate::ask::admit::identity_types_of(dir, who).await {
                    Ok(t) => t,
                    Err(e) => {
                        first_wait.get_or_insert(DisclosureError::Person(e.to_string()));
                        continue 'withdrawals;
                    }
                };
                if types.is_some() {
                    break;
                }
            }
            if types.is_none() && node != Some(k) {
                first_wait.get_or_insert(DisclosureError::Person(format!(
                    "the identity record of {k} is not held"
                )));
                continue 'withdrawals;
            }
            not_aff.insert(
                k.clone(),
                types.is_some_and(|ts| !ts.iter().any(|x| x == "affiliation")),
            );
        }
        // Asked in a block of its own: the closures it is asked through are
        // not `Sync`, and none may live across an await (hosts need this
        // future to be `Send`).
        let admitted = {
            let same = |a: &Key, b: &Key| {
                a == b || matches!((person.get(a), person.get(b)), (Some(x), Some(y)) if x == y)
            };
            let not_affiliation = |k: &Key| not_aff.get(k).copied().unwrap_or(false);
            let no_row = |_: &Key, _: &Key| -> Option<RowId> { None };
            let owner_at_head = |h: &RowId, a: &Key| -> Option<(Key, BTreeSet<RowId>)> {
                if *a != t.signer || head != Some(*h) {
                    return None;
                }
                owner_binding.clone()
            };
            let competing = |_: &Key| false;
            // The kept list is the Kernel's table, read through the target's family
            // and selectors (`withdraws::kept`); persist keeps no list of its own.
            let kept_list = |_: &RowId| false;
            let parties = withdraws::Parties {
                not_affiliation: &not_affiliation,
                same_person: &same,
                same_author: &same,
                proxy_live: &no_row,
                delegate_live: &no_row,
                owner_recovery: &no_row,
                owner_at_head: &owner_at_head,
                competing: &competing,
                kept: &kept_list,
            };
            withdraws::admits(&wr, &target, &past, &parties)
                .is_ok()
                .then(|| {
                    node.map(|n| {
                        erasure::may_erase(
                            &target,
                            &erasure::Act::Withdraws(&wr),
                            erasure::Plane::Row,
                            &past,
                            &parties,
                            n,
                            false,
                            false,
                        )
                    })
                })
        };
        if let Some(mut erase) = admitted {
            // The author's own copy (CC 3.3.6.4): one rule for the rows, the
            // files and the chunks, which all read the withdrawal here.
            if let (false, Some(n), Some(erasure::Erase::Erase(_))) = (of_an_agent, node, &erase) {
                use crate::ask::own_copy::{self, Decision, WaitsFor};
                let (author, by) = own_copy::persons(&t, &w, &between);
                match own_copy::decide(dir, row, &author, &by, n, true).await? {
                    Decision::Cut => {}
                    // The sweep counts a wait for the keys by itself.
                    Decision::Keeps(_) | Decision::Waits(WaitsFor::DeviceKeys) => {
                        erase = Some(erasure::Erase::Keeps);
                    }
                    // Not read yet is a wait, never a cut that went through.
                    Decision::Waits(WaitsFor::DeviceList(why)) => {
                        first_wait.get_or_insert(DisclosureError::Person(why));
                        continue 'withdrawals;
                    }
                }
            }
            return Ok(Ok(Some((id, w.signer.clone(), erase))));
        }
    }
    if let Some(e) = first_wait {
        // The answer is the unreadable person; the rows the other withdrawals
        // lack are said here, so a later reader sees what the row waited for.
        crate::ask::verdict_log::verdict(
            "withdrawn",
            Some(row),
            "waits",
            "a withdrawal's person cannot be read; the rows other withdrawals lack are listed",
            &lacks,
        );
        return Err(e);
    }
    Ok(if lacks.is_empty() {
        Ok(None)
    } else {
        Err(lacks)
    })
}

/// What [`cut_if_withdrawn`] and [`cut_disclosures_for`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cut {
    /// The row is not held here, or carries no blind member.
    Nothing,
    /// No admitted withdrawal of the row is held.
    NotWithdrawn,
    /// Whether a held withdrawal counts cannot be told yet: the rows it lacks.
    /// Nothing is dropped, and the cut is asked again once they are held.
    Waits(Vec<RowId>),
    /// An admitted withdrawal of the row is held, and the row's family
    /// descends `nothing` on withdrawal (its `descends_on_withdrawal`
    /// cell, or a family the table does not carry): the withdrawal changes
    /// standing only, and nothing is dropped.
    Stands,
    /// The whole row dropped (its family descends `row` on withdrawal):
    /// tombstoned under the local header `notice_id` (its disclosures on
    /// the bytes plane, its id on the attestation plane), its bytes and its
    /// statements deleted. The withdrawal `by` stays as the record.
    Dropped {
        /// The withdrawal's row id.
        by: String,
        /// The local header's notice id.
        notice_id: String,
        /// The digests the row committed to.
        digests: Vec<DisclosureDigest>,
        /// How many held blobs were deleted.
        deleted: usize,
        /// How many statements were deleted.
        statements: u64,
    },
    /// Tombstoned under the local header `notice_id`, naming the act `by`
    /// (the withdrawal's row id, or the notice id, lowercase hex).
    Tombstoned {
        /// The act executed.
        by: String,
        /// The local header's notice id.
        notice_id: String,
        /// The digests the row commits to (and those its held disclosures
        /// carry).
        digests: Vec<DisclosureDigest>,
        /// How many held blobs were deleted.
        deleted: usize,
    },
}

/// The act a cut executes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CutAct<'a> {
    /// An admitted `withdraws` of the row ([`admitted_withdrawal`]).
    Withdrawal {
        /// The withdrawal's row id.
        row: RowId,
        /// Its signer.
        signer: Key,
    },
    /// A takedown or steward-purge notice this node admitted, taking down
    /// the row's content (CC 4.5.3, CC 4.5.5). The caller has admitted it;
    /// persist re-judges nothing here.
    Notice {
        /// The notice id (lowercase hex).
        notice_id: &'a str,
        /// The notice's `legal_basis`.
        legal_basis: &'a str,
        /// The notice's claimant.
        claimant: &'a str,
    },
}

/// **What a withdrawal of row `row` takes from this holder** (CC 6.1.5):
/// the `descends_on_withdrawal` cell of the row's family as the Kernel's
/// table carries it (`erasure::descent_of`), the same cell its
/// `erasure::may_erase` reads, so the reading and the cut go by one table. A
/// row not held, a family the table does not carry and a cell the table
/// leaves undecided descend `nothing`.
///
/// # Errors
/// [`DisclosureError`].
pub async fn descent_of<D>(dir: &D, row: &RowId) -> Result<WithdrawalDescent, DisclosureError>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(WithdrawalDescent::Nothing);
    };
    let pattern = crate::present::audience::registry_pattern(&p.family);
    Ok(match erasure::descent_of(&pattern) {
        Some(erasure::Descent::Row) => WithdrawalDescent::Row,
        Some(erasure::Descent::BytesAndWords) => WithdrawalDescent::BytesAndWords,
        Some(erasure::Descent::Nothing | erasure::Descent::Undecided) | None => {
            WithdrawalDescent::Nothing
        }
    })
}

/// [`admitted_withdrawal`] where it drops the row's disclosures here: the
/// row's family does not descend `nothing` ([`descent_of`]).
async fn cutting_withdrawal<D>(
    dir: &D,
    row: &RowId,
) -> Result<Option<(RowId, Key)>, DisclosureError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(w) = admitted_withdrawal(dir, row).await? else {
        return Ok(None);
    };
    Ok((descent_of(dir, row).await? != WithdrawalDescent::Nothing).then_some(w))
}

/// **Drop what an admitted withdrawal of row `row` takes from this holder**
/// (CC 2.6.1.10, CC 4.5.3, CC 6.1.5), as the row's family's
/// `descends_on_withdrawal` cell reads ([`descent_of`]):
///
/// - `bytes_and_words`: the row's disclosures ([`cut_disclosures_for`]
///   under that withdrawal); the statement stays;
/// - `row`: the whole row with its disclosures ([`Cut::Dropped`]): an
///   `attestation` tombstone for the row id beside the bytes-plane ones,
///   under the same local header, then its statements, names and fold
///   record are deleted ([`FederationDirectory::drop_erased_row`]). The
///   withdrawal stays as the record, and the tombstone refuses a re-offer of
///   the row at the door (`purge_tombstoned`, a deletion duty and not a
///   verdict on the row);
/// - `nothing`: nothing ([`Cut::Stands`]): the withdrawal changes standing
///   only.
///
/// The crate decides (`erasure::may_erase`, kernel 0.6.10): which rule
/// admitted the withdrawal does not matter, and the signer's or a named
/// party's own copy is kept (CC 2.4.1.1: kept at `self`, served to nobody,
/// yielding to a notice, a purge or a subject request). A `recants` drops
/// nothing.
///
/// # Errors
/// [`DisclosureError`].
pub async fn cut_if_withdrawn<D>(
    dir: &D,
    row: &RowId,
    executed_by: &str,
    at: chrono::DateTime<chrono::Utc>,
) -> Result<Cut, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    #[cfg(any(test, feature = "test-anchor"))]
    if FAIL_NEXT_CUTS
        .fetch_update(
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
            |n| n.checked_sub(1),
        )
        .is_ok()
    {
        return Err(DisclosureError::Directory(
            crate::federation::Error::Backend("injected failure".into()),
        ));
    }
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(Cut::Nothing);
    };
    let blind = p
        .payload
        .as_ref()
        .is_some_and(|v| !erasable::digests(v).is_empty());
    let node: Key = executed_by.to_owned();
    let (w, signer, erase) = match Box::pin(withdrawal_reading(dir, row, Some(&node))).await? {
        Ok(Some((w, signer, Some(erase)))) => (w, signer, erase),
        Ok(_) => return Ok(Cut::NotWithdrawn),
        Err(lacks) => return Ok(Cut::Waits(lacks)),
    };
    let act = CutAct::Withdrawal { row: w, signer };
    let say = |answer: &'static str, reason: &'static str, lacks: &[RowId]| {
        crate::ask::verdict_log::verdict("withdrawn", Some(row), answer, reason, lacks);
    };
    match erase {
        erasure::Erase::Erase(erasure::Plane::Row) => {
            execute_cut(dir, row, &act, executed_by, at, true).await
        }
        erasure::Erase::Erase(_) if !blind => Ok(Cut::Nothing),
        erasure::Erase::Erase(_) => cut_disclosures_for(dir, row, &act, executed_by, at).await,
        // `nothing`, or this node's copy is the signer's (or a named
        // party's) own, kept at `self` and served to no one.
        erasure::Erase::Keeps => {
            say("kept", "the withdrawal counts and this copy stays", &[]);
            Ok(Cut::Stands)
        }
        erasure::Erase::Wait(erasure::Hold::Row(lacks)) => {
            say("waits", "the erasure lacks a row", &[lacks]);
            Ok(Cut::Waits(vec![lacks]))
        }
        erasure::Erase::Wait(erasure::Hold::LegalHold) | erasure::Erase::Refuse(_) => {
            say("kept", "a legal hold or the family keeps the row", &[]);
            Ok(Cut::Stands)
        }
    }
}

/// v63.9.0 — the digests of the row `row`'s hidden members, those of its own
/// disclosed values with them (a disclosed value may carry further ones).
async fn every_digest<D>(
    dir: &D,
    row: &RowId,
    payload: &Value,
) -> Result<Vec<DisclosureDigest>, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut digests = erasable::digests(payload);
    digests.extend(
        disclosures_of(dir, row, payload, Whose::OwnToCut)
            .await?
            .digests(),
    );
    digests.sort_unstable();
    digests.dedup();
    Ok(digests)
}

/// Every address `digests` are kept at: each itself, and the sealed envelope
/// holding one.
async fn addresses_at<D>(
    dir: &D,
    digests: &[DisclosureDigest],
) -> Result<BTreeSet<[u8; 32]>, DisclosureError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out: BTreeSet<[u8; 32]> = digests.iter().copied().collect();
    for d in digests {
        if let Some(a) = dir.disclosure_seal_of(d).await? {
            out.insert(a);
        }
    }
    Ok(out)
}

/// v63.9.0 (CC 4.5.3) — **every address the row `row`'s words are kept at**, held
/// or not, whatever keeps them back: what a takedown marks and cuts.
///
/// # Errors
/// [`DisclosureError`].
pub(crate) async fn addresses_of<D>(
    dir: &D,
    row: &crate::present::PRow,
) -> Result<BTreeSet<[u8; 32]>, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Some(payload) = row.payload.as_ref() else {
        return Ok(BTreeSet::new());
    };
    addresses_at(dir, &every_digest(dir, &row.id, payload).await?).await
}

/// v63.8.0 — **delete the row `row`'s words at `addresses`**: the digests are text
/// the row's author typed, so what goes is what came to this node as the row's own
/// content and no other row this node keeps was given too. How many are gone.
///
/// # Errors
/// [`DisclosureError`].
pub(crate) async fn cut_words<D>(
    dir: &D,
    row: &RowId,
    addresses: &BTreeSet<[u8; 32]>,
    by: &crate::ask::blobs::Cutting<'_>,
) -> Result<usize, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    use crate::ask::blobs::{also_anothers, own_content};
    let mut cut = 0;
    for a in addresses {
        if dir.has_blob(a).await?
            && own_content(dir, row, a).await.map_err(plane)?
            && !also_anothers(dir, row, a, by).await.map_err(plane)?
            && dir.delete_blob(a).await?
        {
            cut += 1;
        }
    }
    Ok(cut)
}

/// v63.9.0 — **what the Kernel answers on a takedown** (CC 4.5.3;
/// `erasure::may_erase`, `Act::Takedown`): may the notices in force `notices`
/// erase what `node` holds of `row` on the bytes plane, another row that this node
/// keeps having the same bytes or not (`kept_elsewhere`, CC 2.7.10)? A legal hold
/// is not read here yet (CIRISPersist#1081).
pub(crate) fn takedown_may_erase(
    row: &crate::present::PRow,
    notices: &[RowId],
    node: &Key,
    kept_elsewhere: bool,
) -> erasure::Erase<RowId> {
    let target = WRow {
        id: row.id,
        signer: row.signer.clone(),
        subjects: Vec::new(),
        head: None,
        agent: false,
        family: Some(crate::present::audience::registry_pattern(&row.family)),
        selectors: crate::present::selectors::selectors_of(row),
    };
    let past = HeadPast {
        head: None,
        target: row.id,
    };
    // A takedown asks nothing of the parties: that is a withdrawal's.
    let same = |a: &Key, b: &Key| a == b;
    let no = |_: &Key| false;
    let no_row = |_: &Key, _: &Key| -> Option<RowId> { None };
    let no_owner = |_: &RowId, _: &Key| -> Option<(Key, BTreeSet<RowId>)> { None };
    let not_kept = |_: &RowId| false;
    let parties = withdraws::Parties {
        not_affiliation: &no,
        same_person: &same,
        same_author: &same,
        proxy_live: &no_row,
        delegate_live: &no_row,
        owner_recovery: &no_row,
        owner_at_head: &no_owner,
        competing: &no,
        kept: &not_kept,
    };
    erasure::may_erase(
        &target,
        &erasure::Act::Takedown(notices),
        erasure::Plane::Bytes,
        &past,
        &parties,
        node,
        false,
        kept_elsewhere,
    )
}

/// **Cut row `row`'s disclosures for the act `by`** (CC 2.6.1.10, CC 4.5.3):
/// an admitted withdrawal of the row ([`cut_if_withdrawn`]), or a takedown or
/// steward-purge notice that takes down the row's content (the takedown
/// door calls this once it has admitted the notice). A bytes-plane
/// tombstone per digest the row commits to (and per sealed envelope holding
/// one), under ONE local header naming the act (informational, finalized at
/// once, never served as a notice; basis [`sp::WITHDRAWAL_DESCENT_BASIS`] for
/// a withdrawal, the notice's own basis for a notice; `derived_from` the
/// act), then the bytes that came as the row's own content are deleted
/// ([`crate::ask::blobs::own_content`]), less what another kept row was given
/// too. No signed byte is touched: the row, its statements and its id stay, and
/// still verify. `executed_by` is this
/// node's key. Idempotent: a second call re-writes nothing and deletes what
/// is left.
///
/// # Errors
/// [`DisclosureError`].
pub async fn cut_disclosures_for<D>(
    dir: &D,
    row: &RowId,
    by: &CutAct<'_>,
    executed_by: &str,
    at: chrono::DateTime<chrono::Utc>,
) -> Result<Cut, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    execute_cut(dir, row, by, executed_by, at, false).await
}

/// [`cut_disclosures_for`], and with `drop_row` the whole row too
/// ([`cut_if_withdrawn`]'s `row` descent): one local header carries the
/// bytes-plane tombstones and, for a dropped row, an `attestation`
/// tombstone for its id; the bytes are deleted, then the row.
async fn execute_cut<D>(
    dir: &D,
    row: &RowId,
    by: &CutAct<'_>,
    executed_by: &str,
    at: chrono::DateTime<chrono::Utc>,
    drop_row: bool,
) -> Result<Cut, DisclosureError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(Cut::Nothing);
    };
    let digests = match p.payload.as_ref() {
        Some(payload) => every_digest(dir, row, payload).await?,
        None => Vec::new(),
    };
    if digests.is_empty() && !drop_row {
        return Ok(Cut::Nothing);
    }
    // The tombstones bind this row alone ([`crate::ask::takedown`]), so they name
    // every address, held or not.
    let addresses = addresses_at(dir, &digests).await?;
    let hexes: Vec<String> = addresses.iter().map(hex::encode).collect();
    // The header's notice names the act it executed, nothing else.
    let (act, notice, claimant, basis) = match by {
        CutAct::Withdrawal { row: w, signer } => (
            w.hex(),
            serde_json::json!({ "target": row.hex(), "withdraws": w.hex() }),
            signer.clone(),
            sp::WITHDRAWAL_DESCENT_BASIS.to_owned(),
        ),
        CutAct::Notice {
            notice_id,
            legal_basis,
            claimant,
        } => (
            (*notice_id).to_owned(),
            serde_json::json!({ "target": row.hex(), "notice": notice_id }),
            (*claimant).to_owned(),
            (*legal_basis).to_owned(),
        ),
    };
    let notice_jcs = notice.to_string();
    let notice_id = hex::encode(Sha256::digest(notice_jcs.as_bytes()));
    // Every record the header tombstones: each address on the bytes plane,
    // and a dropped row's id on the attestation plane.
    let mut records: Vec<(PurgePlane, String)> = hexes
        .iter()
        .map(|h| (PurgePlane::Blob, h.clone()))
        .collect();
    if drop_row {
        records.push((PurgePlane::Attestation, row.hex()));
    }
    let record_ids: Vec<String> = records
        .iter()
        .map(|(plane, h)| format!("{}:{h}", plane.as_str()))
        .collect();
    let tombstones: Vec<PurgeTombstone> = records
        .iter()
        .enumerate()
        .map(|(i, (plane, h))| PurgeTombstone {
            notice_id: notice_id.clone(),
            ordinal: i as u64,
            plane: *plane,
            record_ref: h.clone(),
            derived_from: Some(act.clone()),
        })
        .collect();
    let execution = PurgeExecution {
        notice_id: notice_id.clone(),
        selection_digest: sp::selection_digest(&record_ids),
        claimant_key_id: claimant,
        legal_basis: basis,
        record_count: record_ids.len() as u64,
        notice_jcs,
        cosignatures_json: "[]".to_owned(),
        executed_by: executed_by.to_owned(),
        origin: sp::origin::LOCAL.to_owned(),
        executed_at: at,
        admitted_at: at,
        finalized_at: Some(at),
    };
    // The tombstone first: a re-offer of the bytes is refused from here on,
    // and a fetch skips them even before they are deleted.
    dir.put_erasure_execution(&execution, &tombstones).await?;
    let by_node = crate::ask::blobs::Cutting::alone(executed_by);
    let deleted = cut_words(dir, row, &addresses, &by_node).await?;
    if drop_row {
        // The row goes whole and its kept set (CC 2.7.10) stays, as a
        // takedown's drop keeps it: the withdrawal still names a row the
        // rule crate reads (`rows::RowSet::gather` presents the stub).
        let statements = crate::ask::takedown::stub_and_drop_row(
            dir,
            row,
            PurgePlane::Attestation,
            &row.hex(),
            &notice_id,
        )
        .await?;
        return Ok(Cut::Dropped {
            by: act,
            notice_id,
            digests,
            deleted,
            statements,
        });
    }
    Ok(Cut::Tombstoned {
        by: act,
        notice_id,
        digests,
        deleted,
    })
}
