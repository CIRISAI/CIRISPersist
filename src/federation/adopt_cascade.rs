//! CIRISPersist#846 (`FSD/BLOB_REPLICATION.md` §3, §6) — **the adopt doors:
//! store a sealed blob received from a peer, verbatim, at the tier and under
//! the binding its provenance declares.**
//!
//! Every write door persist had was wrong for received ciphertext: `put_blob`
//! stored it as a plaintext-tier row, `put_blob_scoped` re-sealed (which
//! "sealed once, wrapped per recipient, never re-encoded" forbids), and
//! `store_blob_local` announced nothing. No sealed blob had ever been stored
//! by a node that did not seal it (§3). This is the receiver-side twin of
//! `serve_blob_to_peer`, and like it contains no `open(` — the from-disk gate
//! I45 holds that.
//!
//! The order is the FSD's: shape, tier, the WILL decision ([`would_hold`]),
//! then the floor. Nothing is written before the decision.
//!
//! # `aad` is carried, not recorded
//!
//! Associated data is the READER's fact: `read_blob_as` / `read_stream_chunk_as`
//! take it at open time and bind it into the tag (#831, I40). The at-rest row
//! stores no AAD (I40 — "bound into the seal and never stored"), so an adopt
//! has nothing to record; the parameter is accepted so a caller that received
//! the AAD beside the bytes has one call shape, and it is deliberately unused.

use crate::federation::at_rest_cascade::AtRestEnvelope;
use crate::federation::replication::hold::{would_hold, BlobProvenance, HoldContext};
use crate::federation::types::cohort_scope::CryptoTier;
use crate::federation::{BlobError, BlobStorage, EpochBinding, FederationDirectory, StorageFloor};

/// #846 (§4, §6.1) — Edge's `admit_blob_store` trichotomy, minus `Refuse`
/// (a refusal never reaches this door). Carried, not re-derived: persist
/// does not second-guess the MAY decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdoptDisposition {
    /// Store and emit this node's holding claim (v55.0.0, CIRISPersist#989:
    /// `custody:ack:v1` `here`), placed at the content's own scope — the
    /// owner's `self`, the family, the room — so it reaches the cohort only.
    Announce,
    /// Store; emit nothing.
    LocalOnly,
}

/// #846 (§6.1) — what an adopt returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptOutcome {
    /// The address: SHA-256 of the ciphertext as stored.
    pub sha256: [u8; 32],
    /// Whether a holding claim was emitted.
    pub announced: bool,
    /// Content-axis wraps projected from `KeyGrant` sets that arrived before
    /// the bytes and were signed by the author (§13; 0 when none waited).
    pub pending_wraps: usize,
}

/// Shape and tier checks shared by the blob and chunk doors: the bytes must
/// parse as an [`AtRestEnvelope`] (a structural check, NOT an open — I45),
/// the provenance must be at a sealed tier, and a `CommunityDek` provenance
/// must name its `(community, epoch)`. Returns the floor token and the
/// binding to write AS DECLARED.
/// v46.0.0 (#876) — async because the binding's minter is resolved, not
/// inferred: `backend` is asked which admitted `key_grant` set names it,
/// and `our_key_id` is the viewer whose wrap identifies that set.
async fn resolve_adopt<B>(
    backend: &B,
    our_key_id: &str,
    envelope: &[u8],
    provenance: &BlobProvenance,
) -> Result<(StorageFloor, Option<EpochBinding>), BlobError>
where
    B: BlobStorage + FederationDirectory + Sync + ?Sized,
{
    check_envelope_shape(envelope)?;
    resolve_provenance(backend, our_key_id, provenance).await
}

/// The envelope-shape half of [`resolve_adopt`]: a structural parse, NOT an
/// open (I45).
fn check_envelope_shape(envelope: &[u8]) -> Result<(), BlobError> {
    AtRestEnvelope::from_bytes(envelope).map_err(|e| {
        BlobError::InvalidArgument(format!(
            "adopt: the bytes do not have the at-rest envelope shape ({e}); an adopt stores \
             sealed bytes verbatim and nothing else"
        ))
    })?;
    Ok(())
}

/// The provenance half of [`resolve_adopt`]: the tier, the floor token, and
/// the binding to write AS DECLARED. Per stream, so a batch runs it once.
async fn resolve_provenance<B>(
    backend: &B,
    our_key_id: &str,
    provenance: &BlobProvenance,
) -> Result<(StorageFloor, Option<EpochBinding>), BlobError>
where
    B: BlobStorage + FederationDirectory + Sync + ?Sized,
{
    let binding = match provenance.tier {
        CryptoTier::Plaintext => {
            return Err(BlobError::InvalidArgument(format!(
                "adopt: provenance at {:?} declares plaintext; plaintext is put_blob's door \
                 (BLOB_REPLICATION.md §6.1)",
                provenance.cohort_scope
            )))
        }
        CryptoTier::InvisibleEncrypted => None,
        CryptoTier::CommunityDek => {
            let (Some(community), Some(epoch)) =
                (provenance.community_key_id.as_deref(), provenance.epoch)
            else {
                return Err(BlobError::InvalidArgument(
                    "adopt: a community_dek provenance must name its community and epoch — the \
                     binding is the author's fact and is recorded as declared (§3)"
                        .into(),
                ));
            };
            // v46.0.0 (CIRISPersist#876, `FSD/EPOCH_MINTER.md`) — the minter
            // is NAMED or DERIVED, never inferred from the author. The old
            // spelling (`minter_key_id: provenance.author_key_id`) assumed
            // the author's cascade minted the epoch; a chat row is authored
            // by a person and sealed by their node, and the binding then
            // named a key that holds no DEK and no grants.
            Some(EpochBinding {
                community_key_id: community.to_owned(),
                minter_key_id: super::epoch_minter::resolve(
                    backend,
                    provenance.minter_key_id.as_deref(),
                    community,
                    epoch,
                    our_key_id,
                    &provenance.author_key_id,
                )
                .await?,
                epoch,
            })
        }
    };
    let floor = StorageFloor::resolved(provenance.tier);
    // I25 — a self/family row is never plaintext, commons never sealed; the
    // floor refuses the contradiction, but refusing here keeps the decision
    // ahead of the bytes.
    floor.check_scope(&provenance.cohort_scope)?;
    Ok((floor, binding))
}

/// v55.0.0 (CIRISPersist#989) — the group an adopted sealed row names: the
/// binding's community for a room, else the provenance's owner or family.
/// Recorded on the row (V177) and the scope its holding claim is placed at.
fn adopt_group<'a>(
    provenance: &'a BlobProvenance,
    binding: Option<&'a EpochBinding>,
) -> Option<&'a str> {
    binding
        .map(|b| b.community_key_id.as_str())
        .or(provenance.community_key_id.as_deref())
}

/// v52.0.0 (CIRISPersist#957) — one chunk of a batched adopt: its position,
/// the sealed envelope verbatim, and the plaintext length it carries.
#[derive(Debug, Clone, Copy)]
pub struct AdoptChunkItem<'a> {
    /// The chunk's position in the stream.
    pub seq: u64,
    /// The sealed chunk envelope, as received.
    pub envelope: &'a [u8],
    /// The plaintext length the envelope carries.
    pub plaintext_size: u64,
}

/// v62.0.0 (wave GC7) — release bytes a fold held back, when it did (one
/// fold-state read per stored chunk otherwise).
async fn release_if_held<B>(backend: &B, sha256: &[u8; 32]) -> Result<(), BlobError>
where
    B: FederationDirectory + Sync + ?Sized,
{
    use crate::federation::edition2::fold;
    use crate::federation::edition2::names::RowId;
    let row = RowId(*sha256);
    let held = fold::why_held(backend, &row)
        .await
        .map_err(|e| BlobError::Backend(format!("fold state: {e}")))?;
    if held.is_some() {
        fold::release_bytes(backend, row, sha256, std::collections::BTreeSet::new())
            .await
            .map_err(|e| BlobError::Backend(format!("release_bytes: {e}")))?;
    }
    Ok(())
}

/// v55.0.0 (CIRISPersist#977) — **a stream-keyed room chunk is never bound
/// under a community epoch.** A `community_dek` chunk provenance that names
/// an epoch is the pre-v55 shape (a chunk sealed under the community DEK);
/// for a stream-keyed chunk the epoch is the manifest pointer's, carried over
/// by reusing the manifest's provenance, and binding it records the chunk
/// under a key that did not seal it: the positional read then opens it under
/// the community DEK and fails, and the community epoch counts it as one of
/// its objects. Refused wherever this node already knows `(stream_id,
/// epoch)` is stream-keyed: it holds that stream epoch's DEK row, or a wrap
/// of it addressed to this node or sealed by the chunk's author
/// (`key_grant:stream:v1`). Where it does not know yet (the chunk arrived
/// before the stream's key rows), the chunk lands bound and the promote,
/// which opens the manifest, refuses the DAG with the same token
/// (`promote_checks`): nothing is promoted or announced under a wrong
/// binding. Build the chunk's provenance with
/// [`BlobProvenance::for_stream_keyed_chunk`].
pub(crate) async fn refuse_community_epoch_on_a_stream_keyed_chunk<B>(
    backend: &B,
    our_key_id: &str,
    stream_id: &str,
    epoch: u64,
    provenance: &BlobProvenance,
) -> Result<(), BlobError>
where
    B: BlobStorage + Sync + ?Sized,
{
    let Some(named) = provenance.epoch else {
        return Ok(());
    };
    if provenance.tier != CryptoTier::CommunityDek {
        return Ok(());
    }
    let stream_keyed = backend
        .stream_dek_list(stream_id)
        .await?
        .iter()
        .any(|r| r.epoch == epoch)
        || !backend
            .stream_dek_grants_for_recipient(stream_id, epoch, our_key_id)
            .await?
            .is_empty()
        || !backend
            .stream_dek_grants(stream_id, epoch, &provenance.author_key_id)
            .await?
            .is_empty();
    // v62.0.0 (wave GC7; CC 2.7.3) — the verdict reads other rows (the
    // stream's DEK rows and wraps): under a fold attempt it HOLDS the chunk
    // (reason `stream_keyed_chunk_community_epoch`) and declares the stream,
    // so a key row arriving re-folds it; outside one it is the refusal it was.
    super::edition2::fold::reads(super::edition2::fold::Dep::key(stream_id));
    if stream_keyed {
        let err = BlobError::StreamKeyedChunkCommunityEpoch {
            stream_id: stream_id.to_owned(),
            epoch,
            community_epoch: named,
            chunk_sha256_hex: None,
        };
        super::edition2::fold::hold_detail(
            super::edition2::fold::reason::STREAM_KEYED_CHUNK_COMMUNITY_EPOCH,
            err.to_string(),
        );
        return Err(err);
    }
    Ok(())
}
