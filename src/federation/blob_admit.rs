//! v61 (CIRISPersist#934, S4a) — **the blob plane's gated doors, decided
//! once.**
//!
//! Each `BlobStorage` door the parity scan reported `identical x2` is one
//! function here, and a backend implements [`BlobFloorStore`]: the SQL, the
//! transaction, the savepoints, the locks. It decides nothing.
//!
//! - the chunk floor (`put_blob_chunk_with_scope`, `adopt_sealed_chunk_at`,
//!   `adopt_sealed_chunks_at`): the scope, reserved-name, batch and
//!   stream-key gates, each item's floor check and tombstone pre-read, then
//!   ONE executor transaction. The stream claim (#837 / I41, #954) is judged
//!   inside it by [`stream_claim_verdict`], a shared plan the executor
//!   re-asks; each item's answer is [`item_answer`];
//! - the stream plane's records (`stream_dek_insert`,
//!   `stream_dek_put_grants`, `put_stream_sth`, `put_delivery_receipt`): the gates, then a write that reports what it
//!   found under the key for the plan to judge.
//!
//! # Which instant each plan reads
//!
//! A delivery receipt is stamped `received_at` with the door's one clock
//! read. The others read no instant (a stream row's `created_at` is the
//! executor's column default).

use super::blobs::{
    self, BlobStorage, ChunkFloorItem, EpochBinding, StorageFloor, StreamClaim, StreamDekRecord,
};
use super::steward_purge::TombstoneFloor;
use super::{BlobError, FederationDirectory};

// ── the chunk floor ─────────────────────────────────────────────────────

/// One chunk the floor admitted: its `federation_blobs` row and its index
/// row's binds, at `slot` in the caller's batch.
#[derive(Debug, Clone)]
pub(crate) struct ChunkFloorRow {
    /// The item's position in the caller's batch.
    pub(crate) slot: usize,
    /// Its stream position.
    pub(crate) seq: u64,
    /// `seq`, as stored.
    pub(crate) seq_i64: i64,
    /// Its plaintext length, as stored.
    pub(crate) plaintext_i64: i64,
    /// Its content address.
    pub(crate) sha256: [u8; 32],
    /// `storage_kind`.
    pub(crate) storage_kind: &'static str,
    /// `bytes_inline`.
    pub(crate) bytes_inline: Option<Vec<u8>>,
    /// `external_ref`.
    pub(crate) external_ref: Option<String>,
    /// `size_bytes`.
    pub(crate) size_bytes: i64,
}

/// What one item's savepoint did. Anything but `Ok` rolls it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ItemAppended {
    /// Stored.
    Ok,
    /// The stream already holds this `seq`.
    SeqConflict,
    /// The (stream, epoch) counter is at `MAX_CHUNKS_PER_EPOCH`.
    CapReached,
    /// The binding's epoch is no longer the community's current one.
    EpochMoved,
    /// #969 — the V165 count is not the counter the chunk was sealed at.
    StreamCounterMoved,
    /// #969 — the stream epoch is closed / terminated / has no DEK row.
    StreamEpochClosed,
    /// v60.1.0 (#1070) — a tombstone committed after the pre-read: the
    /// notice naming the chunk's address.
    Purged(String),
}

/// A chunk batch the floor admitted: the stream's claim and every item's
/// row, for ONE executor transaction.
#[derive(Debug, Clone)]
pub(crate) struct PlannedChunkBatch {
    /// The stream.
    pub(crate) stream_id: String,
    /// The epoch every item was sealed under, as stored.
    pub(crate) epoch_i64: i64,
    /// The batch's cohort scope.
    pub(crate) cohort_scope: String,
    /// The floor's crypto tier.
    pub(crate) tier: String,
    /// The epoch binding, if any.
    pub(crate) binding: Option<EpochBinding>,
    /// `false`: the write rule (the binding's epoch must be the community's
    /// CURRENT one, I17); `true`: the adopt rule (bound as declared).
    pub(crate) bind_as_declared: bool,
    /// Whose stream this append claims.
    pub(crate) claim: StreamClaim,
    /// The in-transaction tombstone look's inputs (#1070, #1113).
    pub(crate) tombstones: TombstoneFloor,
    /// The admitted items.
    pub(crate) rows: Vec<ChunkFloorRow>,
}

/// The stream's row as the executor found it, after its insert-if-absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeldStream {
    /// `cohort_scope`.
    pub(crate) cohort_scope: String,
    /// `community_key_id`.
    pub(crate) community_key_id: Option<String>,
    /// `owner_key_id`.
    pub(crate) owner_key_id: Option<String>,
    /// Whether `abandoned_at` is set.
    pub(crate) abandoned: bool,
}

/// What the executor does with the stream row the claim may proceed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamClaimWrite {
    /// The claim matches the row: append.
    Proceed,
    /// The row is unclaimed and the append names an owner: adopt it
    /// (`… WHERE owner_key_id IS NULL`); a lost adopt is a foreign stream.
    Adopt,
}

/// The stream executor. Storage only.
#[async_trait::async_trait]
pub(crate) trait BlobFloorStore: BlobStorage + FederationDirectory + Sized {
    /// Does the bytes-plane tombstone table exist (#1070)?
    fn tombstone_plane_present(&self) -> bool;

    /// Test-only: the witnesses' seam between the tombstone pre-read and the
    /// write (`BYTES_AFTER_TOMBSTONE_PRECHECK`).
    #[cfg(test)]
    async fn pause_after_tombstone_precheck(&self);

    /// In ONE transaction: insert the stream row if absent, read it back,
    /// ask [`stream_claim_verdict`] (adopting an unclaimed row when it says
    /// so), then append each row inside its own savepoint, rolled back
    /// unless `Ok`. Nothing landed ⇒ nothing commits (a refused first append
    /// does not claim the stream).
    async fn store_planned_chunk_batch(
        &self,
        batch: PlannedChunkBatch,
    ) -> Result<Vec<(usize, ItemAppended)>, BlobError>;

    /// The stream's chunk hashes in `seq` order.
    async fn read_stream_chunk_hashes(&self, stream_id: &str) -> Result<Vec<[u8; 32]>, BlobError>;

    /// v62.0.3 (CIRISPersist#1283) — the manifests related to the stream
    /// (`federation_dag_chunks.stream_id`), ascending. The relation outlives
    /// a deleted manifest row, as V176's does.
    async fn stream_manifests(&self, stream_id: &str) -> Result<Vec<[u8; 32]>, BlobError>;

    /// Insert the STH at `(stream_id, tree_size)` unless one is held;
    /// `Some(root)`: the held row's root, and nothing was written.
    async fn store_stream_sth(&self, sth: PlannedSth<'_>) -> Result<Option<Vec<u8>>, BlobError>;

    /// In ONE transaction: the published-root JOIN, then the receipt at
    /// `(stream_id, subscriber_key_id, k)` unless one is held.
    async fn store_delivery_receipt(
        &self,
        receipt: PlannedReceipt<'_>,
    ) -> Result<ReceiptWrite, BlobError>;

    /// Insert the stream DEK row if absent, and read back the stored one.
    async fn store_stream_dek(
        &self,
        record: &StreamDekRecord,
        epoch_i64: i64,
    ) -> Result<StreamDekRecord, BlobError>;

    /// In ONE transaction: each wrap, `DO NOTHING` per row (§13). The count
    /// inserted.
    async fn store_stream_dek_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
        cohort_scope: &str,
        wraps: &[super::GrantWrap],
    ) -> Result<usize, BlobError>;
}

/// v62.0.0 (wave GC7; CC 2.7.3) — the reason tokens of the byte doors'
/// fold conditions, and the one marker every one of them uses: a refusal
/// that read ANOTHER row (a held stream, a held chunk at the slot, an epoch
/// row, a tombstone, a published STH, a held receipt, this node's own blob
/// row) marks the running fold attempt held with `reason` and declares the
/// stream / content it read; outside an attempt it is the refusal it was.
/// The byte checks (cap, hash, scope, name, arity) and the epoch CAP (a
/// resource limit) stay refusals.
fn held_on(reason: &'static str, read: &str, err: BlobError) -> BlobError {
    super::edition2::fold::reads(super::edition2::fold::Dep::key(read));
    super::edition2::fold::hold_detail(reason, err.to_string());
    err
}

/// **The stream claim's verdict** (#837 §12.9 / I41, #954), asked by the
/// executor inside its transaction against the row it just read: a stream
/// belongs to its first append; an abandoned one takes nothing; one in
/// another cohort or community, or owned by another key, is refused.
pub(crate) fn stream_claim_verdict(
    batch: &PlannedChunkBatch,
    held: &HeldStream,
) -> Result<StreamClaimWrite, BlobError> {
    refuse_held_stream(batch, held)?;
    Ok(match (&held.owner_key_id, &batch.claim.owner_key_id) {
        (None, Some(_)) => StreamClaimWrite::Adopt,
        _ => StreamClaimWrite::Proceed,
    })
}

/// The held stream rows an append may not land on.
fn refuse_held_stream(batch: &PlannedChunkBatch, held: &HeldStream) -> Result<(), BlobError> {
    let stream_id = batch.stream_id.as_str();
    // v62.0.0 (T2-fix8; lead's GC7 ruling, T2-fix7.md §2) — NOT a fold hold.
    // No production path ever clears this blocker (an abandoned stream, the
    // first append's cohort / owner, a held slot, a moved epoch), so no held
    // bytes could ever be released: this arm is a terminal REFUSAL, and v62
    // keeps no held chunk store. (These doors also run outside any fold
    // attempt, where a mark was inert.) Same-author `seq_held` equivocation
    // ("both kept, neither concludes") is a post-v62 CC policy question.
    if held.abandoned {
        return Err(blobs::stream_abandoned_refusal(stream_id));
    }
    if held.cohort_scope != batch.cohort_scope
        || held.community_key_id != batch.claim.community_key_id
    {
        return Err(blobs::stream_elsewhere_refusal(
            stream_id,
            &held.cohort_scope,
            held.community_key_id.as_deref(),
            &batch.cohort_scope,
            batch.claim.community_key_id.as_deref(),
        ));
    }
    match (&held.owner_key_id, &batch.claim.owner_key_id) {
        (None, _) => Ok(()),
        (Some(owner), Some(mine)) if owner == mine => Ok(()),
        _ => Err(foreign_stream(batch, held)),
    }
}

/// The refusal of a stream another key owns (never disclosing whose).
pub(crate) fn foreign_stream(batch: &PlannedChunkBatch, held: &HeldStream) -> BlobError {
    blobs::stream_foreign_refusal(
        &batch.stream_id,
        &held.cohort_scope,
        held.community_key_id.as_deref(),
    )
}

/// One item's answer from what its savepoint did.
fn item_answer(
    batch_stream: &str,
    epoch: u64,
    binding: Option<&EpochBinding>,
    claim: &StreamClaim,
    (seq, sha): (u64, [u8; 32]),
    got: ItemAppended,
) -> Result<[u8; 32], BlobError> {
    use super::edition2::fold::reason;
    // v62.0.0 (T2-fix8; lead's GC7 ruling, T2-fix7.md §2) — NOT a fold hold.
    // No production path ever clears this blocker (an abandoned stream, the
    // first append's cohort / owner, a held slot, a moved epoch), so no held
    // bytes could ever be released: this arm is a terminal REFUSAL, and v62
    // keeps no held chunk store. (These doors also run outside any fold
    // attempt, where a mark was inert.) Same-author `seq_held` equivocation
    // ("both kept, neither concludes") is a post-v62 CC policy question.
    // The epoch cap is a resource limit. Only the tombstone arm keeps its
    // mark (GC2's reversal item; a purge order, not a slot conflict).
    Err(match got {
        ItemAppended::Ok => return Ok(sha),
        ItemAppended::SeqConflict => {
            BlobError::InvalidArgument(format!("stream {batch_stream} seq {seq} already exists"))
        }
        ItemAppended::CapReached => blobs::epoch_cap_refusal(batch_stream, epoch),
        ItemAppended::EpochMoved => {
            let b = binding.expect("EpochMoved only arises with a binding");
            BlobError::EpochNotCurrent {
                community_key_id: b.community_key_id.clone(),
                epoch: b.epoch,
            }
        }
        ItemAppended::StreamCounterMoved => blobs::stream_counter_moved_refusal(
            batch_stream,
            epoch,
            claim.stream_key.map_or(0, |k| k.counter),
        ),
        ItemAppended::StreamEpochClosed => blobs::stream_epoch_closed_refusal(batch_stream, epoch),
        ItemAppended::Purged(notice_id) => held_on(
            reason::BLOB_PURGED,
            &hex::encode(sha),
            BlobError::Purged {
                sha256_hex: hex::encode(sha),
                notice_id,
            },
        ),
    })
}

/// An item's floor check and hash-on-write (`prepare_stream_chunk_row`) and
/// its u64 → i64 binds, outside the transaction.
fn prepare_chunk_item(
    slot: usize,
    item: &ChunkFloorItem,
    cap: usize,
    floor: StorageFloor,
) -> Result<ChunkFloorRow, BlobError> {
    let row = blobs::prepare_stream_chunk_row(&item.body, cap, floor, item.plaintext_size)?;
    let seq_i64 = i64::try_from(item.seq)
        .map_err(|_| BlobError::InvalidArgument("put_blob_chunk: seq exceeds i64".into()))?;
    let plaintext_i64 = i64::try_from(item.plaintext_size).map_err(|_| {
        BlobError::InvalidArgument("put_blob_chunk: plaintext_size exceeds i64".into())
    })?;
    Ok(ChunkFloorRow {
        slot,
        seq: item.seq,
        seq_i64,
        plaintext_i64,
        sha256: row.sha256,
        storage_kind: row.storage_kind,
        bytes_inline: row.bytes_inline,
        external_ref: row.external_ref,
        size_bytes: row.size_bytes,
    })
}

/// The adopt doors' claim (#846 §6.2, I50): the AUTHOR is the claimed owner,
/// so the adopter can never append to the stream as its own (I41 carried
/// across nodes); the provenance's community, bound or not (#977).
fn adopt_claim(
    author_key_id: &str,
    binding: Option<&EpochBinding>,
    community_key_id: Option<&str>,
) -> StreamClaim {
    StreamClaim {
        community_key_id: community_key_id
            .map(str::to_owned)
            .or_else(|| binding.map(|b| b.community_key_id.clone())),
        owner_key_id: Some(author_key_id.to_owned()),
        stream_key: None,
    }
}

/// The one answer of a batch of one.
fn only(mut out: Vec<Result<[u8; 32], BlobError>>) -> Result<[u8; 32], BlobError> {
    out.pop().expect("a batch of one answers with one result")
}

/// #832 (§12.3) / #846 (§6.2) / #957 — **the chunk floor**, restored at
/// v62.0.3 (CIRISPersist#1283) from v61.4.4 for the chunked file plane
/// (`ask::chunks`). A refusal of the batch's own shape (scope, name, bounds,
/// stream-key arity) or of the stream refuses the whole batch; an item
/// refused by its floor check or its savepoint answers `Err` in its slot and
/// the rest commit. v62 keeps no purge plane, so there is no tombstone
/// pre-read (as [`store_blob_local_planned`]); the executor's
/// in-transaction look stays.
#[allow(clippy::too_many_arguments)]
async fn chunk_floor_planned<D: BlobFloorStore>(
    dir: &D,
    stream_id: &str,
    items: Vec<ChunkFloorItem>,
    epoch: u64,
    cohort_scope: &str,
    floor: StorageFloor,
    binding: Option<EpochBinding>,
    claim: StreamClaim,
    bind_as_declared: bool,
) -> Result<Vec<Result<[u8; 32], BlobError>>, BlobError> {
    floor.check_scope(cohort_scope)?;
    super::stream_sth::refuse_reserved_stream_id(stream_id)?;
    blobs::check_chunk_batch_bounds(&items)?;
    blobs::check_stream_key_batch(&claim, items.len())?;
    let epoch_i64 = i64::try_from(epoch)
        .map_err(|_| BlobError::InvalidArgument("put_blob_chunk: epoch exceeds i64".into()))?;
    let cap = dir.inline_bytes_cap();
    let mut results: Vec<Option<Result<[u8; 32], BlobError>>> = Vec::with_capacity(items.len());
    let mut rows = Vec::with_capacity(items.len());
    for (slot, item) in items.iter().enumerate() {
        match prepare_chunk_item(slot, item, cap, floor) {
            Ok(row) => {
                results.push(None);
                rows.push(row);
            }
            Err(e) => results.push(Some(Err(e))),
        }
    }
    let tombstones = TombstoneFloor::new(
        dir.tombstone_plane_present(),
        super::steward_purge::ReversedTakedowns::default(),
    );
    #[cfg(test)]
    dir.pause_after_tombstone_precheck().await;
    let meta: Vec<(usize, u64, [u8; 32])> =
        rows.iter().map(|r| (r.slot, r.seq, r.sha256)).collect();
    let batch = PlannedChunkBatch {
        stream_id: stream_id.to_owned(),
        epoch_i64,
        cohort_scope: cohort_scope.to_owned(),
        tier: floor.tier().as_str().to_owned(),
        binding: binding.clone(),
        bind_as_declared,
        claim: claim.clone(),
        tombstones,
        rows,
    };
    // The stream is judged even when every item was refused before the
    // transaction: a refused stream refuses the whole batch.
    let appended = dir.store_planned_chunk_batch(batch).await?;
    for (slot, got) in appended {
        let &(_, seq, sha) = meta
            .iter()
            .find(|(s, _, _)| *s == slot)
            .expect("the executor answers the planned slots");
        results[slot] = Some(item_answer(
            stream_id,
            epoch,
            binding.as_ref(),
            &claim,
            (seq, sha),
            got,
        ));
    }
    Ok(results
        .into_iter()
        .map(|r| r.expect("every slot answered"))
        .collect())
}

/// v62.0.3 (CIRISPersist#1283) — **one chunk of a chunked file**, at its
/// position: `ask::chunks::put_chunk`'s floor, after it checked the bytes
/// against the stream's manifest. The adopt floor's rule (v61
/// `adopt_sealed_chunk_planned`): the same `(seq, chunk)` again is a repair,
/// a different chunk at a held position a conflict, the bytes stored as
/// given (sealed already, in a private room). No epoch binding: the chunk is
/// sealed under its stream epoch's DEK, never the room's epoch DEK, and no
/// STREAM-nonce slot is claimed (the chunk was sealed before it came here).
/// The stream claims no owner and no room: the file row is its placement.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn put_file_chunk_planned<D: BlobFloorStore>(
    dir: &D,
    stream_id: &str,
    seq: u64,
    bytes: Vec<u8>,
    epoch: u64,
    plaintext_size: u64,
    cohort_scope: &str,
    tier: super::types::cohort_scope::CryptoTier,
) -> Result<[u8; 32], BlobError> {
    let item = ChunkFloorItem {
        seq,
        body: super::BlobBody::Inline(bytes),
        plaintext_size,
    };
    only(
        chunk_floor_planned(
            dir,
            stream_id,
            vec![item],
            epoch,
            cohort_scope,
            StorageFloor::resolved(tier),
            None,
            StreamClaim::default(),
            true,
        )
        .await?,
    )
}

/// v62.0.3 (CIRISPersist#1283) — **a chunked file's manifest**: its row
/// (`chunk_dag`, JCS) and its chunk relation to the stream, in one
/// transaction (v61 `put_blob_chunks_planned` with the manifest row alone;
/// the chunks arrive by [`put_file_chunk_planned`]).
pub(crate) async fn put_file_manifest_planned<D: BlobWriteStore>(
    dir: &D,
    manifest: &super::ChunkManifest,
    stream_id: &str,
) -> Result<[u8; 32], BlobError> {
    let row = blobs::prepare_manifest_row(manifest, dir.inline_bytes_cap())?;
    let sha = row.sha256;
    let (links, _) = blobs::manifest_chunk_links(manifest);
    dir.store_planned_dag(PlannedDag {
        rows: vec![row],
        held_chunks: Vec::new(),
        links,
        link_stream: stream_id.to_owned(),
        tombstones: TombstoneFloor::new(
            dir.tombstone_plane_present(),
            super::steward_purge::ReversedTakedowns::default(),
        ),
    })
    .await?;
    Ok(sha)
}

// ── the stream plane's records ──────────────────────────────────────────

/// An STH the plan admitted, its columns encoded.
#[derive(Debug, Clone)]
pub(crate) struct PlannedSth<'a> {
    /// The stream (`log_id` without its `stream:` prefix).
    pub(crate) stream_id: &'a str,
    /// `tree_size`, as stored.
    pub(crate) tree_size_i64: i64,
    /// The admitted head.
    pub(crate) sth: &'a ciris_verify_core::transparency::SignedTreeHead,
    /// Its producer.
    pub(crate) producer_key_id: &'a str,
    /// The producer signature, serialized.
    pub(crate) signature_blob: Vec<u8>,
    /// The witness cosignatures, JSON text.
    pub(crate) witness_json: String,
}

/// A delivery receipt the plan admitted, its columns encoded.
#[derive(Debug, Clone)]
pub(crate) struct PlannedReceipt<'a> {
    /// The admitted receipt.
    pub(crate) receipt: &'a super::stream_receipt::DeliveryReceipt,
    /// `k`, as stored.
    pub(crate) k_i64: i64,
    /// `epoch`, as stored.
    pub(crate) epoch_i64: i64,
    /// The subscriber signature, serialized.
    pub(crate) signature_blob: Vec<u8>,
    /// The door's receipt instant.
    pub(crate) received_at: chrono::DateTime<chrono::Utc>,
}

/// What the receipt write found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReceiptWrite {
    /// No STH this node published for the stream has the acknowledged root
    /// at `tree_size >= k`; nothing written.
    Unpublished,
    /// Stored.
    Inserted,
    /// A receipt was held under the key, with this root; nothing written.
    Held(Vec<u8>),
}

/// The door: every backend's `put_delivery_receipt`.
pub(crate) async fn put_delivery_receipt_planned<D: BlobFloorStore>(
    dir: &D,
    receipt: super::stream_receipt::DeliveryReceipt,
) -> Result<(), BlobError> {
    super::edition2::door::refuse_earlier_form("delivery_receipt")
        .map_err(|e| BlobError::InvalidArgument(e.to_string()))?;
    // v62.0.0 (F0-cp5) — the earlier receipt's bound-hybrid verify is
    // deleted, so this door admits nothing whatever the switch says: it
    // never stores a receipt it has not verified.
    let _ = (dir, receipt);
    Err(BlobError::InvalidArgument(
        "put_delivery_receipt: the earlier-form receipt (a bound-hybrid \
         signature) admits nothing; send a delivery_receipt:{stream_id} statement \
         (v62.0.0)"
            .into(),
    ))
}

/// v62.0.0 (wave T2) — **the receipt door for an edition-2
/// `delivery_receipt:{stream_id}` statement** (`edition2::typed`). The
/// edition-2 door verified the subscriber's composite statement (its step
/// 1); the JOIN and equivocation steps are this door's own
/// ([`store_receipt_checked`]), the same ones the earlier form meets.
pub(crate) async fn put_delivery_receipt_edition2_planned<D: BlobFloorStore>(
    dir: &D,
    receipt: super::stream_receipt::DeliveryReceipt,
) -> Result<(), BlobError> {
    store_receipt_checked(dir, receipt).await
}

/// The receipt door's steps after the signature: the JOIN against a
/// published STH and the equivocation check. Shared by both forms.
async fn store_receipt_checked<D: BlobFloorStore>(
    dir: &D,
    receipt: super::stream_receipt::DeliveryReceipt,
) -> Result<(), BlobError> {
    let k_i64 = i64::try_from(receipt.k)
        .map_err(|_| BlobError::InvalidArgument("put_delivery_receipt: k exceeds i64".into()))?;
    let epoch_i64 = i64::try_from(receipt.epoch).map_err(|_| {
        BlobError::InvalidArgument("put_delivery_receipt: epoch exceeds i64".into())
    })?;
    let planned = PlannedReceipt {
        receipt: &receipt,
        k_i64,
        epoch_i64,
        // v62.0.0 (VA-pair-carriers) — the composite's raw bytes.
        signature_blob: receipt.composite_signature.clone(),
        received_at: crate::host::clock::now(),
    };
    match dir.store_delivery_receipt(planned).await? {
        // Step 2: the JOIN gate. The signature proved WHO; a root this node
        // published at tree_size >= k proves the root is REAL.
        // v62.0.0 (wave GC7; CC 2.7.3) — the publication is another row: the
        // receipt WAITS for it (held, re-folded when the STH lands).
        ReceiptWrite::Unpublished => Err(held_on(
            super::edition2::fold::reason::RECEIPT_ROOT_UNPUBLISHED,
            &receipt.stream_id,
            BlobError::InvalidArgument(format!(
                "put_delivery_receipt: no published STH for stream={} matches the acknowledged \
                 chunk_root at tree_size >= {} (a subscriber cannot acknowledge an unpublished \
                 root)",
                receipt.stream_id, receipt.k
            )),
        )),
        // Step 3: a held receipt with a DIFFERENT root is a subscriber
        // equivocation; an identical one an idempotent re-put.
        ReceiptWrite::Held(root) if root != receipt.chunk_root.to_vec() => Err(held_on(
            super::edition2::fold::reason::RECEIPT_EQUIVOCATION,
            &receipt.stream_id,
            BlobError::InvalidArgument(format!(
                "put_delivery_receipt: subscriber equivocation — a receipt for stream={} \
                 subscriber={} k={} already exists with a different chunk_root",
                receipt.stream_id, receipt.subscriber_key_id, receipt.k
            )),
        )),
        ReceiptWrite::Held(_) | ReceiptWrite::Inserted => Ok(()),
    }
}

/// The door: every backend's `stream_dek_insert`. v55.0.0 — the chunk
/// floor's stream-name rule (#953): no stream row under a name reserved for
/// an inline blob's log.
pub(crate) async fn stream_dek_insert_planned<D: BlobFloorStore>(
    dir: &D,
    record: &StreamDekRecord,
) -> Result<StreamDekRecord, BlobError> {
    super::stream_sth::refuse_reserved_stream_id(&record.stream_id)?;
    let epoch_i64 = i64::try_from(record.epoch)
        .map_err(|_| BlobError::InvalidArgument("stream epoch exceeds i64".into()))?;
    dir.store_stream_dek(record, epoch_i64).await
}

/// The door: every backend's `stream_dek_put_grants` (the same name rule).
pub(crate) async fn stream_dek_put_grants_planned<D: BlobFloorStore>(
    dir: &D,
    stream_id: &str,
    epoch: u64,
    sealer_key_id: &str,
    cohort_scope: &str,
    wraps: &[super::GrantWrap],
) -> Result<usize, BlobError> {
    super::stream_sth::refuse_reserved_stream_id(stream_id)?;
    dir.store_stream_dek_grants(stream_id, epoch, sealer_key_id, cohort_scope, wraps)
        .await
}

// ── the blob writes ─────────────────────────────────────────────────────

/// The blob writes' executor (the bytes doors). Storage only.
#[async_trait::async_trait]
pub(crate) trait BlobWriteStore: BlobFloorStore {
    /// The blob-admission gate the host installed, if any.
    fn blob_admission_gate(&self) -> Option<super::AdmissionGate>;

    /// In ONE transaction: re-ask the tombstone (#1070), insert the row
    /// (first write wins on the address), the plaintext room association
    /// when [`PlannedBlob::associate`], the binding AS DECLARED when there is
    /// one, and the holding claim when there is one; after the commit, index
    /// the claim.
    async fn store_planned_blob(&self, planned: PlannedBlob) -> Result<(), BlobError>;

    /// v62.0.0 (wave T2) — delete the blob row (as `BlobStorage::delete_blob`)
    /// UNLESS a `custody:ack:v1` `here` row cites it, judged in the same
    /// transaction as the delete. `false`: kept (claimed, or absent).
    async fn delete_blob_unless_claimed(&self, sha256: &[u8; 32]) -> Result<bool, BlobError>;

    /// §11.5 / I28 — an announcement never stores. In ONE transaction:
    /// re-ask that the row is held (and bound, for a community-DEK token),
    /// name the announcer as the author of a row the cascade could not
    /// attribute, insert the holding claim; after the commit, index it.
    /// `false`: not held, nothing written.
    async fn store_planned_announcement(
        &self,
        planned: PlannedAnnouncement,
    ) -> Result<bool, BlobError>;

    /// In ONE transaction: re-ask the tombstone of every prepared row, insert
    /// them (chunks first, the manifest last) and the manifest's chunk
    /// relation.
    async fn store_planned_dag(&self, planned: PlannedDag) -> Result<(), BlobError>;

    /// In ONE transaction: ask [`held_dag_chunk_verdict`] of every chunk the
    /// manifest names as stored, re-ask the manifest's and every chunk's
    /// tombstone, then insert the manifest row and its chunk relation.
    async fn store_planned_dag_over_held(&self, planned: PlannedDag) -> Result<(), BlobError>;

    /// In ONE transaction: refuse an abandoned stream, refuse a stream that
    /// moved under the seal, insert the root (and its binding, current and
    /// enabled), the v3 children, the chunk relation; stamp the stream
    /// sealed.
    async fn store_planned_seal(&self, planned: PlannedSeal) -> Result<SealWrite, BlobError>;
}

/// One `federation_blobs` row a write door admitted.
#[derive(Debug, Clone)]
pub(crate) struct PlannedBlobRow {
    /// The address.
    pub(crate) sha256: [u8; 32],
    /// `storage_kind`.
    pub(crate) storage_kind: String,
    /// `bytes_inline`.
    pub(crate) bytes_inline: Option<Vec<u8>>,
    /// `external_ref`.
    pub(crate) external_ref: Option<String>,
    /// `size_bytes`.
    pub(crate) size_bytes: i64,
    /// `media_type`.
    pub(crate) media_type: Option<String>,
    /// `cohort_scope`.
    pub(crate) cohort_scope: String,
    /// `crypto_tier`.
    pub(crate) tier: String,
    /// `author_key_id`.
    pub(crate) author_key_id: Option<String>,
    /// `group_key_id` (V177).
    pub(crate) group_key_id: Option<String>,
}

/// A blob write the plan admitted (`put_blob_with_scope` at the plaintext
/// tier, `store_blob_local`, `adopt_sealed_blob_at`).
#[derive(Debug, Clone)]
pub(crate) struct PlannedBlob {
    /// The row.
    pub(crate) row: PlannedBlobRow,
    /// v54.0.0 (#995 row 4, V184) — record THIS write's room (a plaintext
    /// row keeps every room); the adopt floor records none.
    pub(crate) associate: bool,
    /// The binding AS DECLARED (#846 §3, the adopt floor's): the epoch the
    /// author sealed under, with no key-state check.
    pub(crate) binding: Option<EpochBinding>,
    /// The in-transaction tombstone look's inputs.
    pub(crate) tombstones: TombstoneFloor,
    /// The door, for an error's text.
    pub(crate) door: &'static str,
}

/// A sealed-tier holding announcement the plan admitted.
#[derive(Debug, Clone)]
pub(crate) struct PlannedAnnouncement {
    /// The announced address.
    pub(crate) sha256: [u8; 32],
    /// The announcer, named as the author of a row the cascade could not
    /// attribute.
    pub(crate) author_key_id: String,
    /// A community-DEK token: the row must also be bound (an evicted binding
    /// is an eviction RECORD, not a bound row).
    pub(crate) needs_binding: bool,
}

/// A chunk DAG the plan admitted: its prepared rows (chunks first, the
/// manifest last) and the manifest's chunk relation.
#[derive(Debug)]
pub(crate) struct PlannedDag {
    /// The rows to insert (for a finalize over held chunks, the manifest's
    /// alone).
    pub(crate) rows: Vec<blobs::PreparedBlobRow>,
    /// The chunks the manifest names, `(sha, size)`, that must already be
    /// held (a finalize over held chunks; empty otherwise).
    pub(crate) held_chunks: Vec<([u8; 32], u64)>,
    /// `(seq, chunk sha)` for `federation_dag_chunks`.
    pub(crate) links: Vec<(i64, Vec<u8>)>,
    /// The relation's `stream_id`.
    pub(crate) link_stream: String,
    /// The in-transaction tombstone look's inputs.
    pub(crate) tombstones: TombstoneFloor,
}

impl PlannedDag {
    /// The manifest row's address (the last prepared row).
    #[must_use]
    pub(crate) fn manifest_sha(&self) -> Option<[u8; 32]> {
        self.rows.last().map(|r| r.sha256)
    }
}

/// A stream seal the plan admitted.
#[derive(Debug, Clone)]
pub(crate) struct PlannedSeal {
    /// The stream.
    pub(crate) stream_id: String,
    /// The root manifest row.
    pub(crate) spec: blobs::ManifestRowSpec,
    /// Its `size_bytes`.
    pub(crate) size_bytes: i64,
    /// The chunk count the manifest was built over.
    pub(crate) expected_chunks: i64,
    /// `media_type`.
    pub(crate) media_type: Option<String>,
    /// `cohort_scope`.
    pub(crate) cohort_scope: String,
    /// `crypto_tier`.
    pub(crate) tier: String,
    /// The binding (current and enabled, the minter's own state).
    pub(crate) binding: Option<EpochBinding>,
}

/// What the seal's transaction found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealWrite {
    /// Sealed.
    Sealed,
    /// #954 — the stream was abandoned.
    Abandoned,
    /// §12.3 — the stream holds this many chunks, not the manifest's.
    StreamMoved(i64),
    /// The binding's epoch is no longer the minter's current enabled one.
    EpochMoved,
}

/// A single-row body's stored columns: `(storage_kind, bytes_inline,
/// external_ref, size_bytes)`.
type BodyColumns = (String, Option<Vec<u8>>, Option<String>, i64);

/// A single-row body's checks: inline within the cap and hashing to its
/// address; a ChunkDag body is refused (it only goes through
/// `put_blob_chunks`, which writes its rows together).
fn plan_blob_body(
    door: &'static str,
    sha256: &[u8; 32],
    body: &super::BlobBody,
    cap: usize,
) -> Result<BodyColumns, BlobError> {
    let (inline, external) = match body {
        super::BlobBody::Inline(bytes) => {
            if bytes.len() > cap {
                return Err(BlobError::InlineSizeExceeded {
                    size: bytes.len(),
                    cap,
                });
            }
            blobs::verify_inline_hash(sha256, bytes)?;
            (Some(bytes.clone()), None)
        }
        super::BlobBody::External(e) => (None, Some(e.uri.clone())),
        super::BlobBody::ChunkDag(_) => {
            return Err(BlobError::InvalidArgument(format!(
                "{door} does not accept a ChunkDag body — use put_blob_chunks"
            )))
        }
    };
    let size = i64::try_from(body.size_bytes())
        .map_err(|_| BlobError::InvalidArgument("size_bytes exceeds i64".into()))?;
    Ok((body.storage_kind().to_owned(), inline, external, size))
}

/// AV-89 (v45.0.0, #871) — the claim's declared size is the length of the
/// bytes this door stores.
fn check_claim_size(declared: u64, stored: u64, what: &str) -> Result<(), BlobError> {
    if declared == stored {
        Ok(())
    } else {
        Err(BlobError::InvalidArgument(format!(
            "holding claim declares size {declared} but the {what} bytes are {stored} \
             (CC 5.3.2.5 / AV-89: a holder announces exactly what it holds)"
        )))
    }
}

/// v62.0.0 (E8-fix2) — an announce is of SEALED content a cascade already
/// stored: a plaintext floor stores its bytes and claims them in one write
/// (`store_blob_local` + the claim), never through the announce.
///
/// # Errors
/// [`BlobError::InvalidArgument`] for a plaintext floor.
fn refuse_plaintext_announce(floor: StorageFloor) -> Result<(), BlobError> {
    if floor.tier() == super::types::cohort_scope::CryptoTier::Plaintext {
        return Err(BlobError::InvalidArgument(
            "announce_held_blob: a plaintext floor stores its bytes; only sealed content a \
             cascade already stored is announced (§11.5 / I28)"
                .into(),
        ));
    }
    Ok(())
}

/// v62.0.0 (E8-fix2; the I27 / I28 regression of d5b39133, cut B) — **the
/// sealed-floor announce, edition 2**: every backend's
/// `BlobStorage::announce_held_blob`. §11.5 / I28: an announcement never
/// stores; I27: a community-DEK announce takes the community's
/// serialization boundary. In ONE transaction (the backend's
/// [`BlobWriteStore::store_planned_announcement`], no claim row): re-ask that
/// the row is held, and for a community-DEK floor that it is bound (an
/// evicted binding is an eviction record, #833), under the bound community's
/// lock on postgres (sqlite: the connection mutex, §11.4); name the
/// announcer as the author of a row the cascade could not attribute. The
/// claim itself is the caller's edition-2 `custody` statement, emitted after
/// this commits (`holding_claim::emit_holding_claim`).
///
/// # Errors
/// `NotHeld` (a hold on the row, CC 2.7.3: the cascade's row is another
/// row) when the row is not held, or a community-DEK row is not bound;
/// storage faults.
pub(crate) async fn announce_held_blob_planned<D: BlobWriteStore>(
    dir: &D,
    sha256: &[u8; 32],
    author_key_id: &str,
    floor: StorageFloor,
) -> Result<(), BlobError> {
    use super::types::cohort_scope::CryptoTier;
    refuse_plaintext_announce(floor)?;
    let held = dir
        .store_planned_announcement(PlannedAnnouncement {
            sha256: *sha256,
            author_key_id: author_key_id.to_owned(),
            needs_binding: floor.tier() == CryptoTier::CommunityDek,
        })
        .await?;
    if held {
        Ok(())
    } else {
        Err(held_on(
            super::edition2::fold::reason::BLOB_NOT_HELD,
            &hex::encode(sha256),
            BlobError::NotHeld {
                sha256_hex: hex::encode(sha256),
            },
        ))
    }
}

/// **The finalize's held-chunk verdict**, asked by the executor inside its
/// transaction for each chunk the manifest names, as stored.
pub(crate) fn held_dag_chunk_verdict(
    idx: usize,
    chunk_sha: &[u8; 32],
    size: u64,
    held: Option<(String, String, i64)>,
) -> Result<(), BlobError> {
    blobs::check_held_dag_chunk(idx, chunk_sha, size, held)?;
    Ok(())
}

/// The door: every backend's `seal_stream_with_scope`. The root and every v3
/// child within the cap and hashing to its address, before the transaction.
pub(crate) async fn seal_stream_planned<D: BlobWriteStore>(
    dir: &D,
    stream_id: &str,
    spec: blobs::ManifestRowSpec,
    media_type: Option<&str>,
    cohort_scope: &str,
    floor: StorageFloor,
    binding: Option<EpochBinding>,
) -> Result<(), BlobError> {
    floor.check_scope(cohort_scope)?;
    let cap = dir.inline_bytes_cap();
    let fits = |sha: &[u8; 32], body: &[u8]| -> Result<(), BlobError> {
        if body.len() > cap {
            return Err(BlobError::InlineSizeExceeded {
                size: body.len(),
                cap,
            });
        }
        blobs::verify_inline_hash(sha, body)
    };
    fits(&spec.sha256, &spec.body)?;
    let size_bytes = i64::try_from(spec.size_bytes).map_err(|_| {
        BlobError::InvalidArgument("seal_stream_with_scope: size_bytes exceeds i64".into())
    })?;
    for c in &spec.children {
        fits(&c.sha256, &c.body)?;
    }
    let expected_chunks = i64::try_from(spec.expected_chunk_count).unwrap_or(i64::MAX);
    let expected_count = spec.expected_chunk_count;
    let written = dir
        .store_planned_seal(PlannedSeal {
            stream_id: stream_id.to_owned(),
            spec,
            size_bytes,
            expected_chunks,
            media_type: media_type.map(str::to_owned),
            cohort_scope: cohort_scope.to_owned(),
            tier: floor.tier().as_str().to_owned(),
            binding: binding.clone(),
        })
        .await?;
    // v62.0.0 (T2-fix8; lead's GC7 ruling) — this node's OWN seal of its
    // own stream (LOCAL: the producer re-seals). Every arm is a refusal, not
    // a fold hold: the seal runs outside any fold attempt, and no blocker
    // here is released by another row's arrival.
    match written {
        SealWrite::Sealed => Ok(()),
        SealWrite::Abandoned => Err(blobs::stream_abandoned_refusal(stream_id)),
        // §12.3 — the manifest describes a stream that no longer exists:
        // refused, never truncated.
        SealWrite::StreamMoved(count) => Err(BlobError::InvalidArgument(format!(
            "seal_stream_with_scope: stream {stream_id} has {count} chunk(s) but the manifest \
             was built over {expected_count}; the stream moved under the seal — list it again \
             (BLOB_ENCRYPTION_AT_REST.md §12.3)"
        ))),
        SealWrite::EpochMoved => {
            let b = binding.expect("EpochMoved only arises with a binding");
            Err(BlobError::EpochNotCurrent {
                community_key_id: b.community_key_id.clone(),
                epoch: b.epoch,
            })
        }
    }
}

/// **I3916** (wave GC7; T2-fix8 per the lead's GC7 ruling): the chunk
/// savepoint's slot answers (a held seq, a moved epoch / counter, a closed
/// epoch) are terminal REFUSALS that mark nothing, even inside a fold
/// attempt (no held chunk store; no blocker clears); the tombstone answer
/// keeps its `blob_purged` mark; the epoch CAP (a resource limit) marks
/// nothing; outside an attempt every one is the refusal it was.
/// The door: every backend's `store_blob_local`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn store_blob_local_planned<D: BlobWriteStore>(
    dir: &D,
    sha256: &[u8; 32],
    body: super::BlobBody,
    media_type: Option<&str>,
    cohort_scope: &str,
    floor: StorageFloor,
    author_key_id: Option<&str>,
    group_key_id: Option<&str>,
    reversed: super::steward_purge::ReversedTakedowns,
) -> Result<(), BlobError> {
    store_blob_local_planned_capped(
        dir,
        sha256,
        body,
        media_type,
        cohort_scope,
        floor,
        author_key_id,
        group_key_id,
        reversed,
        dir.inline_bytes_cap(),
    )
    .await
}

/// [`store_blob_local_planned`] with the inline cap GIVEN, not the
/// deployment's. v62.0.5: the trace blob's door
/// (`trace_blob_floor`) stores a body up to its own bound as ONE inline row at
/// its SHA-256; every other door keeps the deployment cap through the wrapper
/// above.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn store_blob_local_planned_capped<D: BlobWriteStore>(
    dir: &D,
    sha256: &[u8; 32],
    body: super::BlobBody,
    media_type: Option<&str>,
    cohort_scope: &str,
    floor: StorageFloor,
    author_key_id: Option<&str>,
    group_key_id: Option<&str>,
    reversed: super::steward_purge::ReversedTakedowns,
    cap: usize,
) -> Result<(), BlobError> {
    floor.check_scope(cohort_scope)?;
    // v62.0.3 (lane-takedown) — the floor carries the plane flag and the
    // takedowns the caller's pre-read found no longer in force (the rule
    // crate's answer, `ask::takedown`): a tombstone of any other notice,
    // committed before or after that read, refuses the write.
    let tombstones =
        super::steward_purge::TombstoneFloor::new(dir.tombstone_plane_present(), reversed);
    let (storage_kind, bytes_inline, external_ref, size_bytes) =
        plan_blob_body("store_blob_local", sha256, &body, cap)?;
    let tier = floor.tier();
    dir.store_planned_blob(PlannedBlob {
        row: PlannedBlobRow {
            sha256: *sha256,
            storage_kind,
            bytes_inline,
            external_ref,
            size_bytes,
            media_type: media_type.map(str::to_owned),
            cohort_scope: cohort_scope.to_owned(),
            tier: tier.as_str().to_owned(),
            author_key_id: author_key_id.map(str::to_owned),
            group_key_id: group_key_id.map(str::to_owned),
        },
        associate: tier == super::types::cohort_scope::CryptoTier::Plaintext,
        binding: None,
        tombstones,
        door: "store_blob_local",
    })
    .await
}

#[cfg(test)]
mod gc7_fold_marks {
    use super::*;
    use crate::federation::edition2::fold::{self, reason, Dep};
    use crate::federation::edition2::names::RowId;

    async fn marked(got: ItemAppended) -> Option<String> {
        let (out, att) = fold::attempt(RowId([0x79; 32]), None, async {
            item_answer("s1", 0, None, &StreamClaim::default(), (3, [7; 32]), got)
        })
        .await;
        assert!(out.is_err(), "I3916: still an Err inside the attempt");
        if att.held.is_some() {
            assert!(
                att.reads.contains(&Dep::key("s1").read_key())
                    || att
                        .reads
                        .contains(&Dep::key(&hex::encode([7u8; 32])).read_key()),
                "I3916: the slot's input is declared: {:?}",
                att.reads
            );
        }
        att.held.map(|(r, _)| r)
    }

    #[tokio::test]
    async fn i3916_chunk_slot_answers_hold_and_the_cap_refuses() {
        for got in [
            ItemAppended::SeqConflict,
            ItemAppended::StreamCounterMoved,
            ItemAppended::StreamEpochClosed,
        ] {
            assert_eq!(
                marked(got).await,
                None,
                "I3916: a slot conflict is a terminal refusal, never a hold (GC7 ruling)"
            );
        }
        assert_eq!(
            marked(ItemAppended::Purged("n1".into())).await.as_deref(),
            Some(reason::BLOB_PURGED)
        );
        assert_eq!(
            marked(ItemAppended::CapReached).await,
            None,
            "I3916: the epoch cap is a resource limit: refused, not held"
        );
        // Outside an attempt: the same refusal, nothing marked.
        assert!(!fold::in_attempt());
        assert!(item_answer(
            "s1",
            0,
            None,
            &StreamClaim::default(),
            (3, [7; 32]),
            ItemAppended::SeqConflict
        )
        .is_err());
    }
}

#[cfg(test)]
mod plan_witnesses {
    use super::*;
    use crate::federation::types::cohort_scope::CryptoTier;

    fn batch(cohort: &str, community: Option<&str>, owner: Option<&str>) -> PlannedChunkBatch {
        PlannedChunkBatch {
            stream_id: "pw-stream".into(),
            epoch_i64: 0,
            cohort_scope: cohort.into(),
            tier: "plaintext".into(),
            binding: None,
            bind_as_declared: false,
            claim: StreamClaim {
                community_key_id: community.map(str::to_owned),
                owner_key_id: owner.map(str::to_owned),
                stream_key: None,
            },
            tombstones: TombstoneFloor::new(
                false,
                super::super::steward_purge::ReversedTakedowns::default(),
            ),
            rows: Vec::new(),
        }
    }

    fn held(
        cohort: &str,
        community: Option<&str>,
        owner: Option<&str>,
        abandoned: bool,
    ) -> HeldStream {
        HeldStream {
            cohort_scope: cohort.into(),
            community_key_id: community.map(str::to_owned),
            owner_key_id: owner.map(str::to_owned),
            abandoned,
        }
    }

    fn said(r: Result<(), BlobError>) -> String {
        r.expect_err("a refusal").to_string()
    }

    #[test]
    fn a_stream_belongs_to_its_first_append() {
        let b = batch("community", Some("c1"), Some("me"));
        refuse_held_stream(&b, &held("community", Some("c1"), Some("me"), false))
            .expect("the same claim");
        refuse_held_stream(&b, &held("community", Some("c1"), None, false))
            .expect("an unowned stream");
        assert!(said(refuse_held_stream(
            &b,
            &held("community", Some("c1"), Some("me"), true)
        ))
        .contains("stream_abandoned"));
        assert!(
            said(refuse_held_stream(
                &b,
                &held("self", Some("c1"), Some("me"), false)
            ))
            .contains("belongs to cohort"),
            "another cohort"
        );
        assert!(
            said(refuse_held_stream(
                &b,
                &held("community", Some("c2"), Some("me"), false)
            ))
            .contains("belongs to cohort"),
            "another community"
        );
        assert!(
            said(refuse_held_stream(
                &b,
                &held("community", None, Some("me"), false)
            ))
            .contains("belongs to cohort"),
            "a community against none"
        );
        assert!(
            said(refuse_held_stream(
                &b,
                &held("community", Some("c1"), Some("them"), false)
            ))
            .contains("another writer"),
            "another owner"
        );
        let unattributed = batch("community", Some("c1"), None);
        assert!(
            said(refuse_held_stream(
                &unattributed,
                &held("community", Some("c1"), Some("me"), false)
            ))
            .contains("another writer"),
            "an unattributed append to an owned stream"
        );
    }

    #[test]
    fn an_unowned_stream_is_adopted_by_a_named_owner_only() {
        let named = batch("community", Some("c1"), Some("me"));
        let anon = batch("community", Some("c1"), None);
        let unowned = held("community", Some("c1"), None, false);
        let owned = held("community", Some("c1"), Some("me"), false);
        assert_eq!(
            stream_claim_verdict(&named, &unowned).unwrap(),
            StreamClaimWrite::Adopt
        );
        assert_eq!(
            stream_claim_verdict(&anon, &unowned).unwrap(),
            StreamClaimWrite::Proceed
        );
        assert_eq!(
            stream_claim_verdict(&named, &owned).unwrap(),
            StreamClaimWrite::Proceed
        );
        assert!(stream_claim_verdict(&named, &held("self", Some("c1"), None, false)).is_err());
    }

    #[test]
    fn a_claim_declares_the_size_it_stores() {
        check_claim_size(10, 10, "chunk").expect("equal");
        let said = check_claim_size(10, 11, "chunk").unwrap_err().to_string();
        assert!(
            said.contains("declares size 10") && said.contains("chunk bytes are 11"),
            "{said}"
        );
        assert!(check_claim_size(11, 10, "chunk").is_err());
    }

    #[test]
    fn an_announce_is_of_sealed_content_only() {
        refuse_plaintext_announce(StorageFloor::resolved(CryptoTier::Plaintext)).unwrap_err();
        refuse_plaintext_announce(StorageFloor::resolved(CryptoTier::CommunityDek))
            .expect("sealed");
        refuse_plaintext_announce(StorageFloor::resolved(CryptoTier::InvisibleEncrypted))
            .expect("sealed");
    }

    #[test]
    fn a_held_chunk_must_be_a_plaintext_chunk_of_the_manifests_size() {
        let sha = [9u8; 32];
        let plain = || {
            Some((
                "inline".to_owned(),
                CryptoTier::Plaintext.as_str().to_owned(),
                5i64,
            ))
        };
        held_dag_chunk_verdict(0, &sha, 5, plain()).expect("a plaintext chunk of that size");
        assert!(matches!(
            held_dag_chunk_verdict(0, &sha, 5, None),
            Err(BlobError::NotHeld { .. })
        ));
        assert!(
            held_dag_chunk_verdict(0, &sha, 6, plain()).is_err(),
            "another size"
        );
        assert!(held_dag_chunk_verdict(
            0,
            &sha,
            5,
            Some(("chunk_dag".into(), "plaintext".into(), 5))
        )
        .is_err());
        assert!(held_dag_chunk_verdict(
            0,
            &sha,
            5,
            Some(("inline".into(), "community_dek".into(), 5))
        )
        .is_err());
    }

    #[test]
    fn the_adopt_claim_names_the_author_and_the_provenances_community() {
        let binding = EpochBinding {
            community_key_id: "bound".into(),
            minter_key_id: "m".into(),
            epoch: 1,
        };
        let c = adopt_claim("author", Some(&binding), Some("declared"));
        assert_eq!(c.owner_key_id.as_deref(), Some("author"));
        assert_eq!(c.community_key_id.as_deref(), Some("declared"));
        assert!(c.stream_key.is_none());
        assert_eq!(
            adopt_claim("author", Some(&binding), None)
                .community_key_id
                .as_deref(),
            Some("bound")
        );
        assert_eq!(adopt_claim("author", None, None).community_key_id, None);
    }

    #[test]
    fn a_batch_of_one_answers_with_its_one_result() {
        assert_eq!(only(vec![Ok([7u8; 32])]).unwrap(), [7u8; 32]);
        assert!(only(vec![Err(BlobError::InvalidArgument("x".into()))]).is_err());
    }

    #[test]
    fn the_manifests_address_is_the_last_prepared_row() {
        let row = |b: u8| blobs::PreparedBlobRow {
            sha256: [b; 32],
            storage_kind: "inline",
            bytes_inline: None,
            external_ref: None,
            size_bytes: 0,
        };
        let dag = |rows| PlannedDag {
            rows,
            held_chunks: Vec::new(),
            links: Vec::new(),
            link_stream: "s".into(),
            tombstones: TombstoneFloor::new(
                false,
                super::super::steward_purge::ReversedTakedowns::default(),
            ),
        };
        assert_eq!(
            dag(vec![row(1), row(2), row(3)]).manifest_sha(),
            Some([3u8; 32])
        );
        assert_eq!(dag(vec![row(1)]).manifest_sha(), Some([1u8; 32]));
        assert_eq!(dag(Vec::new()).manifest_sha(), None);
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod door_witnesses {
    use super::*;
    use crate::federation::types::cohort_scope::CryptoTier;
    use crate::store::test_backend::test_backend;

    fn receipt() -> super::super::stream_receipt::DeliveryReceipt {
        super::super::stream_receipt::DeliveryReceipt {
            stream_id: "dw-stream".into(),
            subscriber_key_id: "dw-sub".into(),
            epoch: 0,
            k: 1,
            chunk_root: [1u8; 32],
            composite_signature: Vec::new(),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_earlier_form_receipt_door_admits_nothing() {
        let b = test_backend();
        assert!(put_delivery_receipt_planned(&b, receipt()).await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_receipt_for_an_unpublished_root_is_refused() {
        let b = test_backend();
        let said = store_receipt_checked(&b, receipt())
            .await
            .unwrap_err()
            .to_string();
        assert!(said.contains("no published STH"), "{said}");
        assert!(put_delivery_receipt_edition2_planned(&b, receipt())
            .await
            .is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_plaintext_floor_does_not_announce() {
        let b = test_backend();
        let floor = StorageFloor::resolved(CryptoTier::Plaintext);
        let said = announce_held_blob_planned(&b, &[3u8; 32], "dw-author", floor)
            .await
            .unwrap_err()
            .to_string();
        assert!(said.contains("plaintext floor"), "{said}");
        let sealed = StorageFloor::resolved(CryptoTier::InvisibleEncrypted);
        let e = announce_held_blob_planned(&b, &[3u8; 32], "dw-author", sealed)
            .await
            .unwrap_err();
        assert!(
            matches!(e, BlobError::NotHeld { .. }),
            "{e:?}: nothing held, nothing announced"
        );
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod file_plane_witnesses {
    //! A chunked file's chunk and manifest through the floor, over a sqlite
    //! store.
    use super::*;
    use crate::federation::types::cohort_scope::CryptoTier;
    use crate::store::test_backend::test_backend;
    use sha2::{Digest, Sha256};

    fn sha(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_chunk_is_stored_at_its_position_and_a_different_one_there_is_refused() {
        let b = test_backend();
        let put = |seq: u64, bytes: &'static [u8]| {
            put_file_chunk_planned(
                &b,
                "fp-stream",
                seq,
                bytes.to_vec(),
                0,
                bytes.len() as u64,
                "federation",
                CryptoTier::Plaintext,
            )
        };
        let first = put(0, b"hello").await.expect("the first chunk");
        assert_eq!(first, sha(b"hello"));
        assert_eq!(
            put(0, b"hello")
                .await
                .expect("the same chunk again is a repair"),
            first
        );
        let second = put(1, b"world!").await.expect("the next position");
        assert_eq!(second, sha(b"world!"));
        assert_ne!(first, second);
        assert!(
            put(0, b"other").await.is_err(),
            "a different chunk at a held position is a conflict"
        );
        assert_eq!(
            b.read_stream_chunk_hashes("fp-stream").await.unwrap(),
            [first, second]
        );
        assert!(b
            .read_stream_chunk_hashes("fp-none")
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_manifest_is_stored_under_its_own_content_hash() {
        let b = test_backend();
        let chunk = put_file_chunk_planned(
            &b,
            "fm-stream",
            0,
            b"hello".to_vec(),
            0,
            5,
            "federation",
            CryptoTier::Plaintext,
        )
        .await
        .expect("a chunk");
        let manifest = |total: u64| blobs::ChunkManifest {
            v: blobs::CHUNK_MANIFEST_VERSION,
            total_size: total,
            chunks: vec![blobs::ChunkRef {
                sha: chunk,
                size: 5,
                seq: None,
                epoch: None,
            }],
            chunk_tier: None,
            stream_id: None,
        };
        let m = manifest(5);
        let want = blobs::prepare_manifest_row(&m, b.inline_bytes_cap())
            .unwrap()
            .sha256;
        let got = put_file_manifest_planned(&b, &m, "fm-stream")
            .await
            .unwrap();
        assert_eq!(got, want);
        assert_ne!(got, [0u8; 32]);
        assert_ne!(got, [1u8; 32]);
        assert_ne!(got, chunk);
        assert_eq!(
            put_file_manifest_planned(&b, &m, "fm-stream")
                .await
                .unwrap(),
            got,
            "the same manifest again lands the same row"
        );
    }

    fn plain() -> StorageFloor {
        StorageFloor::resolved(CryptoTier::Plaintext)
    }

    fn associations(b: &crate::store::sqlite::SqliteBackend, sha: &[u8; 32]) -> i64 {
        b.conn_handle()
            .lock()
            .query_row(
                "SELECT count(*) FROM federation_blob_associations WHERE sha256 = ?1",
                rusqlite::params![sha.to_vec()],
                |r| r.get(0),
            )
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_plaintext_blob_is_associated_with_its_room_and_a_sealed_one_is_not() {
        let b = test_backend();
        let open = b"an open body".to_vec();
        let open_sha = sha(&open);
        store_blob_local_planned(
            &b,
            &open_sha,
            super::super::BlobBody::Inline(open),
            None,
            "federation",
            plain(),
            Some("bw-author"),
            None,
            super::super::steward_purge::ReversedTakedowns::default(),
        )
        .await
        .expect("a plaintext blob");
        assert_eq!(associations(&b, &open_sha), 1);

        let sealed = b"a sealed body".to_vec();
        let sealed_sha = sha(&sealed);
        store_blob_local_planned(
            &b,
            &sealed_sha,
            super::super::BlobBody::Inline(sealed),
            None,
            "family",
            StorageFloor::resolved(CryptoTier::InvisibleEncrypted),
            Some("bw-author"),
            None,
            super::super::steward_purge::ReversedTakedowns::default(),
        )
        .await
        .expect("a sealed blob");
        assert_eq!(associations(&b, &sealed_sha), 0);

        // The announce of that sealed row needs no binding at the
        // invisible-encrypted tier and one at the community-DEK tier.
        announce_held_blob_planned(
            &b,
            &sealed_sha,
            "bw-announcer",
            StorageFloor::resolved(CryptoTier::InvisibleEncrypted),
        )
        .await
        .expect("a held sealed row announces");
        let e = announce_held_blob_planned(
            &b,
            &sealed_sha,
            "bw-announcer",
            StorageFloor::resolved(CryptoTier::CommunityDek),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, BlobError::NotHeld { .. }), "{e:?}: not bound");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_blob_over_the_given_cap_is_refused_and_one_at_it_is_stored() {
        let b = test_backend();
        let body = vec![7u8; 16];
        let at_cap = store_blob_local_planned_capped(
            &b,
            &sha(&body),
            super::super::BlobBody::Inline(body.clone()),
            None,
            "federation",
            plain(),
            None,
            None,
            super::super::steward_purge::ReversedTakedowns::default(),
            16,
        )
        .await;
        assert!(at_cap.is_ok(), "{at_cap:?}");
        let over = store_blob_local_planned_capped(
            &b,
            &sha(&body),
            super::super::BlobBody::Inline(body),
            None,
            "federation",
            plain(),
            None,
            None,
            super::super::steward_purge::ReversedTakedowns::default(),
            15,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(over, BlobError::InlineSizeExceeded { .. }),
            "{over:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stream_dek_grant_counts_the_wraps_it_wrote() {
        let b = test_backend();
        let wrap = |who: &str| super::super::GrantWrap {
            recipient_key_id: who.into(),
            wrap_algorithm: "x25519_mlkem768_aes256_gcm_hkdf_sha256".into(),
            wrapped_dek: "wrapped".into(),
        };
        let wraps = [wrap("gr-a"), wrap("gr-b")];
        let wrote =
            stream_dek_put_grants_planned(&b, "gr-stream", 0, "gr-sealer", "family", &wraps)
                .await
                .expect("two grants");
        assert_eq!(wrote, 2);
        let again =
            stream_dek_put_grants_planned(&b, "gr-stream", 0, "gr-sealer", "family", &wraps)
                .await
                .expect("the same grants again");
        assert_eq!(again, 0, "a held grant is not written twice");
        let reserved = "ab".repeat(32);
        assert!(
            stream_dek_put_grants_planned(&b, &reserved, 0, "gr-sealer", "family", &wraps)
                .await
                .is_err(),
            "a name shaped like a SHA-256 is reserved"
        );
    }

    fn spec(body: &[u8], chunks: u64) -> blobs::ManifestRowSpec {
        blobs::ManifestRowSpec {
            sha256: sha(body),
            body: body.to_vec(),
            size_bytes: 5,
            expected_chunk_count: chunks,
            children: Vec::new(),
            group_key_id: None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_seal_names_the_chunks_it_was_built_over_and_the_cap_it_fits() {
        let b = test_backend();
        let body = br#"{"v":1}"#.to_vec();
        let stale = seal_stream_planned(
            &b,
            "sl-stream",
            spec(&body, 3),
            None,
            "federation",
            plain(),
            None,
        )
        .await
        .unwrap_err();
        assert!(
            stale.to_string().contains("moved under the seal"),
            "{stale}"
        );

        put_file_chunk_planned(
            &b,
            "sl-stream",
            0,
            b"hello".to_vec(),
            0,
            5,
            "federation",
            CryptoTier::Plaintext,
        )
        .await
        .expect("a chunk");
        seal_stream_planned(
            &b,
            "sl-stream",
            spec(&body, 1),
            None,
            "federation",
            plain(),
            None,
        )
        .await
        .expect("sealed over the one chunk it holds");

        let cap = b.inline_bytes_cap();
        let at_cap = vec![b'x'; cap];
        let over = vec![b'x'; cap + 1];
        let e = seal_stream_planned(
            &b,
            "sl-over",
            spec(&over, 0),
            None,
            "federation",
            plain(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, BlobError::InlineSizeExceeded { .. }), "{e:?}");
        let e = seal_stream_planned(
            &b,
            "sl-at",
            spec(&at_cap, 0),
            None,
            "federation",
            plain(),
            None,
        )
        .await;
        assert!(
            !matches!(e, Err(BlobError::InlineSizeExceeded { .. })),
            "a body at the cap fits: {e:?}"
        );
    }

    fn receipt(root: u8) -> super::super::stream_receipt::DeliveryReceipt {
        super::super::stream_receipt::DeliveryReceipt {
            stream_id: "rc-stream".into(),
            subscriber_key_id: "rc-sub".into(),
            epoch: 0,
            k: 1,
            chunk_root: [root; 32],
            composite_signature: vec![1, 2, 3],
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_receipt_for_a_published_root_is_idempotent_and_a_second_root_is_equivocation() {
        let b = test_backend();
        {
            let conn = b.conn_handle();
            let conn = conn.lock();
            conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
            for root in [0xa1u8, 0xb2] {
                conn.execute(
                    "INSERT INTO federation_stream_sth (stream_id, tree_size, epoch, root_hash, \
                        signed_at, producer_key_id, signature_blob) \
                     VALUES ('rc-stream', ?2, 0, ?1, '2026-06-01T00:00:00Z', 'rc-producer', x'00')",
                    rusqlite::params![vec![root; 32], i64::from(root)],
                )
                .unwrap();
            }
            conn.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        }
        store_receipt_checked(&b, receipt(0xa1))
            .await
            .expect("a published root");
        store_receipt_checked(&b, receipt(0xa1))
            .await
            .expect("the same receipt again is an idempotent re-put");
        let said = store_receipt_checked(&b, receipt(0xb2))
            .await
            .unwrap_err()
            .to_string();
        assert!(said.contains("subscriber equivocation"), "{said}");
        let said = store_receipt_checked(&b, receipt(0xc3))
            .await
            .unwrap_err()
            .to_string();
        assert!(said.contains("no published STH"), "{said}");
    }
}
