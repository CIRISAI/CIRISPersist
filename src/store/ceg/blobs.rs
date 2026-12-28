//! Bytes, streams and chunks, over the store's pieces.
#![allow(unused_variables)] // until the last "not yet" here has gone
use super::{not_yet, CegBackend, CegStore};

/// **The lock for bytes**: whoever changes a fact about bytes, or a piece, holds it from the first look to the last
/// step, as a write transaction of SQLite does. It is taken before the lock of statements, never after it.
/// `design/ceg-store/step2/BLOBS.md`, section 3, says why.
#[derive(Default)]
pub(crate) struct Bytes {
    #[allow(dead_code)] // until the first write is written
    lock: std::sync::Mutex<()>,
}

/// What an open does about bytes before anybody has the store: it removes the pieces that a delete or a write left
/// behind when it was cut. Nothing yet, since nothing here writes a piece yet. `damage` is what the open told of.
#[allow(dead_code)] // until `open_now` calls it
pub(super) fn at_open(
    store: &CegStore,
    damage: &[ceg_store::log::Damage],
) -> Result<(), ceg_store::Error> {
    Ok(())
}

// What the engine asks and no trait has.
impl CegBackend {
    pub(crate) async fn pinned_blob_bytes(
        &self,
        media_types: &[String],
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("pinned_blob_bytes")
    }
}

impl CegBackend {
    // Backend

    pub(crate) async fn trace_blob_held(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::store::Error> {
        not_yet("trace_blob_held")
    }

    pub(crate) async fn discard_trace_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<(), crate::store::Error> {
        not_yet("discard_trace_blob")
    }

    pub(crate) async fn store_trace_blob(
        &self,
        sha256: &[u8; 32],
        blob: Vec<u8>,
        cohort_scope: &str,
        group_key_id: Option<&str>,
        author_key_id: &str,
    ) -> Result<(), crate::store::Error> {
        not_yet("store_trace_blob")
    }

    // FederationDirectory

    pub(crate) async fn dag_streams_naming(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<String>>, crate::federation::Error> {
        not_yet("dag_streams_naming")
    }

    pub(crate) async fn dag_manifests_of_chunk(
        &self,
        chunk_sha256: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, crate::federation::Error> {
        not_yet("dag_manifests_of_chunk")
    }

    // HeldBlobScope

    pub(crate) async fn held_blob_cohort_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::Error> {
        not_yet("held_blob_cohort_scope")
    }

    pub(crate) async fn held_claim_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::holding_claim::ClaimScope>, crate::federation::Error>
    {
        not_yet("held_claim_scope")
    }

    // BlobStorage

    pub(crate) async fn blob_cohort_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::BlobError> {
        not_yet("blob_cohort_scope")
    }

    pub(crate) async fn blob_crypto_tier(
        &self,
        sha256: &[u8; 32],
    ) -> Result<
        Option<crate::federation::types::cohort_scope::CryptoTier>,
        crate::federation::BlobError,
    > {
        not_yet("blob_crypto_tier")
    }

    pub(crate) async fn delete_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("delete_blob")
    }

    pub(crate) async fn announce_held_blob(
        &self,
        sha256: &[u8; 32],
        author_key_id: &str,
        floor: crate::federation::StorageFloor,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("announce_held_blob")
    }

    pub(crate) async fn put_scope_blob(
        &self,
        record_id: [u8; 32],
        symbol_index: u16,
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
        tag: [u8; 16],
        group_dek_ref: crate::federation::GroupDekRef,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("put_scope_blob")
    }

    pub(crate) async fn get_scope_blob(
        &self,
        record_id: [u8; 32],
        symbol_index: u16,
    ) -> Result<Option<crate::federation::ScopeBlobSymbol>, crate::federation::BlobError> {
        not_yet("get_scope_blob")
    }

    pub(crate) async fn list_scope_blob_symbols(
        &self,
        record_id: [u8; 32],
    ) -> Result<Vec<crate::federation::ScopeBlobSymbol>, crate::federation::BlobError> {
        not_yet("list_scope_blob_symbols")
    }

    pub(crate) async fn evict_scope_blobs(
        &self,
        max_symbols: u64,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("evict_scope_blobs")
    }

    pub(crate) async fn list_at_rest_blobs_for_recipients(
        &self,
        recipient_key_ids: &[String],
        cohort_scope: &str,
        group_key_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        not_yet("list_at_rest_blobs_for_recipients")
    }

    pub(crate) async fn seal_stream_with_scope(
        &self,
        stream_id: &str,
        spec: crate::federation::ManifestRowSpec,
        media_type: Option<&str>,
        cohort_scope: &str,
        floor: crate::federation::StorageFloor,
        binding: Option<crate::federation::EpochBinding>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("seal_stream_with_scope")
    }

    pub(crate) async fn manifest_children(
        &self,
        root_sha256: &[u8; 32],
    ) -> Result<Vec<(u64, [u8; 32])>, crate::federation::BlobError> {
        not_yet("manifest_children")
    }

    pub(crate) async fn record_manifest_child(
        &self,
        root_sha256: &[u8; 32],
        index: u64,
        child_sha256: &[u8; 32],
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("record_manifest_child")
    }

    pub(crate) async fn abandon_stream_floor(
        &self,
        stream_id: &str,
        owner_key_id: &str,
    ) -> Result<crate::federation::AbandonFloorReport, crate::federation::BlobError> {
        not_yet("abandon_stream_floor")
    }

    pub(crate) async fn stream_chunks(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::StreamChunks, crate::federation::BlobError> {
        not_yet("stream_chunks")
    }

    pub(crate) async fn stream_chunk_at(
        &self,
        stream_id: &str,
        seq: u64,
    ) -> Result<Option<crate::federation::StreamChunkRef>, crate::federation::BlobError> {
        not_yet("stream_chunk_at")
    }

    pub(crate) async fn dag_chunks_of_manifest(
        &self,
        manifest_sha: &[u8; 32],
    ) -> Result<Vec<(u64, [u8; 32])>, crate::federation::BlobError> {
        not_yet("dag_chunks_of_manifest")
    }

    pub(crate) async fn list_unlinked_chunk_dags(
        &self,
        after: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        not_yet("list_unlinked_chunk_dags")
    }

    pub(crate) async fn held_blob_claim_window(
        &self,
        after: Option<[u8; 32]>,
        limit: u32,
        holder: &str,
    ) -> Result<Vec<([u8; 32], bool)>, crate::federation::BlobError> {
        not_yet("held_blob_claim_window")
    }

    pub(crate) async fn link_dag_chunks_if_exact(
        &self,
        manifest_sha: &[u8; 32],
        stream_id: &str,
        chunks: &[(u64, [u8; 32])],
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("link_dag_chunks_if_exact")
    }

    pub(crate) async fn dag_link_backfill_cursor(
        &self,
    ) -> Result<Option<[u8; 32]>, crate::federation::BlobError> {
        not_yet("dag_link_backfill_cursor")
    }

    pub(crate) async fn set_dag_link_backfill_cursor(
        &self,
        after: Option<[u8; 32]>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("set_dag_link_backfill_cursor")
    }

    pub(crate) async fn stream_positions_of_chunk(
        &self,
        chunk_sha: &[u8; 32],
    ) -> Result<Vec<(String, crate::federation::StreamChunkRef)>, crate::federation::BlobError>
    {
        not_yet("stream_positions_of_chunk")
    }

    pub(crate) async fn promote_adopted_manifest_to_dag(
        &self,
        sha256: &[u8; 32],
        stream_id: &str,
        expected_chunk_count: u64,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("promote_adopted_manifest_to_dag")
    }

    pub(crate) async fn blob_associations(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<(String, Option<String>)>, crate::federation::BlobError> {
        not_yet("blob_associations")
    }

    pub(crate) async fn blob_provenance(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobProvenanceRow>, crate::federation::BlobError> {
        not_yet("blob_provenance")
    }

    pub(crate) async fn blob_head(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobHead>, crate::federation::BlobError> {
        not_yet("blob_head")
    }

    pub(crate) async fn seal_stream(
        &self,
        stream_id: &str,
    ) -> Result<[u8; 32], crate::federation::BlobError> {
        not_yet("seal_stream")
    }

    pub(crate) async fn latest_stream_sth(
        &self,
        stream_id: &str,
    ) -> Result<Option<ciris_verify_core::transparency::SignedTreeHead>, crate::federation::BlobError>
    {
        not_yet("latest_stream_sth")
    }

    pub(crate) async fn stream_inclusion_proof(
        &self,
        stream_id: &str,
        leaf_index: u64,
        tree_size: u64,
    ) -> Result<Option<ciris_verify_core::transparency::MerkleProof>, crate::federation::BlobError>
    {
        not_yet("stream_inclusion_proof")
    }

    pub(crate) async fn stream_consistency_proof(
        &self,
        stream_id: &str,
        from_size: u64,
        to_size: u64,
    ) -> Result<
        Option<ciris_verify_core::transparency::ConsistencyProof>,
        crate::federation::BlobError,
    > {
        not_yet("stream_consistency_proof")
    }

    pub(crate) async fn put_delivery_receipt(
        &self,
        receipt: crate::federation::stream_receipt::DeliveryReceipt,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("put_delivery_receipt")
    }

    pub(crate) async fn list_delivery_receipts_for(
        &self,
        stream_id: &str,
        limit: i64,
    ) -> Result<Vec<crate::federation::stream_receipt::DeliveryReceipt>, crate::federation::BlobError>
    {
        not_yet("list_delivery_receipts_for")
    }

    pub(crate) async fn list_stored_delivery_receipts_for(
        &self,
        stream_id: &str,
        limit: i64,
    ) -> Result<
        Vec<crate::federation::stream_receipt::StoredDeliveryReceipt>,
        crate::federation::BlobError,
    > {
        not_yet("list_stored_delivery_receipts_for")
    }

    pub(crate) async fn get_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobBody>, crate::federation::BlobError> {
        not_yet("get_blob")
    }

    pub(crate) async fn get_blob_range(
        &self,
        sha256: &[u8; 32],
        range_start: u64,
        range_end_inclusive: u64,
    ) -> Result<Option<crate::federation::BlobRange>, crate::federation::BlobError> {
        not_yet("get_blob_range")
    }

    pub(crate) async fn has_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("has_blob")
    }

    pub(crate) async fn evict_actor(
        &self,
        attesting_key_id: &str,
        signer: &crate::signing::LocalSigner,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::EvictActorReport, crate::federation::BlobError> {
        not_yet("evict_actor")
    }

    // RoomEvictionStore

    pub(crate) async fn evict_selected_room_epochs(
        &self,
        eviction: crate::federation::sweep_plan::RoomChunkEviction,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("evict_selected_room_epochs")
    }

    // BlobFloorStore

    pub(crate) async fn store_planned_chunk_batch(
        &self,
        batch: crate::federation::blob_admit::PlannedChunkBatch,
    ) -> Result<
        Vec<(usize, crate::federation::blob_admit::ItemAppended)>,
        crate::federation::BlobError,
    > {
        not_yet("store_planned_chunk_batch")
    }

    pub(crate) async fn read_stream_chunk_hashes(
        &self,
        stream_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        not_yet("read_stream_chunk_hashes")
    }

    pub(crate) async fn stream_manifests(
        &self,
        stream_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        not_yet("stream_manifests")
    }

    pub(crate) async fn store_stream_sth(
        &self,
        sth: crate::federation::blob_admit::PlannedSth<'_>,
    ) -> Result<Option<Vec<u8>>, crate::federation::BlobError> {
        not_yet("store_stream_sth")
    }

    pub(crate) async fn store_delivery_receipt(
        &self,
        planned: crate::federation::blob_admit::PlannedReceipt<'_>,
    ) -> Result<crate::federation::blob_admit::ReceiptWrite, crate::federation::BlobError> {
        not_yet("store_delivery_receipt")
    }

    // BlobWriteStore

    pub(crate) async fn delete_blob_unless_claimed(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("delete_blob_unless_claimed")
    }

    pub(crate) async fn store_planned_blob(
        &self,
        planned: crate::federation::blob_admit::PlannedBlob,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("store_planned_blob")
    }

    pub(crate) async fn store_planned_announcement(
        &self,
        planned: crate::federation::blob_admit::PlannedAnnouncement,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("store_planned_announcement")
    }

    pub(crate) async fn store_planned_dag(
        &self,
        planned: crate::federation::blob_admit::PlannedDag,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("store_planned_dag")
    }

    pub(crate) async fn store_planned_dag_over_held(
        &self,
        planned: crate::federation::blob_admit::PlannedDag,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("store_planned_dag_over_held")
    }

    pub(crate) async fn store_planned_seal(
        &self,
        planned: crate::federation::blob_admit::PlannedSeal,
    ) -> Result<crate::federation::blob_admit::SealWrite, crate::federation::BlobError> {
        not_yet("store_planned_seal")
    }

    // ManifestBlobs

    pub(crate) async fn manifest_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::federation::Error> {
        not_yet("manifest_blob")
    }

    // TreeCacheStore

    pub(crate) async fn tree_cache_note(
        &self,
        sha256: &[u8; 32],
        row_hex: &str,
        own: bool,
        size_bytes: u64,
        minute: i64,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("tree_cache_note")
    }

    pub(crate) async fn tree_cache_touch(
        &self,
        sha256: &[u8; 32],
        minute: i64,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("tree_cache_touch")
    }

    pub(crate) async fn tree_cache_entries(
        &self,
    ) -> Result<Vec<crate::ask::tree_cache::CacheEntry>, crate::federation::BlobError> {
        not_yet("tree_cache_entries")
    }

    pub(crate) async fn tree_cache_forget(
        &self,
        sha256: &[u8; 32],
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("tree_cache_forget")
    }

    pub(crate) async fn tree_cache_delete_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("tree_cache_delete_blob")
    }
}
