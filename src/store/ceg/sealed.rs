//! What is sealed, and the keys it is sealed under: the content master, the keys of rooms and streams, the grants of a
//! key to a device, the seals of private words.
#![allow(unused_variables)] // until the last "not yet" here has gone
use super::{not_yet, CegBackend};

impl CegBackend {
    // FederationDirectory

    pub(crate) async fn put_disclosure_seal(
        &self,
        digest: &[u8; 32],
        at_rest_sha256: &[u8; 32],
        row_id: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
    ) -> Result<(), crate::federation::Error> {
        not_yet("put_disclosure_seal")
    }

    pub(crate) async fn disclosure_seal_of(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, crate::federation::Error> {
        not_yet("disclosure_seal_of")
    }

    pub(crate) async fn disclosure_seal_rows_at(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("disclosure_seal_rows_at")
    }

    pub(crate) async fn list_disclosure_seals(
        &self,
    ) -> Result<Vec<([u8; 32], [u8; 32], String)>, crate::federation::Error> {
        not_yet("list_disclosure_seals")
    }

    // BlobStorage

    pub(crate) async fn put_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("put_at_rest_grant")
    }

    pub(crate) async fn replace_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
        grant_row: Option<&str>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("replace_at_rest_grant")
    }

    pub(crate) async fn get_at_rest_grant_row(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String, Option<String>)>, crate::federation::BlobError> {
        not_yet("get_at_rest_grant_row")
    }

    pub(crate) async fn stamp_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrapped_dek: &str,
        grant_row: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("stamp_at_rest_grant")
    }

    pub(crate) async fn get_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        not_yet("get_at_rest_grant")
    }

    pub(crate) async fn list_at_rest_grant_recipients(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        not_yet("list_at_rest_grant_recipients")
    }

    pub(crate) async fn community_dek_key_grant_dirty(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("community_dek_key_grant_dirty")
    }

    pub(crate) async fn community_dek_key_grant_watermark(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        not_yet("community_dek_key_grant_watermark")
    }

    pub(crate) async fn community_dek_mark_key_grant_emitted(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_mark_key_grant_emitted")
    }

    pub(crate) async fn community_dek_list_key_grant_dirty(
        &self,
        minter_key_id: &str,
    ) -> Result<Vec<(String, u64)>, crate::federation::BlobError> {
        not_yet("community_dek_list_key_grant_dirty")
    }

    pub(crate) async fn blob_key_grant_dirty(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("blob_key_grant_dirty")
    }

    pub(crate) async fn blob_key_grant_watermark(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        not_yet("blob_key_grant_watermark")
    }

    pub(crate) async fn blob_mark_key_grant_emitted(
        &self,
        at_rest_sha256: &[u8; 32],
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("blob_mark_key_grant_emitted")
    }

    pub(crate) async fn blob_list_key_grant_dirty(
        &self,
        author_key_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        not_yet("blob_list_key_grant_dirty")
    }

    pub(crate) async fn key_grant_pending_put(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
        attestation_id: &str,
        signer_key_id: &str,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("key_grant_pending_put")
    }

    pub(crate) async fn key_grant_pending_list(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::BlobError> {
        not_yet("key_grant_pending_list")
    }

    pub(crate) async fn key_grant_pending_delete(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
        attestation_id: &str,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("key_grant_pending_delete")
    }

    pub(crate) async fn list_at_rest_grants(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        not_yet("list_at_rest_grants")
    }

    pub(crate) async fn community_dek_current_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("community_dek_current_epoch")
    }

    pub(crate) async fn community_dek_bump_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("community_dek_bump_epoch")
    }

    pub(crate) async fn community_dek_put_self_retention(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        wrapped_dek: &str,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_put_self_retention")
    }

    pub(crate) async fn community_dek_get_self_retention(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<String>, crate::federation::BlobError> {
        not_yet("community_dek_get_self_retention")
    }

    pub(crate) async fn community_dek_minted_at(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        not_yet("community_dek_minted_at")
    }

    pub(crate) async fn community_dek_put_member_grant(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("community_dek_put_member_grant")
    }

    pub(crate) async fn community_dek_put_member_grants(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        not_yet("community_dek_put_member_grants")
    }

    pub(crate) async fn community_dek_member_grant_recipients(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        not_yet("community_dek_member_grant_recipients")
    }

    pub(crate) async fn stream_key_state(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::StreamKeyState, crate::federation::BlobError> {
        not_yet("stream_key_state")
    }

    pub(crate) async fn stream_dek_list(
        &self,
        stream_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        not_yet("stream_dek_list")
    }

    pub(crate) async fn stream_dek_insert(
        &self,
        record: &crate::federation::StreamDekRecord,
    ) -> Result<crate::federation::StreamDekRecord, crate::federation::BlobError> {
        not_yet("stream_dek_insert")
    }

    pub(crate) async fn stream_dek_evict_room_chunks(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        max_room_epoch: u64,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("stream_dek_evict_room_chunks")
    }

    pub(crate) async fn stream_dek_close(
        &self,
        stream_id: &str,
        epoch: u64,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("stream_dek_close")
    }

    pub(crate) async fn stream_dek_put_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
        cohort_scope: &str,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        not_yet("stream_dek_put_grants")
    }

    pub(crate) async fn stream_dek_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        not_yet("stream_dek_grants")
    }

    pub(crate) async fn stream_dek_grants_for_recipient(
        &self,
        stream_id: &str,
        epoch: u64,
        recipient_key_id: &str,
    ) -> Result<Vec<(String, crate::federation::GrantWrap)>, crate::federation::BlobError> {
        not_yet("stream_dek_grants_for_recipient")
    }

    pub(crate) async fn stream_dek_key_grant_watermark(
        &self,
        stream_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        not_yet("stream_dek_key_grant_watermark")
    }

    pub(crate) async fn stream_dek_mark_key_grant_emitted(
        &self,
        stream_id: &str,
        epoch: u64,
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("stream_dek_mark_key_grant_emitted")
    }

    pub(crate) async fn stream_dek_list_key_grant_dirty(
        &self,
        owner_key_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        not_yet("stream_dek_list_key_grant_dirty")
    }

    pub(crate) async fn stream_dek_list_for_recipients(
        &self,
        recipients: &[String],
        cohort_scope: &str,
        group_key_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        not_yet("stream_dek_list_for_recipients")
    }

    pub(crate) async fn community_dek_member_grants_for_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        not_yet("community_dek_member_grants_for_epoch")
    }

    pub(crate) async fn community_dek_has_member_grant(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("community_dek_has_member_grant")
    }

    pub(crate) async fn community_dek_member_grant_wrap(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        not_yet("community_dek_member_grant_wrap")
    }

    pub(crate) async fn community_dek_bind_blob_epoch(
        &self,
        at_rest_sha256: &[u8; 32],
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_bind_blob_epoch")
    }

    pub(crate) async fn community_dek_key_state(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<crate::federation::DekKeyState>, crate::federation::BlobError> {
        not_yet("community_dek_key_state")
    }

    pub(crate) async fn community_dek_set_key_state(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        state: crate::federation::DekKeyState,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_set_key_state")
    }

    pub(crate) async fn community_dek_epoch_object_count(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("community_dek_epoch_object_count")
    }

    pub(crate) async fn community_dek_retain_past_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<Option<u64>, crate::federation::BlobError> {
        not_yet("community_dek_retain_past_epochs")
    }

    pub(crate) async fn community_dek_communities(
        &self,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        not_yet("community_dek_communities")
    }

    pub(crate) async fn community_dek_set_retain_past_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        retain: Option<u64>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_set_retain_past_epochs")
    }

    pub(crate) async fn community_dek_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<Vec<(u64, crate::federation::DekKeyState)>, crate::federation::BlobError> {
        not_yet("community_dek_epochs")
    }

    pub(crate) async fn community_dek_blob_binding(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobEpochBinding>, crate::federation::BlobError> {
        not_yet("community_dek_blob_binding")
    }

    pub(crate) async fn minter_of_blob(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::BlobError> {
        not_yet("minter_of_blob")
    }

    pub(crate) async fn community_dek_minters_granting(
        &self,
        community_key_id: &str,
        epoch: u64,
        viewer_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        not_yet("community_dek_minters_granting")
    }

    pub(crate) async fn community_dek_member_grant_epochs(
        &self,
        community_key_id: &str,
        member_key_ids: &[String],
    ) -> Result<Vec<(String, u64)>, crate::federation::BlobError> {
        not_yet("community_dek_member_grant_epochs")
    }

    pub(crate) async fn rebind_stranded_blob_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<usize, crate::federation::BlobError> {
        not_yet("rebind_stranded_blob_epochs")
    }

    pub(crate) async fn list_stranded_blob_epochs(
        &self,
        community_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<crate::federation::blobs::StrandedBlobEpoch>, crate::federation::BlobError>
    {
        not_yet("list_stranded_blob_epochs")
    }

    pub(crate) async fn rebind_blob_epoch_minter_cas(
        &self,
        at_rest_sha256: &[u8; 32],
        expected_minter_key_id: &str,
        new_minter_key_id: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("rebind_blob_epoch_minter_cas")
    }

    pub(crate) async fn community_dek_blob_epoch(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<(String, String, u64)>, crate::federation::BlobError> {
        not_yet("community_dek_blob_epoch")
    }

    pub(crate) async fn load_or_init_content_master(
        &self,
    ) -> Result<[u8; 32], crate::federation::BlobError> {
        not_yet("load_or_init_content_master")
    }

    pub(crate) async fn load_or_init_content_master_row(
        &self,
    ) -> Result<crate::federation::at_rest_cascade::ContentMasterRow, crate::federation::BlobError>
    {
        not_yet("load_or_init_content_master_row")
    }

    pub(crate) async fn load_or_init_content_kem_identity(
        &self,
    ) -> Result<
        crate::federation::identity_aggregate::ContentKemIdentity,
        crate::federation::BlobError,
    > {
        not_yet("load_or_init_content_kem_identity")
    }

    pub(crate) async fn load_content_kem_private_halves(
        &self,
    ) -> Result<
        crate::federation::identity_aggregate::ContentKemPrivate,
        crate::federation::BlobError,
    > {
        not_yet("load_content_kem_private_halves")
    }

    // BlobFloorStore

    pub(crate) async fn store_stream_dek(
        &self,
        record: &crate::federation::StreamDekRecord,
        epoch_i64: i64,
    ) -> Result<crate::federation::StreamDekRecord, crate::federation::BlobError> {
        not_yet("store_stream_dek")
    }

    pub(crate) async fn store_stream_dek_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
        cohort_scope: &str,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        not_yet("store_stream_dek_grants")
    }
}
