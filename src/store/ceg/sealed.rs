//! What is sealed, and the keys it is sealed under (but for the device's own, `own_keys.rs`): the keys of rooms and streams, the grants of a
//! key to a device, the seals of private words.
#![allow(unused_variables)] // until the last "not yet" here has gone
use serde::{Deserialize, Serialize};

use super::blobs::facts::{
    encode, get, hash, is_there, key, or_passed_over, sha_at, under, Batch, Sha,
};
use super::{not_yet, spaces, CegBackend, CegStore};
use crate::federation::at_rest_cascade::{
    PERSIST_SELF_RECIPIENT, WRAP_ALGORITHM_CONTENT_MASTER, WRAP_ALGORITHM_V2,
};
use crate::federation::BlobError;

/// The key of one blob, wrapped for one recipient. The text is kept as it came: nothing here opens it.
#[derive(Serialize, Deserialize)]
pub(super) struct Grant {
    to: String,
    pub(super) algorithm: String,
    pub(super) wrapped: String,
    scope: String,
    row: Option<String>,
    made: String,
}

/// The seal of a private word.
#[derive(Serialize, Deserialize)]
struct Seal {
    /// Where the sealed bytes are, in hex.
    at: String,
    row: String,
    made: String,
}

/// The key of `BLOB_GRANT`. It is made nowhere else.
pub(super) fn grant_key(at_rest: &Sha, recipient: &str) -> Vec<u8> {
    key(&[at_rest, &hash(recipient)])
}

fn grant_of(store: &CegStore, at_rest: &Sha, recipient: &str) -> ceg_store::Result<Option<Grant>> {
    get(store, spaces::BLOB_GRANT, &grant_key(at_rest, recipient))
}

fn seal_at(seal: &Seal) -> ceg_store::Result<Sha> {
    let bytes = hex::decode(&seal.at).unwrap_or_default();
    sha_at(&bytes, 0)
}

/// SQLite's table takes no other.
fn check_algorithm(function: &str, algorithm: &str) -> Result<(), BlobError> {
    if [WRAP_ALGORITHM_V2, WRAP_ALGORITHM_CONTENT_MASTER].contains(&algorithm) {
        return Ok(());
    }
    Err(BlobError::Backend(format!(
        "{function}: an unknown wrap_algorithm"
    )))
}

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
        let (digest, at) = (*digest, *at_rest_sha256);
        let made = crate::host::clock::now().to_rfc3339();
        let grant = Grant {
            to: PERSIST_SELF_RECIPIENT.to_owned(),
            algorithm: WRAP_ALGORITHM_CONTENT_MASTER.to_owned(),
            wrapped: wrapped_dek.to_owned(),
            scope: cohort_scope.to_owned(),
            row: None,
            made: made.clone(),
        };
        let mut seal = Seal {
            at: hex::encode(at),
            row: row_id.to_owned(),
            made,
        };
        self.statements("put_disclosure_seal", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut batch = Batch::default();
            // what is there stays, each for itself
            let grant_key = grant_key(&at, PERSIST_SELF_RECIPIENT);
            if !is_there(store, spaces::BLOB_GRANT, &grant_key)? {
                batch.put(spaces::BLOB_GRANT, grant_key, encode(&grant)?);
            }
            // a seal gives way only where its sealed bytes are gone (v63.8.0)
            let held: Option<Seal> = get(store, spaces::SEAL, &digest)?;
            let old = held.as_ref().map(seal_at).transpose()?;
            let stands = match &old {
                Some(old) => super::blobs::is_held(store, old)?,
                None => false,
            };
            if !stands {
                if let Some((old, held)) = old.zip(held) {
                    batch.delete(spaces::SEAL_AT, key(&[&old, &digest]));
                    seal.made = held.made;
                }
                let back = key(&[&at, &digest]);
                batch.put(spaces::SEAL_AT, back, seal.row.clone().into_bytes());
                batch.put(spaces::SEAL, digest.to_vec(), encode(&seal)?);
            }
            Ok(batch.write(store)?)
        })
        .await
    }

    pub(crate) async fn disclosure_seal_of(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, crate::federation::Error> {
        let (digest, absence) = (*digest, self.absence());
        self.store("disclosure_seal_of", move |store| {
            let seal: Option<Seal> = get(store, spaces::SEAL, &digest)?;
            if seal.is_none() {
                absence.may_lack("disclosure_seal_of");
            }
            Ok(seal.map(|s| seal_at(&s)).transpose()?)
        })
        .await
    }

    pub(crate) async fn disclosure_seal_rows_at(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::Error> {
        let at = *at_rest_sha256;
        let absence = self.absence();
        self.store("disclosure_seal_rows_at", move |store| {
            // asked before bytes are deleted, and a list does not show what it lacks. A damaged one is an error here
            absence.may_lack("disclosure_seal_rows_at");
            let mut rows = vec![];
            for k in under(store, spaces::SEAL_AT, &at)? {
                let Some(row) = store.fact(spaces::SEAL_AT, &k)? else {
                    continue;
                };
                let row = String::from_utf8(row)
                    .map_err(|_| ceg_store::Error::Invalid("the row of a seal"))?;
                rows.push(row);
            }
            rows.sort_unstable();
            Ok(rows)
        })
        .await
    }

    pub(crate) async fn list_disclosure_seals(
        &self,
    ) -> Result<Vec<([u8; 32], [u8; 32], String)>, crate::federation::Error> {
        let absence = self.absence();
        self.store("list_disclosure_seals", move |store| {
            absence.may_lack("list_disclosure_seals");
            let mut seals = vec![];
            for k in under(store, spaces::SEAL, &[])? {
                let seal = get::<Seal>(store, spaces::SEAL, &k);
                if let Some(seal) = or_passed_over(seal)? {
                    seals.push((sha_at(&k, 0)?, seal_at(&seal)?, seal.row));
                }
            }
            seals.sort_unstable_by(|a, b| (&a.2, &a.0).cmp(&(&b.2, &b.0)));
            Ok(seals)
        })
        .await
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
        check_algorithm("put_at_rest_grant", wrap_algorithm)?;
        let at = grant_key(at_rest_sha256, recipient_key_id);
        let grant = Grant {
            to: recipient_key_id.to_owned(),
            algorithm: wrap_algorithm.to_owned(),
            wrapped: wrapped_dek.to_owned(),
            scope: cohort_scope.to_owned(),
            row: None,
            made: crate::host::clock::now().to_rfc3339(),
        };
        self.statements("put_at_rest_grant", move |s| {
            let (store, _alone) = (s.store, s.lock());
            // the one that is there stays
            if is_there(store, spaces::BLOB_GRANT, &at)? {
                return Ok(());
            }
            let mut batch = Batch::default();
            batch.put(spaces::BLOB_GRANT, at, encode(&grant)?);
            Ok(batch.write(store)?)
        })
        .await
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
        check_algorithm("replace_at_rest_grant", wrap_algorithm)?;
        let at = *at_rest_sha256;
        let mut grant = Grant {
            to: recipient_key_id.to_owned(),
            algorithm: wrap_algorithm.to_owned(),
            wrapped: wrapped_dek.to_owned(),
            scope: cohort_scope.to_owned(),
            row: grant_row.map(str::to_owned),
            made: crate::host::clock::now().to_rfc3339(),
        };
        self.statements("replace_at_rest_grant", move |s| {
            let (store, _alone) = (s.store, s.lock());
            if let Some(held) = grant_of(store, &at, &grant.to)? {
                grant.made = held.made;
            }
            let mut batch = Batch::default();
            let at = grant_key(&at, &grant.to);
            batch.put(spaces::BLOB_GRANT, at, encode(&grant)?);
            Ok(batch.write(store)?)
        })
        .await
    }

    pub(crate) async fn get_at_rest_grant_row(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String, Option<String>)>, crate::federation::BlobError> {
        let (at, to) = (*at_rest_sha256, recipient_key_id.to_owned());
        let absence = self.absence();
        self.store("get_at_rest_grant_row", move |store| {
            let grant = grant_of(store, &at, &to)?;
            if grant.is_none() {
                absence.may_lack("get_at_rest_grant_row");
            }
            Ok(grant.map(|g| (g.algorithm, g.wrapped, g.row)))
        })
        .await
    }

    pub(crate) async fn stamp_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrapped_dek: &str,
        grant_row: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        let (at, to) = (*at_rest_sha256, recipient_key_id.to_owned());
        let (wrapped, row) = (wrapped_dek.to_owned(), grant_row.to_owned());
        self.statements("stamp_at_rest_grant", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let held = grant_of(store, &at, &to)?;
            let Some(mut grant) = held.filter(|g| g.wrapped == wrapped && g.row.is_none()) else {
                return Ok(false);
            };
            grant.row = Some(row);
            let mut batch = Batch::default();
            batch.put(spaces::BLOB_GRANT, grant_key(&at, &to), encode(&grant)?);
            batch.write(store)?;
            Ok(true)
        })
        .await
    }

    pub(crate) async fn get_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        let (at, to) = (*at_rest_sha256, recipient_key_id.to_owned());
        let absence = self.absence();
        self.store("get_at_rest_grant", move |store| {
            let grant = grant_of(store, &at, &to)?;
            if grant.is_none() {
                absence.may_lack("get_at_rest_grant");
            }
            Ok(grant.map(|g| (g.algorithm, g.wrapped)))
        })
        .await
    }

    pub(crate) async fn list_at_rest_grant_recipients(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        let at = *at_rest_sha256;
        let absence = self.absence();
        self.store("list_at_rest_grant_recipients", move |store| {
            absence.may_lack("list_at_rest_grant_recipients");
            let mut to = vec![];
            for k in under(store, spaces::BLOB_GRANT, &at)? {
                let grant = get::<Grant>(store, spaces::BLOB_GRANT, &k);
                to.extend(or_passed_over(grant)?.map(|g| g.to));
            }
            to.retain(|to| to != PERSIST_SELF_RECIPIENT);
            to.sort_unstable();
            Ok(to)
        })
        .await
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

    pub(crate) async fn community_dek_communities(
        &self,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        not_yet("community_dek_communities")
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
