//! v61 (CIRISPersist#934, S4a) — **the operator peer add, the known-hash
//! sighting and the steward purge's record write, decided once.**
//!
//! `add_peer_record`, `insert_known_wire_hash` and `purge_put_execution` were
//! written twice, in `store/{sqlite,postgres}.rs`, with the same gates in the
//! same order. Each door is now one function here; a backend implements
//! [`DirectoryStore`]: the SQL, the serve position, the transaction. It
//! decides nothing. The peer add's held-row verdict runs INSIDE the
//! executor's transaction (a conflict rolls the key row back with it), so it
//! is a shared plan the executor re-asks ([`peer_record_held_verdict`]) (the
//! shape of the v54 cycle re-ask, deleted in v62.0.0).
//!
//! # Which instant each plan reads
//!
//! The peer add stamps `valid_from`, `scrub_timestamp`, `inserted_at` and
//! `updated_at` with its one clock read. The sighting's instant is the
//! caller's `now`. The purge write reads none (its instants are the
//! execution's).

use chrono::{DateTime, Utc};

use super::{Error, FederationDirectory};
use super::{KeyRecord, PeerMetadataRow};

/// An operator-added peer the plan admitted: its `federation_keys` row and
/// its `federation_peer_metadata` row, each with its `persist_row_hash`.
#[derive(Debug, Clone)]
pub(crate) struct PlannedPeerRecord {
    /// The key row (no signed envelope: operator-authorised).
    pub(crate) key: KeyRecord,
    /// `original_content_hash`, decoded.
    pub(crate) original_content_hash: Vec<u8>,
    /// The metadata row.
    pub(crate) meta: PeerMetadataRow,
}

/// What the peer add does to a held metadata row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerMetaWrite {
    /// No row is held: insert it.
    Insert,
    /// A soft-removed row is held: re-add it (replace with the new row).
    ReAdd,
    /// A live row with the same transport is held: an idempotent no-op.
    Keep,
}

/// The metadata row the peer add found held under the key, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeldPeerMeta {
    /// Its `transport_identity`.
    pub(crate) transport_identity: Option<String>,
    /// Whether `removed_at` is set.
    pub(crate) removed: bool,
}

/// The directory executor. Storage only.
#[async_trait::async_trait]
pub(crate) trait DirectoryStore: FederationDirectory + Sized {
    /// In ONE transaction: insert the key row at a fresh admission position
    /// (`ON CONFLICT (key_id) DO NOTHING`), read the held pubkey and the held
    /// metadata row, ask [`peer_record_held_verdict`], and write the
    /// metadata row as it says. Its refusal rolls the transaction back.
    async fn store_planned_peer_record(&self, planned: PlannedPeerRecord) -> Result<(), Error>;

    /// Upsert the sighting, moving `last_advertised_at` only forward.
    async fn store_known_wire_hash(
        &self,
        kind: &str,
        content_hash: &str,
        advertised_by: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), Error>;

    /// v62.0.3 (restored from the v61 line) — in ONE transaction: the execution
    /// header (when not held) and every tombstone.
    async fn store_purge_execution(
        &self,
        execution: &super::steward_purge::PurgeExecution,
        tombstones: &[super::steward_purge::PurgeTombstone],
    ) -> Result<super::steward_purge::PurgePutOutcome, Error>;
}

/// v62.0.3 (restored from the v61 line) — the door: every backend's
/// `purge_put_execution`. The set is checked before anything is written.
pub(crate) async fn purge_put_execution_planned<D: DirectoryStore>(
    dir: &D,
    execution: &super::steward_purge::PurgeExecution,
    tombstones: &[super::steward_purge::PurgeTombstone],
) -> Result<super::steward_purge::PurgePutOutcome, Error> {
    super::steward_purge::check_purge_put_set(execution, tombstones)?;
    dir.store_purge_execution(execution, tombstones).await
}

/// The held rows a peer add may not overwrite: a key held under another
/// pubkey, or a live metadata row with another transport.
fn refuse_held_peer_conflict(
    planned: &PlannedPeerRecord,
    held_pubkey: Option<&str>,
    held_meta: Option<&HeldPeerMeta>,
) -> Result<(), Error> {
    let key_id = &planned.key.key_id;
    if held_pubkey.is_some_and(|p| p != planned.key.pubkey_ed25519_base64) {
        return Err(Error::Conflict(format!(
            "key_id {key_id} already exists with different pubkey"
        )));
    }
    if held_meta
        .is_some_and(|m| !m.removed && m.transport_identity != planned.meta.transport_identity)
    {
        return Err(Error::Conflict(format!(
            "peer_metadata row for key_id {key_id} already exists with different \
             transport_identity"
        )));
    }
    Ok(())
}

/// **The peer add's held-row verdict**, asked by the executor inside its
/// transaction after the key insert: refused on a conflicting held row,
/// else what to do with the metadata row.
pub(crate) fn peer_record_held_verdict(
    planned: &PlannedPeerRecord,
    held_pubkey: Option<&str>,
    held_meta: Option<&HeldPeerMeta>,
) -> Result<PeerMetaWrite, Error> {
    refuse_held_peer_conflict(planned, held_pubkey, held_meta)?;
    Ok(match held_meta {
        None => PeerMetaWrite::Insert,
        Some(m) if m.removed => PeerMetaWrite::ReAdd,
        Some(_) => PeerMetaWrite::Keep,
    })
}

#[cfg(test)]
mod verdict_witnesses {
    use super::*;
    use serde_json::json;

    fn planned(pubkey: &str, transport: Option<&str>) -> PlannedPeerRecord {
        let key: KeyRecord = serde_json::from_value(json!({
            "key_id": "da-peer",
            "pubkey_ed25519_base64": pubkey,
            "algorithm": "hybrid",
            "identity_type": "node",
            "identity_ref": "da-peer",
            "valid_from": "2026-01-01T00:00:00Z",
            "registration_envelope": {},
            "original_content_hash": "00",
            "scrub_signature_classical": "sig",
            "scrub_key_id": "da-peer",
            "scrub_timestamp": "2026-01-01T00:00:00Z",
            "persist_row_hash": "h",
        }))
        .expect("a key record");
        let meta: PeerMetadataRow = serde_json::from_value(json!({
            "key_id": "da-peer",
            "trust": "trusted",
            "transport_identity": transport,
            "inserted_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "persist_row_hash": "h",
        }))
        .expect("a metadata row");
        PlannedPeerRecord {
            key,
            original_content_hash: vec![0],
            meta,
        }
    }

    fn held(transport: Option<&str>, removed: bool) -> HeldPeerMeta {
        HeldPeerMeta {
            transport_identity: transport.map(str::to_owned),
            removed,
        }
    }

    #[test]
    fn a_held_key_under_another_pubkey_refuses() {
        let p = planned("pk-a", Some("t1"));
        refuse_held_peer_conflict(&p, None, None).expect("nothing held");
        refuse_held_peer_conflict(&p, Some("pk-a"), None).expect("the same key");
        let e = refuse_held_peer_conflict(&p, Some("pk-b"), None).unwrap_err();
        assert!(
            matches!(e, Error::Conflict(_)) && e.to_string().contains("different pubkey"),
            "{e}"
        );
    }

    #[test]
    fn a_live_row_with_another_transport_refuses_but_a_removed_one_does_not() {
        let p = planned("pk-a", Some("t1"));
        refuse_held_peer_conflict(&p, Some("pk-a"), Some(&held(Some("t1"), false)))
            .expect("the same transport");
        let e = refuse_held_peer_conflict(&p, Some("pk-a"), Some(&held(Some("t2"), false)))
            .unwrap_err();
        assert!(
            matches!(e, Error::Conflict(_)) && e.to_string().contains("transport_identity"),
            "{e}"
        );
        assert!(
            refuse_held_peer_conflict(&p, None, Some(&held(None, false))).is_err(),
            "a live row with none"
        );
        refuse_held_peer_conflict(&p, Some("pk-a"), Some(&held(Some("t2"), true)))
            .expect("a removed row");
        // A pubkey conflict wins over a clean metadata row.
        assert!(
            refuse_held_peer_conflict(&p, Some("pk-b"), Some(&held(Some("t1"), false))).is_err()
        );
    }

    #[test]
    fn the_verdict_inserts_re_adds_or_keeps_the_metadata_row() {
        let p = planned("pk-a", Some("t1"));
        assert_eq!(
            peer_record_held_verdict(&p, None, None).unwrap(),
            PeerMetaWrite::Insert
        );
        assert_eq!(
            peer_record_held_verdict(&p, Some("pk-a"), Some(&held(Some("t2"), true))).unwrap(),
            PeerMetaWrite::ReAdd
        );
        assert_eq!(
            peer_record_held_verdict(&p, Some("pk-a"), Some(&held(Some("t1"), false))).unwrap(),
            PeerMetaWrite::Keep
        );
        assert!(peer_record_held_verdict(&p, Some("pk-b"), None).is_err());
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod purge_put_witnesses {
    use super::*;
    use crate::federation::steward_purge::{
        PurgeExecution, PurgePlane, PurgePutOutcome, PurgeTombstone,
    };
    use crate::store::test_backend::test_backend;

    fn execution(notice: &str, records: u64) -> PurgeExecution {
        let at: chrono::DateTime<chrono::Utc> = "2026-06-01T00:00:00Z".parse().unwrap();
        PurgeExecution {
            notice_id: notice.to_owned(),
            selection_digest: notice.to_owned(),
            claimant_key_id: "pp-claimant".into(),
            legal_basis: "pp-basis".into(),
            record_count: records,
            notice_jcs: "{}".into(),
            cosignatures_json: "[]".into(),
            executed_by: "pp-node".into(),
            origin: "local".into(),
            executed_at: at,
            admitted_at: at,
            finalized_at: None,
        }
    }

    fn tombstone(notice: &str, ordinal: u64) -> PurgeTombstone {
        PurgeTombstone {
            notice_id: notice.to_owned(),
            ordinal,
            plane: PurgePlane::Blob,
            record_ref: hex::encode([ordinal as u8 + 1; 32]),
            derived_from: None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_execution_and_its_whole_tombstone_set_land_once() {
        let b = test_backend();
        let notice = "d".repeat(64);
        let set = [tombstone(&notice, 0), tombstone(&notice, 1)];
        let first = purge_put_execution_planned(&b, &execution(&notice, 2), &set)
            .await
            .expect("the whole set");
        assert_eq!(
            first,
            PurgePutOutcome {
                header_inserted: true,
                tombstones_inserted: vec![true, true]
            }
        );
        let again = purge_put_execution_planned(&b, &execution(&notice, 2), &set)
            .await
            .expect("the same set again");
        assert_eq!(
            again,
            PurgePutOutcome {
                header_inserted: false,
                tombstones_inserted: vec![false, false]
            }
        );
        let short =
            purge_put_execution_planned(&b, &execution(&"e".repeat(64), 2), &set[..1]).await;
        assert!(
            short.is_err(),
            "a declared count the set does not meet writes nothing"
        );
    }
}
